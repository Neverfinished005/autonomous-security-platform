"""Task 303 (D-302): autosp-java.lock, the jar fetch, the lock command and Java check-repo."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from autosp import check_repo
from autosp.deps import DepsError, prepared
from autosp.java import fetch as fetch_script
from autosp.java import lock as lockmod
from autosp.java import lockgen, maven, repo_check
from autosp.java.lock import HEADER, LOCK_NAME, Jar, check_lock, read_lock
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox.docker_runner import DEPS_TARGET, NETWORK_NONE
from autosp.testplan import TestPlan, TestSetupError
from autosp.unittest_output import UnitTestRun

ROOT = Path(__file__).resolve().parents[1]
SQLI_APP = ROOT / "testapps" / "java_sqli_app"
SHA = "a" * 64
POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version>
  {body}
</project>
"""
DEP = (
    "<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>1</version>{x}"
    "</dependency>"
)


def jar_line(coords: str = "org.h2:h2:2.0.0:jar", sha: str = SHA, scope: str = "runtime") -> str:
    return f"{coords} sha256={sha} scope={scope}"


def lock_text(*lines: str) -> bytes:
    return ("\n".join([HEADER, *lines]) + "\n").encode()


def make_repo(tmp_path: Path, deps: str = "", lock: bytes | None = None, body: str = "") -> Path:
    repo = tmp_path / "repo"
    (repo / "src" / "main" / "java").mkdir(parents=True)
    (repo / "pom.xml").write_text(
        POM.format(body=body or f"<dependencies>{deps}</dependencies>"), "utf-8"
    )
    if lock is not None:
        (repo / LOCK_NAME).write_bytes(lock)
    return repo


def result(stdout: str = "", code: int | None = 0, stderr: str = "") -> SandboxResult:
    return SandboxResult(code, stdout, stderr, False, 1.0, "c")


# ---------- the lock: format ----------


def test_a_good_lock_reads_back() -> None:
    raw = lock_text(
        "# a comment",
        jar_line("com.example:lib:1.2.3:jar:tests", scope="test"),
        jar_line("org.h2:h2:2.0.0:jar"),
    )
    lock = check_lock(LOCK_NAME, raw)
    assert [j.coords for j in lock.jars] == [
        "com.example:lib:1.2.3:jar:tests",
        "org.h2:h2:2.0.0:jar",
    ]
    assert lock.sha256 == hashlib.sha256(raw).hexdigest()
    tests_jar = lock.jars[0]
    assert tests_jar.url == (
        "https://repo1.maven.org/maven2/com/example/lib/1.2.3/lib-1.2.3-tests.jar"
    )
    assert tests_jar.file_name == "lib-1.2.3-tests.jar" and tests_jar.scope == "test"


@pytest.mark.parametrize(
    ("line", "words"),
    [
        ("https://evil.example/h2.jar sha256=" + SHA, "a URL; autosp renders"),
        (jar_line("org.h2:h2:2.0.0:jar") + " url=https://x/y.jar", "a URL"),
        (jar_line("org..h2:h2:2.0.0:jar"), "invalid group"),
        (jar_line("org/h2:h2:2.0.0:jar"), "invalid group"),
        (jar_line("org.h2:h$2:2.0.0:jar"), "invalid artifact"),
        (jar_line("org.h2:h2:[1.0,2.0):jar"), "not an exact version"),
        (jar_line("org.h2:h2:1.0..2:jar"), "not an exact version"),
        (jar_line("org.h2:h2:2.0.0-SNAPSHOT:jar"), "SNAPSHOT"),
        (jar_line("org.h2:h2:LATEST:jar"), "newest"),
        (jar_line("org.h2:h2:RELEASE:jar"), "newest"),
        (jar_line("org.h2:h2:2.0.0:war"), "group:artifact:version:jar"),
        (jar_line("org.h2:h2:2.0.0"), "group:artifact:version:jar"),
        (jar_line("org.h2:h2:2.0.0:jar:a/b"), "invalid classifier"),
        ("org.h2:h2:2.0.0:jar scope=runtime", "no sha256"),
        (jar_line(sha="A" * 64), "64 lower-case hex"),
        (jar_line(sha="a" * 63), "64 lower-case hex"),
        (jar_line(scope="system"), "scope 'system' is not one of"),
        ("org.h2:h2:2.0.0:jar sha256=" + SHA, "scope None"),
        (jar_line() + " extra=1", "unknown field"),
        (jar_line() + " scope=test", "scope given twice"),
    ],
)
def test_bad_lock_lines_are_refused(line: str, words: str) -> None:
    with pytest.raises(DepsError, match=words) as exc:
        check_lock(LOCK_NAME, lock_text(line))
    assert "java-lock" in exc.value.fix


def test_every_problem_is_named_at_once() -> None:
    raw = lock_text(
        jar_line("a:b:1-SNAPSHOT:jar"), "a:c:1:jar scope=test", jar_line("a:d:LATEST:jar")
    )
    with pytest.raises(DepsError, match=r"3 problem\(s\)") as exc:
        check_lock(LOCK_NAME, raw)
    assert all(w in str(exc.value) for w in ("SNAPSHOT", "no sha256", "newest"))


@pytest.mark.parametrize(
    ("lines", "words"),
    [
        ((jar_line("a:b:1:jar"), jar_line("a:b:2:jar")), r"a:b: two versions \(1 and 2\)"),
        ((jar_line("a:b:1:jar"), jar_line("a:b:1:jar")), "listed twice"),
        ((jar_line("b:b:1:jar"), jar_line("a:a:1:jar")), "not sorted"),
    ],
)
def test_two_versions_duplicates_and_order_are_refused(lines: tuple[str, ...], words: str) -> None:
    with pytest.raises(DepsError, match=words):
        check_lock(LOCK_NAME, lock_text(*lines))


def test_a_classifier_is_another_artifact() -> None:
    lock = check_lock(LOCK_NAME, lock_text(jar_line("a:b:1:jar"), jar_line("a:b:1:jar:tests")))
    assert len(lock.jars) == 2


@pytest.mark.parametrize(
    ("raw", "words"),
    [
        (b"org.h2:h2:2.0.0:jar sha256=" + SHA.encode() + b" scope=runtime\n", "first line"),
        (b"", "first line"),
        (b"\xff\xfe", "not UTF-8"),
    ],
)
def test_the_header_is_required(raw: bytes, words: str) -> None:
    with pytest.raises(DepsError, match=words):
        check_lock(LOCK_NAME, raw)


def test_too_many_jars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lockmod, "MAX_JARS", 2)
    lines = [jar_line(f"a:b{i}:1:jar") for i in range(3)]
    with pytest.raises(DepsError, match="3 jars; autosp installs at most 2"):
        check_lock(LOCK_NAME, lock_text(*sorted(lines)))


# ---------- the lock against the repo ----------


def test_read_lock_needs_the_lock(tmp_path: Path) -> None:
    with pytest.raises(DepsError, match="no autosp-java.lock") as exc:
        read_lock(make_repo(tmp_path))
    assert "java-lock" in exc.value.fix


def test_a_stale_lock_is_refused(tmp_path: Path) -> None:
    deps = DEP.format(g="org.h2", a="h2", x="") + DEP.format(g="com.x", a="y", x="")
    repo = make_repo(tmp_path, deps, lock_text(jar_line("org.h2:h2:2.0.0:jar")))
    with pytest.raises(DepsError, match="stale: pom.xml's direct dependencies com.x:y"):
        read_lock(repo)


def test_the_lock_matches_its_pom(tmp_path: Path) -> None:
    deps = (
        DEP.format(g="${project.groupId}", a="core", x="")
        + DEP.format(g="org.h2", a="h2", x="<scope>test</scope>")
        + DEP.format(g="com.x", a="bom", x="<type>pom</type><scope>import</scope>")
    )
    raw = lock_text(jar_line("com.example:core:1:jar", scope="compile"), jar_line())
    assert len(read_lock(make_repo(tmp_path, deps, raw)).jars) == 2


@pytest.mark.parametrize(
    ("dep", "words"),
    [
        (DEP.format(g="a", a="b", x="<scope>system</scope><systemPath>/x.jar</systemPath>"),
         "system-scope jar from a path"),
        (DEP.format(g="${nope}", a="b", x=""), "names a property pom.xml doesn't define"),
    ],
)  # fmt: skip
def test_pom_dependencies_autosp_cant_lock(tmp_path: Path, dep: str, words: str) -> None:
    with pytest.raises(DepsError, match=words):
        read_lock(make_repo(tmp_path, dep, lock_text(jar_line())))


def test_doctype_in_the_pom_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, lock=lock_text(jar_line()))
    (repo / "pom.xml").write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><project/>')
    with pytest.raises(TestSetupError, match="DOCTYPE or ENTITY"):
        read_lock(repo)


def test_gradle_repos_are_refused_by_name(tmp_path: Path) -> None:
    repo = tmp_path / "g"
    repo.mkdir()
    (repo / "build.gradle").write_text("plugins {}\n")
    (repo / "gradle.lockfile").write_text("# x\n")
    with pytest.raises(DepsError, match="found build.gradle, gradle.lockfile: autosp reads Maven"):
        read_lock(repo)
    (repo / "build.gradle").unlink()
    (repo / "gradle.lockfile").unlink()
    with pytest.raises(DepsError, match="no pom.xml"):
        read_lock(repo)


def test_java_plans_accept_auto_dependencies() -> None:
    plan = TestPlan("junit", language="java", dependencies=("auto",))
    assert plan.dependencies == ("auto",)
    deps = TestPlan("junit", language="java", deps_dir="/x/autosp-deps-1")
    assert [m.target for m in deps.mounts] == [DEPS_TARGET]
    assert all(k != "PYTHONPATH" for k, _ in deps.env)  # Java reads classpath.txt, not PYTHONPATH


# ---------- the fetch script (runs in the autosp-python image) ----------


@pytest.mark.parametrize(
    ("name", "url"),
    [
        ("0.jar", "https://evil.example/maven2/a/b/1/b-1.jar"),
        ("0.jar", "http://repo1.maven.org/maven2/a/b/1/b-1.jar"),
        ("0.jar", "https://repo1.maven.org/maven2/a/../../b-1.jar"),
        ("0.jar", "https://repo1.maven.org/maven2/a//b-1.jar"),
        ("0.jar", "https://repo1.maven.org/maven2/a/b/1/b-1.tgz"),
        ("0.jar", "https://repo1.maven.org/maven2/a/b/1/b-1.jar?x=1"),
        ("../x.jar", "https://repo1.maven.org/maven2/a/b/1/b-1.jar"),
        ("0.exe", "https://repo1.maven.org/maven2/a/b/1/b-1.jar"),
    ],
)
def test_the_fetch_script_refuses_anything_autosp_would_not_write(name: str, url: str) -> None:
    with pytest.raises(fetch_script.FetchError, match="refused"):
        fetch_script.check(name, url)


def test_the_fetch_script_accepts_central_jars_and_sha1() -> None:
    fetch_script.check("0.jar", "https://repo1.maven.org/maven2/org/h2/h2/2.0.0/h2-2.0.0.jar")
    fetch_script.check(
        "1.jar.sha1", "https://repo1.maven.org/maven2/org/h2/h2/2.0.0/h2-2.0.0.jar.sha1"
    )


class _Response:
    def __init__(self, body: bytes, length: int) -> None:
        self.body, self.headers = body, {"Content-Length": str(length)}

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self, n: int) -> bytes:
        return self.body[:n]


class _Opener:
    """Serves the given (body, Content-Length) pairs in turn, as one connection after another."""

    def __init__(self, *responses: tuple[bytes, int]) -> None:
        self.responses, self.calls = list(responses), 0

    def open(self, url: str, timeout: float) -> "_Response":
        self.calls += 1
        return _Response(*self.responses.pop(0))


def test_a_cut_off_download_is_fetched_again(tmp_path: Path) -> None:
    """read(n) gives what came before a connection ended, with no error: never keep that."""
    url = "https://repo1.maven.org/maven2/org/h2/h2/2.0.0/h2-2.0.0.jar"
    opener = _Opener((b"PK\x03", 6), (b"PK\x03\x04ok", 6))
    fetch_script.one(opener, tmp_path, "0.jar", url)  # type: ignore[arg-type]
    assert opener.calls == 2 and (tmp_path / "0.jar").read_bytes() == b"PK\x03\x04ok"
    cut = _Opener(*[(b"PK", 6)] * 3)
    with pytest.raises(fetch_script.FetchError, match="2 of 6 bytes"):
        fetch_script.one(cut, tmp_path, "1.jar", url)  # type: ignore[arg-type]


def test_the_fetch_script_follows_no_redirect() -> None:
    import urllib.request

    req = urllib.request.Request("https://repo1.maven.org/maven2/x")
    with pytest.raises(fetch_script.FetchError, match="redirect"):
        fetch_script._NoRedirect().redirect_request(req, None, 302, "Found", {}, "https://x/")


def test_the_fetch_script_imports_nothing_from_autosp() -> None:
    text = Path(fetch_script.__file__).read_text("utf-8")
    assert "autosp" not in "".join(
        line for line in text.splitlines() if line.startswith(("import ", "from "))
    )


# ---------- fetch, cache, copy ----------


class FakeFetch:
    """Stands in for run_fetch: writes `content(url)` for each URL, records each spec."""

    def __init__(self, content: dict[str, bytes]) -> None:
        self.content = content
        self.specs: list[SandboxSpec] = []
        self.seen: list[list[str]] = []

    def __call__(self, spec: SandboxSpec) -> SandboxResult:
        self.specs.append(spec)
        self.seen.append(sorted(p.name for p in spec.workspace.iterdir()))
        for line in (spec.workspace / "urls.txt").read_text("utf-8").splitlines():
            name, url = line.split(" ")
            fetch_script.check(name, url)  # what the real script would refuse
            (spec.workspace / "out" / name).write_bytes(self.content[url])
        return result("fetched")


def jar_of(data: bytes, coords: str = "org.h2:h2:2.0.0:jar", scope: str = "runtime") -> Jar:
    found, _ = lockmod.parse_line(jar_line(coords, hashlib.sha256(data).hexdigest(), scope))
    assert found is not None
    return found


def test_fetch_sees_only_the_url_list_and_rehashes(tmp_path: Path) -> None:
    jar = jar_of(b"jar bytes")
    lock = lockmod.JavaLock(LOCK_NAME, "x", (jar,))
    fetcher = FakeFetch({jar.url: b"jar bytes"})
    cache = maven.jar_cache(tmp_path / "cache")
    maven.fetch(lock, cache, fetcher)
    assert fetcher.seen == [["out", "urls.txt"]]  # never the repo
    spec = fetcher.specs[0]
    assert spec.network == NETWORK_NONE and spec.image.startswith("autosp-python:")
    assert spec.command[:3] == ("python", "-I", "-c")
    maven.fetch(lock, cache, fetcher)  # cached: no second download
    assert len(fetcher.specs) == 1


def test_a_jar_whose_bytes_changed_is_refused(tmp_path: Path) -> None:
    jar = jar_of(b"what the lock recorded")
    lock = lockmod.JavaLock(LOCK_NAME, "x", (jar,))
    with pytest.raises(DepsError, match="does not match the lock's sha256"):
        maven.fetch(lock, maven.jar_cache(tmp_path / "c"), FakeFetch({jar.url: b"other bytes"}))


def test_a_failed_download_is_refused(tmp_path: Path) -> None:
    jar = jar_of(b"x")
    lock = lockmod.JavaLock(LOCK_NAME, "x", (jar,))
    with pytest.raises(DepsError, match=r"failed \(exit 3\): autosp-fetch: boom"):
        maven.fetch(
            lock, maven.jar_cache(tmp_path / "c"), lambda s: result("", 3, "autosp-fetch: boom")
        )


def test_prepared_copies_jars_as_they_are(tmp_path: Path) -> None:
    main_jar, test_jar = b"main jar", b"test jar"
    lines = sorted(
        [
            jar_line("org.h2:h2:2.0.0:jar", hashlib.sha256(main_jar).hexdigest(), "runtime"),
            jar_line("org.x:t:1:jar", hashlib.sha256(test_jar).hexdigest(), "test"),
        ]
    )
    deps = DEP.format(g="org.h2", a="h2", x="") + DEP.format(g="org.x", a="t", x="")
    repo = make_repo(tmp_path, deps, lock_text(*lines))
    lock = read_lock(repo)
    fetcher = FakeFetch({j.url: (main_jar if j.artifact == "h2" else test_jar) for j in lock.jars})
    plan = TestPlan("junit", language="java", dependencies=("auto",))
    with prepared(repo, plan, fetcher=fetcher, cache=maven.jar_cache(tmp_path / "c")) as (
        ready,
        record,
    ):
        assert ready.deps_dir is not None
        dest = Path(ready.deps_dir)
        assert (dest / "jars" / "org.h2" / "h2-2.0.0.jar").read_bytes() == main_jar
        assert (dest / "classpath.txt").read_text().splitlines() == [
            "runtime /deps/jars/org.h2/h2-2.0.0.jar",
            "test /deps/jars/org.x/t-1.jar",
        ]
        assert record is not None and record["sources"][0]["path"] == LOCK_NAME
        assert "not the publisher's" in record["hashes"]
        assert check_repo.installed(record).startswith("2 jars from autosp-java.lock")
    assert not dest.exists()


def test_dependencies_off_needs_no_lock(tmp_path: Path) -> None:
    plan = TestPlan("junit", language="java")
    with prepared(make_repo(tmp_path), plan) as (ready, record):
        assert ready is plan and record is None


# ---------- the lock command ----------


def lockgen_out(*coords_scopes: tuple[str, str]) -> str:
    return "".join(f"AUTOSP-JAR {c} scope={s}\n" for c, s in coords_scopes)


class FakeRelock:
    def __init__(self, stdout: str, code: int = 0) -> None:
        self.stdout, self.code = stdout, code
        self.specs: list[SandboxSpec] = []
        self.seen: list[list[str]] = []

    def __call__(self, spec: SandboxSpec) -> SandboxResult:
        self.specs.append(spec)
        self.seen.append(sorted(p.name for p in spec.workspace.iterdir()))
        return result(self.stdout, self.code)


def central(data: bytes, coords: str) -> dict[str, bytes]:
    jar = jar_of(data, coords)
    return {jar.url: data, jar.url + ".sha1": hashlib.sha1(data).hexdigest().encode() + b"  x\n"}


def test_make_lock_writes_hashes_autosp_computed(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, DEP.format(g="org.h2", a="h2", x=""))
    (repo / "src" / "main" / "java" / "Secret.java").write_text("class Secret {}")
    relock = FakeRelock(lockgen_out(("org.h2:h2:2.0.0:jar", "compile"), ("a:b:1:jar", "test")))
    fetcher = FakeFetch(central(b"h2 bytes", "org.h2:h2:2.0.0:jar") | central(b"b", "a:b:1:jar"))
    import datetime as dt

    text = lockgen.make_lock(
        repo,
        relocker=relock,
        fetcher=fetcher,
        today=dt.date(2026, 12, 26),
        image="autosp-java:21-x",
    )
    assert relock.seen == [["pom.xml"]]  # LockGen sees the pom and nothing else
    spec = relock.specs[0]
    assert spec.network == NETWORK_NONE and not spec.workspace_writable  # run_relock adds the net
    assert spec.command[-2:] == ("/workspace/pom.xml", "/tmp/m2")
    lines = text.splitlines()
    assert lines[0] == HEADER
    assert "hashes recorded by autosp on 2026-12-26" in lines[1] and "not the publisher" in lines[1]
    assert lines[2:] == [
        f"a:b:1:jar sha256={hashlib.sha256(b'b').hexdigest()} scope=test",
        f"org.h2:h2:2.0.0:jar sha256={hashlib.sha256(b'h2 bytes').hexdigest()} scope=compile",
    ]
    (repo / LOCK_NAME).write_text(text)
    assert len(read_lock(repo).jars) == 2


def test_make_lock_refuses_a_jar_that_fails_centrals_sha1(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    content = central(b"good", "a:b:1:jar")
    content[jar_of(b"good", "a:b:1:jar").url] = b"tampered"
    with pytest.raises(DepsError, match="does not match Maven Central's sha1"):
        lockgen.make_lock(
            repo, relocker=FakeRelock(lockgen_out(("a:b:1:jar", "compile"))),
            fetcher=FakeFetch(content), image="autosp-java:21-x",
        )  # fmt: skip


@pytest.mark.parametrize(
    ("stdout", "code", "words"),
    [
        ("AUTOSP-ERROR pom.xml (or a parent) declares build extensions\n", 1, "build extensions"),
        ("", 137, "exit 137"),
        (lockgen_out(("a:b:1-SNAPSHOT:jar", "compile")), 0, "SNAPSHOT"),
        (lockgen_out(("a:b:1:jar", "system")), 0, "scope 'system'"),
    ],
)
def test_make_lock_refuses_what_lockgen_reports(
    tmp_path: Path, stdout: str, code: int, words: str
) -> None:
    with pytest.raises(DepsError, match=words):
        lockgen.make_lock(
            make_repo(tmp_path), relocker=FakeRelock(stdout, code),
            fetcher=FakeFetch({}), image="autosp-java:21-x",
        )  # fmt: skip


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("<modules><module>a</module></modules>", "multi-module"),
        ("<repositories><repository><id>x</id><url>https://jitpack.io</url></repository>"
         "</repositories>", "'https://jitpack.io'; autosp uses Maven Central only"),
        ("<dependencies>" + DEP.format(g="a", a="b", x="<systemPath>/x.jar</systemPath>")
         + "</dependencies>", "system-scope"),
    ],
)  # fmt: skip
def test_check_pom_refuses_before_any_network_run(tmp_path: Path, body: str, words: str) -> None:
    relock = FakeRelock("")
    with pytest.raises(DepsError, match=words):
        lockgen.make_lock(make_repo(tmp_path, body=body), relocker=relock, image="x")
    assert relock.specs == []


def test_central_listed_as_a_repository_is_fine(tmp_path: Path) -> None:
    body = (
        "<repositories><repository><id>c</id><url>https://repo.maven.apache.org/maven2/</url>"
        "</repository></repositories>"
    )
    lockgen.check_pom(make_repo(tmp_path, body=body))


def test_the_java_lock_command_writes_and_prints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from autosp import cli

    repo = make_repo(tmp_path)
    monkeypatch.setattr(lockgen, "make_lock", lambda r: HEADER + "\n# x\n")
    assert cli.main(["java-lock", "--repo", str(repo)]) == 0
    assert (repo / LOCK_NAME).read_text() == HEADER + "\n# x\n"
    assert HEADER in capsys.readouterr().out
    assert cli.main(["java-lock", "--repo", str(tmp_path / "missing")]) == check_repo.REFUSED


# ---------- check-repo for Java ----------


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("<modules><module>a</module></modules>", "<modules>"),
        ("<build><plugins><plugin><artifactId>openapi-generator-maven-plugin</artifactId>"
         "</plugin></plugins></build>", "openapi-generator-maven-plugin, which generates sources"),
        ("<dependencies>" + DEP.format(g="org.projectlombok", a="lombok", x="") + "</dependencies>",
         "lombok, an annotation processor"),
        ("<build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><configuration>"
         "<annotationProcessorPaths><path><groupId>org.mapstruct</groupId>"
         "<artifactId>mapstruct-processor</artifactId></path></annotationProcessorPaths>"
         "</configuration></plugin></plugins></build>", "mapstruct-processor"),
    ],
)  # fmt: skip
def test_layouts_autosp_cant_compile_are_refused_early(
    tmp_path: Path, body: str, words: str
) -> None:
    assert any(words in r for r in repo_check.layout_refusals(make_repo(tmp_path, body=body)))


def test_no_src_main_java_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    shutil.rmtree(repo / "src")
    assert repo_check.layout_refusals(repo) == ["no src/main/java: autosp reads Maven-layout repos"]
    assert repo_check.layout_refusals(make_repo(tmp_path / "ok")) == []


def test_an_unrelated_value_artifact_is_not_immutables(tmp_path: Path) -> None:
    body = "<dependencies>" + DEP.format(g="com.other", a="value", x="") + "</dependencies>"
    assert repo_check.layout_refusals(make_repo(tmp_path, body=body)) == []


def test_check_repo_refuses_a_java_layout_before_any_run(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, body="<modules><module>a</module></modules>")
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        calls.append(spec)
        return result()

    plan = TestPlan("junit", language="java")
    report = check_repo.check(repo, plan, "auth-1", runner=runner)
    assert report.exit_code == check_repo.REFUSED and "<modules>" in report.cause
    assert [s.name for s in report.steps][-1] == "java layout" and calls == []


def run_of(output: str, ran: int = 1, errors: int = 1) -> UnitTestRun:
    return UnitTestRun(ran=ran, failures=0, errors=errors, skipped=0, exit_code=1,
                       timed_out=False, output=output)  # fmt: skip


def compile_line(message: str) -> str:
    return "AUTOSP-TEST " + json.dumps(
        {"name": "compile src/main/java", "file": "src/main/java", "status": "errors",
         "message": message}
    )  # fmt: skip


@pytest.mark.parametrize(
    ("output", "deps", "words"),
    [
        (compile_line("A.java:3: error: package org.h2 does not exist"), (),
         'dependencies = "auto"'),
        (compile_line("A.java:9: error: cannot find symbol"), ("auto",),
         "missing from autosp-java"),
        ("java.lang.UnsupportedClassVersionError: X has been compiled by a more recent version",
         (), "set java"),
        ("Could not find a valid Docker environment", (), "no Docker"),
        ("java.net.ConnectException: Connection refused (localhost:5432)", (),
         'services = ["postgres"]'),
        ("java.lang.UnsatisfiedLinkError: no foo in java.library.path", (), "native library"),
    ],
)  # fmt: skip
def test_java_causes(output: str, deps: tuple[str, ...], words: str) -> None:
    plan = TestPlan("junit", language="java", dependencies=deps)
    cause, fix, _ = check_repo.diagnose(run_of(output), plan, Path("."))
    assert words in fix, (cause, fix)


def test_no_tests_and_plain_failures() -> None:
    plan = TestPlan("junit", language="java")
    cause, fix, certain = check_repo.diagnose(run_of("", ran=0, errors=1), plan, Path("."))
    assert cause == "no tests found" and "*Test" in fix and certain
    failing = "AUTOSP-TEST " + json.dumps({"name": "t()", "file": "suite", "status": "failed"})
    cause, _, _ = check_repo.diagnose(run_of(failing, errors=0), plan, Path("."))
    assert cause.startswith("0 failures, 0 errors on the unpatched repo: suite > t()")


# ---------- Docker: the real images ----------


def test_the_sqli_app_has_a_lock_made_by_autosp() -> None:
    lock = read_lock(SQLI_APP)
    names = {f"{j.group}:{j.artifact}" for j in lock.jars}
    assert {"org.springframework:spring-jdbc", "com.h2database:h2"} <= names
    assert "hashes recorded by autosp on" in (SQLI_APP / LOCK_NAME).read_text()


@pytest.fixture(scope="module", params=["17", "21", "25"])
def java_major(request: pytest.FixtureRequest, docker: None) -> str:
    from autosp.java import images

    major: str = request.param
    images.build_java_image(major)
    return major


def test_the_sqli_app_is_ready(java_major: str) -> None:
    plan = TestPlan("junit", language="java", java=java_major, dependencies=("auto",))
    report = check_repo.check(SQLI_APP, plan, "auth-1")
    assert report.exit_code == check_repo.READY, report.render()
    assert any(s.name == "dependencies" and "jars from autosp-java.lock" in s.detail
               for s in report.steps)  # fmt: skip


def test_the_test_container_has_no_network(docker: None, tmp_path: Path) -> None:
    from autosp.java import images

    images.build_java_image("21")
    repo = tmp_path / "net"
    shutil.copytree(SQLI_APP, repo)
    probe = repo / "src" / "test" / "java" / "com" / "example" / "users" / "NetTest.java"
    probe.write_text(
        "package com.example.users;\n"
        "import static org.junit.jupiter.api.Assertions.assertThrows;\n"
        "import org.junit.jupiter.api.Test;\n"
        "class NetTest {\n"
        "  @Test void noNetwork() {\n"
        "    assertThrows(java.io.IOException.class,\n"
        '        () -> new java.net.Socket("1.1.1.1", 443).close());\n'
        "  }\n"
        "}\n",
        "utf-8",
    )
    plan = TestPlan("junit", language="java", dependencies=("auto",))
    report = check_repo.check(repo, plan, "auth-1")
    assert report.exit_code == check_repo.READY, report.render()


def test_the_fetch_container_cannot_see_the_repo(docker: None) -> None:
    """The real fetch runs with a workspace of urls.txt and out/ only (asserted above with the
    fake); here the real script, in the real image, downloads one small jar and nothing else."""
    from autosp.sandbox.docker_runner import run_fetch

    jar = next(j for j in read_lock(SQLI_APP).jars if j.artifact == "spring-jdbc")
    with maven.downloaded([jar.url], run_fetch) as files:
        assert hashlib.sha256(files[0].read_bytes()).hexdigest() == jar.sha256
        assert sorted(p.name for p in files[0].parent.parent.iterdir()) == ["out", "urls.txt"]


def test_lockgen_matches_the_kept_lock(docker: None) -> None:
    """The lock command, for real, gives the lock kept beside the app (comment line aside)."""
    from autosp.java import images

    images.build_java_image("21")
    made = lockgen.make_lock(SQLI_APP).splitlines()
    kept = (SQLI_APP / LOCK_NAME).read_text("utf-8").splitlines()
    assert made[0] == kept[0] and made[2:] == kept[2:]
