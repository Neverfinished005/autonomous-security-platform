"""Task 302 (D-300, D-301): Java images, version choice, launcher, parser, plan and policy."""

import json
import shutil
import uuid
from pathlib import Path

import pytest

from autosp.java import images, runners
from autosp.java.images import java_image_tag, load_java_images, repo_java
from autosp.lang import get_pack
from autosp.lang.java import JAVA
from autosp.policy import SUPPRESSION_MARKERS, is_dependency_file, is_protected
from autosp.sandbox import SandboxResult, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import COPY_WRAPPER, COPY_WRAPPER_SH, build_run_args
from autosp.testing import measure_baseline
from autosp.testplan import DEFAULT_JAVA, TestPlan, TestSetupError, plan_for
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog

ROOT = Path(__file__).resolve().parents[1]
PLAIN_APP = ROOT / "testapps" / "java_plain_app"
TID = uuid.UUID("00000000-0000-0000-0000-0000000000ab")
JAVA_LANG = "java"


def result(stdout: str, code: int | None = 0, timed_out: bool = False) -> SandboxResult:
    return SandboxResult(code, stdout, "", timed_out, 1.0, "c")


def line(status: str, name: str = "t") -> str:
    return "AUTOSP-TEST " + json.dumps({"name": name, "status": status}) + "\n"


def summary(passed: int = 0, failed: int = 0, errors: int = 0, skipped: int = 0) -> str:
    counts = {"passed": passed, "failed": failed, "errors": errors, "skipped": skipped}
    return "AUTOSP-SUMMARY " + json.dumps(counts) + "\n"


# ---------- images and versions ----------


def test_images_are_pinned_and_tags_follow_inputs(tmp_path: Path) -> None:
    found = load_java_images()
    assert list(found) == ["17", "21", "25"] and DEFAULT_JAVA == "21"
    assert all("@sha256:" in i.base and i.version.startswith(m + ".") for m, i in found.items())
    assert all(i.base.startswith("eclipse-temurin:") for i in found.values())
    build = tmp_path / "b"
    (build / "autosp").mkdir(parents=True)
    (build / "Dockerfile").write_text("FROM x\n")
    (build / "autosp" / "Main.java").write_bytes(b"a\n")
    tag = java_image_tag(found["21"], build)
    assert tag.startswith("autosp-java:21-")
    (build / "autosp" / "Main.java").write_bytes(b"b\n")  # any autosp file changes the tag
    assert java_image_tag(found["21"], build) != tag
    (build / "autosp" / "Main.java").write_bytes(b"a\r\n")  # a Windows checkout: same tag
    assert java_image_tag(found["21"], build) == tag


def test_an_image_without_a_digest_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "j.toml"
    path.write_text('[images."21"]\nbase = "eclipse-temurin:21-jdk"\nversion = "21.0.1"\n')
    with pytest.raises(ValueError, match="must pin a digest"):
        load_java_images.__wrapped__(path)


def make_repo(
    tmp_path: Path, pom: str | None = None, java_version: str | None = None, name: str = "r"
) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    if pom is not None:
        (repo / "pom.xml").write_text(pom)
    if java_version is not None:
        (repo / ".java-version").write_text(java_version)
    return repo


def pom(properties: str = "", plugins: str = "", ns: bool = True) -> str:
    xmlns = ' xmlns="http://maven.apache.org/POM/4.0.0"' if ns else ""
    return (
        f'<?xml version="1.0"?>\n<project{xmlns}><modelVersion>4.0.0</modelVersion>'
        f"<properties>{properties}</properties><build><plugins>{plugins}</plugins></build>"
        "</project>"
    )


COMPILER = (
    "<plugin><groupId>org.apache.maven.plugins</groupId>"
    "<artifactId>maven-compiler-plugin</artifactId>"
    "<configuration><release>{}</release></configuration></plugin>"
)


@pytest.mark.parametrize(
    ("pom_text", "java_version", "expected"),
    [
        (None, None, "21"),  # nothing: the default
        (pom(), None, "21"),
        (pom("<maven.compiler.release>17</maven.compiler.release>"), None, "17"),
        (pom("<maven.compiler.release>11</maven.compiler.release>"), None, "17"),  # at or above
        (pom("<maven.compiler.release>21</maven.compiler.release>", ns=False), None, "21"),
        (pom(plugins=COMPILER.format("25")), None, "25"),
        (pom("<java.version>17</java.version>", COMPILER.format("21")), None, "21"),  # plugin 2nd
        (pom("<java.version>22</java.version>"), None, "25"),
        (pom("<maven.compiler.source>1.8</maven.compiler.source>"), None, "17"),
        (
            pom("<java.version>17</java.version><maven.compiler.source>21</maven.compiler.source>"),
            None,
            "17",
        ),  # fmt: skip
        (pom("<jdk>21</jdk><maven.compiler.release>${jdk}</maven.compiler.release>"), None, "21"),
        (pom("<maven.compiler.release>17</maven.compiler.release>"), "25\n", "25"),  # file first
        (None, "# comment\n21.0.2\n", "21"),
    ],
)
def test_java_version_order(
    tmp_path: Path, pom_text: str | None, java_version: str | None, expected: str
) -> None:
    assert repo_java(make_repo(tmp_path, pom_text, java_version)) == expected


@pytest.mark.parametrize(
    ("pom_text", "java_version", "words"),
    [
        (
            pom("<maven.compiler.release>26</maven.compiler.release>"),
            None,
            "maven.compiler.release asks for Java 26; autosp runs 17",
        ),  # fmt: skip
        (None, "temurin-21\n", r".java-version says 'temurin-21'"),
        (None, "27\n", ".java-version asks for Java 27"),
        (pom("<java.version>${parent.java}</java.version>"), None, "doesn't define"),
        (pom("<java.version>${a}</java.version><a>${b}</a><b>x${c}</b>"), None, "can't resolve"),
        (
            pom("<maven.compiler.release>latest</maven.compiler.release>"),
            None,
            "needs a Java version number",
        ),  # fmt: skip
        (
            '<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x "17">]><project/>',
            None,
            "DOCTYPE or ENTITY",
        ),  # fmt: skip
        ("<project><properties>", None, "pom.xml can't be read"),
        ("<settings/>", None, "not <project>"),
    ],
)
def test_versions_autosp_does_not_run_are_refused(
    tmp_path: Path, pom_text: str | None, java_version: str | None, words: str
) -> None:
    with pytest.raises(TestSetupError, match=words):
        repo_java(make_repo(tmp_path, pom_text, java_version))


def test_a_huge_pom_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, pom("<x>" + "a" * (1 << 20) + "</x>"))
    with pytest.raises(TestSetupError, match="over 1 MiB"):
        repo_java(repo)


# ---------- the command and the parser ----------


def test_command() -> None:
    suite = runners.command("21")
    assert suite[:2] == ("sh", "-c") and "mkdir -p /workspace/.autosp-tmp" in suite[2]
    java = suite.index("java")
    assert "-Djava.io.tmpdir=/workspace/.autosp-tmp" in suite[java:]  # trap 5: /tmp is noexec
    assert "-XX:+UseSerialGC" in suite and any(a.startswith("-Xmx") for a in suite)
    assert suite[-4:] == ("autosp.java.launcher.Main", "--release", "21", "suite")
    assert runners.command("17", "autosp_red")[-4:] == ("--release", "17", "own", "autosp_red")


def test_parse_counts_and_failure_kinds() -> None:
    out = line("passed") + line("failed") + line("errors") + line("skipped") + line("weird")
    run = runners.parse(result(out + summary(1, 1, 2, 1), code=1))
    assert (run.ran, run.failures, run.errors, run.skipped) == (5, 1, 2, 1)
    ok = runners.parse(result(line("passed") * 2 + summary(passed=2)))
    assert ok.all_passed and ok.ran == 2


@pytest.mark.parametrize(
    ("out", "code", "timed_out"),
    [
        (line("passed"), 0, False),  # no summary (System.exit, out of memory, killed)
        (summary(), 1, False),  # zero tests
        (summary(), 0, False),
        (line("passed") + summary(passed=1), 1, False),  # exit code disagrees
        (line("passed") + summary(passed=1), 137, False),
        (line("passed") + summary(passed=1), None, True),  # timed out
        (line("passed") + summary(passed=2), 0, False),  # summary disagrees with the lines
        (line("passed") + summary(passed=1) + summary(passed=1), 0, False),  # two summaries
        (line("passed") + "AUTOSP-SUMMARY {nope\n", 0, False),
    ],
)
def test_parse_never_passes_an_unclear_run(out: str, code: int | None, timed_out: bool) -> None:
    run = runners.parse(result(out, code, timed_out))
    assert run.errors >= 1 and not run.all_passed


def test_parse_ignores_lines_not_at_line_start() -> None:
    forged = "| AUTOSP-TEST " + json.dumps({"status": "passed"}) + "\n"
    run = runners.parse(result(forged + line("failed") + summary(failed=1), code=1))
    assert (run.ran, run.failures) == (1, 1)


# ---------- the plan ----------


def test_java_plan() -> None:
    plan = TestPlan("junit", language=JAVA_LANG, java="17", test_env=(("APP_MODE", "test"),))
    assert plan.on_java and not plan.on_node
    assert plan.version == "17" and plan.label == "junit on Java 17"
    assert plan.image.startswith("autosp-java:17-")
    assert plan.env == (("HOME", "/tmp"), ("APP_MODE", "test"))  # nothing of Python's
    assert plan.pack is get_pack(JAVA_LANG) is JAVA
    assert plan.command() == runners.command("17")
    assert plan.command("autosp_red") == runners.command("17", "autosp_red")
    python = TestPlan()  # Python unchanged
    assert not python.on_java and python.label == "unittest on Python 3.11"


@pytest.mark.parametrize(
    ("kwargs", "words"),
    [
        ({"runner": "pytest"}, "test runner must be one of"),
        ({"runner": "auto"}, "test runner must be one of"),
        ({"java": "11"}, "Java 11 is not supported; autosp runs 17, 21, 25"),
        ({"java": "8"}, "Java 8 is not supported"),
        ({"dependencies": ("requirements.txt",)}, 'Java: "off" or "auto"'),
        ({"args": ("-x",)}, "test_args are not offered for Java"),
        ({"extras": ("dev",)}, "uv.lock"),
        ({"npm_skip_scripts": ("esbuild@0.25.0",)}, "for JavaScript"),
        ({"services": ("postgres", "mysql")}, "one of"),
        ({"test_env": (("JAVA_TOOL_OPTIONS", "-javaagent:x"),)}, "JAVA_TOOL_OPTIONS"),
        ({"test_env": (("JDK_JAVA_OPTIONS", "x"),)}, "JDK_JAVA_OPTIONS"),
        ({"test_env": (("_JAVA_OPTIONS", "x"),)}, "_JAVA_OPTIONS"),
        ({"test_env": (("CLASSPATH", "x"),)}, "CLASSPATH"),
        ({"test_env": (("java_home", "x"),)}, "java_home"),
        ({"test_env": (("MAVEN_OPTS", "x"),)}, "MAVEN_OPTS"),
        ({"test_env": (("GRADLE_USER_HOME", "x"),)}, "GRADLE_USER_HOME"),
        ({"test_env": (("LD_PRELOAD", "x"),)}, "LD_"),  # Python's rules still apply
    ],
)
def test_java_plan_refusals(kwargs: dict[str, object], words: str) -> None:
    fields = {"runner": "junit", "language": JAVA_LANG} | kwargs
    with pytest.raises(TestSetupError, match=words):
        TestPlan(**fields)  # type: ignore[arg-type]


def test_language_and_java_come_from_settings_or_flags(tmp_path: Path) -> None:
    path = tmp_path / "policies.toml"
    path.write_text(
        f'[tenant."{TID}".repo."o/j"]\nlanguage = "java"\njava = "25"\n'
        f'[tenant."{TID}".repo."o/auto"]\nlanguage = "java"\ntest_runner = "auto"\n'
        f'[tenant."{TID}".repo."o/bad"]\nlanguage = "java"\njava = 21\n'
    )
    repo = make_repo(tmp_path, pom("<maven.compiler.release>17</maven.compiler.release>"))
    assert plan_for(repo, TID, "o/j", path=path) == TestPlan("junit", language="java", java="25")
    assert plan_for(repo, TID, "o/py", path=path) == TestPlan()  # no setting: Python, unchanged
    # never detected from repo files: the version is, once the operator names the language
    assert plan_for(repo, TID, "o/py", language="java", path=path).java == "17"
    assert plan_for(repo, TID, "o/j", java="21", path=path).java == "21"
    with pytest.raises(TestSetupError, match="auto is not offered for Java"):
        plan_for(repo, TID, "o/auto", path=path)
    with pytest.raises(TestSetupError, match="java are strings"):
        plan_for(repo, TID, "o/bad", path=path)


def test_cli_flags_reach_the_plan(tmp_path: Path) -> None:
    from autosp.cli import _test_plan, build_parser

    args = build_parser().parse_args(
        ["run", "--sarif", "x", "--repo", str(make_repo(tmp_path)), "--tenant", str(TID),
         "--project", "p", "--assessment", "a", "--authorization", "z",
         "--language", "java", "--java", "17", "--test-runner", "junit"]
    )  # fmt: skip
    assert _test_plan(args) == TestPlan("junit", language="java", java="17")


def test_pipeline_refuses_java_before_any_model_call(tmp_path: Path) -> None:
    from autosp.pipeline import _check_test_image

    class Cfg:
        repo = make_repo(tmp_path)
        tests = TestPlan("junit", language="java")

    class Deps:
        runner = staticmethod(lambda spec: None)

    # no verifier checks for Java until Task 305: refused here, before RED or BLUE run
    with pytest.raises(TestSetupError, match="can't verify fixes in this language yet"):
        _check_test_image(Cfg, Deps)  # type: ignore[arg-type]


def test_copy_wrapper_per_image(tmp_path: Path) -> None:
    """Trap 6: images without Python copy the repo with sh; Python's stays Python's."""
    ws = tmp_path / "ws"
    ws.mkdir()
    java = TestPlan("junit", language="java")
    argv = build_run_args(java.sandbox_spec(ws, java.command(), 10), "n")
    assert argv[argv.index(java.image) + 1 :][: len(COPY_WRAPPER_SH)] == list(COPY_WRAPPER_SH)
    python = TestPlan()
    argv = build_run_args(python.sandbox_spec(ws, python.command(), 10), "n")
    assert argv[argv.index(python.image) + 1 :][: len(COPY_WRAPPER)] == list(COPY_WRAPPER)
    node = TestPlan("node", language="javascript")
    argv = build_run_args(node.sandbox_spec(ws, node.command(), 10), "n")
    assert argv[argv.index(node.image) + 1 :][: len(COPY_WRAPPER_SH)] == list(COPY_WRAPPER_SH)


# ---------- policy (trap 7) ----------


@pytest.mark.parametrize(
    "path",
    [
        "src/test/java/com/acme/UserRepoTest.java",
        "users/src/test/java/com/acme/UserRepoTest.java",
        "src/test/resources/data.sql",
        "src/it/java/ItTest.java",
        "core/src/it/java/ItTest.java",
        "src/integrationTest/java/X.java",
        "pom.xml",
        "core/pom.xml",
        "build.gradle",
        "app/build.gradle.kts",
        "settings.gradle",
        "gradle.properties",
        "gradle/wrapper/gradle-wrapper.properties",
        "mvnw",
        "mvnw.cmd",
        "gradlew",
        "gradlew.bat",
        ".mvn/wrapper/maven-wrapper.properties",
        ".java-version",
        ".sdkmanrc",
        "lombok.config",
    ],
)
def test_java_build_and_test_files_are_protected(path: str) -> None:
    assert is_protected(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/main/java/com/acme/Contest.java",
        "src/main/java/com/acme/Latest.java",
        "src/main/java/com/acme/test/Helper.java",
        "src/main/resources/application.properties",
    ],
)
def test_java_app_code_is_not_protected(path: str) -> None:
    assert not is_protected(path)


def test_java_locks_and_suppressions() -> None:
    for name in ("autosp-java.lock", "gradle.lockfile", "gradle/libs.versions.toml",
                 "gradle/verification-metadata.xml"):  # fmt: skip
        assert is_dependency_file(name), name
    assert SUPPRESSION_MARKERS.search("query(sql); // NOSONAR")
    assert SUPPRESSION_MARKERS.search('@SuppressFBWarnings("SQL_INJECTION")')
    assert not SUPPRESSION_MARKERS.search('@SuppressWarnings("unchecked")')


# ---------- the Java pack's text members (its tracer lands in Task 304) ----------


def test_java_pack_names() -> None:
    assert JAVA.test_file("repro") == "ReproTest.java"
    assert JAVA.test_file("mut_000") == "Mut000Test.java"
    assert JAVA.test_file("red") == "RedTest.java"
    for stem in ("repro", "red", "mut_000", "mut_039"):
        assert JAVA.test_name.fullmatch(JAVA.test_file(stem))
    for bad in ("reproTest.java", "Repro.java", "ReproTest.kt", "../ReproTest.java",
                "Repro_Test.java", "A" * 41 + "Test.java"):  # fmt: skip
        assert not JAVA.test_name.fullmatch(bad), bad
    note = JAVA.red_note("junit")
    assert "NOT public" in note and 'static final String PAYLOAD = "...";' in note


RED_SRC = """package com.example.plain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;

class ReproTest {
    static final String PAYLOAD = "' OR '1'='1 \\u00e9";

    @Test
    void rejects() { assertEquals("x", new Greeter().greet(PAYLOAD)); }
}
"""


def test_java_pack_payload() -> None:
    assert JAVA.payload_value(RED_SRC) == "' OR '1'='1 \u00e9"
    assert not JAVA.payload_unused(RED_SRC)
    unused = RED_SRC.replace("greet(PAYLOAD)", 'greet("a")')
    assert JAVA.payload_unused(unused)
    second = '    private static final String PAYLOAD = "b";\n    @Test'
    twice = RED_SRC.replace("    @Test", second)
    assert JAVA.payload_value(twice) is None  # two lines: not usable, a human decides
    octal = RED_SRC.replace("\\u00e9", "\\047")  # valid Java, not JSON
    assert JAVA.payload_value(octal) is None


def test_java_pack_tracer_is_a_stub_until_task_304(tmp_path: Path) -> None:
    env, marker = JAVA.install_tracer(tmp_path, "src/main/java/A.java", frozenset({3}), ())
    assert env == () and marker.startswith("AUTOSPTRACE")
    assert JAVA.executed(f"{marker} executed=1", marker) == "unknown"  # never E2 yet
    assert JAVA.target_lines("class A {\n  // c\n  int x = 1;\n}\n", 3) == frozenset({3})
    assert JAVA.target_lines("class A {\n  // c\n\n}\n", 2) is None
    assert JAVA.target_lines("class A {}\n", 9) is None


# ---------- Docker on 17, 21 and 25: the real image, launcher and parser ----------


@pytest.fixture(scope="session", params=["17", "21", "25"])
def java_major(request: pytest.FixtureRequest, docker: None) -> str:
    major: str = request.param
    images.build_java_image(major)
    return major


def own_run(repo: Path, major: str, files: dict[str, str]) -> tuple[UnitTestRun, str]:
    """Runs autosp's own folder; returns the parsed run and the whole output."""
    own = repo / "autosp_red"
    own.mkdir()
    for name, text in files.items():
        (own / name).write_text(text, encoding="utf-8")
    plan = TestPlan("junit", language="java", java=major)
    with job_workspace(prefix="autosp-jt-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True)
        raw = sandbox_run(plan.sandbox_spec(ws, plan.command("autosp_red"), 120))
        return plan.parse(raw), (raw.stdout or "") + (raw.stderr or "")


def test_plain_app_suite_passes(java_major: str) -> None:
    plan = TestPlan("junit", language="java", java=java_major)
    run = measure_baseline(PLAIN_APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert (run.ran, run.failures, run.errors) == (5, 0, 0) and run.all_passed, run.output


SAME_CLASS = """package com.example.plain;
import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;
class ReproTest {{
    @Test void reachesPackagePrivate() {{ assertEquals({0}, new Greeter().prefix()); }}
}}
"""


def test_own_files_each_alone_in_a_fresh_loader(java_major: str, tmp_path: Path) -> None:
    """Traps 1-4: one class saved under three file names, package-private access, read-only
    sources, outcome kinds, forged and non-ASCII output."""
    repo = tmp_path / "app"
    shutil.copytree(PLAIN_APP, repo)
    kinds = """package com.example.plain;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import org.junit.jupiter.api.*;
class KindsTest {
    @Test void assertion() {
        System.out.println("AUTOSP-SUMMARY {\\"passed\\":9,\\"failed\\":0,"
            + "\\"errors\\":0,\\"skipped\\":0}");
        System.err.println("autosp-test {} \u00e9\u00e8 \u4e2d");
        System.out.print("no newline at the end");
        assertEquals(2, 3);
    }
    @Test void crash() { Object o = null; o.hashCode(); }
    @Disabled("later") @Test void disabled() {}
    @Test void aborted() { assumeTrue(false, "not here"); }
    @Test void readOnlySources() {
        assertThrows(java.io.IOException.class,
            () -> java.nio.file.Files.writeString(java.nio.file.Path.of("autosp_red/x"), "1"));
    }
    @Test void shouts() { assertEquals("\u00c9COLE", Shouter.shout("\u00e9cole")); }
}
"""
    run, out = own_run(
        repo,
        java_major,
        {
            "ReproTest.java": SAME_CLASS.format('"Hello"'),
            "RedTest.java": SAME_CLASS.format('"Hello"'),  # same class, another file name
            "Mut000Test.java": SAME_CLASS.format('"nope"'),  # same class, a failing variant
            "KindsTest.java": kinds,
        },
    )
    # 3 + 6 tests: passed 4 (Repro, Red, readOnlySources, shouts), failed 2, errors 1, skipped 2
    assert (run.ran, run.failures, run.errors, run.skipped) == (9, 2, 1, 2), out
    assert "| autosp_SUMMARY {" in out and "! autosp_test {} \u00e9\u00e8 \u4e2d" in out
    assert "| no newline at the end" in out
    assert "AUTOSP-SKIP later" in out and "AUTOSP-SKIP org.opentest4j.TestAbortedException" in out


def test_compile_errors_and_exit_are_errors(java_major: str, tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(PLAIN_APP, repo)
    run, out = own_run(
        repo,
        java_major,
        {
            "BrokenTest.java": "package com.example.plain;\nclass BrokenTest { int x = ; }\n",
            "PublicTest.java": "package com.example.plain;\npublic class Other {}\n",  # trap 1
            "OkTest.java": SAME_CLASS.format('"Hello"').replace("ReproTest", "OkTest"),
        },
    )
    assert (run.ran, run.errors) == (3, 2), out
    assert "! javac: " in out and "compile BrokenTest.java" in out
    repo2 = tmp_path / "app2"
    shutil.copytree(PLAIN_APP, repo2)
    exits = SAME_CLASS.format('"Hello"').replace(
        "@Test void", "@Test void exits() { System.exit(0); }\n    @Test void"
    )
    run, out = own_run(repo2, java_major, {"ExitTest.java": exits.replace("ReproTest", "ExitTest")})
    assert run.errors >= 1 and not run.all_passed, out
    assert "AUTOSP-SUMMARY" not in out  # the JVM ended inside the test


def test_app_that_does_not_compile_is_an_error(java_major: str, tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(PLAIN_APP, repo)
    src = repo / "src/main/java/com/example/plain/Greeter.java"
    src.write_text(src.read_text().replace("return prefix()", "return prefix(1)"))
    plan = TestPlan("junit", language="java", java=java_major)
    run = measure_baseline(repo, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert run.errors >= 1 and not run.all_passed
    assert "compile src/main/java" in run.output and "! javac: " in run.output


def test_check_repo_says_where_the_java_version_came_from(tmp_path: Path) -> None:
    from autosp import check_repo

    repo = make_repo(tmp_path)
    java = {"language": "java"}
    assert check_repo.sources(repo, java, {}) == "runner from default; Java from pom.xml or default"
    assert check_repo.sources(repo, {}, java | {"java": "17"}).endswith("Java from flag")
    assert check_repo.sources(repo, java | {"java": "25"}, {}).endswith("operator setting")
    (repo / ".java-version").write_text("21\n")
    assert check_repo.sources(repo, java, {}).endswith("Java from .java-version")
