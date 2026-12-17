"""Task 062 (D-052): CodeQL discovery for public open-source repositories, licence-gated."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from autosp import codeql as cq
from autosp.cli import build_parser, main
from autosp.discovery import discover, merge_sarif
from autosp.ingest import parse_sarif
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox.docker_runner import build_run_args
from tests.osv_support import TEST_OSV
from tests.test_discovery import sarif as semgrep_sarif
from tests.test_red import APP

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "tests" / "fixtures" / "sarif" / "codeql_2.27.7_real.sarif"
SLUG = "octo/demo"
COMMIT = "a" * 40
CFG = cq.load_codeql()


def github(
    *,
    status: int = 200,
    private: bool = False,
    visibility: str = "public",
    archived: bool = False,
    spdx: str | None = "MIT",
    commit_status: int = 200,
) -> tuple[cq.GitHubGet, list[str]]:
    calls: list[str] = []

    def get(path: str) -> tuple[int, Any]:
        calls.append(path)
        if path == f"/repos/{SLUG}":
            licence = {"spdx_id": spdx} if spdx is not None else None
            body = {"private": private, "visibility": visibility, "archived": archived,
                    "license": licence}  # fmt: skip
            return status, body if status == 200 else None
        if path == f"/repos/{SLUG}/commits/{COMMIT}":
            return commit_status, {} if commit_status == 200 else None
        raise AssertionError(f"unexpected GitHub call {path}")

    return get, calls


def git(dirty: str = "") -> cq.GitRun:
    def run(_checkout: Path, args: tuple[str, ...]) -> str:
        if args[0] == "status":
            return dirty
        if args == ("rev-parse", "HEAD"):
            return COMMIT + "\n"
        raise AssertionError(f"unexpected git call {args}")

    return run


# ---------- licence and provenance check ----------


def test_public_osi_licensed_clean_checkout_is_allowed_with_evidence() -> None:
    get, calls = github()
    ev = cq.check_repository(SLUG, APP, CFG, get=get, git=git())
    assert (ev.repository, ev.visibility, ev.licence, ev.commit) == (SLUG, "public", "MIT", COMMIT)
    assert calls == [f"/repos/{SLUG}", f"/repos/{SLUG}/commits/{COMMIT}"]


@pytest.mark.parametrize("slug", ["octo", "octo/demo/extra", "-octo/demo", "octo/de mo", "../x"])
def test_malformed_repository_name_is_refused(slug: str) -> None:
    get, calls = github()
    with pytest.raises(cq.CodeqlRefused, match="not a GitHub repository name"):
        cq.check_repository(slug, APP, CFG, get=get, git=git())
    assert calls == []


def test_dirty_checkout_is_refused_before_asking_github() -> None:
    get, calls = github()
    with pytest.raises(cq.CodeqlRefused, match="modified or untracked files"):
        cq.check_repository(SLUG, APP, CFG, get=get, git=git(" M app.py\n?? new.py\n"))
    assert calls == []


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"status": 404}, "not a public repository"),
        ({"status": 403}, "GitHub answered 403"),
        ({"private": True}, "is not public"),
        ({"visibility": "internal"}, "is not public"),
        ({"archived": True}, "archived"),
        ({"spdx": "NOASSERTION"}, r"licence \(NOASSERTION\) is not on the OSI-approved list"),
        ({"spdx": None}, r"licence \(none\)"),
        ({"spdx": "CC0-1.0"}, "not on the OSI-approved list"),
        ({"commit_status": 404}, "is not in octo/demo"),
        ({"commit_status": 422}, "is not in octo/demo"),
    ],
)
def test_each_failed_check_refuses(kwargs: dict[str, Any], reason: str) -> None:
    get, _ = github(**kwargs)
    with pytest.raises(cq.CodeqlRefused, match=reason):
        cq.check_repository(SLUG, APP, CFG, get=get, git=git())


def test_github_unreachable_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    def down(*_a: object, **_k: object) -> None:
        raise urllib.error.URLError("no route")

    monkeypatch.setattr("urllib.request.urlopen", down)
    with pytest.raises(cq.CodeqlRefused, match="could not ask GitHub"):
        cq.github_get(f"/repos/{SLUG}")


def test_real_git_checkout_clean_and_dirty(tmp_path: Path) -> None:
    def g(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    g("init", "-q")
    (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
    g("add", "app.py")
    g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")
    head = cq._git(tmp_path, ("rev-parse", "HEAD")).strip()
    assert len(head) == 40 and cq._git(tmp_path, ("status", "--porcelain")).strip() == ""
    (tmp_path / "untracked.py").write_text("y = 2\n", "utf-8")
    with pytest.raises(cq.CodeqlRefused, match="modified or untracked"):
        cq.check_repository(SLUG, tmp_path, CFG, get=github()[0])
    with pytest.raises(cq.CodeqlRefused, match="not a readable git checkout"):
        cq._git(tmp_path / "missing", ("rev-parse", "HEAD"))


# ---------- configuration, bundle and image ----------


def test_config_pins_bundle_and_suite() -> None:
    assert CFG.version and len(CFG.bundle_sha256) == 64
    assert CFG.bundle_url.endswith(f"codeql-bundle-v{CFG.version}/codeql-bundle-linux64.tar.gz")
    assert CFG.suite.endswith("python-code-scanning.qls")
    assert {"MIT", "Apache-2.0", "BSD-3-Clause"} <= CFG.osi_licences
    assert not {"NOASSERTION", "none", "CC0-1.0", "WTFPL"} & CFG.osi_licences


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('bundle_sha256 = "', 'bundle_sha256 = "XYZ', "64 lower-case hex"),
        ("https://github.com/github/codeql-action/releases/", "https://example.com/", "release"),
    ],
)
def test_config_refuses_unpinned_or_foreign_bundle(
    tmp_path: Path, old: str, new: str, message: str
) -> None:
    path = tmp_path / "codeql.toml"
    path.write_text(cq.CONFIG_PATH.read_text("utf-8").replace(old, new, 1), "utf-8")
    with pytest.raises(ValueError, match=message):
        cq.load_codeql(path)


def test_image_tag_is_local_and_follows_the_bundle() -> None:
    tag = cq.image_tag(CFG)
    assert tag.startswith(f"autosp-codeql:{CFG.version}-")
    other = cq.CodeqlConfig(**{**CFG.__dict__, "bundle_sha256": "0" * 64})
    assert cq.image_tag(other) != tag


def test_image_tag_ignores_line_endings(tmp_path: Path) -> None:
    text = (cq.BUILD_DIR / "Dockerfile").read_bytes().replace(b"\r\n", b"\n")
    lf, crlf = tmp_path / "lf", tmp_path / "crlf"
    for d, data in ((lf, text), (crlf, text.replace(b"\n", b"\r\n"))):
        d.mkdir()
        (d / "Dockerfile").write_bytes(data)
    assert cq.image_tag(CFG, lf) == cq.image_tag(CFG, crlf) == cq.image_tag(CFG)


def _bundle_cfg(tmp_path: Path, data: bytes) -> cq.CodeqlConfig:
    sha = hashlib.sha256(data).hexdigest()
    return cq.CodeqlConfig(**{**CFG.__dict__, "cache_dir": tmp_path, "bundle_sha256": sha})


def test_cached_bundle_with_matching_hash_is_used_without_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _bundle_cfg(tmp_path, b"bundle")
    cq.bundle_path(cfg).write_bytes(b"bundle")

    def no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("downloaded although the cache was good")

    monkeypatch.setattr("urllib.request.urlopen", no_network)
    assert cq.fetch_bundle(cfg).read_bytes() == b"bundle"


def test_corrupt_cache_is_replaced_and_a_bad_download_is_never_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _bundle_cfg(tmp_path, b"bundle")
    cq.bundle_path(cfg).write_bytes(b"tampered")
    served = [b"bundle", b"evil"]
    monkeypatch.setattr("urllib.request.urlopen", lambda *_a, **_k: io.BytesIO(served.pop(0)))
    assert cq.fetch_bundle(cfg).read_bytes() == b"bundle"  # corrupt entry replaced
    cq.bundle_path(cfg).unlink()
    with pytest.raises(RuntimeError, match="does not match"):
        cq.fetch_bundle(cfg)
    assert list(tmp_path.iterdir()) == []  # no partial or bad file left behind


def test_analysis_runs_in_the_sandbox_without_network(tmp_path: Path) -> None:
    spec = cq.analysis_spec(tmp_path, cq.image_tag(CFG), CFG)
    args = build_run_args(spec, "autosp-job-test")  # the sandbox's own policy checks
    assert args[args.index("--network") + 1] == "none"
    assert "--read-only" in args and args[args.index("--user") + 1] != "0"
    assert ["--pull", "never"] == args[args.index("--pull") : args.index("--pull") + 2]
    script = spec.command[-1]
    assert spec.command[:2] == ("sh", "-c") and "umask 000" in script
    assert "--build-mode=none" in script and CFG.suite in script
    assert f"--output=/workspace/{cq.SARIF_PATH}" in script


# ---------- real CodeQL output through the existing ingest ----------


def test_real_codeql_sarif_maps_to_cwes_with_codeql_fingerprints() -> None:
    result = parse_sarif(REAL.read_bytes(), "a1")
    assert result.warnings == []
    by_cat = {f.category: f for f in result.findings}
    assert set(by_cat) == {"CWE-89", "CWE-22"}
    sqli = by_cat["CWE-89"]
    assert (sqli.location, sqli.source_tool, sqli.severity) == ("app/main.py:130", "CodeQL", "high")
    again = parse_sarif(REAL.read_bytes(), "a2").findings
    assert {f.finding_id for f in again} == {f.finding_id for f in result.findings}


# ---------- discovery ----------


def runner_for(
    codeql: SandboxResult | None = None, write_sarif: bytes | None = REAL.read_bytes()
) -> tuple[Any, list[SandboxSpec]]:
    specs: list[SandboxSpec] = []

    def run(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        if spec.command[0] == "semgrep":
            return SandboxResult(0, semgrep_sarif(), "", False, 0.1, "fake-semgrep")
        if spec.image.startswith("autosp-codeql:"):
            if write_sarif is not None:
                (spec.workspace / cq.SARIF_PATH).write_bytes(write_sarif)
            return codeql or SandboxResult(0, "", "", False, 2.0, "fake-codeql")
        return SandboxResult(128, "", "no packages", False, 0.1, "fake-osv")

    return run, specs


def codeql_specs(specs: list[SandboxSpec]) -> list[SandboxSpec]:
    return [s for s in specs if s.image.startswith("autosp-codeql:")]


@pytest.fixture
def clean_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test app as a clean checkout of SLUG at COMMIT (discover uses the module's git)."""
    monkeypatch.setattr(cq, "_git", git())


def test_without_the_flag_codeql_never_runs() -> None:
    run, specs = runner_for()
    found = discover(APP, "a1", runner=run, osv=TEST_OSV)
    assert codeql_specs(specs) == [] and "codeql" not in found.record()
    assert [s.name for s in found.scanners] == ["semgrep", "osv-scanner"]
    assert "CodeQL" not in found.coverage


@pytest.mark.usefixtures("clean_checkout")
def test_allowed_codeql_findings_join_semgrep_with_separate_counts() -> None:
    run, specs = runner_for()
    get, _ = github()
    found = discover(APP, "a1", runner=run, osv=TEST_OSV, codeql_repo=SLUG, codeql=CFG,
                     github_get=get, codeql_image_ok=lambda _t: True)  # fmt: skip
    sem, cql, _osv = found.scanners
    assert (sem.name, sem.findings, cql.name, cql.findings) == ("semgrep", 1, "codeql", 2)
    assert cql.status == "ok" and SLUG in cql.note and "MIT" in cql.note
    assert sorted(f.source_tool for f in found.code_findings) == ["CodeQL", "CodeQL", "Semgrep OSS"]
    assert len(json.loads(found.sarif or b"{}")["runs"]) == 2
    assert found.record()["codeql"]["licence"] == "MIT"
    assert f"CodeQL {CFG.version}" in found.coverage and not found.any_error
    (spec,) = codeql_specs(specs)
    assert spec.network == "none" and (spec.workspace / "src").exists() is False  # cleaned up


@pytest.mark.usefixtures("clean_checkout")
def test_refused_codeql_is_an_error_never_zero_findings() -> None:
    run, specs = runner_for()
    get, _ = github(spdx="NOASSERTION")
    found = discover(APP, "a1", runner=run, osv=TEST_OSV, codeql_repo=SLUG,
                     github_get=get, codeql_image_ok=lambda _t: True)  # fmt: skip
    cql = found.scanners[1]
    assert cql.status.startswith("error: refused:") and "NOASSERTION" in cql.status
    assert found.any_error and codeql_specs(specs) == []
    assert [f.source_tool for f in found.code_findings] == ["Semgrep OSS"]
    assert "CodeQL" not in found.coverage and "codeql" not in found.record()


@pytest.mark.parametrize(
    ("result", "sarif", "image_ok", "status"),
    [
        (None, REAL.read_bytes(), False, "the CodeQL image is not built"),
        (SandboxResult(2, "", "out of memory", False, 1.0, "c"), None, True, "exited with code 2"),
        (SandboxResult(None, "", "", True, 1800.0, "c"), None, True, "timed out"),
        (None, None, True, "wrote no SARIF"),
        (None, b"not json", True, "was not SARIF"),
        (None, json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}},
         "invocations": [{"executionSuccessful": False}], "results": []}]}).encode(), True,
         "unsuccessful run"),
    ],
    ids=["no-image", "exit-code", "timeout", "no-sarif", "not-sarif", "unsuccessful"],
)  # fmt: skip
@pytest.mark.usefixtures("clean_checkout")
def test_codeql_failures_are_errors(
    result: SandboxResult | None, sarif: bytes | None, image_ok: bool, status: str
) -> None:
    run, specs = runner_for(result, sarif)
    get, _ = github()
    found = discover(APP, "a1", runner=run, osv=TEST_OSV, codeql_repo=SLUG,
                     github_get=get, codeql_image_ok=lambda _t: image_ok)  # fmt: skip
    cql = found.scanners[1]
    assert cql.status.startswith("error:") and status in cql.status and found.any_error
    assert [f.source_tool for f in found.code_findings] == ["Semgrep OSS"]
    assert found.record()["codeql"]["repository"] == SLUG  # allowed, then failed: still recorded
    assert len(codeql_specs(specs)) == (1 if image_ok else 0)


def test_merge_keeps_finding_ids_of_each_scanner() -> None:
    sem = semgrep_sarif(uri="app/db.py").encode()
    merged = merge_sarif([sem, REAL.read_bytes()])
    assert merged is not None
    ids = {f.finding_id for f in parse_sarif(merged, "a1").findings}
    alone = {f.finding_id for d in (sem, REAL.read_bytes()) for f in parse_sarif(d, "a1").findings}
    assert ids == alone and merge_sarif([]) is None and merge_sarif([sem]) == sem


# ---------- who can start it ----------


def test_only_the_operator_flag_starts_codeql() -> None:
    parser = build_parser()
    assert parser.parse_args(["scan", "--repo", ".", "--tenant", "0" * 32,
                              "--authorization", "a", "--codeql", SLUG]).codeql == SLUG  # fmt: skip
    for path in (ROOT / "src" / "autosp" / "github").rglob("*.py"):
        assert "codeql_repo" not in path.read_text("utf-8"), path  # webhook service can't
    for path in (ROOT / "src" / "autosp").glob("tenant_*.py"):
        assert "codeql" not in path.read_text("utf-8").lower(), path  # nor tenant policy


def test_run_rejects_codeql_without_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = tmp_path / ".env"
    env.write_text("", "utf-8")
    monkeypatch.setenv("AUTOSP_ENV_FILE", str(env))
    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")
    sarif = tmp_path / "x.sarif"
    sarif.write_bytes(REAL.read_bytes())
    code = main(["run", "--sarif", str(sarif), "--repo", str(tmp_path), "--tenant", "0" * 32,
                 "--project", "p", "--assessment", "a", "--authorization", "a",
                 "--codeql", SLUG])  # fmt: skip
    assert code == 3 and "use it with --scan" in capsys.readouterr().err
