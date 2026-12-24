"""Task 103 (D-109): RED's verified JavaScript test offered back as a regression test.

One `autosp-tests/<finding>.cjs` per finding, re-run with `node --test` on GitHub's merge commit
(whatever the repo's runner), one PR for a group. A test that needs Postgres or MySQL runs with
that service when the operator set it; otherwise its finding is left out and named."""

import json
import uuid
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest

from autosp import retention
from autosp.github.client import GitHubClient
from autosp.github.service import WebhookService
from autosp.node import retain
from autosp.node.images import build_node_image
from autosp.retention import RetentionRequest, open_regression_pr, pr_body, prepare_group
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.testplan import DEFAULT_NODE, TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog
from tests import test_node_cmdi as cmdi
from tests import test_node_sqli as sqli
from tests import test_node_xss as xss
from tests.fake_github import FakeGitHub, fake_github
from tests.test_retention import (
    MERGE_SHA,
    audit,
    complete_fix,
    job_state,
    make_ctx,
    regression_prs,
    tarball,
)
from tests.test_verifier import store

JS = "javascript"
FIX_PR = "https://github.test/acme/shop/pull/7"
NO_SERVICE = "its test needs a postgres database, which this repo's test settings don't start"


def js_plan(deps: tuple[str, ...] = (), services: tuple[str, ...] = ()) -> TestPlan:
    return TestPlan("node", language=JS, dependencies=deps, services=services)


def sqli_source(module: str, fix: str) -> str:
    fixes = {"sqlite": sqli.SQLITE_FIXES, "pg": sqli.PG_FIXES, "mysql": sqli.MYSQL_FIXES}[module]
    return sqli._head(module) + sqli.SIGS[module] + fixes[fix]


# name -> (app, RED's test, the merged code's changed files, the repo's test plan)
CLASSES: dict[str, tuple[Path, str, dict[str, str], TestPlan]] = {
    "CWE-78 command injection": (
        cmdi.APP, cmdi.RED, {cmdi.MODULE: cmdi.patched(cmdi.FIXES[cmdi.GOOD[0]])}, js_plan()
    ),
    "CWE-79 XSS": (xss.APP, xss.RED, {xss.MODULE: xss.patched(xss.FIXES[xss.GOOD[0]])}, js_plan()),
    "CWE-89 SQL injection, better-sqlite3": (
        sqli.APP, sqli.REDS["sqlite"],
        {"src/db/sqlite.js": sqli_source("sqlite", "parameterized")}, js_plan(deps=("auto",)),
    ),
}  # fmt: skip
ESM_APP = {
    "package.json": json.dumps({"name": "esm-app", "version": "1.0.0", "type": "module"}),
    "src/files.js": 'import { execFileSync } from "node:child_process";\n\n'
    "export function wordCount(path) {\n"
    '  const out = execFileSync("wc", ["-w", "--", path], { encoding: "utf8" });\n'
    "  return Number(out.trim().split(/\\s+/)[0]);\n}\n",
}


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        state.next_pr = 8  # the fix PR is #7
        yield state


@pytest.fixture(scope="module")
def node_image(docker: None) -> str:
    return build_node_image(DEFAULT_NODE)


def offer(
    postgres_dsn: str,
    tmp_path: Path,
    gh: FakeGitHub,
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[Path, str, dict[str, str], TestPlan],
) -> dict[str, Any]:
    """Approve and merge the fix PR of a JavaScript repo; retention runs on its merge commit."""
    app, red, merged, plan = case
    gh.tarball = tarball(None, {k: v.encode() for k, v in merged.items()}, app)
    monkeypatch.setattr(retention, "plan_for", lambda *args, **kwargs: plan)
    ctx = make_ctx(postgres_dsn, tmp_path, gh, red)
    complete_fix(ctx, WebhookService(ctx["cfg"]))
    return ctx


def added_files(gh: FakeGitHub) -> dict[str, str]:
    tree = [r.body for r in gh.requests if r.path.endswith("/git/trees")][-1]
    return {i["path"]: i["content"] for i in tree["tree"]}


# ---------- unit (no sandbox) ----------


def test_path_and_header_stay_comments() -> None:
    assert retain.regression_path("f-0123abcDEF") == "autosp-tests/f-0123abcdef.cjs"
    evil = f"{FIX_PR}\n}});require('child_process')\u2028x()"
    src = retain.build_test_file(cmdi.RED, "f-1", "job-1", "p" * 64, evil)
    header = src[: -len(cmdi.RED)]
    assert src.endswith(cmdi.RED) and "\u2028" not in header
    assert all(line.startswith("// ") for line in header.splitlines())
    assert 'PAYLOAD = "x; echo injected > /tmp/autosp-injected"' in header
    assert retain.RUN_COMMAND in header and "Gate 2" in header


def test_services_needed_follows_the_tests_own_requires(tmp_path: Path) -> None:
    path = retain.regression_path("f-1")
    for module, want in (("pg", {"postgres"}), ("mysql", {"mysql"}), ("sqlite", set())):
        assert retain.services_needed(sqli.APP, path, sqli.REDS[module]) == want, module
    root = tmp_path / "repo"
    files = {
        "src/users.js": 'const db = require("./db");\nconst o = require("./other.js");\n',
        "src/db/index.mjs": 'import pg from "pg";\nexport default pg;\n',  # an ES module import
        "src/other.js": 'require("../node_modules/x/index.js");\nrequire("../../outside.js");\n',
        "node_modules/x/index.js": 'require("mysql2");\n',  # a package's own code: not followed
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, "utf-8")
    (tmp_path / "outside.js").write_text('require("mysql2");\n', "utf-8")  # outside the repo
    test = 'const { find } = require("../src/users.js");\n'
    assert retain.services_needed(root, path, test) == {"postgres"}


def test_the_pr_body_says_how_to_run_it_and_why_a_member_is_missing() -> None:
    req = RetentionRequest("job-1", "group-1", "acme/shop", "main", MERGE_SHA, FIX_PR,
                           "r" * 64, "p" * 64)  # fmt: skip
    run = UnitTestRun(1, 0, 0, 0, 0, False, "")
    left_out = ("f-2", f"f-3: {NO_SERVICE} (services in tenant_policies.toml)")
    body = pr_body(req, ["autosp-tests/f-1.cjs"], "t" * 64, run, left_out)
    assert f"`{retain.RUN_COMMAND}`" in body and "Your usual test command won't run it" in body
    assert "- **No test here for `f-2`:** its RED test was not available." in body
    assert f"- **No test here for `f-3`:** {NO_SERVICE}" in body
    python = pr_body(req, ["tests/autosp/test_f_1.py"], "t" * 64, run, ("f-2",))
    assert "How to run it" not in python and "No test here for `f-2`" in python


def test_a_jest_repo_is_offered_the_test_run_with_node_test(
    tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[SandboxSpec] = []
    passed = 'AUTOSP-TEST {"name":"t","status":"passed"}\n'
    summary = 'AUTOSP-SUMMARY {"passed":1,"failed":0,"errors":0,"skipped":0}\n'

    def runner(spec: SandboxSpec) -> SandboxResult:
        seen.append(spec)
        return SandboxResult(0, passed + summary, "", False, 0.1, "c")

    gh.tarball = tarball(None, {cmdi.MODULE: cmdi.patched(cmdi.FIXES[cmdi.GOOD[0]]).encode()},
                         cmdi.APP)  # fmt: skip
    jest = TestPlan("jest", language=JS, dependencies=("auto",))
    monkeypatch.setattr(retention, "plan_for", lambda *a, **k: jest)
    # the lock's packages (Task 100, tested there): this test is about the command alone
    monkeypatch.setattr(retention, "prepared", lambda ws, plan, runner: nullcontext((plan, None)))
    sha = store(tmp_path, cmdi.RED).rsplit(":", 1)[-1]
    req = RetentionRequest("job-1", "f-1", "acme/shop", "main", MERGE_SHA, FIX_PR, sha, "p" * 64)
    client = GitHubClient(gh.base_url, "ghs_test")
    files, run, reason, _ = prepare_group([req], client, tmp_path, runner, UsageLog(), uuid.uuid4())
    assert reason == "passes on the merged tree" and run is not None and run.all_passed
    assert files is not None and list(files) == ["autosp-tests/f-1.cjs"]
    (spec,) = seen
    assert spec.command[:2] == ("node", "--test") and spec.command[-1] == "autosp-tests/*.cjs"


def test_without_the_service_the_test_is_left_out_and_named(
    postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(retention, "rerun_on_tree", lambda *a, **k: pytest.fail("no run"))
    case = (sqli.APP, sqli.REDS["pg"], {"src/db/pg.js": sqli_source("pg", "parameterized")},
            js_plan(deps=("auto",)))  # fmt: skip
    ctx = offer(postgres_dsn, tmp_path, gh, monkeypatch, case)
    fid = ctx["finding"].finding_id
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)
    assert entry["reason"].startswith(f"no test to offer: {fid}: {NO_SERVICE}"), entry
    assert entry["left_out"][0].startswith(f"{fid}: {NO_SERVICE}")
    assert regression_prs(gh) == [] and job_state(ctx, postgres_dsn) == "COMPLETED"


# ---------- the real Node image ----------


@pytest.mark.usefixtures("node_image")
@pytest.mark.parametrize("name", sorted(CLASSES))
def test_each_class_gets_its_test_back(
    name: str, postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = offer(postgres_dsn, tmp_path, gh, monkeypatch, CLASSES[name])
    assert audit(ctx, "retention.skipped", postgres_dsn) == []
    (pr,) = regression_prs(gh)
    path = retain.regression_path(ctx["finding"].finding_id)
    added = added_files(gh)
    assert list(added) == [path], added  # only the test file: no package.json, no CI change
    assert added[path].endswith(CLASSES[name][1]) and added[path].startswith("// Regression test")
    assert retain.RUN_COMMAND in pr["body"] and FIX_PR in pr["body"]
    (opened,) = audit(ctx, "retention.opened", postgres_dsn)
    assert opened["rerun"] == "ran=1 failures=0 errors=0"
    assert job_state(ctx, postgres_dsn) == "COMPLETED"


@pytest.mark.usefixtures("node_image")
def test_an_es_module_repo_loads_the_cjs_file(
    postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = offer(postgres_dsn, tmp_path, gh, monkeypatch, (cmdi.APP, cmdi.RED, ESM_APP, js_plan()))
    (opened,) = audit(ctx, "retention.opened", postgres_dsn)
    assert opened["rerun"] == "ran=1 failures=0 errors=0" and len(regression_prs(gh)) == 1


@pytest.mark.usefixtures("node_image")
def test_a_test_failing_on_the_merged_code_opens_nothing(
    postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = offer(postgres_dsn, tmp_path, gh, monkeypatch, (cmdi.APP, cmdi.RED, {}, js_plan()))
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)  # the merged code is still vulnerable
    assert "did not pass on the merged tree" in entry["reason"] and regression_prs(gh) == []


@pytest.mark.usefixtures("node_image")
def test_a_postgres_test_runs_with_the_service_the_operator_set(
    postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = (sqli.APP, sqli.REDS["pg"], {"src/db/pg.js": sqli_source("pg", "parameterized")},
            js_plan(deps=("auto",), services=("postgres",)))  # fmt: skip
    ctx = offer(postgres_dsn, tmp_path, gh, monkeypatch, case)
    assert audit(ctx, "retention.skipped", postgres_dsn) == []
    (opened,) = audit(ctx, "retention.opened", postgres_dsn)
    assert opened["rerun"] == "ran=1 failures=0 errors=0" and len(regression_prs(gh)) == 1


@pytest.mark.usefixtures("node_image")
def test_a_group_gets_one_file_per_member_in_one_pr(
    tmp_path: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    second = sqli.REDS["sqlite"].replace("x' OR '1'='1", "' OR 1=1 --")
    reds = {"f-a1": sqli.REDS["sqlite"], "f-a2": second, "f-a3": sqli.REDS["pg"]}
    reqs = [
        RetentionRequest("job-1", fid, "acme/shop", "main", MERGE_SHA, FIX_PR,
                         store(tmp_path, src).rsplit(":", 1)[-1], "p" * 64)
        for fid, src in reds.items()
    ]  # fmt: skip
    merged = {
        "src/db/sqlite.js": sqli_source("sqlite", "parameterized").encode(),
        "src/db/pg.js": sqli_source("pg", "parameterized").encode(),
    }
    gh.tarball = tarball(None, merged, sqli.APP)
    gh.next_pr = 8
    monkeypatch.setattr(retention, "plan_for", lambda *a, **k: js_plan(deps=("auto",)))
    client = GitHubClient(gh.base_url, "ghs_test")
    files, run, reason, left_out = prepare_group(
        reqs, client, tmp_path, sandbox_run, UsageLog(), uuid.uuid4()
    )
    assert files is not None and run is not None, reason
    assert sorted(files) == ["autosp-tests/f-a1.cjs", "autosp-tests/f-a2.cjs"]
    assert (run.ran, run.failures, run.errors) == (2, 0, 0), run.output
    assert len(left_out) == 1 and left_out[0].startswith(f"f-a3: {NO_SERVICE}")
    open_regression_pr(client, reqs[0], "autosp/regression-test/a1/group-1", files, run,
                       tuple(left_out))  # fmt: skip
    (pr,) = regression_prs(gh)
    assert sorted(added_files(gh)) == sorted(files)
    assert f"- **No test here for `f-a3`:** {NO_SERVICE}" in pr["body"]
