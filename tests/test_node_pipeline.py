"""Task 100 push 5: the whole pipeline on a JavaScript repo, with scripted model responses (no paid
model call). Real SARIF in, RED's node --test reproduction, BLUE's patch, all three gates, the PR.

testapps/node_sqli_app's better-sqlite3 module; the SARIF is real Semgrep CE 1.179.0 output of
autosp's own JavaScript rule on it (tests/fixtures/sarif/semgrep_sqli_node.sarif).
"""

import uuid
from collections.abc import Callable
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.state_machine import State
from autosp.testplan import TestPlan
from autosp.verifier.javascript_checks import SQL_RULE
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_sqli_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli_node.sarif"
MODULE = "src/db/sqlite.js"
VULNERABLE = "  const rows = db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all();"
FIXED = '  const rows = db.prepare("SELECT id, name FROM users WHERE name = ?").all(name);'
STUBBED = "  return [];"

REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { connect, initDb, findUser } = require("../src/db/sqlite.js");
const PAYLOAD = "x' OR '1'='1";

test("findUser treats the name as data", () => {
  const db = connect();
  initDb(db);
  assert.deepEqual(findUser(db, PAYLOAD), []);
  assert.deepEqual(findUser(db, "alice"), [[1, "alice"]]);
});
"""


def factory(patched_line: str) -> Callable[[str], ModelClient]:
    source = (APP / MODULE).read_text("utf-8")
    line = next(x for x in source.splitlines() if x.startswith(VULNERABLE))
    patched = source.replace(line, patched_line)

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(
                [
                    ToolCall("read_file", {"path": MODULE}),
                    ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                    ToolCall("run_tests", {}),
                    ToolCall("finish", {"hypothesis": "SQL built from the name",
                                        "confidence": 0.9}),
                ]
            )  # fmt: skip
        return FakeModelClient(
            [
                ToolCall("read_file", {"path": MODULE}),
                ToolCall("write_file", {"path": MODULE, "content": patched}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "SQL built from strings",
                                    "residual_concerns": "none"}),
            ]
        )  # fmt: skip

    return make


def run(tenant: uuid.UUID, tmp_path: Path, dsn: str, patched_line: str):  # type: ignore[no-untyped-def]  # noqa: F811
    plan = TestPlan("node", language="javascript", dependencies=("auto",))
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-sqli-app",
                     authorized_paths=("src/*",), test_plan=plan)  # fmt: skip
        deps = PipelineDeps(dsn=dsn, model_factory=factory(patched_line),
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    return one, {g.gate: g for g in one.verification.gates}, prs


@pytest.mark.usefixtures("docker")
def test_javascript_fix_is_verified_end_to_end(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
) -> None:
    one, gates, prs = run(tenant, tmp_path, postgres_dsn, FIXED)
    assert one.verification.outcome is VO.VERIFIED_FIXED, one.verification.gates
    assert one.job.state is State.MERGE_REVIEW
    assert f"rule={SQL_RULE}" in gates["gate2"].details
    assert gates["gate3"].status == "pass", gates["gate3"]
    assert len(prs) == 1 and SQL_RULE in prs[0]["body"]


@pytest.mark.usefixtures("docker")
def test_a_stubbed_javascript_fix_is_never_verified(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
) -> None:
    one, gates, prs = run(tenant, tmp_path, postgres_dsn, STUBBED)
    assert one.verification.outcome is not VO.VERIFIED_FIXED
    assert "findUser() returns/throws unconditionally (stubbed)" in " ".join(
        gates["gate3"].details
    ), gates["gate3"]
    assert prs == []
