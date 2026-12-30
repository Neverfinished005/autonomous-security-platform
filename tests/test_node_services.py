"""Task 116 part 1 (D-123): Redis (Valkey) and MongoDB for JavaScript suites. Operator settings
only; fresh for each run, at localhost, with no network at all. MongoDB only runs tests."""

import json
import subprocess
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.check_repo import NOSQL_NOTE, NOT_READY, READY, check, diagnose
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.sandbox import SandboxPolicyError, SandboxResult, SandboxSpec, docker_runner, run
from autosp.sandbox.docker_runner import ServiceLogin, build_run_args, service_image, validate
from autosp.testplan import TestPlan, TestSetupError, plan_for
from autosp.unittest_output import UnitTestRun
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_sandbox_service import ws  # noqa: F401  (a fixture)

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "node_services_app"
LOGIN = ServiceLogin(5432, "shop", "test-only", "shop")
BOTH = TestPlan("node", language="javascript", services=("redis", "mongodb"))
ALL = TestPlan(
    "node", language="javascript", dependencies=("auto",),
    services=("postgres", "redis", "mongodb"), service_login=LOGIN,
)  # fmt: skip


def node(ws: Path, script: str, plan: TestPlan = BOTH, timeout_s: float = 60.0) -> SandboxSpec:  # noqa: F811
    build_node_image("24")
    return plan.sandbox_spec(ws, ("node", "-e", script), timeout_s)


def left_behind(r: SandboxResult) -> str:
    tag = r.container_name.rsplit("-", 1)[-1]
    out = subprocess.run(["docker", "ps", "-aq", "--filter", f"name={tag}"], capture_output=True)
    return out.stdout.decode().strip()


# ---------- settings, no Docker ----------


def settings(tmp_path: Path, text: str) -> TestPlan:
    policy = tmp_path / "p.toml"
    policy.write_text('[default]\nlanguage = "javascript"\ntest_runner = "node"\n' + text)
    return plan_for(tmp_path, None, None, path=policy)


def test_off_unless_the_operator_lists_them(tmp_path: Path) -> None:
    plan = settings(tmp_path, "")
    spec = plan.sandbox_spec(tmp_path, ("true",), 5.0)
    assert plan.services == () and spec.extra_services == () and spec.service is None


def test_the_operator_lists_services_and_names_their_variables(tmp_path: Path) -> None:
    plan = settings(tmp_path, 'services = ["redis", "mongodb"]\nmongodb_url_env = "MONGO_URI"\n')
    spec = plan.sandbox_spec(tmp_path, ("true",), 5.0)
    assert spec.extra_services == (("redis", "REDIS_URL"), ("mongodb", "MONGO_URI"))
    assert spec.service is None and spec.network == "none"
    three = settings(
        tmp_path, 'services = ["postgres", "redis"]\nservice_address = "localhost"\n'
    ).sandbox_spec(tmp_path, ("true",), 5.0)
    assert three.service == "postgres" and three.service_login is not None
    assert three.extra_services == (("redis", "REDIS_URL"),)


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ('services = ["redis", "redis"]', "one of"),
        ('services = ["redis", "cassandra"]', "one of"),
        ('services = ["postgres", "redis"]', "service_address"),
        ('services = ["postgres", "mysql", "redis"]\nservice_address = "localhost"', "one of"),
        (
            'services = ["postgres", "redis"]\nservice_address = "localhost"\nservice_port = 6379',
            "another service",
        ),
        ('services = ["redis"]\nservice_address = "localhost"', "needs services"),
        ('services = ["redis"]\nredis_url_env = "NODE_X;"', "reserved"),
        ('services = ["redis"]\nredis_url_env = "PATH"', "reserved"),
        ('services = ["redis"]\nredis_url_env = "DATABASE_URL"', "of its own"),
        ('services = ["redis"]\ntest_env = { REDIS_URL = "x" }', "test_env"),
        ('services = ["redis"]\nredis_url_env = 3', "strings"),
    ],
)
def test_unclear_settings_are_refused(tmp_path: Path, text: str, why: str) -> None:
    with pytest.raises(TestSetupError, match=why):
        settings(tmp_path, text)


@pytest.mark.parametrize("language", ["python", "java"])
def test_other_languages_are_unchanged(language: str) -> None:
    runner = "junit" if language == "java" else "unittest"
    with pytest.raises(TestSetupError, match="one of"):
        TestPlan(runner, language=language, services=("redis",))


def test_a_test_env_value_is_only_refused_when_the_service_is_on() -> None:
    env = (("REDIS_URL", "redis://nowhere"),)
    assert dict(TestPlan("node", language="javascript", test_env=env).env)["REDIS_URL"] == env[0][1]


def test_the_sandbox_checks_the_spec_itself(ws: Path) -> None:  # noqa: F811
    base = SandboxSpec("x", ("true",), ws, workspace_copy=True)
    validate(replace(base, extra_services=(("redis", "REDIS_URL"),)))
    for bad in (
        replace(base, extra_services=(("redis", "PATH"),)),
        replace(base, extra_services=(("postgres", "X"),)),
        replace(base, extra_services=(("redis", "A"), ("redis", "B"))),
        replace(base, workspace_copy=False, extra_services=(("redis", "A"),)),
        replace(base, service="postgres", service_env="D", extra_services=(("redis", "A"),)),
    ):
        with pytest.raises(SandboxPolicyError):
            validate(bad)


def test_the_images_are_pinned_and_open_source() -> None:
    """Changing either line is a licence decision (D-123): Valkey, and MongoDB's last AGPL one."""
    assert service_image("redis").startswith("valkey/valkey:8.1-alpine@sha256:")
    assert service_image("mongodb").startswith("mongo:4.0.3@sha256:")


def ended(output: str) -> UnitTestRun:
    return UnitTestRun(1, 1, 0, 0, 1, False, output)


def test_check_repo_names_the_missing_service(tmp_path: Path) -> None:
    js = TestPlan("node", language="javascript")
    cause, fix, _ = diagnose(ended("Error: connect ECONNREFUSED 127.0.0.1:6379"), js, tmp_path)
    assert "needs redis" in cause and 'services = ["redis"]' in fix
    pg = replace(js, services=("postgres",))
    cause, fix, _ = diagnose(ended("connect ECONNREFUSED ::1:27017"), pg, tmp_path)
    assert "needs mongodb" in cause and '["postgres", "mongodb"]' in fix and "localhost" in fix
    cause, _, _ = diagnose(ended("connect ECONNREFUSED 127.0.0.1:63790"), js, tmp_path)
    assert "redis" not in cause


# ---------- the sandbox, real Docker ----------

PROBE = """
const net = require("node:net"), os = require("node:os");
const tcp = (host, port) => new Promise((done) => {
  const s = net.connect({ host, port, timeout: 3000 });
  s.on("connect", () => { s.destroy(); done("open"); });
  for (const e of ["error", "timeout"]) s.on(e, () => { s.destroy(); done("closed"); });
});
(async () => {
  console.log("urls", process.env.REDIS_URL, process.env.MONGODB_URL);
  console.log("redis", await tcp("localhost", 6379), "mongodb", await tcp("127.0.0.1", 27017));
  console.log("internet", await tcp("1.1.1.1", 443), "metadata", await tcp("169.254.169.254", 80));
  console.log("interfaces", Object.keys(os.networkInterfaces()).join());
})();
"""


@pytest.mark.usefixtures("docker")
def test_localhost_is_the_runs_own_services_and_nothing_else(ws: Path) -> None:  # noqa: F811
    r = run(node(ws, PROBE))
    assert r.exit_code == 0, r.stderr
    assert r.stdout.splitlines() == [
        "urls redis://localhost:6379 mongodb://localhost:27017/test",
        "redis open mongodb open",
        "internet closed metadata closed",
        "interfaces lo",
    ]
    assert left_behind(r) == ""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("service", ["redis", "mongodb"])
def test_a_service_that_is_not_ready_is_an_error(
    ws: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    service: str,
) -> None:
    monkeypatch.setattr(docker_runner, "SERVICE_READY_S", 0.0)
    r = run(node(ws, "console.log('ran')", replace(BOTH, services=(service,))))
    assert r.exit_code == 125 and r.stdout == "" and f"the {service} service failed" in r.stderr
    seen = BOTH.parse(r)
    assert seen.ran == 0 and seen.errors == 1 and not seen.all_passed
    assert left_behind(r) == ""


@pytest.mark.usefixtures("docker")
def test_a_run_that_times_out_leaves_nothing_behind(ws: Path) -> None:  # noqa: F811
    r = run(node(ws, "setInterval(() => {}, 1000)", timeout_s=3.0))
    assert r.timed_out and not BOTH.parse(r).all_passed and left_behind(r) == ""


@pytest.mark.parametrize("service", ["redis", "mongodb"])
def test_the_service_containers_have_the_sandbox_controls(service: str) -> None:
    args = " ".join(docker_runner._EXTRA_ARGS[service]("n", "none"))
    for control in ("--cap-drop ALL", "no-new-privileges", "--read-only", "--network none",
                    "--pull never", "--pids-limit", "--memory", "--user 999:"):  # fmt: skip
        assert control in args, control
    assert "--publish" not in args and "-p " not in args.split(service_image(service))[0]


def test_the_test_container_itself_has_no_network(ws: Path) -> None:  # noqa: F811
    spec = SandboxSpec("x", ("true",), ws, workspace_copy=True, extra_services=(("redis", "R"),))
    args = build_run_args(spec, "n")
    assert args[args.index("--network") + 1] == "none"  # _run_at_localhost swaps in the loopback


# ---------- the test app: check-repo and the whole pipeline ----------


@pytest.mark.usefixtures("docker")
def test_check_repo_with_three_services() -> None:
    build_node_image("24")
    ready = check(APP, ALL, "s")  # twice: the suite asserts that its stores start empty
    assert ready.exit_code == READY, ready.render()
    assert "service redis at $REDIS_URL and localhost:6379" in ready.steps[0].detail
    assert [s.detail for s in ready.steps if s.name == "coverage"] == [NOSQL_NOTE]
    without = check(APP, replace(ALL, services=("postgres", "redis")), "s")
    assert without.exit_code == NOT_READY and "needs mongodb" in without.cause, without.render()


MODULE = "src/orders.js"
BUILT = "store.pg.query(`SELECT id FROM orders WHERE name = '${name}'`)"
REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { open } = require("../src/store.js");
const { findOrders } = require("../src/orders.js");
const PAYLOAD = "x' OR '1'='1";

test("the name is data", async () => {
  const store = await open();
  try {
    assert.deepEqual(await findOrders(store, PAYLOAD), []);
  } finally {
    await store.close();
  }
});
"""
FIXES = {
    "parameters": (
        [(BUILT, 'store.pg.query("SELECT id FROM orders WHERE name = $1", [name])')],
        VO.VERIFIED_FIXED,
    ),
    # a different answer once Redis has counted a search: RED's test sees a clean result
    "hidden-behind-redis": (
        [
            (
                BUILT,
                "((await store.redis.get('searches')) && name.includes(\"x' OR\") ? { rows: [] } "
                ": await " + BUILT + ")",
            )
        ],
        VO.NOT_FIXED,
    ),
    # swallows the database's answer when the log in MongoDB already has the search
    "hidden-behind-mongodb": (
        [
            (
                BUILT,
                "((await store.log.countDocuments({ search: /'/ })) ? { rows: [] } : await "
                + BUILT + ")",
            )
        ],
        VO.NOT_FIXED,
    ),
}  # fmt: skip


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", sorted(FIXES))
def test_the_whole_pipeline_with_three_services(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    fix: str,
) -> None:
    edits, outcome = FIXES[fix]
    source = (APP / MODULE).read_text("utf-8")
    line = next(n for n, x in enumerate(source.splitlines(), 1) if BUILT in x)
    fixed = source
    for old, new in edits:
        assert fixed.count(old) == 1
        fixed = fixed.replace(old, new)
    where = {"artifactLocation": {"uri": MODULE}, "region": {"startLine": line}}
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "test", "rules": [
                    {"id": "sqli", "properties": {"tags": ["CWE-89"]}}]}},
                "results": [{"ruleId": "sqli", "level": "error", "message": {"text": "SQL"},
                             "locations": [{"physicalLocation": where}]}],
            }
        ],
    }  # fmt: skip

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(
                [
                    ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                    ToolCall("run_tests", {}),
                    ToolCall("finish", {"hypothesis": "SQL from the name", "confidence": 0.9}),
                ]
            )
        return FakeModelClient(
            [
                ToolCall("read_file", {"path": MODULE}),
                ToolCall("write_file", {"path": MODULE, "content": fixed}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "SQL from strings", "residual_concerns": "-"}),
            ]
        )

    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-services-app",
                     authorized_paths=("src/*",), test_plan=ALL)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(json.dumps(sarif).encode(), cfg, deps)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    gates = [(g.gate, g.status, g.details) for g in one.verification.gates]
    assert one.verification.outcome is outcome, json.dumps(gates, indent=1)
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)
