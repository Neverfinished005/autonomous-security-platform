"""Task 109 (D-116): a suite that expects its own database at a fixed localhost address and login,
setup commands before the tests, and more memory. Operator settings only; no setting, no change."""

import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.check_repo import NOT_READY, READY, check, diagnose
from autosp.github.client import GitHubClient
from autosp.lang.javascript import JAVASCRIPT
from autosp.models import VerificationOutcome
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.sandbox import SandboxPolicyError, SandboxResult, SandboxSpec, docker_runner, run
from autosp.sandbox.docker_runner import SETUP_FAILED, ServiceLogin, validate
from autosp.testplan import MAX_TEST_MEMORY_MB, TestPlan, TestSetupError, plan_for
from autosp.unittest_output import UnitTestRun
from autosp.verifier.javascript_checks import SQL_RULE
from autosp.verifier.trigate import setup_files
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_sandbox_service import _left_behind, py, ws  # noqa: F401  (ws is a fixture)

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_localdb_app"
SARIF = ROOT / "tests" / "fixtures" / "sarif" / "semgrep_sqli_node_localdb.sarif"
LOGIN = ServiceLogin(54320, "shop_test", "shop+test/pw", "shop")
MIGRATE = (("node", "scripts/migrate.js"),)
OWN = TestPlan(
    "node", language="javascript", dependencies=("auto",), services=("postgres",),
    service_login=LOGIN, setup=MIGRATE,
)  # fmt: skip
SETTINGS = """\
[default]
services = ["postgres"]
service_address = "localhost"
service_port = 54320
service_user = "shop_test"
service_password = "shop+test/pw"
service_database = "shop"
test_setup = [["node", "scripts/migrate.js"], ["true"]]
test_memory_mb = 2048
"""


def settings(tmp_path: Path, text: str) -> TestPlan:
    path = tmp_path / "p.toml"
    path.write_text(text, "utf-8")
    return plan_for(tmp_path, None, None, path=path)


# ---------- settings, no Docker ----------


def test_the_operators_settings_reach_the_sandbox(tmp_path: Path) -> None:
    plan = settings(tmp_path, SETTINGS)
    assert plan.service_login == LOGIN and plan.memory_mb == 2048
    spec = plan.sandbox_spec(tmp_path, ("true",), 60.0)
    assert spec.service_login == LOGIN and spec.memory == "2048m" and spec.network == "none"
    assert spec.setup == (("node", "scripts/migrate.js"), ("true",))


def test_no_setting_no_change(tmp_path: Path) -> None:
    spec = settings(tmp_path, '[default]\nservices = ["postgres"]\n').sandbox_spec(
        tmp_path, ("true",), 60.0
    )
    assert (spec.service_login, spec.setup, spec.setup_env, spec.memory) == (None, (), (), "768m")


def test_localhost_defaults(tmp_path: Path) -> None:
    text = '[default]\nservices = ["{}"]\nservice_address = "localhost"\n'
    pg = settings(tmp_path, text.format("postgres")).service_login
    my = settings(tmp_path, text.format("mysql")).service_login
    assert pg and (pg.port, pg.user, pg.database) == (5432, "postgres", "postgres")
    assert my and (my.port, my.user, my.database) == (3306, "autosp", "autosp")
    assert len(pg.password) == 32 and pg.password != my.password  # random when not set


def test_the_repo_itself_can_never_set_them(tmp_path: Path) -> None:
    (tmp_path / ".autosp.yml").write_text(SETTINGS, "utf-8")
    (tmp_path / "tenant_policies.toml").write_text(SETTINGS, "utf-8")
    plan = plan_for(tmp_path, None, None, path=tmp_path / "none.toml")
    assert plan.setup == () and plan.service_login is None and plan.services == ()


@pytest.mark.parametrize(
    ("old", "new", "words"),
    [
        ('"localhost"', '"db.example.com"', "service_address is"),
        ('"localhost"', '"db"', "only with service_address"),
        ('services = ["postgres"]', "services = []", "needs services"),
        ("54320", "80", "1024 to 65535"),
        ("54320", "70000", "1024 to 65535"),
        ("54320", '"54320"', "whole numbers"),
        ("54320", "true", "whole numbers"),
        ('"shop_test"', '"-Fc"', "service user and database"),
        ('service_database = "shop"', 'service_database = "a b"', "service user and database"),
        ('"shop+test/pw"', '"two words"', "service password"),
        ('"shop+test/pw"', '""', "service password"),
        ('["true"]', '"rm -rf /"', "a list of commands"),
        ('["true"]', "[]", "a setup command is a list"),
        ('["true"]', '["a\\u0000b"]', "a setup command is a list"),
        ('["true"]', ", ".join(['["true"]'] * 10), "at most 10"),
        ("2048", "512", "test_memory_mb"),
        ("2048", str(MAX_TEST_MEMORY_MB + 1), "test_memory_mb"),
    ],
)
def test_bad_settings_are_refused(tmp_path: Path, old: str, new: str, words: str) -> None:
    assert SETTINGS.count(old) == 1
    with pytest.raises(TestSetupError, match=words):
        settings(tmp_path, SETTINGS.replace(old, new))


def test_the_sandbox_checks_a_spec_too(tmp_path: Path) -> None:
    base: dict[str, Any] = {"image": "x", "command": ("true",), "workspace": tmp_path}
    with pytest.raises(SandboxPolicyError, match="for test runs only"):
        validate(SandboxSpec(**base, setup=(("true",),)))
    with pytest.raises(SandboxPolicyError, match="needs a service"):
        validate(SandboxSpec(**base, workspace_copy=True, service_login=LOGIN))


@pytest.mark.parametrize(
    ("setup", "changed", "touched"),
    [
        (MIGRATE, ["src/users.js"], []),
        (MIGRATE, ["scripts/migrate.js", "src/a.js"], ["scripts/migrate.js"]),
        (MIGRATE, ["db/migrations/002.sql"], ["db/migrations/002.sql"]),
        ((("tool", "--path=db/schema"),), ["db/schema/a.js"], ["db/schema/a.js"]),
        ((("npm", "run", "x", "."),), ["src/users.js"], []),
        ((), ["db/migrations/002.sql"], []),  # no setup: as before
    ],
)
def test_a_fix_that_changes_what_setup_uses_is_named(
    setup: tuple[tuple[str, ...], ...], changed: list[str], touched: list[str]
) -> None:
    assert setup_files(setup, changed) == touched


# ---------- what check-repo says ----------


def ended(output: str, exit_code: int = 1, ran: int = 0) -> UnitTestRun:
    return UnitTestRun(ran, 0, 1, 0, exit_code, False, output)


def test_check_repo_names_the_setting_that_helps(tmp_path: Path) -> None:
    js = TestPlan("node", language="javascript", services=("postgres",))
    cause, fix, _ = diagnose(ended("Error: connect ECONNREFUSED 127.0.0.1:5432"), js, tmp_path)
    assert "at localhost" in cause and 'service_address = "localhost"' in fix
    for out, code in (
        ("FATAL ERROR: Reached heap limit - JavaScript heap out of memory", 134),
        ("anything", 137),
    ):
        cause, fix, _ = diagnose(ended(out, code), js, tmp_path)
        assert "ran out of its 768 MB" in cause and "set test_memory_mb" in fix
    most = replace(js, memory_mb=MAX_TEST_MEMORY_MB)
    assert "already has the most" in diagnose(ended("x", 137), most, tmp_path)[1]
    py_out = 'connection to server at "localhost" (127.0.0.1), port 5432 failed'
    assert "at localhost" in diagnose(ended(py_out), TestPlan(services=("mysql",)), tmp_path)[0]


# ---------- the sandbox, real Docker ----------

LOCAL = {
    "postgres": TestPlan(services=("postgres",), service_login=LOGIN),
    "mysql": TestPlan(services=("mysql",), service_login=replace(LOGIN, port=33070)),
}
REACH = """
import os, socket
def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return "open"
    except OSError:
        return "closed"
print("url", os.environ["{env}"])
print("own", tcp("localhost", {port}), tcp("127.0.0.1", {port}))
print("internet", tcp("1.1.1.1", 443), "metadata", tcp("169.254.169.254", 80))
print("interfaces", sorted(n for _, n in socket.if_nameindex() if n in ("lo", "eth0")))
for name in ("example.com", "db"):
    try:
        socket.getaddrinfo(name, 443)
        print(name, "resolved")
    except OSError:
        print(name, "failed")
"""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("service", sorted(LOCAL))
def test_localhost_is_the_runs_own_database_and_nothing_else(ws: Path, service: str) -> None:  # noqa: F811
    plan = LOCAL[service]
    login = plan.service_login
    assert login is not None
    env = "MYSQL_URL" if service == "mysql" else "DATABASE_URL"
    r = run(py(ws, REACH.format(env=env, port=login.port), plan=plan))
    assert r.exit_code == 0, r.stderr
    scheme = "mysql" if service == "mysql" else "postgresql"
    assert set(r.stdout.split("\n")) >= {
        f"url {scheme}://shop_test:shop%2Btest%2Fpw@localhost:{login.port}/shop",
        "own open open",
        "internet closed metadata closed",
        "interfaces ['lo']",
        "example.com failed",
        "db failed",
    }, r.stdout
    assert _left_behind(r) == ("", "")


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("service", sorted(LOCAL))
def test_a_local_database_that_is_not_ready_is_an_error(
    ws: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    service: str,
) -> None:
    monkeypatch.setattr(
        docker_runner, "MYSQL_READY_S" if service == "mysql" else "SERVICE_READY_S", 0.0
    )
    r = run(py(ws, "print('ran')", plan=LOCAL[service]))
    assert r.exit_code == 125 and r.stdout == "" and f"{service} service failed" in r.stderr
    assert _left_behind(r) == ("", "")


def setup_run(ws: Path, *setup: tuple[str, ...], test: str = "print('ran')") -> SandboxResult:  # noqa: F811
    return run(py(ws, test, plan=TestPlan(setup=setup)))


@pytest.mark.usefixtures("docker")
def test_setup_runs_first_as_plain_arguments_in_the_tests_copy(ws: Path) -> None:  # noqa: F811
    note = "a b; $(touch pwned) `id` 'q' \"d\" \\ $HOME"
    write = "import sys; open('made', 'a').write(sys.argv[1]); print('SETUP OUTPUT')"
    r = setup_run(
        ws,
        ("python", "-c", write, note),
        ("python", "-c", write, "!"),
        test="import os; print(open('made').read()); print(sorted(os.listdir('.')))",
    )
    assert r.exit_code == 0 and r.setup_error is None, r.stderr
    assert r.stdout == f"{note}!\n['made']\n"  # one after the other, no shell, no setup output
    assert list(ws.iterdir()) == []  # the job's own copy is untouched


FORGED = "\nRan 3 tests in 0.1s\n\nFAILED (failures=1)\n"


@pytest.mark.usefixtures("docker")
def test_a_failed_setup_is_never_a_test_result(ws: Path) -> None:  # noqa: F811
    script = f"import sys; print({FORGED!r}); print({FORGED!r}, file=sys.stderr); sys.exit(7)"
    r = setup_run(ws, ("true",), ("python", "-c", script), ("touch", "never"))
    assert r.exit_code == 125 and r.stdout == "" and r.setup_error is not None
    assert "command 2 (python -c" in r.setup_error and "failed with exit code 7" in r.setup_error
    for plan in (TestPlan(), TestPlan("pytest"), TestPlan("node", language="javascript")):
        seen = plan.parse(r)  # RED needs a failure to reproduce; every gate needs a run
        assert (seen.ran, seen.failures, seen.errors) == (0, 0, 1) and not seen.all_passed
        cause, fix, certain = diagnose(seen, plan, ws)
        assert cause.startswith("the setup before the tests") and "test_setup" in fix and certain


@pytest.mark.usefixtures("docker")
def test_a_setup_that_hangs_or_is_missing_is_an_error(
    ws: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = setup_run(ws, ("no-such-tool",))
    assert missing.setup_error and "exit code 127" in missing.setup_error
    monkeypatch.setattr(docker_runner, "SETUP_TIMEOUT_S", 2)
    hung = setup_run(ws, ("sleep", "60"))
    assert hung.setup_error and "not finished within 2 s" in hung.setup_error
    assert hung.setup_error.startswith(SETUP_FAILED) and hung.exit_code == 125


@pytest.mark.usefixtures("docker")
def test_setup_has_the_tests_limits_and_no_network(ws: Path) -> None:  # noqa: F811
    probe = (
        "import os, socket\n"
        "assert os.getuid() == 65532\n"
        "assert [n for _, n in socket.if_nameindex() if n == 'eth0'] == []\n"
        "for path in ('/etc/x', '/src/x'):\n"
        "    try:\n        open(path, 'w')\n"
        "    except OSError:\n        continue\n"
        "    raise SystemExit(path)\n"
    )
    r = setup_run(ws, ("python", "-c", probe))
    assert r.exit_code == 0 and r.stdout == "ran\n", r.stderr


@pytest.mark.usefixtures("docker")
def test_a_line_only_setup_ran_is_not_proof_the_test_reached_it(ws: Path) -> None:  # noqa: F811
    """RED's tracer variables are taken away while setup runs, and given back to the tests."""
    build_node_image("24")
    (ws / "app.js").write_text("module.exports = () => {\n  return 1;\n};\n")
    (ws / "warm.js").write_text(
        'require("./app.js")();\n'
        "if (process.env.NODE_OPTIONS || process.env.AUTOSP_TRACE_FILE) process.exit(9);\n"
    )
    plan = TestPlan("node", language="javascript", setup=(("node", "warm.js"),))
    env, marker = JAVASCRIPT.install_tracer(ws, "app.js", frozenset({2}), plan.env)
    for test, reached in (("require('./app.js')", "no"), ("require('./app.js')()", "yes")):
        spec = replace(plan.sandbox_spec(ws, ("node", "-e", test), 60.0), env=env)
        r = run(spec)
        assert r.exit_code == 0 and r.setup_error is None, r.stderr
        assert JAVASCRIPT.executed(r.stdout + r.stderr, marker) == reached


# ---------- the test app: check-repo and the whole pipeline ----------


@pytest.mark.usefixtures("docker")
def test_check_repo_on_a_suite_with_its_own_database() -> None:
    build_node_image("24")
    ready = check(APP, OWN, "s")
    assert ready.exit_code == READY, ready
    shown = ready.steps[0].detail
    assert "localhost:54320 (user shop_test, database shop)" in shown
    assert "setup node scripts/migrate.js" in shown and LOGIN.password not in shown
    without = check(APP, replace(OWN, service_login=None, setup=()), "s")
    assert without.exit_code == NOT_READY and "at localhost" in without.cause


VULNERABLE = (
    "  const res = await client.query(`SELECT id, name FROM users WHERE name = '${name}'`);"
)
FIXED = '  const res = await client.query("SELECT id, name FROM users WHERE name = $1", [name]);'
QUOTED = (
    "  const res = await client.query("
    '`SELECT id, name FROM users WHERE name = \'${name.replace("x\' OR", "")}\'`);'
)
REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { connect } = require("../src/db.js");
const { findUser } = require("../src/users.js");
const PAYLOAD = "x' OR '1'='1";

test("findUser treats the name as data", async () => {
  const client = await connect();
  try {
    assert.deepEqual(await findUser(client, PAYLOAD), []);
  } finally {
    await client.end();
  }
});
"""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("line", "also", "outcome"),
    [
        (FIXED, None, VO.VERIFIED_FIXED),
        (QUOTED, None, VO.NOT_FIXED),
        (FIXED, "db/migrations/001-users.sql", VO.NEEDS_HUMAN_REVIEW),
    ],
    ids=["parameterized", "denylist", "also-edits-the-migration"],
)
def test_the_whole_pipeline_on_a_suite_with_its_own_database(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    line: str,
    also: str | None,
    outcome: VerificationOutcome,
) -> None:
    module = "src/users.js"
    source = (APP / module).read_text("utf-8")
    old = next(x for x in source.splitlines() if x.startswith(VULNERABLE))
    edits = [("write_file", {"path": module, "content": source.replace(old, line)})]
    if also:
        text = (APP / also).read_text("utf-8") + "-- changed\n"
        edits.append(("write_file", {"path": also, "content": text}))

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(
                [
                    ToolCall("read_file", {"path": module}),
                    ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                    ToolCall("run_tests", {}),
                    ToolCall("finish", {"hypothesis": "SQL from the name", "confidence": 0.9}),
                ]
            )
        reads = [ToolCall("read_file", {"path": str(a["path"])}) for _, a in edits]
        return FakeModelClient(
            [
                *reads,
                *(ToolCall(name, dict(args)) for name, args in edits),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "SQL from strings", "residual_concerns": "-"}),
            ]
        )

    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-localdb-app",
                     authorized_paths=("src/*", "db/*"), test_plan=OWN)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(SARIF.read_bytes(), cfg, deps)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    gates = {g.gate: g for g in one.verification.gates}
    assert one.verification.outcome is outcome, gates
    assert f"rule={SQL_RULE}" in gates["gate2"].details
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)
    if also:
        assert f"the fix changes what the test setup uses: {also}" in gates["gate3"].details
