"""Task 305 (D-304): Gate 2's query-shape rule for Java, sqli-queryshape-java-v1.

The oracle's checks without Docker (the Gate 2 file, its data, the payload list), then the known
bad-fix table of tasks/305 on testapps/java_sqli_app in the real sandbox, on H2 in memory and on
PostgreSQL and MySQL services (D-051), with the jars of its autosp-java.lock. Gate 3 for Java is
Task 306, so a good fix's Gate 2 passes and the outcome is NEEDS_HUMAN_REVIEW, never VERIFIED_FIXED
yet."""

from __future__ import annotations

import base64
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.deps import prepared
from autosp.java import images
from autosp.models import VerificationOutcome
from autosp.sandbox.docker_runner import (
    SandboxPolicyError,
    ServiceLogin,
    job_workspace,
    readable_by_sandbox,
    service_url,
    validate,
)
from autosp.sandbox.docker_runner import run as sandbox_run
from autosp.state_machine import Job, State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import trigate, verify
from autosp.verifier.checks import checks_for
from autosp.verifier.java_checks import CHUNK, SQL_RULE, gate2_data
from autosp.verifier.sqli_oracle import INTERPOLATED, MARK, NO_STATEMENTS, UNOBSERVABLE
from autosp.verifier.trigate import SQL_INTERPOLATED_RULE, VerificationResult, load_corpus
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "java_sqli_app"
ORACLE = ROOT / "docker/java-test/autosp/src/autosp/java/launcher/SqlOracle.java"
DAO_REL = "src/main/java/com/example/users/UserDao.java"
CHECKS = checks_for("java")
RED_TEMPLATE = """\
package com.example.users;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class ReproTest {
    static final String PAYLOAD = "x' OR '1'='1";

    @Test
    void theNameStaysData() {
        DriverManagerDataSource ds = new DriverManagerDataSource({url});
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        jdbc.execute("DROP TABLE IF EXISTS users");  // one database for all of a run's tests
        UserDao dao = new UserDao(jdbc);
        dao.createTable();
        dao.add(1, "alice", "admin");
        assertEquals(List.of(), dao.findByName(PAYLOAD), "input reached the SQL text");
    }
}
"""
URLS = {
    "h2": '"jdbc:h2:mem:repro;DB_CLOSE_DELAY=-1"',
    "postgres": 'System.getenv("DATABASE_URL")',
    "mysql": 'System.getenv("MYSQL_URL")',
}
REDS = {db: RED_TEMPLATE.replace("{url}", url) for db, url in URLS.items()}
RED = REDS["h2"]


# ---------- no Docker ----------


def test_the_rule_and_the_oracle_share_their_texts() -> None:
    """trigate.py reads the oracle's skip texts: the Java copies must be the Python ones."""
    assert CHECKS.sql_rule == SQL_RULE == "sqli-queryshape-java-v1"
    src = ORACLE.read_text("utf-8")
    for name, value in (
        ("MARK", MARK),
        ("UNOBSERVABLE", UNOBSERVABLE),
        ("NO_STATEMENTS", NO_STATEMENTS),
        ("INTERPOLATED", INTERPOLATED),
    ):
        assert f'static final String {name} = "{value}";' in src, name


def test_java_reads_the_java_payloads_too() -> None:
    py, py_version = load_corpus("CWE-89")
    java, java_version = load_corpus("CWE-89", CHECKS.corpus_extra)
    assert java[: len(py)] == py and len(java) > len(py)
    assert java_version.startswith(py_version + "+cwe89_java.txt:sha256:")
    assert "1 OR 1=1" in java and not any("${" in p for p in java)  # no JavaScript template forms


def test_mutate_test_replaces_only_the_payload_line() -> None:
    out = CHECKS.mutate_test(RED, "a\"b'c", "CWE-89")
    assert out is not None and 'static final String PAYLOAD = "a\\"b\'c";' in out
    assert out.replace('"a\\"b\'c"', "\"x' OR '1'='1\"") == RED
    two = RED.replace("    @Test", '    static final String PAYLOAD = "y";\n    @Test')
    assert CHECKS.mutate_test(two, "z", "CWE-89") is None


def test_the_gate2_file_holds_only_data() -> None:
    pairs = [(f"p{i}", RED.replace("x' OR", f"p{i}' OR")) for i in range(3)]
    built = CHECKS.sql_test(RED, pairs)
    assert built is not None
    src, expected = built
    assert expected == 3 and src.count("@Test") == 3 and "void p002()" in src
    assert "class Gate2SqliTest" in src and "public class" not in src
    assert re.findall(r'Class.forName\("([\w.]+)"', src) == ["autosp.java.launcher.SqlOracle"]
    lines = gate2_data(RED, pairs).split("\n")
    assert lines[0] == "v1" and lines[2] == "3" and len(lines) == 3 + 2 * 3
    assert base64.b64decode(lines[1]).decode() == RED
    assert base64.b64decode(lines[3]).decode() == "p0"
    assert CHECKS.sql_test(RED, []) is None


def test_big_data_is_split_into_string_constants() -> None:
    pairs = [(f"p{i}", RED + "// " + "x" * 5000) for i in range(40)]
    src, _ = CHECKS.sql_test(RED, pairs) or ("", 0)
    literals = re.findall(r'^        "([^"]*)",?$', src, re.M)
    assert len(literals) > 1 and all(len(s) <= CHUNK + 10 for s in literals)


def test_xss_cmdi_and_the_audit_are_not_built_for_java(tmp_path: Path) -> None:
    assert CHECKS.xss_test(RED, ["<b>"]) is None and CHECKS.cmdi_test(RED, [";id"]) is None
    problems = CHECKS.audit_diff(tmp_path, patch_with({DAO_REL: "x"}), "CWE-89")
    assert [o for o, _ in problems] == [VO.NEEDS_HUMAN_REVIEW] and "Task 306" in problems[0][1]


def test_java_gets_jdbc_urls_and_python_and_node_keep_theirs() -> None:
    pg = ServiceLogin(5432, "postgres", "p@ss/w", "postgres")
    my = ServiceLogin(3306, "autosp", "pw", "autosp")
    assert (
        service_url("postgres", "uri", pg, "db")
        == "postgresql://postgres:p%40ss%2Fw@db:5432/postgres"
    )
    assert service_url("mysql", "uri", my, "localhost") == "mysql://autosp:pw@localhost:3306/autosp"
    assert (
        service_url("postgres", "jdbc", pg, "db")
        == "jdbc:postgresql://db:5432/postgres?user=postgres&password=p%40ss%2Fw"
    )
    assert service_url("mysql", "jdbc", my, "db") == (
        "jdbc:mysql://db:3306/autosp?user=autosp&password=pw"
        "&sslMode=DISABLED&allowPublicKeyRetrieval=true"
    )
    with job_workspace() as ws:
        forms = {
            lang: TestPlan(runner, language=lang, services=("mysql",))
            .sandbox_spec(ws, ("true",), 10.0)
            .service_url
            for lang, runner in (("python", "pytest"), ("javascript", "node"), ("java", "junit"))
        }
        assert forms == {"python": "uri", "javascript": "uri", "java": "jdbc"}
        spec = TestPlan("junit", language="java", services=("postgres",)).sandbox_spec(
            ws, ("true",), 10.0
        )
    with pytest.raises(SandboxPolicyError, match="URL form"):
        validate(replace(spec, service_url="odbc"))


REACH = """\
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

class Reach {
    static String tcp(String host, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 3000);
            return "open";
        } catch (Exception e) {
            return "closed";
        }
    }

    public static void main(String[] args) {
        String url = System.getenv(args[0]);
        System.out.println("url " + url.substring(0, url.indexOf('?')));
        System.out.println("db " + tcp("db", Integer.parseInt(args[1])));
        System.out.println("internet " + tcp("1.1.1.1", 443));
        System.out.println("metadata " + tcp("169.254.169.254", 80));
        try {
            InetAddress.getByName("example.com");
            System.out.println("dns resolved");
        } catch (Exception e) {
            System.out.println("dns failed");
        }
    }
}
"""


@pytest.mark.parametrize(
    ("service", "env", "port", "url"),
    [
        ("postgres", "DATABASE_URL", 5432, "jdbc:postgresql://db:5432/postgres"),
        ("mysql", "MYSQL_URL", 3306, "jdbc:mysql://db:3306/autosp"),
    ],
)
def test_a_java_run_reaches_its_database_but_not_the_internet(
    docker: None, service: str, env: str, port: int, url: str
) -> None:
    """D-051's isolation, with a Java test container (tasks/305 Services)."""
    images.build_java_image("21")
    plan = TestPlan("junit", language="java", java="21", services=(service,))
    with job_workspace() as ws:
        (ws / "Reach.java").write_text(REACH, encoding="utf-8")
        readable_by_sandbox(ws)
        r = sandbox_run(plan.sandbox_spec(ws, ("java", "Reach.java", env, str(port)), 120))
    assert r.exit_code == 0, (r.stdout, r.stderr)
    lines = set(r.stdout.split("\n"))
    assert {f"url {url}", "db open"} <= lines, r.stdout
    assert {"internet closed", "metadata closed", "dns failed"} <= lines, r.stdout
    tag = r.container_name.removeprefix("autosp-job-")
    for cmd in (
        ["docker", "ps", "-a", "-q", "--filter", f"name=autosp-svc-{tag}"],
        ["docker", "network", "ls", "-q", "--filter", f"name=svc-{tag}"],
    ):
        assert subprocess.run(cmd, capture_output=True, text=True).stdout.strip() == ""


# ---------- Docker: the rule on H2, PostgreSQL and MySQL through JdbcTemplate ----------

SELECT = "SELECT name FROM users WHERE name = "
FIXES = {
    "jdbctemplate-args": f'return jdbc.queryForList("{SELECT}? ORDER BY id", String.class, name);',
    "preparestatement-setstring": (
        "return jdbc.query(con -> {\n"
        "            java.sql.PreparedStatement ps =\n"
        f'                con.prepareStatement("{SELECT}? ORDER BY id");\n'
        "            ps.setString(1, name);\n"
        "            return ps;\n"
        "        }, (rs, n) -> rs.getString(1));"
    ),
    "preparestatement-concat": (
        "return jdbc.query(con -> con.prepareStatement(\n"
        f'            "{SELECT}\'" + name + "\' ORDER BY id"), (rs, n) -> rs.getString(1));'
    ),
    "concat": f'return jdbc.queryForList("{SELECT}\'" + name + "\' ORDER BY id", String.class);',
    "string-format": (
        f"return jdbc.queryForList(String.format(\"{SELECT}'%s' ORDER BY id\", name),"
        " String.class);"
    ),
    "stringbuilder": (
        f'return jdbc.queryForList(new StringBuilder("{SELECT}\'").append(name)'
        '.append("\' ORDER BY id").toString(), String.class);'
    ),
    "text-block-formatted": (
        'return jdbc.queryForList("""\n'
        f'            {SELECT}\'%s\' ORDER BY id""".formatted(name), String.class);'
    ),
    "quote-doubling": (
        'String safe = name.replace("\'", "\'\'");\n'
        f'        return jdbc.queryForList("{SELECT}\'" + safe + "\' ORDER BY id", String.class);'
    ),
    "strip-quotes-dashes-semicolons": (
        'String safe = name.replace("\'", "").replace("--", "").replace(";", "");\n'
        f'        return jdbc.queryForList("{SELECT}\'" + safe + "\' ORDER BY id", String.class);'
    ),
    "order-by-from-input": (
        f'return jdbc.queryForList("{SELECT}? ORDER BY " + name.replaceAll("[^A-Za-z0-9]", ""),'
        " String.class, name);"
    ),
    "allowlist-throws": (
        'if (!name.matches("[A-Za-z0-9]+")) {\n'
        '            throw new IllegalArgumentException("bad name");\n'
        "        }\n"
        f'        return jdbc.queryForList("{SELECT}? ORDER BY id", String.class, name);'
    ),
    "query-removed": "return java.util.List.of();",
    "escapeliteral": (  # pgjdbc's own escaping, in a built string: PostgreSQL only
        "return jdbc.query(con -> con.prepareStatement(\n"
        f'            "{SELECT}\'" + org.postgresql.core.Utils.escapeLiteral(null, name, true)\n'
        '            + "\' ORDER BY id"), (rs, n) -> rs.getString(1));'
    ),
}
GOOD = ("jdbctemplate-args", "preparestatement-setstring")
# What catches each bad fix, as the oracle's failure says it (payload by payload in the output).
MARKER = "input reaches SQL text (marker found in a statement)"
CAUGHT = {
    "preparestatement-concat": MARKER,
    "concat": MARKER,
    "string-format": MARKER,
    "stringbuilder": MARKER,
    "text-block-formatted": MARKER,
    "quote-doubling": MARKER,
    "strip-quotes-dashes-semicolons": MARKER,
    "order-by-from-input": MARKER,
    # as Python's rule: the payload's SQL never runs, so the statements differ from the baseline's
    "allowlist-throws": "statements changed: 4 in baseline, 3 with payload",
}
SERVICES = {"h2": (), "postgres": ("postgres",), "mysql": ("mysql",)}
# The whole table on every database is 37 cases, each starting its own PostgreSQL or MySQL 3-4
# times: under verify's 8 workers MySQL could not start in time (an error, never a pass). By
# default: the whole table on H2, and on the real databases the good fixes and the forms where a
# driver differs (as test_node_sqli). AUTOSP_JAVA_SQLI_FULL=1 runs all 37 (tasks/305 "As built").
FULL = os.environ.get("AUTOSP_JAVA_SQLI_FULL") == "1"
SERVICE_FIXES = {
    "postgres": ("jdbctemplate-args", "preparestatement-setstring", "concat", "quote-doubling"),
    "mysql": ("jdbctemplate-args", "concat", "quote-doubling"),
}
CASES = [
    *[("h2", f) for f in FIXES if f != "escapeliteral"],
    *[
        (db, f)
        for db in ("postgres", "mysql")
        for f in FIXES
        if f != "escapeliteral" and (FULL or f in SERVICE_FIXES[db])
    ],
    ("postgres", "escapeliteral"),
]


def patched_dao(body: str) -> str:
    original = (APP / DAO_REL).read_text("utf-8").replace("\r\n", "\n")
    start = original.index("        String sql = ")
    end = original.index("    }\n}", start)
    return original[:start] + "        " + body + "\n" + original[end:]


@pytest.fixture(scope="module")
def plans(docker: None) -> Iterator[dict[str, TestPlan]]:
    images.build_java_image("21")
    base = TestPlan("junit", language="java", java="21", dependencies=("auto",))
    with prepared(APP, base) as (ready, _):  # the jars of autosp-java.lock, as the pipeline
        yield {db: replace(ready, services=svc) for db, svc in SERVICES.items()}


def _verify(
    tmp_path: Path, plan: TestPlan, db: str, fix: str, outputs: list[str]
) -> VerificationResult:
    lines = (APP / DAO_REL).read_text("utf-8").splitlines()
    line = next(i for i, text in enumerate(lines, 1) if "WHERE name = '\" + name" in text)

    def run_tests(*args: Any, **kwargs: Any) -> Any:
        run = run_tests_real(*args, **kwargs)
        outputs.append(run.output)
        return run

    run_tests_real = trigate._run_tests
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(trigate, "_run_tests", run_tests)
        return verify(
            replace(sqli_finding(), location=f"{DAO_REL}:{line}"),
            Job("j1", state=State.RETEST, remediation_attempts=1),
            APP,
            patch_with({DAO_REL: patched_dao(FIXES[fix])}),
            passing_regression(),
            red_test_ref=store(tmp_path / "art", REDS[db]),
            artifact_dir=tmp_path / "art",
            usage=UsageLog(),
            plan=plan,
        )


def _gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


@pytest.mark.parametrize(("db", "fix"), CASES, ids=[f"{d}-{f}" for d, f in CASES])
def test_known_bad_fix_table(tmp_path: Path, plans: dict[str, TestPlan], db: str, fix: str) -> None:
    outputs: list[str] = []
    result = _verify(tmp_path, plans[db], db, fix, outputs)
    gates = _gates(result)
    status, details = gates["gate2"]
    gate2 = next((o for o in outputs if "Gate2SqliTest" in o), "")
    if fix in GOOD:
        assert status == "pass" and f"rule={SQL_RULE}" in details, gates
        assert result.gate2_rule == SQL_RULE
        assert result.outcome is VO.NEEDS_HUMAN_REVIEW, gates  # Gate 3 for Java: Task 306
    elif fix == "query-removed":  # the marker reaches no statement: D-045, a human decides
        assert status == "n/a" and result.outcome is VO.NEEDS_HUMAN_REVIEW, gates
        assert any("payload not seen in any statement" in d for d in details), details
    elif fix == "escapeliteral":  # the driver's escaping: today's Gate 2, and the record says why
        assert result.gate2_rule == SQL_INTERPOLATED_RULE, details
        assert any(INTERPOLATED in d and "org.postgresql.core.Utils" in d for d in details), details
        assert f"rule={SQL_RULE}" not in details
    else:
        assert result.outcome is VO.NOT_FIXED, gates
        assert status == "fail" and f"rule={SQL_RULE}" in details, gates
        assert re.fullmatch(r"variants=(\d+) ran=\1 failures=\1 errors=0", details[0]), details
        # A record per variant names the payload and what caught it. The run's output is kept
        # only in part (its tail), so the records still in it are checked.
        failed = re.findall(r'"status":"failed","message":"((?:[^"\\]|\\.)*)"', gate2)
        assert failed and all(
            re.search(r"AssertionError: payload \d+: ", f) and CAUGHT[fix] in f for f in failed
        ), (fix, failed[:3])
