"""Task 304 (D-303): RED for Java. The E2 agent on JDK 17, 21 and 25 (D-050's list), the payload
line, load problems, and RED end to end on testapps/java_sqli_app. Models are scripted."""

from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.agents.red import EvidenceTier, RedRun, reproduce
from autosp.deps import prepared
from autosp.java import images
from autosp.lang import get_pack
from autosp.models import Finding, FindingStatus
from autosp.sandbox import job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier.trigate import load_corpus
from tests.test_red import sqli_finding

ROOT = Path(__file__).resolve().parents[1]
SQLI_APP = ROOT / "testapps" / "java_sqli_app"
JAVA = get_pack("java")


# ---------- the pack: tracer environment, result line, load problems ----------


def test_agent_is_loaded_through_java_tool_options_and_writes_nothing(tmp_path: Path) -> None:
    target = "src/main/java/com/example/users/UserDao.java"
    env, marker = JAVA.install_tracer(
        tmp_path, target, frozenset({24, 7}), (("HOME", "/tmp"), ("AUTOSP_TRACE_FILE", "x"))
    )
    found = dict(env)
    assert found["JAVA_TOOL_OPTIONS"] == "-javaagent:/opt/autosp/java/autosp-agent.jar"
    assert marker not in found["JAVA_TOOL_OPTIONS"]  # the JVM echoes it on stderr (trap 9)
    assert found["AUTOSP_TRACE_FILE"] == target and found["AUTOSP_TRACE_LINES"] == "7,24"
    assert found["AUTOSP_TRACE_MARKER"] == marker and found["HOME"] == "/tmp"
    assert len([k for k, _ in env if k == "AUTOSP_TRACE_FILE"]) == 1  # autosp's value wins
    assert marker.startswith("AUTOSPTRACE") and not any(tmp_path.iterdir())
    assert JAVA.install_tracer(tmp_path, target, frozenset({24}), ())[1] != marker  # a nonce


def test_executed_reads_only_its_own_marker_and_a_0_or_1() -> None:
    m = "AUTOSPTRACE0123456789abcdef"
    assert JAVA.executed(f"\n{m} executed=1\n", m) == "yes"
    assert JAVA.executed(f"{m} executed=0\n", m) == "no"
    assert JAVA.executed(f"{m} executed=unknown\n", m) == "unknown"
    assert JAVA.executed(f"{m} executed=2\n{m} executed=\n{m}executed=1\n", m) == "unknown"
    assert JAVA.executed("AUTOSPTRACEffffffffffffffff executed=1\n", m) == "unknown"
    assert JAVA.executed(f"Picked up JAVA_TOOL_OPTIONS: -javaagent:x {m}\n", m) == "unknown"


def test_target_lines() -> None:
    assert JAVA.target_lines("class A {\n  // c\n  int x = 1;\n}\n", 3) == frozenset({3})
    assert JAVA.target_lines("class A {\n  // c\n\n}\n", 2) is None
    assert JAVA.target_lines("class A {}\n", 9) is None


def _test_line(name: str, message: str, status: str = "errors") -> str:
    body = {"name": name, "file": "x", "status": status, "message": message}
    return f"AUTOSP-TEST {json.dumps(body)}\n"


@pytest.mark.parametrize(
    ("output", "words"),
    [
        (
            _test_line("compile src/main/java", "src/main/java/A.java:3: cannot find symbol"),
            "src/main/java does not compile (src/main/java/A.java:3: cannot find symbol)",
        ),
        (
            "! java.lang.NoClassDefFoundError: org/h2/Driver\n",
            "missing at run time (org/h2/Driver)",
        ),
        (
            "! Caused by: java.lang.ClassNotFoundException: com.mysql.cj.jdbc.Driver\n",
            "missing at run time (com.mysql.cj.jdbc.Driver)",
        ),
        (
            "! java.lang.UnsupportedClassVersionError: a/B has been compiled by a more recent",
            "needs a newer Java",
        ),
    ],
)
def test_load_problems_are_named(output: str, words: str) -> None:
    assert words in (JAVA.load_problem(output) or "")


@pytest.mark.parametrize(
    "output",
    [
        _test_line("compile ReproTest.java", "ReproTest.java:4: cannot find symbol"),  # RED's own
        "| AUTOSP-TEST " + json.dumps({"name": "compile src/main/java", "message": "x"}),
        _test_line("rejectsInjection()", "expected: <[]> but was: <[a, b]>", "failed"),
        "AUTOSP-TEST {not json\n",
    ],
)
def test_red_s_own_problems_are_not_load_problems(output: str) -> None:
    assert JAVA.load_problem(output) is None


# ---------- Docker on 17, 21 and 25: the agent in the real image ----------

TARGET = """\
package com.example.trace;

public class Target {
    static int count;

    public static int reached(int x) {
        int y = x + 1; // L_REACHED
        return y;
    }

    public static int throwsHere(String s) {
        return s.length(); // L_THROWS
    }

    public static int other() {
        return 0;
    }

    public static int early(boolean stop) {
        if (stop) {
            return -1;
        }
        count++; // L_EARLY
        return count;
    }

    public static String concat(String a) {
        return "x"
                + a // L_CONT
                + "y";
    }

    public static Runnable later() {
        return () -> count++; // L_LAMBDA
    }
}
"""
TARGET_REL = "src/main/java/com/example/trace/Target.java"
TEST = """\
package com.example.trace;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class {name} {{
    static final String PAYLOAD = "x";

    @Test
    void run() throws Exception {{
        {body}
        assertEquals(PAYLOAD, "not reached");
    }}
}}
"""


def trace_line(tag: str) -> int:
    return next(i for i, text in enumerate(TARGET.splitlines(), 1) if text.endswith(f"// {tag}"))


@pytest.fixture(scope="session", params=["17", "21", "25"])
def java_major(request: pytest.FixtureRequest, docker: None) -> str:
    major: str = request.param
    images.build_java_image(major)
    return major


def traced(tmp_path: Path, major: str, tag: str, bodies: dict[str, str]) -> tuple[str, str]:
    """RED-like test files run under the agent targeting the line tagged `tag`: (answer, output)."""
    repo = tmp_path / "app"
    (repo / "src/main/java/com/example/trace").mkdir(parents=True)
    (repo / TARGET_REL).write_text(TARGET, encoding="utf-8")
    own = repo / "autosp_red"
    own.mkdir()
    for name, body in bodies.items():
        (own / f"{name}.java").write_text(TEST.format(name=name, body=body), encoding="utf-8")
    plan = TestPlan("junit", language="java", java=major)
    with job_workspace(prefix="autosp-jt-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True)
        env, marker = JAVA.install_tracer(ws, TARGET_REL, frozenset({trace_line(tag)}), plan.env)
        spec = replace(plan.sandbox_spec(ws, plan.command("autosp_red"), 120), env=env)
        raw = sandbox_run(spec)
    out = (raw.stdout or "") + (raw.stderr or "")
    run = plan.parse(raw)
    if "System.exit" not in str(bodies):
        assert run.ran == len(bodies) and run.failures + run.errors == len(bodies), out
        assert "AUTOSP-SUMMARY" in out and "VerifyError" not in out, out
    return JAVA.executed(out, marker), out


CASES = [
    ("reached", "L_REACHED", {"ReachTest": "Target.reached(1);"}, "yes"),
    (
        "line-throws",
        "L_THROWS",
        {"ThrowTest": "try { Target.throwsHere(null); } catch (NullPointerException e) { }"},
        "yes",
    ),
    ("lambda", "L_LAMBDA", {"LambdaTest": "Target.later().run();"}, "yes"),
    ("other-method-only", "L_REACHED", {"OtherTest": "Target.other();"}, "no"),
    (
        "loaded-not-called",
        "L_REACHED",
        {"LoadTest": 'Class.forName("com.example.trace.Target");'},
        "no",
    ),
    ("early-return", "L_EARLY", {"EarlyTest": "Target.early(true);"}, "no"),
    ("continuation-line", "L_CONT", {"ContTest": 'Target.concat("a");'}, "unknown"),
    ("never-loaded", "L_REACHED", {"NoneTest": "int z = 1;"}, "unknown"),
    (
        "any-file-counts",
        "L_REACHED",
        {"AOtherTest": "Target.other();", "BReachTest": "Target.reached(2);"},
        "yes",
    ),
    (
        "system-exit",
        "L_REACHED",
        {"ExitTest": "Target.reached(1); System.exit(0);"},
        "unknown",
    ),
]


@pytest.mark.parametrize(
    ("tag", "bodies", "answer"), [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_agent_answers(
    java_major: str, tmp_path: Path, tag: str, bodies: dict[str, str], answer: str
) -> None:
    found, out = traced(tmp_path, java_major, tag, bodies)
    assert found == answer, out


EDGE_PAYLOADS = [
    'a"b',
    "a\\u0041b",
    "a\\\\u0041",
    "nul\x00end",
    "line\u2028sep",
    "café ü 漢字",
    "😀",
]


def every_payload() -> list[str]:
    """Every line of every attack list, as Gate 3 reads them, plus the brief's edge cases."""
    found: list[str] = []
    for cwe in ("CWE-89", "CWE-79", "CWE-78", "CWE-639"):
        found += load_corpus(cwe, "_node")[0] + load_corpus(cwe, "_java")[0]
    return list(dict.fromkeys(found + EDGE_PAYLOADS))


def test_json_dumps_is_a_java_literal_for_every_payload(java_major: str, tmp_path: Path) -> None:
    """What RED and Gate 3 write as `PAYLOAD = <json.dumps(p)>` is the same string in Java."""
    payloads = every_payload()
    assert len(payloads) > 50
    literals = ",\n        ".join(json.dumps(p) for p in payloads)
    points = ",\n        ".join(
        "{" + ",".join(str(ord(c)) for c in p) + "}" if p else "{}" for p in payloads
    )
    source = f"""\
package com.example.trace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import org.junit.jupiter.api.Test;

class LiteralTest {{
    static final String[] P = {{
        {literals}
    }};
    static final int[][] E = {{
        {points}
    }};

    @Test
    void sameStrings() {{
        for (int i = 0; i < P.length; i++) {{
            assertArrayEquals(E[i], P[i].codePoints().toArray(), "payload " + i);
        }}
    }}
}}
"""
    repo = tmp_path / "app"
    (repo / "src/main/java/com/example/trace").mkdir(parents=True)
    (repo / TARGET_REL).write_text(TARGET, encoding="utf-8")
    (repo / "autosp_red").mkdir()
    (repo / "autosp_red/LiteralTest.java").write_text(source, encoding="utf-8")
    plan = TestPlan("junit", language="java", java=java_major)
    with job_workspace(prefix="autosp-jt-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True)
        raw = sandbox_run(plan.sandbox_spec(ws, plan.command("autosp_red"), 120))
    run = plan.parse(raw)
    assert run.all_passed and run.ran == 1, (raw.stdout or "") + (raw.stderr or "")


def test_an_idle_agent_prints_nothing(java_major: str, tmp_path: Path) -> None:
    """The agent is always on the command line (Task 305); with no install_tracer it stays idle."""
    repo = tmp_path / "app"
    (repo / "src/main/java/com/example/trace").mkdir(parents=True)
    (repo / TARGET_REL).write_text(TARGET, encoding="utf-8")
    (repo / "autosp_red").mkdir()
    body = TEST.format(name="ReachTest", body="Target.reached(1);")
    (repo / "autosp_red/ReachTest.java").write_text(body, encoding="utf-8")
    plan = TestPlan("junit", language="java", java=java_major)
    with job_workspace(prefix="autosp-jt-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True)
        raw = sandbox_run(plan.sandbox_spec(ws, plan.command("autosp_red"), 120))
    out = (raw.stdout or "") + (raw.stderr or "")
    assert "AUTOSPTRACE" not in out and "JAVA_TOOL_OPTIONS" not in out, out
    assert plan.parse(raw).failures == 1, out


# ---------- RED end to end on testapps/java_sqli_app ----------

E2_TEST = """\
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
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:repro" + System.nanoTime() + ";DB_CLOSE_DELAY=-1", "sa", "");
        UserDao dao = new UserDao(new JdbcTemplate(ds));
        dao.createTable();
        dao.add(1, "alice", "admin");
        assertEquals(List.of(), dao.findByName(PAYLOAD), "input reached the SQL text");
    }
}
"""
OTHER_TEST = E2_TEST.replace(
    'assertEquals(List.of(), dao.findByName(PAYLOAD), "input reached the SQL text");',
    'assertEquals(PAYLOAD, "never builds the query");',
)
DAO_REL = "src/main/java/com/example/users/UserDao.java"


def dao_finding() -> Finding:
    lines = (SQLI_APP / DAO_REL).read_text("utf-8").splitlines()
    line = next(i for i, text in enumerate(lines, 1) if "WHERE name = '\" + name" in text)
    return replace(sqli_finding(), location=f"{DAO_REL}:{line}")


def red(tmp_path: Path, source: str, major: str) -> tuple[Finding, RedRun, Any]:
    f = dao_finding()
    client = FakeModelClient(
        [
            ToolCall("write_test", {"filename": "ReproTest.java", "content": source}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"hypothesis": "string-built SQL", "confidence": 0.8}),
        ]
    )
    plan = TestPlan("junit", language="java", java=major, dependencies=("auto",))
    with prepared(SQLI_APP, plan) as (ready, _):  # the jars in autosp-java.lock, as the pipeline
        run = reproduce(
            f, SQLI_APP, client=client, usage=UsageLog(), job_id="j1",
            artifact_dir=tmp_path / "art", plan=ready,
        )  # fmt: skip
    return f, run, client


def test_red_reaches_e2_on_the_sqli_app(java_major: str, tmp_path: Path) -> None:
    f, run, client = red(tmp_path, E2_TEST, java_major)
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)
    assert f.status is FindingStatus.CONFIRMED
    assert client.requests[0].language == "java"


def test_a_failing_test_that_never_runs_the_line_is_not_e2(tmp_path: Path, docker: None) -> None:
    images.build_java_image("21")
    f, run, _ = red(tmp_path, OTHER_TEST, "21")
    assert run.report.evidence_tier is EvidenceTier.E1 and f.status is FindingStatus.SUSPECTED
    # exact: "executed target: not checked" (the app didn't load) must not pass for "no"
    assert any(e.endswith("failures=1 errors=0; executed target: no") for e in run.tool_log)
