"""The Java test command and its parser (Task 302, D-301).

autosp's launcher (docker/java-test/autosp/) compiles the repo with javac in its own JVM and runs
JUnit through the JUnit Platform Launcher; Maven and Gradle never run. One runner, `junit`, is
offered: JUnit 5 and 6 (Jupiter) and JUnit 4 through the Vintage engine. Only the launcher's
lines are parsed, in the same shape as the Node reporters' (autosp.node.runners).

shortcut: tests share the launcher's JVM. Their System.out and System.err are prefixed and
defused, but code under test can still write to the raw file descriptor. Forged lines that
disagree with the real summary make the run an error, never a pass; a forged whole summary
written after the real one is not caught. RED's runs (Task 304) add a per-run nonce to the
marker they read for this reason.
"""

from __future__ import annotations

import json
import re

from autosp.java.images import AUTOSP_DIR
from autosp.sandbox import SandboxResult
from autosp.unittest_output import UnitTestRun

RUNNERS = frozenset({"junit"})
DEFAULT_RUNNER = "junit"
TMP_DIR = "/workspace/.autosp-tmp"  # tasks/300 trap 5: /tmp is noexec, native libraries unpack
# Heap and metaspace fit TEST_MEMORY_MB (768 MiB, the 256 MiB tmpfs copy included): Task 301's S5
# peaked at 90-201 MiB for 40 variants. SerialGC and C1 only: short runs, one CPU, few threads.
JVM_FLAGS = (
    "-XX:+UseSerialGC",
    "-Xmx320m",
    "-Xss1m",
    "-XX:MaxMetaspaceSize=192m",
    "-XX:TieredStopAtLevel=1",
    "-XX:-UsePerfData",
    "-Dfile.encoding=UTF-8",
    f"-Djava.io.tmpdir={TMP_DIR}",
    # Task 305 (D-303, D-304): autosp's agent, idle unless RED's traced run or Gate 2's oracle
    # wakes it; idle, it registers no transformer, so classes load untouched.
    f"-javaagent:{AUTOSP_DIR}/autosp-agent.jar",
)
CLASSPATH = f"{AUTOSP_DIR}/classes:{AUTOSP_DIR}/junit/*"
MAIN = "autosp.java.launcher.Main"
# The java.io.tmpdir folder must exist before the JVM starts (it warns otherwise).
_START = ("sh", "-c", f'mkdir -p {TMP_DIR} && exec "$@"', "autosp-java")
_TEST = re.compile(r"^AUTOSP-TEST (\{.*\})\s*$", re.M)
_SUMMARY = re.compile(r"^AUTOSP-SUMMARY (\{.*\})\s*$", re.M)


def command(major: str, target: str | None = None) -> tuple[str, ...]:
    """The repo's suite, or (target) each Java file in autosp's own test folder, alone."""
    mode = ("suite",) if target is None else ("own", target)
    return (*_START, "java", *JVM_FLAGS, "-cp", CLASSPATH, MAIN, "--release", major, *mode)


def parse(result: SandboxResult) -> UnitTestRun:
    """Launcher lines into the shape every gate reads. A run with no summary line, a summary
    that disagrees with the test lines, an unexpected exit code or no tests at all has an error:
    never a pass. The launcher exits 0 when every test passed, else 1."""
    out = (result.stdout or "") + (result.stderr or "")
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    for raw in _TEST.findall(out):
        try:
            status = json.loads(raw).get("status")
        except (json.JSONDecodeError, AttributeError):
            status = None
        counts["errors" if status not in counts else status] += 1
    summaries = _SUMMARY.findall(out)
    try:
        summary = json.loads(summaries[-1]) if summaries else None
    except json.JSONDecodeError:
        summary = None
    failures, errors, skipped = counts["failed"], counts["errors"], counts["skipped"]
    ran = sum(counts.values())
    bad = failures + errors
    if (
        result.timed_out
        or len(summaries) != 1
        or summary != counts
        or result.exit_code not in (0, 1)
        or (result.exit_code == 0) != (bad == 0)
        or ran == 0
    ):
        errors = max(errors, 1)
    return UnitTestRun(
        ran=ran,
        failures=failures,
        errors=errors,
        skipped=skipped,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        output=out[-4000:],
    )
