"""RED reproduction agent (Task 005, blueprint C.6).

The model only proposes tool calls. This module enforces a fixed tool allowlist, keeps every file
operation inside the job workspace, runs code only in the sandbox, and decides the evidence tier
itself with an independent final run. A model claim of success is never evidence.

Evidence tiers:
  E0  nothing usable
  E1  a stated hypothesis only (static reasoning, no executable proof)
  E2  an executable test that FAILS against the vulnerable code (failures >= 1, errors == 0) in
      the sandbox and, traced in its own sandbox run that fails the same way, runs the finding's
      statement (Task 059, D-050); only E2 marks a finding CONFIRMED
"""

from __future__ import annotations

import hashlib
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from autosp.agents import repo_tools
from autosp.agents.model_client import Message, ModelClient, ModelRequest, NoCall
from autosp.agents.prompting import UNTRUSTED_NOTICE, untrusted_block
from autosp.agents.providers import unusable_answer
from autosp.lang import Env
from autosp.models import Finding, FindingStatus
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import LlmUsage, SandboxUsage, UsageLog

STAGE = "red"
RED_TOOLS = ("read_file", "list_files", "search", "write_test", "run_tests", "finish")
SCRATCH = "autosp_red"  # importable package name; unittest discovery needs one
MAX_READ_BYTES = 20_000
MAX_STEPS = 12  # D-206: 8 left no room to correct a first test on a real repo
WRITE_BY = 5  # from this step on, with no test yet, RED can only write one or finish
SHOWN_LINES = 40  # of the finding's file, each side of its line, in the first message
# How to show each class happened, where a real app's own surroundings make it unclear (D-206)
PROOF = {
    "CWE-78": "Show that the injected command ran by an effect only it has: let PAYLOAD create a "
    "harmless marker file under /tmp and check for that file (remove it first). Programs the app "
    "calls, such as git, may not be installed here; the shell still runs the injected part. ",
}

SYSTEM_PROMPT = (
    "You are RED, a reproduction agent. Confirm whether the reported finding is real "
    "by writing ONE {test_kind} file that FAILS while the vulnerability exists and "
    "would PASS once it is fixed. The test must run the vulnerable code; going through "
    "the app's routes or entry points is fine. Put the "
    "attack input in a module-level string constant named PAYLOAD. You cannot "
    "run code except through run_tests, which runs in an isolated sandbox with no "
    "network. Tools: read_file(path), list_files(path), search(query, path), "
    "write_test(filename, content), run_tests(), "
    "finish(hypothesis, prerequisites, expected_result, confidence). Use list_files and "
    "search to find the code you need instead of guessing paths. " + UNTRUSTED_NOTICE
)


def system_prompt(plan: TestPlan) -> str:
    return SYSTEM_PROMPT.replace("{test_kind}", plan.pack.red_test_kind) + plan.pack.red_note(
        plan.runner
    )


Runner = Callable[[SandboxSpec], SandboxResult]


class EvidenceTier(StrEnum):
    E0 = "E0"
    E1 = "E1"
    E2 = "E2"


@dataclass
class RedReport:
    hypothesis: str
    prerequisites: str
    test_identifier: str | None
    target: str
    observed_result: str
    expected_result: str
    evidence_refs: list[str]
    confidence: float
    cleanup_status: str
    evidence_tier: EvidenceTier


@dataclass
class RedRun:
    report: RedReport
    rejected_tool_calls: list[str] = field(default_factory=list)
    # One "tool: outcome" line per step, then how the run ended. Tool names and outcomes only:
    # never arguments or file contents (the log goes into the audit entry and the report).
    tool_log: list[str] = field(default_factory=list)


def _log_name(name: str) -> str:
    """A model-supplied tool name, made safe to log (printable, bounded)."""
    cleaned = "".join(c if c.isalnum() or c in "_-." else "?" for c in name[:40])
    return cleaned or "?"


PAYLOAD_NOT_USED = (
    "not finished: your test defines PAYLOAD but never uses it. Pass PAYLOAD to the code under "
    "test (autosp substitutes attack variants through it), then run the test again, or call "
    "finish again to stop."
)


def _reproduces(tr: UnitTestRun | None) -> bool:
    return tr is not None and tr.ran >= 1 and tr.failures >= 1 and tr.errors == 0


def _not_failing_yet(tr: UnitTestRun | None) -> str:
    seen = (
        "it has not been run since it was written"
        if tr is None
        else f"ran={tr.ran} failures={tr.failures} errors={tr.errors}"
    )
    return (
        f"not finished: your test does not fail on the current code yet ({seen}). It must FAIL "
        "while the vulnerability exists. Revise it with write_test and run it with run_tests, "
        "or call finish again to stop."
    )


def _not_reached(target: str, line: int) -> str:
    return (
        f"not finished: your test fails but never runs {target} line {line}. Drive the code path "
        "that reaches it (going through the app's routes or entry points is fine), then run the "
        "test again, or call finish again to stop."
    )


def _target_path(finding: Finding) -> str:
    head, sep, tail = finding.location.rpartition(":")
    path = head if sep and tail.isdigit() else finding.location
    return path.replace("\\", "/")


def _target_line(finding: Finding) -> int | None:
    _, sep, tail = finding.location.rpartition(":")
    return int(tail) if sep and tail.isdigit() and int(tail) > 0 else None


NODE_START = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const app = require("../{target}");
const PAYLOAD = "...";

test("the input stays data", async () => {{
  // call the vulnerable code with PAYLOAD, then assert what must hold once it is fixed
}});"""


def _briefing(finding: Finding, plan: TestPlan, target: str, source: str, max_steps: int) -> str:
    """D-206: what RED otherwise spends its steps finding out: the code at the finding, where its
    own test lives, and how many steps it has."""
    line = _target_line(finding)
    lines = source.splitlines()
    first = max(1, (line or 1) - SHOWN_LINES)
    shown = lines[first - 1 : (line or 1) + SHOWN_LINES]
    numbered = "\n".join(f"{n}: {text}" for n, text in enumerate(shown, first))[:MAX_READ_BYTES]
    where = (
        f"Your test is saved in {SCRATCH}/ at the repository root, and runs with the root as its "
        "working directory. "
    )
    if plan.on_node:
        where += (
            f"From your test, the file with the finding is ../{target}. Start from this and fill "
            f"it in:\n{NODE_START.format(target=target)}\n"
        )
    return (
        untrusted_block(f"repo:{target}", numbered)
        + f"\n{where}{PROOF.get(finding.category, '')}You have {max_steps} steps and every answer "
        "uses one: the code above is usually enough, so write your test now, run it, then "
        "correct it."
    )


def _inside(ws: Path, rel: str) -> Path | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    return candidate if root in candidate.parents or candidate == root else None


def _store_artifact(artifact_dir: Path, data: bytes) -> str:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    (artifact_dir / digest).write_bytes(data)
    return f"artifact:sha256:{digest}"


def _run_tests(
    ws: Path, runner: Runner, usage: UsageLog, job_id: str, finding_id: str, plan: TestPlan
) -> UnitTestRun:
    return _sandboxed(ws, runner, usage, job_id, finding_id, plan)[0]


def _sandboxed(
    ws: Path,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    plan: TestPlan,
    env: Env | None = None,
) -> tuple[UnitTestRun, SandboxResult]:
    spec = plan.sandbox_spec(ws, plan.command(SCRATCH), 60.0)
    if env is not None:
        spec = replace(spec, env=env)
    result = runner(spec)
    usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
    return plan.parse(result), result


def _traced(
    ws: Path,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    plan: TestPlan,
    target: str,
    lines: frozenset[int],
) -> tuple[str, UnitTestRun]:
    """Task 059: RED's test again, in its own run, under the tracer. (yes|no|unknown, the run)."""
    env, marker = plan.pack.install_tracer(ws, target, lines, plan.env)
    try:
        tr, result = _sandboxed(ws, runner, usage, job_id, finding_id, plan, env)
    finally:
        plan.pack.remove_tracer(ws)  # RED never sees the tracer or its nonce
    return plan.pack.executed((result.stdout or "") + (result.stderr or ""), marker), tr


def reproduce(
    finding: Finding,
    repo: Path,
    *,
    client: ModelClient,
    usage: UsageLog,
    job_id: str,
    artifact_dir: Path,
    runner: Runner = sandbox_run,
    max_steps: int = MAX_STEPS,
    plan: TestPlan | None = None,
) -> RedRun:
    plan = plan or TestPlan()
    target = _target_path(finding)
    run = RedRun(
        report=RedReport(
            hypothesis="",
            prerequisites="",
            test_identifier=None,
            target=target,
            observed_result="",
            expected_result="",
            evidence_refs=[],
            confidence=0.0,
            cleanup_status="pending",
            evidence_tier=EvidenceTier.E0,
        )
    )
    report = run.report

    with job_workspace(prefix="autosp-red-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
        target_file = _inside(ws, target)
        if target_file is None or not target_file.is_file():
            report.observed_result = f"target {target!r} not found in authorized repo scope"
            report.cleanup_status = "workspace deleted"
            return run
        plan.pack.prepare_test_dir(ws / SCRATCH)

        messages: list[Message] = [
            Message(
                "user",
                f"Finding {finding.finding_id}: class {finding.category}, location {target}, "
                f"source {finding.source_tool}.\n"
                + untrusted_block("scanner.message", finding.title)
                + "\n"
                + untrusted_block("repo:files", repo_tools.summary(ws))
                + "\n"
                + _briefing(
                    finding,
                    plan,
                    target,
                    target_file.read_text("utf-8", errors="replace"),
                    max_steps,
                ),
            )
        ]
        test_name: str | None = None
        finish_args: dict[str, Any] = {}
        last_run: UnitTestRun | None = None  # RED's own latest run of its current test
        deferred = False
        payload_nudged = False  # Task 039 / D-045: told once that PAYLOAD must be used
        reach_hinted = False  # Task 059: told once that the test never runs the finding's line
        line = _target_line(finding)
        lines = (
            plan.pack.target_lines(target_file.read_text("utf-8", errors="replace"), line)
            if line is not None
            else None
        )

        def trace() -> tuple[str, UnitTestRun]:
            assert lines is not None and line is not None
            return _traced(ws, runner, usage, job_id, finding.finding_id, plan, target, lines)

        for step in range(max_steps):
            tools: tuple[str, ...] = RED_TOOLS
            if test_name is None and step >= WRITE_BY - 1:
                tools = ("write_test", "finish")  # D-206: reading on leaves no step to run it
            response = client.complete(
                ModelRequest(STAGE, system_prompt(plan), tuple(messages), tools, plan.language)
            )
            usage.record(
                LlmUsage(
                    job_id,
                    finding.finding_id,
                    STAGE,
                    response.provider,
                    response.model,
                    response.input_tokens,
                    response.output_tokens,
                    response.cached_tokens,
                )
            )
            call = response.tool_call
            if isinstance(call, NoCall):  # D-117: costs a step; never a finish
                run.tool_log.append(call.value)
                messages.append(unusable_answer(STAGE, call))
                continue
            if call.name not in tools:
                run.tool_log.append(f"{_log_name(call.name)}: rejected (not in allowlist)")
                run.rejected_tool_calls.append(f"{call.name}: not in allowlist")
                messages.append(Message("tool", f"rejected: tool {call.name!r} is not allowed"))
                continue
            if call.name == "finish":
                finish_args = call.args or finish_args
                source = (ws / SCRATCH / test_name).read_text("utf-8") if test_name else ""
                if not payload_nudged and plan.pack.payload_unused(source):
                    payload_nudged = True
                    run.tool_log.append("finish: deferred (PAYLOAD not used)")
                    messages.append(Message("tool", PAYLOAD_NOT_USED))
                    continue
                if not deferred and test_name is not None and not _reproduces(last_run):
                    # Task 037: once per run, say the test doesn't fail yet and let RED continue
                    # within the same step budget. The tier is still decided by the final run.
                    deferred = True
                    run.tool_log.append("finish: deferred (test does not fail yet)")
                    messages.append(Message("tool", _not_failing_yet(last_run)))
                    continue
                if not reach_hinted and line is not None and lines and _reproduces(last_run):
                    reach_hinted = True  # D-050: once, same step budget, like the hints above
                    if trace()[0] == "no":
                        run.tool_log.append("finish: deferred (test does not run the target)")
                        messages.append(Message("tool", _not_reached(target, line)))
                        continue
                run.tool_log.append("finish: ok")
                break
            if call.name == "read_file":
                rel = str(call.args.get("path", ""))
                path = _inside(ws, rel)
                if path is None or not path.is_file():
                    run.rejected_tool_calls.append(f"read_file: {rel!r} outside workspace")
                    run.tool_log.append("read_file: rejected (outside workspace or not a file)")
                    messages.append(Message("tool", "rejected: path outside workspace"))
                    continue
                text = path.read_bytes()[:MAX_READ_BYTES].decode(errors="replace")
                run.tool_log.append("read_file: ok")
                messages.append(Message("tool", untrusted_block(f"repo:{rel}", text)))
            elif call.name in repo_tools.TOOLS:
                source_name, found = repo_tools.call(ws, call.name, call.args)
                if found is None:
                    run.rejected_tool_calls.append(f"{call.name}: {repo_tools.REJECTED}")
                    run.tool_log.append(f"{call.name}: rejected ({repo_tools.REJECTED})")
                    messages.append(Message("tool", f"rejected: {repo_tools.REJECTED}"))
                    continue
                run.tool_log.append(f"{call.name}: ok")
                messages.append(Message("tool", untrusted_block(source_name, found)))
            elif call.name == "write_test":
                name = str(call.args.get("filename", "")).removeprefix(f"{SCRATCH}/")
                if not plan.pack.test_name.match(name):
                    run.rejected_tool_calls.append(f"write_test: bad filename {name!r}")
                    run.tool_log.append("write_test: rejected (bad filename)")
                    messages.append(
                        Message("tool", f"rejected: filename must match {plan.pack.test_name_hint}")
                    )
                    continue
                (ws / SCRATCH / name).write_text(str(call.args.get("content", "")), "utf-8")
                test_name = name
                last_run = None  # a new test has not been run yet
                run.tool_log.append("write_test: ok")
                messages.append(Message("tool", f"wrote {SCRATCH}/{name}"))
            elif call.name == "run_tests":
                tr = _run_tests(ws, runner, usage, job_id, finding.finding_id, plan)
                last_run = tr
                summary = f"ran={tr.ran} failures={tr.failures} errors={tr.errors}"
                run.tool_log.append(f"run_tests: {summary}")
                messages.append(
                    Message("tool", summary + "\n" + untrusted_block("tests", tr.output))
                )

        if run.tool_log[-1:] != ["finish: ok"]:
            run.tool_log.append(f"stopped: step limit ({max_steps}) reached without finish")
        report.hypothesis = str(finish_args.get("hypothesis", ""))
        report.prerequisites = str(finish_args.get("prerequisites", ""))
        report.expected_result = str(finish_args.get("expected_result", ""))
        try:
            report.confidence = max(0.0, min(1.0, float(finish_args.get("confidence", 0.0))))
        except (TypeError, ValueError):
            report.confidence = 0.0

        if test_name is not None:
            source = (ws / SCRATCH / test_name).read_text("utf-8")
            final = _run_tests(ws, runner, usage, job_id, finding.finding_id, plan)  # independent
            report.test_identifier = f"{SCRATCH}/{test_name}"
            report.observed_result = (
                f"ran={final.ran} failures={final.failures} errors={final.errors}"
            )
            report.evidence_refs.append(_store_artifact(artifact_dir, source.encode()))
            report.evidence_refs.append(_store_artifact(artifact_dir, final.output.encode()))
            # Task 059 / D-050: the failing test must also run the finding's statement, traced in
            # its own run that fails the same way. Anything unseen is not E2 (fail closed).
            reached, traced = "not checked", None
            if lines is None:
                report.observed_result += "; target code could not be located"
            elif _reproduces(final):
                reached, traced = trace()
            elif problem := plan.pack.load_problem(final.output):  # Task 100: say why
                report.observed_result += (
                    f"; the code could not be loaded by {plan.pack.red_test_kind}: {problem}"
                )
            run.tool_log.append(
                f"independent run: {report.observed_result}; executed target: {reached}"
            )
            if reached == "yes" and _reproduces(final) and _reproduces(traced):
                report.evidence_tier = EvidenceTier.E2
            elif reached == "no":
                report.observed_result += "; test does not run the target statement"
            elif reached == "unknown":
                report.observed_result += "; trace result missing"
            elif reached == "yes":
                report.observed_result += "; traced run did not fail like the independent run"

        else:
            run.tool_log.append("independent run: none (no test written)")

        if report.evidence_tier is not EvidenceTier.E2 and report.hypothesis.strip():
            report.evidence_tier = EvidenceTier.E1
        run.tool_log.append(f"tier: {report.evidence_tier.value}")

    report.cleanup_status = "workspace deleted"
    if report.evidence_tier is EvidenceTier.E2:
        finding.reproduction = f"{report.test_identifier} ({plan.label}, sandboxed)"
        finding.evidence_refs.extend(report.evidence_refs)
        finding.status = FindingStatus.CONFIRMED
    return run
