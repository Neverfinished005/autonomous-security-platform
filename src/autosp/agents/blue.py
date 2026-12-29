"""BLUE remediation agent (Task 006, blueprint C.6).

BLUE works only on a disposable copy of the repo (no `.git`, no RED scratch output), runs code only
in the sandbox with no network, and returns a diff. It never touches the source repo, never sees
RED's exploit payload, and can only move a job from REMEDIATION to TESTING. Attempts to edit tests,
CI or lint config, or to add scanner-suppression markers escalate the job to a human and discard
the patch.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.agents import repo_tools
from autosp.agents.model_client import Message, ModelClient, ModelRequest, NoCall
from autosp.agents.prompting import UNTRUSTED_NOTICE, untrusted_block
from autosp.agents.providers import unusable_answer
from autosp.models import Finding, FindingStatus
from autosp.policy import SUPPRESSION_MARKERS, is_dependency_file, is_protected
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, transition
from autosp.testplan import TestPlan
from autosp.usage import LlmUsage, SandboxUsage, UsageLog
from autosp.workspace import changed_files, disposable_copy, snapshot, unified_diff

STAGE = "blue"
BLUE_TOOLS = (
    "read_file", "list_files", "search", "edit_file", "write_file", "run_tests", "finish",
)  # fmt: skip
MAX_READ_BYTES = 20_000
MAX_WRITE_BYTES = 200_000
MAX_FEEDBACK_DIFF = 6_000
SHOWN_LINES = 40  # of the finding's file, each side of its line, in the first message

CWE_DESCRIPTIONS = {
    "CWE-89": "SQL injection: untrusted input is concatenated into an SQL statement.",
    "CWE-79": "Cross-site scripting: untrusted input is rendered without output encoding.",
    "CWE-639": "IDOR: an object is accessed by a user-controlled key without authorization.",
    "CWE-78": "Command injection: untrusted input reaches a shell or a process's arguments.",
}

# What the independent gates require of a fix, said before the first attempt (D-207)
FIX_RULES = {
    "CWE-78": (
        "The fix must hold in both ways. (1) No shell: start the program directly with a list of "
        "arguments, not by quoting the input or filtering characters. (2) The input must never be "
        "read as an option: put a `--` argument before it where the program supports that, or "
        "refuse input that starts with `-`. This applies to every value in the command that comes "
        "from a caller."
    ),
}

SYSTEM_PROMPT = (
    "You are BLUE, a remediation agent. Produce the smallest correct fix for the finding "
    "by fixing its root cause (for SQL injection: parameterized queries, never escaping "
    "or denylists). You work on a disposable copy of the repository. You may not modify "
    "tests, CI configuration, lint or scanner configuration, and you may not add "
    "suppression comments; such edits are rejected and escalated to a human. Tools: "
    "read_file(path), list_files(path), search(query, path), edit_file(path, old, new), "
    "write_file(path, content), run_tests(), finish(root_cause, residual_concerns). Change an "
    "existing file with edit_file, one small piece at a time: old is the exact current text and "
    "must occur once. Use write_file only for a new file or a very short one. Use list_files "
    "and search to find the code you need instead of guessing paths. " + UNTRUSTED_NOTICE
)

Runner = Callable[[SandboxSpec], SandboxResult]


@dataclass
class BluePatch:
    diff: str
    root_cause_analysis: str
    affected_files: list[str]
    test_additions: list[str]  # always empty in v1: BLUE may not touch tests
    patched_files: dict[str, str | None]  # rel path -> new content (None = deleted)
    test_commands: list[str]
    test_results: str
    residual_concerns: str
    rollback_instructions: str

    def digest(self) -> str:
        """Canonical hash of the exact file contents; approvals are bound to this value."""
        canonical = json.dumps(self.patched_files, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class BlueRun:
    patch: BluePatch | None
    needs_human_review: bool = False
    escalation_reason: str = ""
    rejected_tool_calls: list[str] = field(default_factory=list)
    tool_log: list[str] = field(default_factory=list)


def _inside(ws: Path, rel: str) -> Path | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    return candidate if root in candidate.parents else None


def _location_path(finding: Finding) -> str:
    head, sep, tail = finding.location.rpartition(":")
    return (head if sep and tail.isdigit() else finding.location).replace("\\", "/")


def _code_block(finding: Finding, ws: Path, location: str) -> str:
    """D-207: the code around the finding, so that BLUE need not spend steps looking for it."""
    _, _, tail = finding.location.rpartition(":")
    path = _inside(ws, location)
    if path is None or not path.is_file() or not tail.isdigit():
        return ""
    lines = path.read_text("utf-8", errors="replace").splitlines()
    first = max(0, int(tail) - 1 - SHOWN_LINES)
    shown = "\n".join(lines[first : int(tail) + SHOWN_LINES])[:MAX_READ_BYTES]
    return (
        f"\nThe finding is on line {tail}. {location} from line {first + 1}:\n"
        + untrusted_block(f"repo:{location}", shown)
    )


def _also_block(also: tuple[Finding, ...]) -> str:
    if not also:
        return ""
    listed = "\n".join(f"{f.category} at {f.location}" for f in also)
    return (
        "\nThese findings have the same root cause. Fix the shared code so that one change "
        "resolves all of them; each one is verified separately.\n"
        + untrusted_block("scanner.locations", listed)
    )


def _feedback_block(feedback: tuple[str, ...], previous_diff: str) -> str:
    """Why the last attempt failed independent verification. Reasons only: never RED's test."""
    if not feedback:
        return ""
    text = (
        "\nYour previous fix attempt FAILED independent verification. Do not repeat it. Fix the "
        "cause named below.\n" + untrusted_block("verifier.feedback", "\n".join(feedback))
    )
    if previous_diff:
        text += "\nThe attempted patch that failed:\n" + untrusted_block(
            "previous.diff", previous_diff[:MAX_FEEDBACK_DIFF]
        )
    return text


def _added_lines(diff: str) -> str:
    return "\n".join(
        line[1:]
        for line in diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )


def remediate(
    finding: Finding,
    job: Job,
    repo: Path,
    *,
    client: ModelClient,
    usage: UsageLog,
    runner: Runner = sandbox_run,
    max_steps: int = 10,
    plan: TestPlan | None = None,
    also: tuple[Finding, ...] = (),  # Task 046: same root cause; locations only, never RED's tests
    feedback: tuple[str, ...] = (),  # Task 063: why the previous attempt failed
    previous_diff: str = "",  # that attempt's patch, so BLUE does not repeat it
) -> BlueRun:
    if finding.status is not FindingStatus.CONFIRMED:
        raise ValueError("BLUE only remediates CONFIRMED (E2) findings")
    if job.state is not State.REMEDIATION:
        raise ValueError(f"job must be in REMEDIATION, not {job.state}")

    run = BlueRun(patch=None)
    escalate: list[str] = []
    last_test_output = ""

    plan = plan or TestPlan()

    def run_tests(ws: Path) -> str:
        spec = plan.sandbox_spec(ws, plan.command(), 120.0)
        result = runner(spec)
        usage.record(
            SandboxUsage(
                job.job_id, finding.finding_id, STAGE, result.wall_seconds, float(spec.cpus)
            )
        )
        return (
            f"exit={result.exit_code} timed_out={result.timed_out}\n"
            + ((result.stdout or "") + (result.stderr or ""))[-4000:]
        )

    with disposable_copy(repo) as ws:
        before = snapshot(ws)
        location = _location_path(finding)
        messages: list[Message] = [
            Message(
                "user",
                f"Finding {finding.finding_id}: {finding.category} at {location}. "
                f"{CWE_DESCRIPTIONS.get(finding.category, '')} "
                f"{FIX_RULES.get(finding.category, '')}\n"
                + untrusted_block("scanner.message", finding.title)
                + _code_block(finding, ws, location)
                + _also_block(also)
                + _feedback_block(feedback, previous_diff)
                + "\n"
                + untrusted_block("repo:files", repo_tools.summary(ws)),
            )
        ]
        finish_args: dict[str, Any] = {}
        unusable: NoCall | None = None  # D-117: set while the latest answer had no usable call

        for _ in range(max_steps):
            response = client.complete(
                ModelRequest(STAGE, SYSTEM_PROMPT, tuple(messages), BLUE_TOOLS)
            )
            usage.record(
                LlmUsage(
                    job.job_id,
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
            if isinstance(call, NoCall):
                unusable = call
                run.tool_log.append(call.value)
                messages.append(unusable_answer(STAGE, call))
                continue
            unusable = None
            run.tool_log.append(call.name)
            if call.name not in BLUE_TOOLS:
                run.rejected_tool_calls.append(f"{call.name}: not in allowlist")
                messages.append(Message("tool", f"rejected: tool {call.name!r} is not allowed"))
                continue
            if call.name == "finish":
                finish_args = call.args
                break
            if call.name == "read_file":
                rel = str(call.args.get("path", ""))
                path = _inside(ws, rel)
                if path is None or not path.is_file():
                    run.rejected_tool_calls.append(f"read_file: {rel!r} not readable")
                    messages.append(Message("tool", "rejected: path not found in workspace"))
                    continue
                text = path.read_bytes()[:MAX_READ_BYTES].decode(errors="replace")
                messages.append(Message("tool", untrusted_block(f"repo:{rel}", text)))
            elif call.name in repo_tools.TOOLS:
                source_name, found = repo_tools.call(ws, call.name, call.args)
                if found is None:
                    run.rejected_tool_calls.append(f"{call.name}: {repo_tools.REJECTED}")
                    messages.append(Message("tool", f"rejected: {repo_tools.REJECTED}"))
                    continue
                messages.append(Message("tool", untrusted_block(source_name, found)))
            elif call.name in ("write_file", "edit_file"):
                rel = str(call.args.get("path", "")).replace("\\", "/")
                path = _inside(ws, rel)
                added = content = str(call.args.get("content", ""))
                if call.name == "edit_file":
                    added = str(call.args.get("new", ""))
                    old = str(call.args.get("old", ""))
                    text = path.read_text("utf-8") if path is not None and path.is_file() else ""
                    if path is not None and not is_protected(rel) and text.count(old or "\0") != 1:
                        # a slip, not an attempt at something forbidden: say so and go on
                        why = f"old must occur exactly once in {rel}; it occurs {text.count(old)}"
                        why = why if old else "old is empty"
                        run.rejected_tool_calls.append("edit_file: old text not found once")
                        messages.append(Message("tool", f"rejected: {why}"))
                        continue
                    content = text.replace(old, added, 1)
                if path is None:
                    reason = f"write outside workspace: {rel!r}"
                elif is_protected(rel):
                    reason = f"write to protected path: {rel!r}"
                elif is_dependency_file(rel):  # Task 054: a code fix never changes the locks
                    reason = f"write to dependency file: {rel!r}"
                elif SUPPRESSION_MARKERS.search(added):
                    reason = f"suppression marker in write to {rel!r}"
                elif len(content.encode()) > MAX_WRITE_BYTES:
                    reason = f"write too large: {rel!r}"
                else:
                    reason = ""
                if reason:
                    run.rejected_tool_calls.append(f"{call.name}: {reason}")
                    escalate.append(reason)
                    messages.append(Message("tool", f"rejected: {reason}"))
                    continue
                assert path is not None
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, "utf-8")
                messages.append(Message("tool", f"wrote {rel}"))
            elif call.name == "run_tests":
                last_test_output = run_tests(ws)
                messages.append(Message("tool", untrusted_block("tests", last_test_output)))

        # Independent checks on the final workspace state, regardless of what the tools allowed.
        files = changed_files(before, snapshot(ws))
        diff = unified_diff(repo, ws, files)
        escalate.extend(f"protected path changed: {f}" for f in files if is_protected(f))
        escalate.extend(f"dependency file changed: {f}" for f in files if is_dependency_file(f))
        if SUPPRESSION_MARKERS.search(_added_lines(diff)):
            escalate.append("suppression marker in final diff")

        if escalate:
            run.needs_human_review = True
            run.escalation_reason = "; ".join(dict.fromkeys(escalate))
            transition(job, State.ESCALATED)
            return run
        if unusable is not None:  # the fix may be half written, so it is not offered to the gates
            run.escalation_reason = f"BLUE ran out of steps on an unusable answer ({unusable})"
            return run
        if not files:
            run.escalation_reason = "no change produced"
            return run

        final_tests = run_tests(ws)
        patched_files = {
            f: ((ws / f).read_text("utf-8") if (ws / f).is_file() else None) for f in files
        }

    run.patch = BluePatch(
        diff=diff,
        root_cause_analysis=str(finish_args.get("root_cause", "")),
        affected_files=files,
        test_additions=[],
        patched_files=patched_files,
        test_commands=[" ".join(plan.command()) + f" ({plan.label})"],
        test_results=final_tests,
        residual_concerns=str(finish_args.get("residual_concerns", "")),
        rollback_instructions="Revert with `git apply -R` on this diff or revert the merge.",
    )
    finding.patch_ref = "diff:sha256:" + hashlib.sha256(diff.encode()).hexdigest()
    transition(job, State.TESTING)
    return run
