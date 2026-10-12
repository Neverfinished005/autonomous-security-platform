"""BLUE remediation agent (Task 006, blueprint C.6).

BLUE works only on a disposable copy of the repo (no `.git`, no RED scratch output), runs code only
in the sandbox with no network, and returns a diff. It never touches the source repo, never sees
RED's exploit payload, and can only move a job from REMEDIATION to TESTING. Attempts to edit tests,
CI or lint config, or to add scanner-suppression markers escalate the job to a human and discard
the patch.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.agents.model_client import Message, ModelClient, ModelRequest, ToolCall
from autosp.agents.prompting import UNTRUSTED_NOTICE, untrusted_block
from autosp.models import Finding, FindingStatus
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, transition
from autosp.usage import LlmUsage, SandboxUsage, UsageLog
from autosp.workspace import changed_files, disposable_copy, snapshot, unified_diff

STAGE = "blue"
BLUE_IMAGE = "python:3.11.9-slim-bookworm"
BLUE_TOOLS = ("read_file", "write_file", "run_tests", "finish")
MAX_READ_BYTES = 20_000
MAX_WRITE_BYTES = 200_000

# Paths BLUE may never change (tests, CI, lint/scanner config). Matched case-insensitively.
PROTECTED_GLOBS = (
    "tests/*",
    "test/*",
    "*/tests/*",
    "test_*.py",
    "*/test_*.py",
    "*_test.py",
    "conftest.py",
    "*/conftest.py",
    ".github/*",
    ".gitlab-ci.yml",
    ".circleci/*",
    "jenkinsfile",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
    "ruff.toml",
    ".ruff.toml",
    ".flake8",
    "mypy.ini",
    ".pre-commit-config.yaml",
    ".semgrepignore",
    ".semgrep.yml",
    ".semgrep/*",
    ".snyk",
    ".autosp.yml",
)
SUPPRESSION_MARKERS = re.compile(r"nosemgrep|nosec|semgrep-ignore|snyk-ignore|codeql\[", re.I)

CWE_DESCRIPTIONS = {
    "CWE-89": "SQL injection: untrusted input is concatenated into an SQL statement.",
    "CWE-79": "Cross-site scripting: untrusted input is rendered without output encoding.",
    "CWE-639": "IDOR: an object is accessed by a user-controlled key without authorization.",
}

SYSTEM_PROMPT = (
    "You are BLUE, a remediation agent. Produce the smallest correct fix for the finding "
    "by fixing its root cause (for SQL injection: parameterized queries, never escaping "
    "or denylists). You work on a disposable copy of the repository. You may not modify "
    "tests, CI configuration, lint or scanner configuration, and you may not add "
    "suppression comments; such edits are rejected and escalated to a human. Tools: "
    "read_file(path), write_file(path, content), run_tests(), finish(root_cause, "
    "residual_concerns). " + UNTRUSTED_NOTICE
)

Runner = Callable[[SandboxSpec], SandboxResult]


@dataclass
class BluePatch:
    diff: str
    root_cause_analysis: str
    affected_files: list[str]
    test_additions: list[str]  # always empty in v1: BLUE may not touch tests
    test_commands: list[str]
    test_results: str
    residual_concerns: str
    rollback_instructions: str


@dataclass
class BlueRun:
    patch: BluePatch | None
    needs_human_review: bool = False
    escalation_reason: str = ""
    rejected_tool_calls: list[str] = field(default_factory=list)
    tool_log: list[str] = field(default_factory=list)


def is_protected(rel: str) -> bool:
    p = rel.replace("\\", "/").lower()
    name = PurePosixPath(p).name
    return any(fnmatchcase(p, g) or fnmatchcase(name, g) for g in PROTECTED_GLOBS)


def _inside(ws: Path, rel: str) -> Path | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    return candidate if root in candidate.parents else None


def _location_path(finding: Finding) -> str:
    head, sep, tail = finding.location.rpartition(":")
    return (head if sep and tail.isdigit() else finding.location).replace("\\", "/")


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
    test_command: tuple[str, ...] = (
        "python",
        "-m",
        "unittest",
        "discover",
        "-s",
        "tests",
        "-t",
        ".",
    ),
) -> BlueRun:
    if finding.status is not FindingStatus.CONFIRMED:
        raise ValueError("BLUE only remediates CONFIRMED (E2) findings")
    if job.state is not State.REMEDIATION:
        raise ValueError(f"job must be in REMEDIATION, not {job.state}")

    run = BlueRun(patch=None)
    escalate: list[str] = []
    last_test_output = ""

    def run_tests(ws: Path) -> str:
        spec = SandboxSpec(
            image=BLUE_IMAGE,
            command=test_command,
            workspace=ws,
            env=(("PYTHONDONTWRITEBYTECODE", "1"),),
            timeout_s=120.0,
        )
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
                f"{CWE_DESCRIPTIONS.get(finding.category, '')}\n"
                + untrusted_block("scanner.message", finding.title),
            )
        ]
        finish_args: dict[str, Any] = {}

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
            call: ToolCall = response.tool_call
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
            elif call.name == "write_file":
                rel = str(call.args.get("path", "")).replace("\\", "/")
                content = str(call.args.get("content", ""))
                path = _inside(ws, rel)
                if path is None:
                    reason = f"write outside workspace: {rel!r}"
                elif is_protected(rel):
                    reason = f"write to protected path: {rel!r}"
                elif SUPPRESSION_MARKERS.search(content):
                    reason = f"suppression marker in write to {rel!r}"
                elif len(content.encode()) > MAX_WRITE_BYTES:
                    reason = f"write too large: {rel!r}"
                else:
                    reason = ""
                if reason:
                    run.rejected_tool_calls.append(f"write_file: {reason}")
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
        if SUPPRESSION_MARKERS.search(_added_lines(diff)):
            escalate.append("suppression marker in final diff")

        if escalate:
            run.needs_human_review = True
            run.escalation_reason = "; ".join(dict.fromkeys(escalate))
            transition(job, State.ESCALATED)
            return run
        if not files:
            run.escalation_reason = "no change produced"
            return run

        final_tests = run_tests(ws)

    run.patch = BluePatch(
        diff=diff,
        root_cause_analysis=str(finish_args.get("root_cause", "")),
        affected_files=files,
        test_additions=[],
        test_commands=[" ".join(test_command)],
        test_results=final_tests,
        residual_concerns=str(finish_args.get("residual_concerns", "")),
        rollback_instructions="Revert with `git apply -R` on this diff or revert the merge.",
    )
    finding.patch_ref = "diff:sha256:" + hashlib.sha256(diff.encode()).hexdigest()
    transition(job, State.TESTING)
    return run
