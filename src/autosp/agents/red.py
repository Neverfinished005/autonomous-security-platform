"""RED reproduction agent (Task 005, blueprint C.6).

The model only proposes tool calls. This module enforces a fixed tool allowlist, keeps every file
operation inside the job workspace, runs code only in the sandbox, and decides the evidence tier
itself with an independent final run. A model claim of success is never evidence.

Evidence tiers:
  E0  nothing usable
  E1  a stated hypothesis only (static reasoning, no executable proof)
  E2  an executable test that imports the target module and FAILS against the vulnerable code
      (failures >= 1, errors == 0) in the sandbox; only E2 marks a finding CONFIRMED
"""

from __future__ import annotations

import ast
import hashlib
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from autosp.agents.model_client import Message, ModelClient, ModelRequest, ToolCall
from autosp.agents.prompting import UNTRUSTED_NOTICE, untrusted_block
from autosp.models import Finding, FindingStatus
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.usage import LlmUsage, SandboxUsage, UsageLog

STAGE = "red"
RED_IMAGE = "python:3.11.9-slim-bookworm"
RED_TOOLS = ("read_file", "write_test", "run_tests", "finish")
SCRATCH = "autosp_red"  # importable package name; unittest discovery needs one
MAX_READ_BYTES = 20_000
_TEST_NAME = re.compile(r"^test_[a-z0-9_]{1,40}\.py$")
_RAN = re.compile(r"Ran (\d+) tests?")
_FAILED = re.compile(r"FAILED \(([^)]*)\)")

SYSTEM_PROMPT = (
    "You are RED, a reproduction agent. Confirm whether the reported finding is real "
    "by writing ONE Python unittest file that FAILS while the vulnerability exists and "
    "would PASS once it is fixed. The test must import the vulnerable module. You cannot "
    "run code except through run_tests, which runs in an isolated sandbox with no "
    "network. Tools: read_file(path), write_test(filename, content), run_tests(), "
    "finish(hypothesis, prerequisites, expected_result, confidence). " + UNTRUSTED_NOTICE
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
    tool_log: list[str] = field(default_factory=list)


@dataclass
class _TestRun:
    ran: int
    failures: int
    errors: int
    output: str


def _target_path(finding: Finding) -> str:
    head, sep, tail = finding.location.rpartition(":")
    path = head if sep and tail.isdigit() else finding.location
    return path.replace("\\", "/")


def _inside(ws: Path, rel: str) -> Path | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    return candidate if root in candidate.parents or candidate == root else None


def _module_name(rel_path: str) -> str:
    return rel_path.removesuffix(".py").replace("/", ".")


def _imports_module(source: str, module: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    parent, _, leaf = module.rpartition(".")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name == module for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module == module:
            return True
        if (
            isinstance(node, ast.ImportFrom)
            and parent
            and node.module == parent
            and any(a.name == leaf for a in node.names)
        ):
            return True
    return False


def _parse_unittest(result: SandboxResult) -> _TestRun:
    out = (result.stdout or "") + (result.stderr or "")
    ran = int(m.group(1)) if (m := _RAN.search(out)) else 0
    failures = errors = 0
    if m2 := _FAILED.search(out):
        for part in m2.group(1).split(","):
            key, _, value = part.strip().partition("=")
            if key == "failures":
                failures = int(value)
            elif key == "errors":
                errors = int(value)
    if result.timed_out or (ran == 0 and result.exit_code != 0):
        errors = max(errors, 1)  # crashed or hung runs are errors, never "no evidence yet"
    return _TestRun(ran=ran, failures=failures, errors=errors, output=out[-4000:])


def _store_artifact(artifact_dir: Path, data: bytes) -> str:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    (artifact_dir / digest).write_bytes(data)
    return f"artifact:sha256:{digest}"


def _run_tests(ws: Path, runner: Runner, usage: UsageLog, job_id: str, finding_id: str) -> _TestRun:
    spec = SandboxSpec(
        image=RED_IMAGE,
        command=("python", "-m", "unittest", "discover", "-s", SCRATCH, "-t", ".", "-v"),
        workspace=ws,
        env=(("PYTHONDONTWRITEBYTECODE", "1"),),
        timeout_s=60.0,
    )
    result = runner(spec)
    usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
    return _parse_unittest(result)


def reproduce(
    finding: Finding,
    repo: Path,
    *,
    client: ModelClient,
    usage: UsageLog,
    job_id: str,
    artifact_dir: Path,
    runner: Runner = sandbox_run,
    max_steps: int = 8,
) -> RedRun:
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
        (ws / SCRATCH).mkdir()
        (ws / SCRATCH / "__init__.py").write_text("", "utf-8")

        messages: list[Message] = [
            Message(
                "user",
                f"Finding {finding.finding_id}: class {finding.category}, location {target}, "
                f"source {finding.source_tool}.\n"
                + untrusted_block("scanner.message", finding.title),
            )
        ]
        test_name: str | None = None
        finish_args: dict[str, Any] = {}

        for _ in range(max_steps):
            response = client.complete(
                ModelRequest(STAGE, SYSTEM_PROMPT, tuple(messages), RED_TOOLS)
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
            call: ToolCall = response.tool_call
            run.tool_log.append(call.name)
            if call.name not in RED_TOOLS:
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
                    run.rejected_tool_calls.append(f"read_file: {rel!r} outside workspace")
                    messages.append(Message("tool", "rejected: path outside workspace"))
                    continue
                text = path.read_bytes()[:MAX_READ_BYTES].decode(errors="replace")
                messages.append(Message("tool", untrusted_block(f"repo:{rel}", text)))
            elif call.name == "write_test":
                name = str(call.args.get("filename", ""))
                if not _TEST_NAME.match(name):
                    run.rejected_tool_calls.append(f"write_test: bad filename {name!r}")
                    messages.append(Message("tool", "rejected: filename must match test_*.py"))
                    continue
                (ws / SCRATCH / name).write_text(str(call.args.get("content", "")), "utf-8")
                test_name = name
                messages.append(Message("tool", f"wrote {SCRATCH}/{name}"))
            elif call.name == "run_tests":
                tr = _run_tests(ws, runner, usage, job_id, finding.finding_id)
                summary = f"ran={tr.ran} failures={tr.failures} errors={tr.errors}"
                messages.append(
                    Message("tool", summary + "\n" + untrusted_block("tests", tr.output))
                )

        report.hypothesis = str(finish_args.get("hypothesis", ""))
        report.prerequisites = str(finish_args.get("prerequisites", ""))
        report.expected_result = str(finish_args.get("expected_result", ""))
        try:
            report.confidence = max(0.0, min(1.0, float(finish_args.get("confidence", 0.0))))
        except (TypeError, ValueError):
            report.confidence = 0.0

        if test_name is not None:
            source = (ws / SCRATCH / test_name).read_text("utf-8")
            final = _run_tests(ws, runner, usage, job_id, finding.finding_id)  # independent run
            report.test_identifier = f"{SCRATCH}/{test_name}"
            report.observed_result = (
                f"ran={final.ran} failures={final.failures} errors={final.errors}"
            )
            report.evidence_refs.append(_store_artifact(artifact_dir, source.encode()))
            report.evidence_refs.append(_store_artifact(artifact_dir, final.output.encode()))
            imports_target = _imports_module(source, _module_name(target))
            if final.ran >= 1 and final.failures >= 1 and final.errors == 0 and imports_target:
                report.evidence_tier = EvidenceTier.E2
            elif not imports_target:
                report.observed_result += "; test does not import the target module"

        if report.evidence_tier is not EvidenceTier.E2 and report.hypothesis.strip():
            report.evidence_tier = EvidenceTier.E1

    report.cleanup_status = "workspace deleted"
    if report.evidence_tier is EvidenceTier.E2:
        finding.reproduction = f"{report.test_identifier} (unittest, sandboxed)"
        finding.evidence_refs.extend(report.evidence_refs)
        finding.status = FindingStatus.CONFIRMED
    return run
