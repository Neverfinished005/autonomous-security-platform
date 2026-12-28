"""ADVISOR agent (Task 040, Phase D0.2): writes a recommendation for a finding autosp could not fix
with proof.

Read-only: `read_file` inside a disposable copy of the repository, and `finish`. No write, test or
network tools. Repository text and scanner messages are untrusted data, delimited as for RED and
BLUE. The model only writes text; confidence ceilings, priority and the "advice, not a verified fix"
label are applied in code (recommend.py). It never sees the verifier's corpus or internals.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.agents.model_client import Message, ModelClient, ModelRequest, NoCall
from autosp.agents.prompting import UNTRUSTED_NOTICE, untrusted_block
from autosp.agents.providers import unusable_answer
from autosp.models import Finding
from autosp.recommend import engages_attempt
from autosp.usage import LlmUsage, UsageLog
from autosp.workspace import disposable_copy

STAGE = "advisor"
ADVISOR_TOOLS = ("read_file", "finish")
MAX_READ_BYTES = 20_000

SYSTEM_PROMPT = (
    "You are ADVISOR. autosp could not fix this finding with proof. Tell the team exactly what to "
    "change: what is wrong, why it matters, and the specific change (file or function, and the "
    "approach). You are giving advice, not a verified fix: never say or imply the change is "
    "proven, tested or safe. If autosp already attempted a fix and it did not pass verification, "
    "say so and explain why from the reasons given, compare your suggestion with the attempted "
    "patch shown to you, and set same_as_attempt to true if you suggest the same change; never "
    "present it as if it were sound. If you could not read the code, say so. If you are unsure, "
    "say so and choose confidence 'low'. Tools: read_file(path), finish(what_is_wrong, "
    "why_it_matters, change, confidence, same_as_attempt). " + UNTRUSTED_NOTICE
)


NOT_ENGAGED = (
    "not finished: your recommendation must say how it relates to the fix autosp attempted (see "
    "the attempted patch and why it failed), and set same_as_attempt if it is the same change."
)


@dataclass
class AdvisorRun:
    advice: dict[str, Any] = field(default_factory=dict)
    rejected_tool_calls: list[str] = field(default_factory=list)
    tool_log: list[str] = field(default_factory=list)
    read_ok: set[str] = field(default_factory=set)  # repo-relative paths read successfully
    read_rejected: set[str] = field(default_factory=set)


def _inside(ws: Path, rel: str) -> Path | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    return candidate if root in candidate.parents else None


def advise(
    finding: Finding,
    repo: Path,
    context: str,
    *,
    client: ModelClient,
    usage: UsageLog,
    job_id: str,
    max_steps: int = 6,
    attempted: bool = False,
) -> AdvisorRun:
    """`context` is code-written: evidence tier, and any attempted fix with why it failed."""
    run = AdvisorRun()
    nudged = False  # Task 041: one reminder to address the attempted fix
    with disposable_copy(repo, prefix="autosp-advisor-") as ws:
        messages = [
            Message(
                "user",
                f"Finding {finding.finding_id}: {finding.category} at {finding.location} "
                f"(source {finding.source_tool}, severity {finding.severity}).\n"
                + untrusted_block("scanner.message", finding.title)
                + "\n"
                + untrusted_block("autosp.context", context),
            )
        ]
        for _ in range(max_steps):
            response = client.complete(
                ModelRequest(STAGE, SYSTEM_PROMPT, tuple(messages), ADVISOR_TOOLS)
            )
            usage.record(
                LlmUsage(job_id, finding.finding_id, STAGE, response.provider, response.model,
                         response.input_tokens, response.output_tokens, response.cached_tokens)
            )  # fmt: skip
            call = response.tool_call
            if isinstance(call, NoCall):  # D-117: costs a step; never a finish
                run.tool_log.append(call.value)
                messages.append(unusable_answer(STAGE, call))
                continue
            if call.name not in ADVISOR_TOOLS:
                run.tool_log.append("rejected (not in allowlist)")
                run.rejected_tool_calls.append(f"{call.name}: not in allowlist")
                messages.append(Message("tool", f"rejected: tool {call.name!r} is not allowed"))
                continue
            if call.name == "finish":
                run.advice = dict(call.args)
                text = f"{call.args.get('what_is_wrong', '')} {call.args.get('change', '')}"
                if attempted and not nudged and not engages_attempt(text):
                    nudged = True
                    run.tool_log.append("finish: deferred (attempted fix not addressed)")
                    messages.append(Message("tool", NOT_ENGAGED))
                    continue
                run.tool_log.append("finish: ok")
                break
            rel = str(call.args.get("path", ""))
            path = _inside(ws, rel)
            if path is None or not path.is_file():
                run.read_rejected.add(rel.replace("\\", "/"))
                run.tool_log.append("read_file: rejected (outside workspace or not a file)")
                run.rejected_tool_calls.append(f"read_file: {rel!r} not readable")
                messages.append(Message("tool", "rejected: path not found in workspace"))
                continue
            run.tool_log.append("read_file: ok")
            run.read_ok.add(rel.replace("\\", "/"))
            text = path.read_bytes()[:MAX_READ_BYTES].decode(errors="replace")
            messages.append(Message("tool", untrusted_block(f"repo:{rel}", text)))
    return run
