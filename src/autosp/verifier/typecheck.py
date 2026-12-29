"""Gate 3's type check for TypeScript (Task 203, D-203): does the fix break the repo's own types?

The repo's own compiler (`typescript` in its lock) checks the original and the patched tree under
the repo's tsconfig.json, in the sandbox with no network. An error the patched tree has and the
original doesn't is a REGRESSION, in whatever file it shows up: a changed signature breaks its
callers, not itself. Errors the original already had don't count. When the check can't run, the
record says "types not checked" and why; that is never reported as a clean check.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox.docker_runner import NODE_MODULES_TARGET
from autosp.testing import build_patched_tree
from autosp.testplan import TestPlan
from autosp.usage import SandboxUsage, UsageLog

VO = VerificationOutcome
Problem = tuple[VerificationOutcome, str]
TIMEOUT_S = 300.0
MEMORY = "2g"
NOT_CHECKED = "types not checked"
CLEAN = "types: the repo's compiler reports no new error"
_ERROR = re.compile(
    r"^(?P<file>[^\s(][^(\n]*)\(\d+,\d+\): error (?P<code>TS\d+): (?P<text>.*)$", re.M
)
_ANY_ERROR = re.compile(r"\berror TS\d+:")
# Comments that switch the compiler off for a line or a file
_SILENCED = re.compile(r"@ts-(?:ignore|nocheck|expect-error)\b")
Errors = Counter[tuple[str, str, str]]


def errors(result: SandboxResult) -> Errors | str:
    """(file, code, message) of every error, or why the compiler's answer can't be used."""
    if result.timed_out:
        return "the compiler timed out"
    matches = _ERROR.finditer(result.stdout)
    found = Counter((m["file"], m["code"], m["text"].strip()) for m in matches)
    if result.exit_code == 0 and not found:
        return found
    if result.exit_code not in (1, 2) or not found:
        first = next((x for x in result.stdout.splitlines() if x.strip()), "no output")
        return f"the compiler stopped with exit code {result.exit_code}: {first[:160]}"
    if len(_ANY_ERROR.findall(result.stdout)) != sum(found.values()):
        return "the compiler's output could not be read"
    return found


def silenced(original: Path, patch: BluePatch) -> list[Problem]:
    """A patch that adds a comment telling the compiler not to look goes to a human."""
    out = []
    for rel, new in sorted(patch.patched_files.items()):
        if new is None or not rel.endswith((".ts", ".mts", ".cts", ".tsx")):
            continue
        old = (original / rel).read_text("utf-8") if (original / rel).is_file() else ""
        if len(_SILENCED.findall(new)) > len(_SILENCED.findall(old)):
            out.append((VO.NEEDS_HUMAN_REVIEW, f"{rel}: the fix switches type checking off (@ts-)"))
    return out


def type_check(
    original: Path,
    patch: BluePatch,
    *,
    plan: TestPlan,
    runner: Callable[[SandboxSpec], SandboxResult],
    usage: UsageLog,
    job_id: str,
    finding_id: str,
) -> list[Problem]:
    problems = silenced(original, patch)

    def skipped(why: str) -> list[Problem]:  # VERIFIED_FIXED is the neutral outcome here
        return [*problems, (VO.VERIFIED_FIXED, f"{NOT_CHECKED}: {why}")]

    if not (original / "tsconfig.json").is_file():
        return skipped("the repo has no tsconfig.json")
    if plan.deps_dir is None or not (Path(plan.deps_dir) / "typescript" / "bin" / "tsc").is_file():
        return skipped("the repo's lock has no typescript")
    command = (
        "node", f"{NODE_MODULES_TARGET}/typescript/bin/tsc",
        "--noEmit", "--pretty", "false", "-p", "tsconfig.json",
    )  # fmt: skip
    own = replace(plan, services=(), service_login=None, setup=())  # no database, no setup
    answers = []
    for tree in (replace(patch, patched_files={}), patch):
        with job_workspace(prefix="autosp-tsc-") as ws:
            build_patched_tree(original, tree, ws)
            spec = own.sandbox_spec(ws, command, TIMEOUT_S)
            env = tuple((k, v) for k, v in spec.env if k != "NODE_OPTIONS")
            result = runner(replace(spec, env=env, memory=MEMORY))
        usage.record(
            SandboxUsage(job_id, finding_id, "verifier", result.wall_seconds, float(spec.cpus))
        )
        answer = errors(result)
        if isinstance(answer, str):
            if tree is patch:  # it could read the original, but not the fix
                return [*problems, (VO.NEEDS_HUMAN_REVIEW, f"{NOT_CHECKED} on the fix: {answer}")]
            return skipped(answer)
        answers.append(answer)
    before, after = answers
    new = after - before
    if not new:
        return [*problems, (VO.VERIFIED_FIXED, f"{CLEAN} ({sum(before.values())} before)")]
    named = [f"{file}: {code} {text[:120]}" for file, code, text in sorted(new)[:5]]
    return [*problems, *((VO.REGRESSION, f"the fix breaks the types: {n}") for n in named)]
