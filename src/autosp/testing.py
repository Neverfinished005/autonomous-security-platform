"""Regression runner on a pristine test tree (Task 009).

The patched code is rebuilt from the ORIGINAL repo plus BLUE's patched files, skipping every
protected path, so tests, CI and lint config always come from the original. BLUE's copy of the
tests is never executed. A drop in the number of tests versus the unpatched baseline is a
failure even if all pass.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.policy import is_protected
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, TransitionError, transition
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import SandboxUsage, UsageLog
from autosp.workspace import EXCLUDED

STAGE = "testing"

Runner = Callable[[SandboxSpec], SandboxResult]


class RegressionOutcome(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class Baseline:
    run: UnitTestRun


@dataclass
class RegressionReport:
    outcome: RegressionOutcome
    run: UnitTestRun
    baseline: Baseline
    reasons: list[str] = field(default_factory=list)
    ignored_protected_paths: list[str] = field(default_factory=list)


def build_patched_tree(original: Path, patch: BluePatch, dest: Path) -> list[str]:
    """Copy original into dest and apply non-protected patched files. Returns ignored paths."""
    shutil.copytree(original, dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))
    ignored: list[str] = []
    root = dest.resolve()
    for rel, content in sorted(patch.patched_files.items()):
        target = (dest / rel).resolve()
        if is_protected(rel) or root not in target.parents:
            ignored.append(rel)
            continue
        if content is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, "utf-8")
    return ignored


def _run(
    ws: Path,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    plan: TestPlan,
) -> UnitTestRun:
    readable_by_sandbox(ws)
    spec = SandboxSpec(
        image=plan.image,
        command=plan.command(),
        workspace=ws,
        env=plan.env,
        extra_mounts=plan.mounts,
        timeout_s=300.0,
    )
    result = runner(spec)
    usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
    return plan.parse(result)


def measure_baseline(
    original: Path,
    *,
    job_id: str,
    finding_id: str,
    usage: UsageLog,
    runner: Runner = sandbox_run,
    plan: TestPlan | None = None,
) -> Baseline:
    with job_workspace(prefix="autosp-base-") as ws:
        shutil.copytree(original, ws, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))
        return Baseline(_run(ws, runner, usage, job_id, finding_id, plan or TestPlan()))


def run_regression(
    original: Path,
    patch: BluePatch,
    job: Job,
    *,
    finding_id: str,
    usage: UsageLog,
    runner: Runner = sandbox_run,
    plan: TestPlan | None = None,
    baseline: Baseline | None = None,
) -> RegressionReport:
    if job.state is not State.TESTING:
        raise ValueError(f"job must be in TESTING, not {job.state}")
    plan = plan or TestPlan()
    baseline = baseline or measure_baseline(
        original,
        job_id=job.job_id,
        finding_id=finding_id,
        usage=usage,
        runner=runner,
        plan=plan,
    )
    with job_workspace(prefix="autosp-reg-") as ws:
        ignored = build_patched_tree(original, patch, ws)
        run = _run(ws, runner, usage, job.job_id, finding_id, plan)

    reasons: list[str] = []
    if not baseline.run.all_passed:
        outcome = RegressionOutcome.INCONCLUSIVE
        reasons.append("baseline (unpatched) suite does not pass; regression cannot be judged")
    elif run.timed_out or run.ran == 0:
        outcome = RegressionOutcome.INCONCLUSIVE
        reasons.append("suite did not run (crash, timeout or no tests found)")
    else:
        if run.failures or run.errors or run.exit_code != 0:
            reasons.append(f"failures={run.failures} errors={run.errors} exit={run.exit_code}")
        if run.ran < baseline.run.ran:
            reasons.append(f"test count dropped from {baseline.run.ran} to {run.ran}")
        outcome = RegressionOutcome.FAIL if reasons else RegressionOutcome.PASS
    if ignored:
        reasons.append("ignored protected/out-of-tree patched paths: " + ", ".join(ignored))

    if outcome is RegressionOutcome.PASS:
        transition(job, State.RETEST)
    else:
        try:
            transition(job, State.REMEDIATION)
        except TransitionError:
            transition(job, State.ESCALATED)  # attempt budget exhausted: a human decides
    return RegressionReport(outcome, run, baseline, reasons, ignored)
