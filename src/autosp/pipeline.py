"""Deterministic orchestrator for one assessment (Task 013).

Order is fixed in code: scope check -> ingest -> triage -> RED -> BLUE -> regression -> Tri-Gate ->
PR + MERGE_REVIEW. Models never choose the next step. Every step is persisted and audited in a short
transaction; long sandbox work never holds a database transaction open. Completion happens later,
from verified GitHub webhooks (github.pr_flow.handle_event), followed by `finalize_completed`.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autosp import grouping, retry_feedback
from autosp.agents.advisor import advise
from autosp.agents.blue import BluePatch, remediate
from autosp.agents.model_client import (
    MAX_OUTPUT_TOKENS,
    ModelClient,
    ModelRequest,
    ModelResponse,
    NoCall,
)
from autosp.agents.providers import ModelRefused, ProviderUnavailable
from autosp.agents.red import EvidenceTier, RedRun, reproduce
from autosp.agents.tool_schemas import schema_for
from autosp.cost import DEV_MODEL_LABEL, CostLedger, CostSummary, ModelPrice, PriceTable
from autosp.db import (
    append_audit,
    link_findings,
    load_finding,
    persist_history,
    record_cost_entries,
    record_group_role,
    record_triage,
    record_usage,
    save_finding,
    save_job_record,
    save_pull_request,
    tenant_session,
)
from autosp.deps import DepsError, prepared
from autosp.discovery import Discovery
from autosp.false_closure import SamplingPolicy, decide, load_policy, summary
from autosp.github.client import GitHubClient, GitHubError
from autosp.github.pr_flow import GROUP_PREFIX, PullRequestRecord, open_fix_pr, open_group_pr
from autosp.grouping import PlanItem
from autosp.ingest import parse_sarif
from autosp.ingest.sarif import IngestResult
from autosp.ingest.sca import ScaFinding, parse_osv
from autosp.models import Finding, FindingStatus, ModelProvenance, VerificationOutcome
from autosp.node import functions, own_line
from autosp.notify import Event, Notification, dispatch
from autosp.policy import is_dependency_file
from autosp.recommend import (
    ADVISED_RULE,
    Evidence,
    Recommendation,
    RecommendationRefused,
    build,
    missing_file_note,
    readability,
)
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused, plan_upgrade
from autosp.report import audit_status, cost_block, write_report
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.speed import job_line
from autosp.state_machine import TERMINAL, Job, State, transition
from autosp.tenant_policy import TenantPolicy, load_tenant_policy
from autosp.testing import (
    Baseline,
    RegressionReport,
    build_patched_tree,
    measure_baseline,
    run_regression,
)
from autosp.testplan import (
    TestPlan,
    TestSetupError,
    check_workspace_size,
    plan_for,
    require_image,
)
from autosp.triage import TriagePolicy, TriageResult, triage
from autosp.usage import LlmUsage, UsageEvent, UsageLog
from autosp.verifier import VerificationResult, verify
from autosp.verifier.checks import checks_for
from autosp.verifier.dependency import verify_dependency_upgrade
from autosp.verifier.osv_rescan import OsvConfig
from autosp.verifier.trigate import record_json
from autosp.workspace import repo_paths

PROMPT_VERSIONS = {"red": "red-v3", "blue": "blue-v2", "advisor": "advisor-v1"}
BREAKER_LIMIT = 3  # Task 048: findings failing on the provider in a row before calls stop
CLOSED_EVENTS = {State.ESCALATED: Event.ESCALATED, State.CLOSED_INCONCLUSIVE: Event.INCONCLUSIVE}


def current_state(job: Job) -> State:
    """Read state after a stage ran (stages advance the job themselves)."""
    return job.state


class ScopeError(Exception):
    """The assessment has no recorded authorization basis; nothing is processed."""


# The assessment id ends up in job ids, branch names and report file names (Task 023).
ASSESSMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def job_id_for(assessment_id: str, finding_id: str) -> str:
    """One job per (assessment, finding): re-running an assessment reuses it, a new one does not."""
    return f"job-{assessment_id}-{finding_id}"


@dataclass(frozen=True)
class PipelineConfig:
    tenant_id: uuid.UUID
    project_id: str
    assessment_id: str
    repo: Path
    authorization_basis: str  # e.g. signed design-partner scope document id; required
    artifact_dir: Path
    prices: PriceTable
    authorized_paths: tuple[str, ...] = ("*",)
    enabled_cwes: tuple[str, ...] = ("CWE-89",)  # classes must be enabled explicitly
    max_cost_usd: float = 25.0
    max_wall_seconds: float = 3600.0
    github_repo: str | None = None
    base_branch: str = "main"
    test_plan: TestPlan | None = None  # None: tenant/github_repo settings, then the repo's files
    false_closure: SamplingPolicy = field(default_factory=load_policy)
    osv: OsvConfig | None = None  # None: config/scanners.toml (tests pass the fixture database)
    tenant_policy: TenantPolicy | None = None  # None: config/tenant_policies.toml for this tenant
    discovery: dict[str, Any] | None = None  # Task 038: set when autosp ran the scanners itself
    advise: bool = False  # Task 040: recommendations for findings not fixed with proof
    resume_jobs: frozenset[str] = frozenset()  # Task 048: INTERRUPTED jobs this run restarts

    def __post_init__(self) -> None:
        if not ASSESSMENT_ID.fullmatch(self.assessment_id):
            raise ScopeError(
                "assessment id must be 1-64 characters: letters, digits, '.', '_' or '-', "
                "starting with a letter or digit"
            )
        if self.test_plan is None:  # Task 053: refused here (TestSetupError), before any model call
            plan = plan_for(self.repo, self.tenant_id, self.github_repo)
            object.__setattr__(self, "test_plan", plan)

    @property
    def tests(self) -> TestPlan:
        assert self.test_plan is not None  # set in __post_init__
        return self.test_plan


@dataclass
class PipelineDeps:
    dsn: str
    model_factory: Callable[[str], ModelClient]  # stage name -> fresh client for one agent run
    runner: Callable[[SandboxSpec], SandboxResult] = sandbox_run
    github: GitHubClient | None = None


@dataclass
class FindingRun:
    finding: Finding
    job: Job
    usage: UsageLog
    red: RedRun | None = None
    patch: BluePatch | None = None
    verification: VerificationResult | None = None
    pr: PullRequestRecord | None = None
    notes: list[str] = field(default_factory=list)
    report_paths: tuple[Path, Path] | None = None
    false_closure_audit: dict[str, Any] | None = None
    recommendation: Recommendation | None = None
    persisted_history: int = 0
    persisted_usage: int = 0
    shared: tuple[str, int, tuple[UsageEvent, ...]] | None = None  # Task 046: group, members, work
    model_refused: bool = False  # D-117: interrupted by a refusal, not by a provider failure
    provider_retries: int = 0  # Task 048: model calls retried while working on this finding


@dataclass
class PipelineResult:
    raw_sha256: str
    findings_total: int
    suppressed: int
    runs: list[FindingRun]


# ---------- persistence helpers ----------


def _persist(
    cfg: PipelineConfig,
    deps: PipelineDeps,
    run: FindingRun,
    event: str = "",
    detail: dict[str, Any] | None = None,
) -> None:
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        run.persisted_history = persist_history(
            conn, cfg.tenant_id, run.job, run.persisted_history, run.finding.finding_id
        )
        new_usage = run.usage.events[run.persisted_usage :]
        record_usage(conn, cfg.tenant_id, new_usage)
        run.persisted_usage = len(run.usage.events)
        save_finding(conn, cfg.tenant_id, run.finding)
        save_job_record(conn, cfg.tenant_id, run.job.job_id, run.finding)  # Task 049
        if event:
            entry = {"finding_id": run.finding.finding_id, "job_id": run.job.job_id}
            append_audit(conn, cfg.tenant_id, event, {**entry, **(detail or {})})


def _usage_ledger(cfg: PipelineConfig, usage: UsageLog) -> CostLedger:
    ledger = CostLedger(cfg.prices)
    ledger.add_usage_log(usage.events)
    return ledger


def _ledger(cfg: PipelineConfig, run: FindingRun) -> CostLedger:
    ledger = _usage_ledger(cfg, run.usage)
    if run.shared is not None:  # Task 046: this member's equal share of the group's work
        group_id, members, events = run.shared
        ledger.add_shared(list(events), run.finding.finding_id, run.job.job_id, members, group_id)
    return ledger


def _over_budget(cfg: PipelineConfig, run: FindingRun, started: float) -> str | None:
    ledger = _ledger(cfg, run)
    s = ledger.summary(run.finding.finding_id)
    unknown = [
        e for e in ledger.entries if e.usd is None and not e.detail.startswith(DEV_MODEL_LABEL)
    ]
    if unknown:
        return "cost budget cannot be enforced: usage from a model missing from the price table"
    if s.total_usd > cfg.max_cost_usd:
        return f"cost budget exceeded: ${s.total_usd:.4f} > ${cfg.max_cost_usd:.4f}"
    if time.monotonic() - started > cfg.max_wall_seconds:
        return f"wall-clock budget exceeded: > {cfg.max_wall_seconds:.0f}s"
    return None


class BudgetStop(Exception):
    """The next model call could take the run past its cost cap, so it was not made."""


@dataclass
class _BudgetGuard:
    """Checks the cap before every model call, not only before each BLUE attempt (058 §8)."""

    client: ModelClient
    check: Callable[[ModelRequest], str | None]

    def complete(self, request: ModelRequest) -> ModelResponse:
        if why := self.check(request):
            raise BudgetStop(why)
        return self.client.complete(request)


def _call_price(cfg: PipelineConfig, deps: PipelineDeps) -> ModelPrice | None | bool:
    """The price of the factory's model; True for a dev provider (never priced, never capped).
    A factory that does not say its model is priced at the dearest model in the table."""
    provider = getattr(deps.model_factory, "provider", None)
    if provider in cfg.prices.dev_providers:
        return True
    if provider is not None:
        return cfg.prices.models.get((provider, getattr(deps.model_factory, "model", "")))
    dearest = sorted(cfg.prices.models.values(), key=lambda p: p.input_per_m + p.output_per_m)
    return dearest[-1] if dearest else None


def _worst_call_usd(price: ModelPrice, request: ModelRequest) -> float:
    # shortcut: 2 characters per token over-counts every tokenizer we use; replace with the
    # provider's token counter if the estimate stops runs that would have fitted.
    chars = len(request.system) + sum(len(m.content) for m in request.messages)
    chars += sum(
        len(json.dumps(schema_for(request.stage, t, request.language))) for t in request.tools
    )
    tokens_in = chars // 2 + 1
    return (tokens_in * price.input_per_m + MAX_OUTPUT_TOKENS * price.output_per_m) / 1_000_000


def _guard(
    client: ModelClient, cfg: PipelineConfig, deps: PipelineDeps, spent: Callable[[], float]
) -> ModelClient:
    price = _call_price(cfg, deps)
    if price is True:
        return client

    def check(request: ModelRequest) -> str | None:
        if not isinstance(price, ModelPrice):
            return "cost budget cannot be enforced: the model is missing from the price table"
        so_far, next_call = spent(), _worst_call_usd(price, request)
        if so_far + next_call > cfg.max_cost_usd:
            return (
                f"cost budget exceeded: the next {request.stage} call could take the run from "
                f"${so_far:.4f} to ${so_far + next_call:.4f} > ${cfg.max_cost_usd:.4f}"
            )
        return None

    return _BudgetGuard(client, check)


def _spent(cfg: PipelineConfig, run: FindingRun) -> Callable[[], float]:
    return lambda: _ledger(cfg, run).summary(run.finding.finding_id).total_usd


def _add_provenance(run: FindingRun) -> None:
    seen = {(p.stage, p.provider, p.model) for p in run.finding.model_provenance}
    for e in run.usage.events:
        if isinstance(e, LlmUsage) and (e.stage, e.provider, e.model) not in seen:
            seen.add((e.stage, e.provider, e.model))
            version = PROMPT_VERSIONS.get(e.stage, "unknown")
            run.finding.model_provenance.append(
                ModelProvenance(e.stage, e.provider, e.model, version)
            )


def _close(cfg: PipelineConfig, deps: PipelineDeps, run: FindingRun) -> CostSummary:
    """Record cost entries, set cost_to_close if complete, write the report."""
    if cfg.advise and run.job.state in (State.ESCALATED, State.CLOSED_INCONCLUSIVE):
        try:
            _recommend_for_run(cfg, deps, run)  # before the ledger: advice is part of this cost
        except ProviderUnavailable as exc:  # the finding's outcome stands; only the advice is lost
            run.notes.append(
                f"Recommendation not made: {_provider_reason(exc)} ({exc.last_error})."
            )
        except BudgetStop as exc:
            run.notes.append(f"Recommendation not made: {exc}.")
    ledger = _ledger(cfg, run)
    summary = ledger.close_finding(run.finding)
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        record_cost_entries(conn, cfg.tenant_id, ledger.entries)
    _add_provenance(run)
    # Task 034: the state and notes (escalation reasons, RED tool log) go into the audit log too,
    # so the evidence pack can explain every outcome from the database alone.
    closed = {"status": run.finding.status.value, "state": run.job.state.value, "notes": run.notes}
    _persist(cfg, deps, run, "finding.closed", closed)
    run.report_paths = write_report(
        report_data(run, summary, None, cfg.prices.dev_providers, cfg.discovery),
        cfg.artifact_dir / "reports",
    )
    if event := CLOSED_EVENTS.get(run.job.state):  # Task 047, after the state is saved
        _notify(cfg, deps, event, run.finding.category, 1, run.job.job_id, None)
    return summary


def _notify(
    cfg: PipelineConfig,
    deps: PipelineDeps,
    event: Event,
    category: str,
    count: int,
    ref: str,
    pr_url: str | None,
) -> None:
    dispatch(
        deps.dsn,
        cfg.tenant_id,
        Notification(event, category, count, ref, pr_url),
        policy=cfg.tenant_policy,
    )


def report_data(
    run: FindingRun,
    cost: CostSummary | None,
    approver: str | None = None,
    run_dev_providers: frozenset[str] = frozenset(),
    discovery: dict[str, Any] | None = None,
    speed: str | None = None,
) -> dict[str, Any]:
    v = run.verification
    return {
        "speed": speed,
        "group": {"id": run.shared[0], "findings": run.shared[1]} if run.shared else None,
        "provider_retries": run.provider_retries,
        "discovery": discovery,
        "recommendation": run.recommendation.as_dict() if run.recommendation else None,
        "job_id": run.job.job_id,
        "finding_id": run.finding.finding_id,
        "source_tool": run.finding.source_tool,
        "category": run.finding.category,
        "location": run.finding.location,
        "final_state": run.job.state.value,
        "finding_status": run.finding.status.value,
        "evidence_tier": run.red.report.evidence_tier.value if run.red else None,
        "red_test_sha256": v.red_test_sha256 if v else None,
        "patch_sha256": run.patch.digest() if run.patch else None,
        "verification_outcome": v.outcome.value if v else None,
        "gates": [
            {"gate": g.gate, "status": g.status, "outcome": g.outcome.value, "details": g.details}
            for g in (v.gates if v else [])
        ],
        "profile": v.profile if v else None,
        "upgrade": v.upgrade if v else None,
        "rescan": v.rescan if v else None,
        "gate2_rule": v.gate2_rule if v else None,
        "pr_url": run.pr.url if run.pr else None,
        "approver": approver,
        "cost": cost_block(cost, run.usage.events, run_dev_providers),
        "false_closure_audit": run.false_closure_audit,
        "notes": run.notes,
        "generated_at": datetime.now(UTC).isoformat(),
    }


# ---------- pipeline ----------


def run_pipeline(sarif: bytes, cfg: PipelineConfig, deps: PipelineDeps) -> PipelineResult:
    if not cfg.authorization_basis.strip():
        raise ScopeError("no authorization basis recorded for this assessment")
    if not cfg.repo.is_dir():
        raise ScopeError(f"repository {cfg.repo} is not available")

    _check_provider_scope(cfg, deps)
    with _dependencies(cfg, deps) as cfg:
        ingest = _ingest(sarif, cfg)
        result = _record_assessment(
            cfg, deps, ingest.raw_sha256, len(sarif), ingest.findings, ingest.warnings
        )
        runs = _process_all(result.proceed, cfg, deps)
        if cfg.advise:
            _recommend_unsupported(cfg, deps, result)
    return PipelineResult(ingest.raw_sha256, len(ingest.findings), len(result.suppressed), runs)


def _advice_only(
    cfg: PipelineConfig, deps: PipelineDeps, raw: bytes, findings: list[Finding]
) -> PipelineResult:
    """Task 118 (D-129): autosp upgrades no Composer package. Each such finding is recorded for a
    person, with a recommendation if the operator asked for advice; no test runs, no patch is
    written, no job starts, so none can become VERIFIED_FIXED."""
    raw_sha = hashlib.sha256(raw).hexdigest()
    none = replace(cfg, enabled_cwes=())
    result = _record_assessment(none, deps, raw_sha, len(raw), findings, [])
    if cfg.advise:
        _recommend_unsupported(cfg, deps, result)
    return PipelineResult(raw_sha, len(findings), len(result.suppressed), [])


def _ingest(sarif: bytes, cfg: PipelineConfig) -> IngestResult:
    """Task 307: a rule tagged with several CWEs is classed by the first enabled one, and a
    scanner's absolute paths are made relative to the repository being fixed."""
    return parse_sarif(
        sarif, cfg.assessment_id, prefer_cwes=cfg.enabled_cwes, repo_files=repo_paths(cfg.repo)
    )


@contextmanager
def _dependencies(cfg: PipelineConfig, deps: PipelineDeps) -> Iterator[PipelineConfig]:
    """Task 054 (D-048): fetch and unpack the repo's locked wheels once, before any model call.
    A lock autosp refuses raises DepsError (a TestSetupError) here; the tests see /deps."""
    with prepared(cfg.repo, cfg.tests, runner=deps.runner) as (plan, record):
        if record is not None:
            with tenant_session(deps.dsn, cfg.tenant_id) as conn:
                entry = {"assessment_id": cfg.assessment_id, **record}
                append_audit(conn, cfg.tenant_id, "dependencies.prepared", entry)
        yield replace(cfg, test_plan=plan)


def _check_provider_scope(cfg: PipelineConfig, deps: PipelineDeps) -> None:
    _check_model_repo(cfg, deps)
    _check_test_image(cfg, deps)


def _check_model_repo(cfg: PipelineConfig, deps: PipelineDeps) -> None:
    """Free-tier providers may only touch testapps/ or allowlisted repos (Task 022)."""
    check = getattr(deps.model_factory, "check_repo", None)
    if callable(check):
        check(cfg.repo)


def _check_test_image(cfg: PipelineConfig, deps: PipelineDeps) -> None:
    """Task 053: refuse before any model call when the repo's test image isn't built, and (Task
    057) when the repo is too big for a test run's writable copy."""
    if deps.runner is sandbox_run:  # injected runners (tests) don't use Docker images
        require_image(cfg.tests)
    check_workspace_size(cfg.repo)
    try:  # Task 100: a language whose gates aren't built is refused before any model call
        checks_for(cfg.tests.language)
    except ValueError as exc:
        raise TestSetupError(f"{exc}: autosp can't verify fixes in this language yet") from exc


# ---------- Task 040: recommendation mode ----------


def _attempt(run: FindingRun) -> tuple[bool, str | None, tuple[str, ...]]:
    """Was a fix tried, how did it end, and the recorded reasons it did not pass (never hidden)."""
    v = run.verification
    if v is not None:
        reasons = [
            f"{g.gate} {g.status}: "
            + "; ".join(d for d in g.details if not d.startswith("variants="))
            for g in v.gates
            if g.status != "pass"
        ]
        return True, v.outcome.value, tuple(r.rstrip(": ") for r in reasons)
    blue_notes = tuple(n for n in run.notes if n.startswith(("BLUE produced", "Regression:")))
    if blue_notes or run.patch is not None:
        return True, "no verified patch", blue_notes
    return False, None, ()


def _context(ev: Evidence) -> str:
    lines = [f"RED evidence tier: {ev.evidence_tier or 'RED did not run'}"]
    if ev.red_tool_log:
        lines.append("RED tool log: " + "; ".join(ev.red_tool_log))
    if ev.attempted_fix:
        lines.append(
            f"autosp ATTEMPTED A FIX and it did not pass verification ({ev.attempt_outcome})."
        )
        lines += [f"- {r}" for r in ev.attempt_reasons] or ["- no reason recorded"]
        if ev.attempt_diff:  # Task 041: the ADVISOR must compare its advice with this patch
            lines += ["The attempted patch (BLUE's diff):", ev.attempt_diff[:8000]]
        else:
            lines.append("No patch was produced by the attempt.")
    else:
        lines.append("No fix was attempted.")
    return "\n".join(lines)


def _record_recommendation(
    cfg: PipelineConfig,
    deps: PipelineDeps,
    finding: Finding,
    ev: Evidence,
    job_id: str | None,
    usage: UsageLog,
    spent: Callable[[], float] | None = None,
) -> Recommendation | None:
    parts = (_context(ev), missing_file_note(cfg.repo, finding.location))
    context = "\n".join(x for x in parts if x)
    client = deps.model_factory("advisor")

    def record(event: dict[str, Any]) -> None:
        with tenant_session(deps.dsn, cfg.tenant_id) as conn:
            entry = {"job_id": job_id, "finding_id": finding.finding_id, **event}
            append_audit(conn, cfg.tenant_id, "provider.retry", entry)

    if hasattr(client, "on_retry"):
        client.on_retry = record
    if spent is None:  # advice on its own: only this usage counts against the cap

        def spent() -> float:
            return sum(e.usd or 0.0 for e in _usage_ledger(cfg, usage).entries)

    client = _guard(client, cfg, deps, spent)
    advisor = advise(
        finding,
        cfg.repo,
        context,
        client=client,
        usage=usage,
        job_id=job_id or f"advise-{cfg.assessment_id}-{finding.finding_id}",
        attempted=ev.attempted_fix,
    )
    readable, read = readability(cfg.repo, finding.location, advisor.read_ok, advisor.read_rejected)
    ev = replace(ev, code_readable=readable, target_read=read)
    base = {"assessment_id": cfg.assessment_id, "finding_id": finding.finding_id, "job_id": job_id}
    try:
        rec = build(finding, ev, advisor.advice, job_id)
    except RecommendationRefused as exc:
        with tenant_session(deps.dsn, cfg.tenant_id) as conn:
            append_audit(
                conn, cfg.tenant_id, "recommendation.refused", {**base, "reason": str(exc)}
            )
        return None
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        entry = {**base, "content_sha256": rec.digest(), "recommendation": rec.as_dict()}
        append_audit(conn, cfg.tenant_id, "recommendation.created", entry)
    _maybe_issue(cfg, deps, rec, base)
    return rec


def _maybe_issue(
    cfg: PipelineConfig, deps: PipelineDeps, rec: Recommendation, base: dict[str, Any]
) -> None:
    """Optional GitHub issue per recommendation: OFF by default, never a code PR (Task 040)."""
    policy = cfg.tenant_policy or load_tenant_policy(cfg.tenant_id)
    if policy.recommendation_issues != "on":
        return
    if deps.github is None or not cfg.github_repo:
        kind, detail = "recommendation.issue_error", {"reason": "no GitHub connection configured"}
    else:
        body = "\n".join([f"*{rec.label}*", "", *rec.lines()[1:]])
        title = f"autosp recommendation ({rec.priority}): {rec.category} at {rec.location}"
        try:
            issue = deps.github.request(
                "POST", f"/repos/{cfg.github_repo}/issues", {"title": title[:200], "body": body}
            )
            kind, detail = "recommendation.issue_opened", {"url": str(issue.get("html_url", ""))}
        except GitHubError as exc:
            hint = " (needs the App's Issues: write permission)" if exc.status in (403, 404) else ""
            kind, detail = "recommendation.issue_error", {"reason": f"HTTP {exc.status}{hint}"}
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        append_audit(conn, cfg.tenant_id, kind, {**base, **detail})


def _recommend_for_run(cfg: PipelineConfig, deps: PipelineDeps, run: FindingRun) -> None:
    attempted, outcome, reasons = _attempt(run)
    ev = Evidence(
        source=run.finding.source_tool,
        severity=run.finding.severity,
        location=run.finding.location,
        evidence_tier=run.red.report.evidence_tier.value if run.red else None,
        attempted_fix=attempted,
        attempt_outcome=outcome,
        attempt_reasons=reasons,
        red_tool_log=tuple(run.red.tool_log) if run.red else (),
        attempt_diff=run.patch.diff if run.patch else "",
    )
    run.recommendation = _record_recommendation(
        cfg, deps, run.finding, ev, run.job.job_id, run.usage, _spent(cfg, run)
    )
    if run.recommendation is None:
        run.notes.append("Recommendation refused: the ADVISOR output was incomplete.")


def _recommend_unsupported(cfg: PipelineConfig, deps: PipelineDeps, result: TriageResult) -> None:
    """Brief 040 scope: unsupported-class findings get advice; duplicates, out-of-scope and
    below-floor findings never do (their own reason is already recorded)."""
    rules = {d.finding_id: d.rule for d in result.decisions if not d.proceed}
    for f in result.suppressed:
        if rules.get(f.finding_id) != ADVISED_RULE:
            continue
        ev = Evidence(source=f.source_tool, severity=f.severity, location=f.location)
        try:
            _record_recommendation(cfg, deps, f, ev, None, UsageLog())
        except (ProviderUnavailable, BudgetStop) as exc:
            why = str(exc)
            if isinstance(exc, ProviderUnavailable):
                why = f"provider: {exc.last_error}"
            with tenant_session(deps.dsn, cfg.tenant_id) as conn:
                entry = {"finding_id": f.finding_id, "reason": why}
                append_audit(conn, cfg.tenant_id, "recommendation.not_made", entry)


def resume_scope(dsn: str, tenant_id: uuid.UUID, assessment_id: str) -> tuple[str, tuple[str, ...]]:
    """The assessment's own recorded authorization and paths: a resume can't widen its scope."""
    with tenant_session(dsn, tenant_id) as conn:
        row = conn.execute(
            "SELECT scope FROM assessments WHERE assessment_id = %s", (assessment_id,)
        ).fetchone()
    scope = (row[0] if row else None) or {}
    if not scope.get("authorization_basis"):
        raise ScopeError(f"assessment {assessment_id} has no recorded authorization")
    paths = tuple(p for p in str(scope.get("paths") or "").split(",") if p)
    return str(scope["authorization_basis"]), paths or ("*",)


def run_resume(cfg: PipelineConfig, deps: PipelineDeps) -> PipelineResult:
    """Task 048: re-run only the findings that did not finish, from RED. A finished job or an open
    PR is never touched, and each resume is audited. No triage: the original decisions stand."""
    _check_provider_scope(cfg, deps)
    if not cfg.repo.is_dir():
        raise ScopeError(f"repository {cfg.repo} is not available")
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        rows = conn.execute(
            "SELECT job_id, finding_id FROM jobs WHERE state = 'INTERRUPTED' "
            "AND job_id = 'job-' || %s || '-' || finding_id ORDER BY job_id",
            (cfg.assessment_id,),
        ).fetchall()
        if not rows:
            raise ScopeError(f"assessment {cfg.assessment_id} has nothing to resume")
        findings = [f for _, fid in rows if (f := load_finding(conn, fid)) is not None]
        entry = {"assessment_id": cfg.assessment_id, "job_ids": [r[0] for r in rows]}
        append_audit(conn, cfg.tenant_id, "assessment.resumed", entry)
    for finding in findings:  # restart from RED: nothing is carried over from the stopped attempt
        finding.status = FindingStatus.SUSPECTED
        finding.verification_record = None
        finding.patch_ref = None
        finding.cost_to_close = None
    resumed = replace(cfg, resume_jobs=frozenset(str(r[0]) for r in rows))
    with _dependencies(resumed, deps) as resumed:
        return PipelineResult("", len(findings), 0, _process_all(findings, resumed, deps))


def run_scan(cfg: PipelineConfig, deps: PipelineDeps, found: Discovery) -> list[PipelineResult]:
    """Task 038 (D0.1): findings from autosp's own scanners, through the unchanged pipeline.

    The discovery record (scanners, status, counts, coverage statement) is audited first and
    attached to every report. A scanner that errored contributes nothing, and says so."""
    if not cfg.authorization_basis.strip():
        raise ScopeError("no authorization basis recorded for this assessment")
    record = found.record()
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        entry = {"assessment_id": cfg.assessment_id, "authorization": cfg.authorization_basis}
        append_audit(conn, cfg.tenant_id, "discovery.completed", {**entry, **record})
    cfg = replace(cfg, discovery=record)
    results = []
    if found.sarif is not None:
        results.append(run_pipeline(found.sarif, cfg, deps))
    if found.osv is not None:
        results.append(run_pipeline_osv(found.osv, cfg, deps))
    return results


def run_pipeline_osv(osv: bytes, cfg: PipelineConfig, deps: PipelineDeps) -> PipelineResult:
    """Dependency findings (osv-scanner JSON): same scope, audit and triage; no model calls."""
    if not cfg.authorization_basis.strip():
        raise ScopeError("no authorization basis recorded for this assessment")
    if not cfg.repo.is_dir():
        raise ScopeError(f"repository {cfg.repo} is not available")
    if cfg.tests.on_php:
        _check_model_repo(cfg, deps)
        found = [f for f, _ in parse_osv(osv, cfg.assessment_id, cfg.repo, "Packagist")]
        return _advice_only(cfg, deps, osv, found)
    _check_test_image(cfg, deps)

    # D-108: a JavaScript repo's npm findings (TypeScript later), PyPI otherwise
    ecosystem = "npm" if cfg.tests.language == "javascript" else "PyPI"
    pairs = parse_osv(osv, cfg.assessment_id, cfg.repo, ecosystem)
    raw_sha = hashlib.sha256(osv).hexdigest()
    findings = [f for f, _ in pairs]
    for f in findings:
        f.evidence_refs.append(f"raw:sha256:{raw_sha}")
    result = _record_assessment(cfg, deps, raw_sha, len(osv), findings, [])
    sca_by_id = {sca.finding_id: sca for _, sca in pairs}
    runs: list[FindingRun] = []
    if result.proceed:
        # The baseline runs on the original wheels, as in run_pipeline: without them a suite that
        # imports a third-party package can't pass, so no upgrade could ever be judged.
        with _dependencies(cfg, deps) as prepared_cfg:
            runs = [
                _process_dependency(f, sca_by_id[f.finding_id], prepared_cfg, deps)
                for f in result.proceed
            ]
    if cfg.advise:
        _recommend_unsupported(cfg, deps, result)
    return PipelineResult(raw_sha, len(findings), len(result.suppressed), runs)


def _record_assessment(
    cfg: PipelineConfig,
    deps: PipelineDeps,
    raw_sha: str,
    raw_len: int,
    findings: list[Finding],
    warnings: list[str],
) -> TriageResult:
    result = triage(
        findings,
        TriagePolicy(
            allow_globs=cfg.authorized_paths,
            enabled_cwes=frozenset(cfg.enabled_cwes),
            unsupported=(
                "autosp can't upgrade Composer packages yet: for a person"
                if cfg.tests.on_php and not cfg.enabled_cwes
                else ""
            ),
        ),
    )
    tid = str(cfg.tenant_id)
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (tid, cfg.project_id, cfg.project_id),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id, scope) "
            "VALUES (%s, %s, %s, jsonb_build_object('authorization_basis', %s::text, "
            "'paths', %s::text)) ON CONFLICT DO NOTHING",
            (
                tid,
                cfg.assessment_id,
                cfg.project_id,
                cfg.authorization_basis,
                ",".join(cfg.authorized_paths),
            ),
        )
        conn.execute(
            "INSERT INTO raw_reports (tenant_id, sha256, size_bytes) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (tid, raw_sha, raw_len),
        )
        append_audit(
            conn,
            cfg.tenant_id,
            "assessment.ingested",
            {
                "assessment_id": cfg.assessment_id,
                "raw_sha256": raw_sha,
                "findings": len(findings),
                "warnings": warnings,
            },
        )
        record_triage(conn, cfg.tenant_id, result.decisions, cfg.assessment_id)
        for f in findings:
            save_finding(conn, cfg.tenant_id, f)
        link_findings(conn, cfg.tenant_id, cfg.assessment_id, [f.finding_id for f in findings])
    return result


def _new_run(finding: Finding, cfg: PipelineConfig) -> FindingRun:
    job = Job(job_id_for(cfg.assessment_id, finding.finding_id))
    if job.job_id in cfg.resume_jobs:  # Task 048: the only way out of INTERRUPTED
        job.state = State.INTERRUPTED
        transition(job, State.CREATED, resume=True)
    return FindingRun(finding=finding, job=job, usage=UsageLog())


def _model(
    stage: str,
    run: FindingRun,
    cfg: PipelineConfig,
    deps: PipelineDeps,
    budget: FindingRun | None = None,
) -> ModelClient:
    """A fresh client whose retries are audited with the real status (Task 048) and whose every
    call is checked against `budget`'s cost cap first (the run itself unless a group's)."""
    client = deps.model_factory(stage)

    def record(event: dict[str, Any]) -> None:
        run.provider_retries += 1
        with tenant_session(deps.dsn, cfg.tenant_id) as conn:
            entry = {"job_id": run.job.job_id, "finding_id": run.finding.finding_id, **event}
            append_audit(conn, cfg.tenant_id, "provider.retry", entry)

    if hasattr(client, "on_retry"):
        client.on_retry = record
    return _guard(client, cfg, deps, _spent(cfg, budget or run))


def _provider_reason(exc: ProviderUnavailable) -> str:
    return "the model refused" if isinstance(exc, ModelRefused) else "provider unavailable"


def _interrupt(
    run: FindingRun, why: str, cfg: PipelineConfig, deps: PipelineDeps, exc: Exception | None = None
) -> None:
    """Task 048: stop this finding only. It says nothing about the code, so it is neither escalated
    nor inconclusive, and it stays unfinished until `autosp resume` restarts it from RED."""
    if run.job.state not in TERMINAL:
        transition(run.job, State.INTERRUPTED)
    run.notes.append(f"Interrupted: {why}")
    detail: dict[str, Any] = {"reason": why}
    if isinstance(exc, ProviderUnavailable):
        detail |= {"last_error": exc.last_error, "attempts": exc.attempts, "waited_s": exc.waited}
        run.model_refused = isinstance(exc, ModelRefused)
        kind = "provider.refused" if run.model_refused else "provider.unavailable"
        _persist(cfg, deps, run, kind, detail)
    _persist(cfg, deps, run, "job.interrupted", detail)
    run.report_paths = write_report(
        report_data(run, None, None, cfg.prices.dev_providers, cfg.discovery),
        cfg.artifact_dir / "reports",
    )


def _not_started(finding: Finding, cfg: PipelineConfig, deps: PipelineDeps) -> FindingRun:
    run = _new_run(finding, cfg)
    _interrupt(run, "not started: the provider is failing, so no more calls were made", cfg, deps)
    return run


def _process(finding: Finding, cfg: PipelineConfig, deps: PipelineDeps) -> FindingRun:
    run = _new_run(finding, cfg)
    started = time.monotonic()
    try:
        red_test_ref = _investigate(run, cfg, deps)
        return run if red_test_ref is None else _fix(run, red_test_ref, started, cfg, deps)
    except ProviderUnavailable as exc:
        _interrupt(run, _provider_reason(exc), cfg, deps, exc)
        return run


def _fix_guarded(run: FindingRun, ref: str, cfg: PipelineConfig, deps: PipelineDeps) -> None:
    try:
        _fix(run, ref, time.monotonic(), cfg, deps)
    except ProviderUnavailable as exc:
        _interrupt(run, _provider_reason(exc), cfg, deps, exc)


@dataclass
class _Breaker:
    """After BREAKER_LIMIT findings fail on the provider in a row, stop calling it (Task 048)."""

    failures: int = 0

    @property
    def tripped(self) -> bool:
        return self.failures >= BREAKER_LIMIT

    def note(self, run: FindingRun) -> None:
        failed = run.job.state is State.INTERRUPTED and not run.model_refused  # it did answer
        self.failures = self.failures + 1 if failed else 0


def _plan_groups(
    findings: list[Finding], cfg: PipelineConfig, deps: PipelineDeps
) -> list[PlanItem]:
    if cfg.tests.on_php:  # Task 119 (D-132): each PHP finding runs alone
        return [PlanItem((f,)) for f in findings]
    if cfg.tests.language != "javascript":
        return grouping.plan(findings, cfg.repo)
    usage = UsageLog()
    # Task 116 (D-127): a browser finding runs alone; its proof is a page of its own
    server = [f for f in findings if not cfg.tests.for_finding(f, cfg.repo).page]
    where, unclear = functions.locate(
        server, cfg.repo, runner=deps.runner, usage=usage, job_id=cfg.assessment_id
    )
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        record_usage(conn, cfg.tenant_id, usage.events)
        if unclear:  # these run alone
            entry = {"assessment_id": cfg.assessment_id, "reasons": unclear}
            append_audit(conn, cfg.tenant_id, "group.unclear", entry)
    return grouping.plan(findings, cfg.repo, where)


def _process_all(
    findings: list[Finding], cfg: PipelineConfig, deps: PipelineDeps
) -> list[FindingRun]:
    """Task 046: group by root cause when the tenant opted in; otherwise exactly as before."""
    policy = cfg.tenant_policy or load_tenant_policy(cfg.tenant_id)
    grouped = policy.grouping != "off"
    items = _plan_groups(findings, cfg, deps) if grouped else [PlanItem((f,)) for f in findings]
    runs: list[FindingRun] = []
    breaker = _Breaker()
    for item in items:
        if breaker.tripped:
            runs.extend(_not_started(f, cfg, deps) for f in item.findings)
        elif item.key is None:
            run = _process(item.findings[0], cfg, deps)
            breaker.note(run)
            runs.append(run)
        else:
            runs.extend(_process_group(list(item.findings), item.key, cfg, deps, breaker))
    return runs


def _group_note(
    cfg: PipelineConfig, deps: PipelineDeps, group_id: str, run: FindingRun, role: str, why: str
) -> None:
    """Record that a member left the group, why, and leave the reason on its own report."""
    run.notes.append(f"Taken out of group {group_id}: {why}")
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        record_group_role(
            conn, cfg.tenant_id, group_id, run.job.job_id, run.finding.finding_id, role
        )
        append_audit(
            conn,
            cfg.tenant_id,
            f"group.{role}",
            {
                "group_id": group_id,
                "job_id": run.job.job_id,
                "finding_id": run.finding.finding_id,
                "reason": why,
            },
        )


def _process_group(
    findings: list[Finding], key: str, cfg: PipelineConfig, deps: PipelineDeps, breaker: _Breaker
) -> list[FindingRun]:
    """One fix for one root cause (Task 046). RED and the Tri-Gate stay per finding; only BLUE and
    regression are shared. A finding the patch does not verify never appears on the group's PR."""
    group_id = f"{GROUP_PREFIX}{uuid.uuid4().hex[:16]}"
    runs = [_new_run(f, cfg) for f in findings]
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        for run in runs:
            record_group_role(
                conn, cfg.tenant_id, group_id, run.job.job_id, run.finding.finding_id, "member"
            )
        append_audit(
            conn,
            cfg.tenant_id,
            "group.formed",
            {
                "group_id": group_id,
                "assessment_id": cfg.assessment_id,
                "key": key,
                "reason": "same class in the same enclosing function",
                "job_ids": [r.job.job_id for r in runs],
                "finding_ids": [r.finding.finding_id for r in runs],
            },
        )
    started = time.monotonic()
    refs: dict[str, str] = {}
    for run in runs:
        if breaker.tripped:
            _interrupt(run, "not started: the provider is failing", cfg, deps)
            _group_note(cfg, deps, group_id, run, "left", "not started: provider failing")
            continue
        try:
            ref = _investigate(run, cfg, deps)
        except ProviderUnavailable as exc:
            _interrupt(run, _provider_reason(exc), cfg, deps, exc)
            _group_note(cfg, deps, group_id, run, "left", f"{_provider_reason(exc)} during RED")
            breaker.note(run)
            continue
        breaker.note(run)
        if ref is None:
            _group_note(cfg, deps, group_id, run, "left", "no executable reproduction")
        else:
            refs[run.finding.finding_id] = ref
    alive = [r for r in runs if r.finding.finding_id in refs]
    if len(alive) < 2:
        for run in alive:
            _group_note(cfg, deps, group_id, run, "left", "fewer than 2 findings reproduced")
            _fix_guarded(run, refs[run.finding.finding_id], cfg, deps)
        return runs

    shared = UsageLog()
    failure: ProviderUnavailable | None = None
    try:
        attempt = _group_attempt(alive, group_id, shared, started, cfg, deps)
    except ProviderUnavailable as exc:  # no PR, and every member goes back on the unfinished list
        failure = exc
        attempt = _GroupAttempt(reason=_provider_reason(exc))
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        record_usage(conn, cfg.tenant_id, shared.events)
    for run in alive:
        run.shared = (group_id, len(alive), tuple(shared.events))
    if failure is not None:
        for run in alive:
            why = _provider_reason(failure)
            _interrupt(run, why, cfg, deps, failure)
            _group_note(cfg, deps, group_id, run, "split", f"{why} during BLUE")
            breaker.note(run)
        with tenant_session(deps.dsn, cfg.tenant_id) as conn:
            entry = {"group_id": group_id, "outcome": "INTERRUPTED", "verified": [], "split": []}
            append_audit(conn, cfg.tenant_id, "group.completed", entry)
        return runs

    verified: list[FindingRun] = []
    failed: dict[str, str] = {}
    human: dict[str, str] = {}  # Task 114: refused by the own-line check, never re-run alone
    if attempt.escalate:
        for run in alive:
            transition(run.job, State.ESCALATED)
            _group_note(cfg, deps, group_id, run, "split", attempt.reason)
            _finish(cfg, deps, run)
    elif attempt.patch is None or attempt.regression is None:
        failed = {r.finding.finding_id: attempt.reason for r in alive}
    else:
        for run in alive:
            reason = _verify_member(run, alive, attempt, refs, group_id, cfg, deps)
            if reason is None:
                verified.append(run)
            elif run.verification and run.verification.gates[-1].gate == own_line.GATE:
                human[run.finding.finding_id] = reason
            else:
                failed[run.finding.finding_id] = reason

    retry = [r for r in alive if r.finding.finding_id in failed]
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        outcome = "VERIFIED_FIXED" if verified and not retry and not human else "SPLIT"
        append_audit(
            conn,
            cfg.tenant_id,
            "group.completed",
            {
                "group_id": group_id,
                "outcome": outcome if not attempt.escalate else "ESCALATED",
                "verified": [r.finding.finding_id for r in verified],
                "split": sorted([*failed, *human]),
            },
        )
    for run in (r for r in alive if r.finding.finding_id in human):
        transition(run.job, State.ESCALATED)
        _group_note(cfg, deps, group_id, run, "split", human[run.finding.finding_id])
        _finish(cfg, deps, run)
    if verified and attempt.patch is not None:
        _finish_group(verified, group_id, attempt.patch, cfg, deps)
    for run in retry:  # Task 046: re-run alone once, with the reason recorded
        _group_note(cfg, deps, group_id, run, "split", failed[run.finding.finding_id])
        run.verification = None
        run.finding.verification_record = None
        _fix_guarded(run, refs[run.finding.finding_id], cfg, deps)
    return runs


@dataclass
class _GroupAttempt:
    patch: BluePatch | None = None
    regression: RegressionReport | None = None
    reason: str = ""
    escalate: bool = False  # a policy violation goes to a human, never to a re-run


def _read_artifact(artifact_dir: Path, ref: str) -> str:
    """RED's stored test, by its `artifact:sha256:<digest>` ref; empty if it cannot be read."""
    try:
        return (artifact_dir / ref.rsplit(":", 1)[-1]).read_text("utf-8")
    except OSError:
        return ""


def _group_secrets(alive: list[FindingRun], cfg: PipelineConfig) -> tuple[str, ...]:
    """Every member's attack input: the group shares one BLUE, which must see none of them."""
    found: list[str] = []
    for run in alive:
        refs = run.red.report.evidence_refs if run.red else []
        source = _read_artifact(cfg.artifact_dir, refs[0]) if refs else ""
        found += retry_feedback.secrets_for(cfg.tests.pack, run.finding.category, source)
    return tuple(dict.fromkeys(found))


def _group_attempt(
    alive: list[FindingRun],
    group_id: str,
    shared: UsageLog,
    started: float,
    cfg: PipelineConfig,
    deps: PipelineDeps,
) -> _GroupAttempt:
    """BLUE and regression once for the group. The stages drive a throwaway job, so every member's
    real job stays in REMEDIATION until its own verification result is known."""
    leader = alive[0]
    job = Job(group_id, state=State.REMEDIATION, remediation_attempts=1)
    pseudo = FindingRun(finding=leader.finding, job=job, usage=shared)
    baseline: Baseline | None = None
    reason = "BLUE produced no patch for the group"
    secrets = _group_secrets(alive, cfg)
    feedback: tuple[str, ...] = ()
    previous_diff = ""
    while job.state is State.REMEDIATION:
        if over := _over_budget(cfg, pseudo, started):
            return _GroupAttempt(reason=over)
        try:
            blue = remediate(
                leader.finding,
                job,
                cfg.repo,
                client=_model("blue", leader, cfg, deps, budget=pseudo),
                usage=shared,
                runner=deps.runner,
                plan=cfg.tests,
                also=tuple(r.finding for r in alive[1:]),
                feedback=feedback,
                previous_diff=previous_diff,
            )
        except BudgetStop as exc:
            return _GroupAttempt(reason=str(exc))
        with tenant_session(deps.dsn, cfg.tenant_id) as conn:
            entry = {"group_id": group_id, "escalation": blue.escalation_reason}
            append_audit(conn, cfg.tenant_id, "group.blue_completed", entry)
        if blue.patch is None:
            why = f"BLUE produced no acceptable patch for the group: {blue.escalation_reason}"
            return _GroupAttempt(reason=why, escalate=blue.needs_human_review)
        if why := _touches_dependencies(blue.patch):
            return _GroupAttempt(reason=why, escalate=True)
        regression = run_regression(
            cfg.repo,
            blue.patch,
            job,
            finding_id=leader.finding.finding_id,
            usage=shared,
            runner=deps.runner,
            plan=cfg.tests,
            baseline=baseline,
        )
        baseline = regression.baseline
        if current_state(job) is State.RETEST:
            return _GroupAttempt(blue.patch, regression)
        reason = "group patch failed regression: " + "; ".join(regression.reasons)
        feedback = retry_feedback.from_regression(regression, secrets)
        previous_diff = blue.patch.diff
    return _GroupAttempt(reason=reason)


def _verify_member(
    run: FindingRun,
    alive: list[FindingRun],
    attempt: _GroupAttempt,
    refs: dict[str, str],
    group_id: str,
    cfg: PipelineConfig,
    deps: PipelineDeps,
) -> str | None:
    """The Tri-Gate for one member, on its own RED test. None if verified, else the reason."""
    assert attempt.patch is not None and attempt.regression is not None
    trial = Job(run.job.job_id, state=State.RETEST)
    result = verify(
        run.finding,
        trial,
        cfg.repo,
        attempt.patch,
        attempt.regression,
        red_test_ref=refs[run.finding.finding_id],
        artifact_dir=cfg.artifact_dir,
        usage=run.usage,
        runner=deps.runner,
        plan=cfg.tests,
    )
    if cfg.tests.language == "javascript":  # Task 114, D-121: this can only refuse
        refused = own_line.refuse(
            run.finding,
            [r.finding for r in alive if r is not run],
            result,
            cfg.repo,
            attempt.patch,
            _read_artifact(cfg.artifact_dir, refs[run.finding.finding_id]),
            runner=deps.runner,
            usage=run.usage,
            job_id=run.job.job_id,
            plan=cfg.tests,
        )
        if refused is not None:
            result = refused
            run.finding.verification_record = record_json(result)
    run.verification = result
    detail = {"outcome": result.outcome.value, "group_id": group_id}
    if result.outcome is VerificationOutcome.VERIFIED_FIXED:
        for state in (State.TESTING, State.RETEST, State.VERIFICATION):
            transition(run.job, state)
        run.job.verification = result.outcome
        transition(run.job, State.MERGE_REVIEW)
        run.patch = attempt.patch
        run.finding.patch_ref = (
            "diff:sha256:" + hashlib.sha256(attempt.patch.diff.encode()).hexdigest()
        )
        _persist(cfg, deps, run, "verification.completed", detail)
        return None
    _persist(cfg, deps, run, "verification.completed", detail)
    if result.gates[-1].gate == own_line.GATE:
        return f"{result.outcome.value}, a human must look: {result.gates[-1].details[0]}"
    failing = [f"{g.gate} {g.status}" for g in result.gates if g.status != "pass"]
    return f"{result.outcome.value} on the group patch ({', '.join(failing)})"


def _finish_group(
    verified: list[FindingRun],
    group_id: str,
    patch: BluePatch,
    cfg: PipelineConfig,
    deps: PipelineDeps,
) -> None:
    """One PR naming only the verified members; each job waits in MERGE_REVIEW on one patch."""
    for run in verified:
        run.finding.status = FindingStatus.REMEDIATION_READY
    if deps.github is None or not cfg.github_repo:
        for run in verified:
            run.notes.append("No GitHub connection configured; patch awaits manual review.")
            _persist(cfg, deps, run)
        return
    costs = [_ledger(cfg, r).summary(r.finding.finding_id) for r in verified]
    pr = open_group_pr(
        deps.github,
        cfg.github_repo,
        cfg.base_branch,
        group_id,
        [r.finding for r in verified],
        patch,
        sum(c.total_usd for c in costs) if all(c.complete for c in costs) else None,
        assessment_id=cfg.assessment_id,
    )
    lead = verified[0]
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        save_pull_request(
            conn,
            cfg.tenant_id,
            repo=pr.repo,
            number=pr.number,
            job_id=lead.job.job_id,
            finding_id=lead.finding.finding_id,
            url=pr.url,
            branch=pr.branch,
            head_sha=pr.head_sha,
            patch_sha256=pr.patch_sha256,
            check_run_id=pr.check_run_id,
        )
    for run in verified:
        run.pr = pr
        _persist(cfg, deps, run, "pr.opened", {"url": pr.url, "head": pr.head_sha})
    category = lead.finding.category  # one message per PR, with the finding count
    _notify(cfg, deps, Event.PR_OPENED, category, len(verified), group_id, pr.url)


def _investigate(run: FindingRun, cfg: PipelineConfig, deps: PipelineDeps) -> str | None:
    """RED. Returns the reproduction test's ref with the job in REMEDIATION; None if it closed."""
    finding, job = run.finding, run.job
    for state in (State.SCOPE_VALIDATION, State.INGESTION, State.TRIAGE, State.INVESTIGATION):
        transition(job, state)
    _persist(cfg, deps, run, "finding.investigation_started")

    try:
        run.red = reproduce(
            finding,
            cfg.repo,
            client=_model("red", run, cfg, deps),
            usage=run.usage,
            job_id=job.job_id,
            artifact_dir=cfg.artifact_dir,
            runner=deps.runner,
            plan=cfg.tests,
        )
    except BudgetStop as exc:  # no reproduction yet, so nothing is known about the code
        transition(job, State.CLOSED_INCONCLUSIVE)
        finding.status = FindingStatus.INCONCLUSIVE
        run.notes.append(f"RED stopped: {exc}")
        _close(cfg, deps, run)
        return None
    tier = run.red.report.evidence_tier
    rejected = list(run.red.rejected_tool_calls)
    if rejected:  # Task 031: keep the reasons the code-side checks gave, for diagnosis
        run.notes.append("RED tool calls rejected by code-side checks: " + "; ".join(rejected))
    tool_log = list(run.red.tool_log)  # names and outcomes only, never file contents
    run.notes.append("RED tool log: " + "; ".join(tool_log))
    _persist(
        cfg,
        deps,
        run,
        "red.completed",
        {
            "evidence_tier": tier.value,
            "rejected_tool_calls": rejected,
            "tool_log": tool_log,
            "artifact_dir": str(cfg.artifact_dir.resolve()),  # for the retention loop
        },
    )
    if tier is not EvidenceTier.E2:
        transition(job, State.CLOSED_INCONCLUSIVE)
        finding.status = FindingStatus.INCONCLUSIVE
        run.notes.append(f"No executable reproduction (tier {tier.value}); not remediated.")
        _close(cfg, deps, run)
        return None
    transition(job, State.REMEDIATION)
    return run.red.report.evidence_refs[0]


def _touches_dependencies(patch: BluePatch) -> str:
    """Task 054: checked here too, outside BLUE: a code fix never changes a dependency lock."""
    bad = sorted(f for f in patch.patched_files if is_dependency_file(f))
    return f"BLUE's patch changes dependency files: {', '.join(bad)}" if bad else ""


def _fix(
    run: FindingRun, red_test_ref: str, started: float, cfg: PipelineConfig, deps: PipelineDeps
) -> FindingRun:
    """BLUE -> regression -> Tri-Gate, with retries, for one finding."""
    finding, job = run.finding, run.job
    baseline: Baseline | None = None
    # Task 063: a retry is told why the last attempt failed (reasons only, never RED's input).
    secrets = retry_feedback.secrets_for(
        cfg.tests.pack, finding.category, _read_artifact(cfg.artifact_dir, red_test_ref)
    )
    feedback: tuple[str, ...] = ()
    previous_diff = ""
    while job.state is State.REMEDIATION:
        if reason := _over_budget(cfg, run, started):
            transition(job, State.ESCALATED)
            run.notes.append(reason)
            break
        try:
            blue = remediate(
                finding,
                job,
                cfg.repo,
                client=_model("blue", run, cfg, deps),
                usage=run.usage,
                runner=deps.runner,
                plan=cfg.tests,
                feedback=feedback,
                previous_diff=previous_diff,
            )
        except BudgetStop as exc:
            transition(job, State.ESCALATED)
            run.notes.append(str(exc))
            break
        told = {"attempt": job.remediation_attempts, "with_feedback": bool(feedback)}
        detail = {"escalation": blue.escalation_reason, **told}
        _persist(cfg, deps, run, "blue.completed", detail)
        if wasted := [c for c in blue.tool_log if c in set(NoCall)]:
            run.notes.append("BLUE answers without a usable tool call: " + "; ".join(wasted))
        if feedback:
            run.notes.append(
                f"BLUE attempt {job.remediation_attempts} was told why the last one failed"
            )
        if blue.patch is None:
            if job.state is State.REMEDIATION:
                transition(job, State.ESCALATED)
            run.notes.append(f"BLUE produced no acceptable patch: {blue.escalation_reason}")
            break
        if why := _touches_dependencies(blue.patch):
            transition(job, State.ESCALATED)
            run.notes.append(why)
            break
        run.patch = blue.patch
        regression = run_regression(
            cfg.repo,
            blue.patch,
            job,
            finding_id=finding.finding_id,
            usage=run.usage,
            runner=deps.runner,
            plan=cfg.tests,
            baseline=baseline,
        )
        baseline = regression.baseline
        _persist(cfg, deps, run, "regression.completed", {"outcome": regression.outcome.value})
        if current_state(job) is not State.RETEST:
            run.notes.append("Regression: " + "; ".join(regression.reasons))
            feedback = retry_feedback.from_regression(regression, secrets)
            previous_diff = blue.patch.diff
            continue
        run.verification = verify(
            finding,
            job,
            cfg.repo,
            blue.patch,
            regression,
            red_test_ref=red_test_ref,
            artifact_dir=cfg.artifact_dir,
            usage=run.usage,
            runner=deps.runner,
            plan=cfg.tests,
        )
        _persist(
            cfg, deps, run, "verification.completed", {"outcome": run.verification.outcome.value}
        )
        if current_state(job) is State.REMEDIATION:  # not fixed: try again, with the reasons
            feedback = retry_feedback.from_verification(run.verification, secrets)
            previous_diff = blue.patch.diff

    return _finish(cfg, deps, run)


def _process_dependency(
    finding: Finding, sca: ScaFinding, cfg: PipelineConfig, deps: PipelineDeps
) -> FindingRun:
    """Deterministic upgrade -> regression -> D-012a verification. No model is ever called."""
    job_id = job_id_for(cfg.assessment_id, finding.finding_id)
    run = FindingRun(finding=finding, job=Job(job_id), usage=UsageLog())
    job = run.job
    for state in (State.SCOPE_VALIDATION, State.INGESTION, State.TRIAGE, State.INVESTIGATION):
        transition(job, state)
    _persist(cfg, deps, run, "finding.investigation_started")

    policy = cfg.tenant_policy or load_tenant_policy(cfg.tenant_id)
    with ExitStack() as stack:
        try:
            plan = plan_upgrade(
                sca,
                cfg.repo,
                major_jumps=policy.major_version_jumps,
                python=cfg.tests.python,
                tests=cfg.tests,
            )
            upgraded, installed = stack.enter_context(_upgraded_tests(cfg, deps, plan.patch))
        except NeedsHumanChoice as exc:
            # Task 030: no single acceptable version; a human picks. Existing D-028 path, no PR.
            transition(job, State.REMEDIATION)
            transition(job, State.ESCALATED)
            job.verification = VerificationOutcome.NEEDS_HUMAN_REVIEW
            finding.status = FindingStatus.UNRESOLVED
            run.notes.append(f"Needs a human to choose the version: {exc}")
            _close(cfg, deps, run)
            return run
        except (UpgradeRefused, DepsError) as exc:
            transition(job, State.CLOSED_INCONCLUSIVE)
            finding.status = FindingStatus.INCONCLUSIVE
            run.notes.append(f"Upgrade refused: {exc}")
            _close(cfg, deps, run)
            return run

        run.patch = plan.patch
        finding.patch_ref = "diff:sha256:" + plan.patch.digest()
        transition(job, State.REMEDIATION)
        transition(job, State.TESTING)
        _persist(
            cfg,
            deps,
            run,
            "upgrade.planned",
            {
                "from": plan.from_version,
                "to": plan.to_version,
                "major_jump": plan.major_jump,
                **({"lock": plan.lock} if plan.lock else {}),
            },
        )
        common: dict[str, Any] = dict(finding_id=finding.finding_id, usage=run.usage)
        baseline = measure_baseline(  # the original wheels, prepared by run_pipeline_osv
            cfg.repo, job_id=job.job_id, runner=deps.runner, plan=cfg.tests, **common
        )
        regression = run_regression(
            cfg.repo,
            plan.patch,
            job,
            runner=deps.runner,
            plan=upgraded,
            baseline=baseline,
            **common,
        )
    _persist(cfg, deps, run, "regression.completed", {"outcome": regression.outcome.value})
    if current_state(job) is State.REMEDIATION:
        # A deterministic upgrade does not change on retry: a human decides.
        transition(job, State.ESCALATED)
    if current_state(job) is not State.RETEST:
        run.notes.append("Regression: " + "; ".join(regression.reasons))
        return _finish(cfg, deps, run)
    run.verification = verify_dependency_upgrade(
        finding,
        sca,
        job,
        cfg.repo,
        plan.patch,
        regression,
        runner=deps.runner,
        usage=run.usage,
        osv=cfg.osv,
        lock=plan.lock,
        installed=installed,
        tests_left_out=cfg.tests.left_out,
    )
    _persist(cfg, deps, run, "verification.completed", {"outcome": run.verification.outcome.value})
    return _finish(cfg, deps, run)


@contextmanager
def _upgraded_tests(
    cfg: PipelineConfig, deps: PipelineDeps, patch: BluePatch
) -> Iterator[tuple[TestPlan, dict[str, Any] | None]]:
    """D-052: with dependencies on, the regression run gets the patched lock's wheels (fetched and
    unpacked again from the patched tree), so it imports the upgraded version. A lock that can't
    be installed raises DepsError before any test runs."""
    if not cfg.tests.dependencies:
        yield cfg.tests, None
        return
    with job_workspace(prefix="autosp-upgraded-") as tree:
        build_patched_tree(cfg.repo, patch, tree)
        if (pkg := patch.patched_files.get("package.json")) is not None:
            # D-108/D-110: the upgrade's own pin, checked in code; protected only from BLUE.
            # yarn's install reads package.json with the lock (Task 104); Python's never has one.
            (tree / "package.json").write_text(pkg, "utf-8")
        with prepared(tree, replace(cfg.tests, deps_dir=None), runner=deps.runner) as pair:
            yield pair


def _finish(cfg: PipelineConfig, deps: PipelineDeps, run: FindingRun) -> FindingRun:
    """MERGE_REVIEW -> open PR (when configured) and wait; anything else -> unresolved + report."""
    job, finding = run.job, run.finding
    if job.state is State.MERGE_REVIEW and run.patch is not None and run.verification:
        finding.status = FindingStatus.REMEDIATION_READY
        if deps.github is not None and cfg.github_repo:
            cost = _ledger(cfg, run).summary(finding.finding_id)
            run.pr = open_fix_pr(
                deps.github,
                cfg.github_repo,
                cfg.base_branch,
                finding,
                run.patch,
                run.verification.outcome,
                finding.verification_record or "{}",
                cost.total_usd if cost.complete else None,
                assessment_id=cfg.assessment_id,
            )
            with tenant_session(deps.dsn, cfg.tenant_id) as conn:
                save_pull_request(
                    conn,
                    cfg.tenant_id,
                    repo=run.pr.repo,
                    number=run.pr.number,
                    job_id=job.job_id,
                    finding_id=finding.finding_id,
                    url=run.pr.url,
                    branch=run.pr.branch,
                    head_sha=run.pr.head_sha,
                    patch_sha256=run.pr.patch_sha256,
                    check_run_id=run.pr.check_run_id,
                )
            _persist(cfg, deps, run, "pr.opened", {"url": run.pr.url, "head": run.pr.head_sha})
            _notify(cfg, deps, Event.PR_OPENED, finding.category, 1, job.job_id, run.pr.url)
        else:
            run.notes.append("No GitHub connection configured; patch awaits manual review.")
            _persist(cfg, deps, run)
        return run  # completion arrives later via webhook -> finalize_completed

    finding.status = FindingStatus.UNRESOLVED
    _close(cfg, deps, run)
    return run


def finalize_completed(
    cfg: PipelineConfig, deps: PipelineDeps, run: FindingRun, approver: str
) -> CostSummary:
    """After the webhook moved the job to COMPLETED: mark verified, close cost, write report."""
    if run.job.state is not State.COMPLETED:
        raise ValueError(f"job is {run.job.state}, not COMPLETED")
    run.persisted_history = len(run.job.history)  # webhook path already persisted the transition
    run.finding.status = FindingStatus.VERIFIED
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:
        sampled = decide(
            conn, cfg.tenant_id, run.job.job_id, run.finding.finding_id, cfg.false_closure
        )
        run.false_closure_audit = audit_status(sampled, summary(conn, cfg.false_closure).audited)
    cost = _close(cfg, deps, run)
    with tenant_session(deps.dsn, cfg.tenant_id) as conn:  # Task 044: measured from the audit log
        speed = job_line(conn, run.job.job_id, run.finding.finding_id, run.finding.category)
    run.report_paths = write_report(
        report_data(run, cost, approver, cfg.prices.dev_providers, cfg.discovery, speed),
        cfg.artifact_dir / "reports",
    )
    return cost
