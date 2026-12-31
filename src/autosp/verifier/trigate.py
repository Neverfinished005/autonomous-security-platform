"""Tri-Gate verifier for SQLi (Task 010, blueprint C.6, D-012).

No LLM decides anything here. Inputs come from the orchestrator: RED's stored test (by artifact
hash, never from BLUE), BLUE's patched files, and the Task 009 regression report.

  Gate 1  exploit-defeat retest: RED's test still FAILS on the original and now PASSES on the patch.
  Gate 2  mutation re-probe: every payload in the code-owned corpus is substituted into RED's test;
          all variants must pass on the patch. No substitutable payload -> N/A (human review).
          Judged by a code-owned rule where one exists: XSS markup structure (D-041), SQLi
          query shape (D-042, falls back to RED's assertions when no SQL is observable).
  Gate 3  regression + diff audit: regression PASS, no deleted public functions, no unconditional
          early return/raise in changed functions, no string-built SQL reaching execute(); plus
          the Semgrep re-scan of original vs patched tree (rescan.py, D-039).

Outcome precedence: NOT_FIXED > REGRESSION > INCONCLUSIVE > NEEDS_HUMAN_REVIEW > VERIFIED_FIXED.
A gate that cannot run is INCONCLUSIVE, never a pass.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.models import Finding, VerificationOutcome
from autosp.node.build import touches_build
from autosp.php import allowlist as php_allowlist
from autosp.php import guard as php_guard
from autosp.php import runners as php_runners
from autosp.php.source import Token
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, TransitionError, transition
from autosp.testing import RegressionOutcome, RegressionReport, build_patched_tree
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier import js_allowlist, sqli_oracle
from autosp.verifier.checks import checks_for
from autosp.verifier.rescan import Scan, ScannerConfig, load_scanner, rules_for, scan_tree
from autosp.verifier.rescan import rescan as scanner_rescan
from autosp.workspace import EXCLUDED

STAGE = "verifier"
SCRATCH = "autosp_verify"
CORPUS_DIR = Path(__file__).parent / "payloads"
SQL_FALLBACK_RULE = "red-assertions (no observable SQL)"  # D-042 decision (a)
# Task 060, founder 2026-12-15: the driver put the values into the SQL text, so the query-shape rule
# can't tell a correct fix from string-built SQL; the weaker check, under a name of its own.
SQL_INTERPOLATED_RULE = "red-assertions (driver put values into the SQL text)"
PAYLOAD_UNUSED = (
    "payload not used by RED's test: Gate 2's variants cannot reach the code under test"
)
# The only reasons the RED-assertion fallback applies (D-042 (a), D-045, Task 060).
NO_STATEMENTS = sqli_oracle.NO_STATEMENTS
INTERPOLATED = sqli_oracle.INTERPOLATED
# D-055, founder 2026-12-22: never a pass. A good fix may have replaced the command with plain
# code, but the argv-shape rule can't prove that by itself.
NO_PROCESS = (
    "argv-shape rule: the input reaches no process start. The fix may have replaced the command "
    "with plain code that starts no process (a good fix), but Gate 2 can't prove that by itself; a "
    "human reviews it"
)
# Task 101 (D-107): a markup-structure rule that observes output (not Python's, which judges what
# its entry points return) skips when none was seen for the input; never a pass.
NO_OUTPUT = (
    "markup-structure rule: no HTML output was observed for the input (nothing returned by the "
    "code RED's test calls with it, no HTTP response body). The fix may have removed the output "
    "(a good fix), but Gate 2 can't prove that by itself; a human reviews it"
)

Runner = Callable[[SandboxSpec], SandboxResult]
VO = VerificationOutcome
_PRECEDENCE = [
    VO.NOT_FIXED,
    VO.REGRESSION,
    VO.INCONCLUSIVE,
    VO.NEEDS_HUMAN_REVIEW,
    VO.VERIFIED_FIXED,
]


@dataclass
class GateResult:
    gate: str
    status: str  # "pass" | "fail" | "inconclusive" | "n/a"
    outcome: VerificationOutcome
    details: list[str] = field(default_factory=list)


@dataclass
class VerificationResult:
    outcome: VerificationOutcome
    gates: list[GateResult]
    corpus_version: str
    red_test_sha256: str | None
    patch_sha256: str
    at: str
    profile: str = "tri-gate"  # or "dependency-upgrade" (D-012a)
    rescan: dict[str, Any] | None = None  # Gate 3 scanner re-scan record (D-039)
    upgrade: dict[str, Any] | None = None  # dependency upgrades: from/to/major_jump (Task 030)
    gate2_rule: str | None = None  # "red-assertions" or a code-owned rule version (D-041)
    # Task 106 (Task 105's gap): what the operator's test_args left out of Gate 3's suite. In the
    # record only when set, so records of full runs are unchanged.
    tests_left_out: tuple[str, ...] = ()


def record_json(result: VerificationResult) -> str:
    data = asdict(result)
    if not result.tests_left_out:
        del data["tests_left_out"]
    return json.dumps(data, sort_keys=True)


def load_corpus(cwe: str, extra: str = "") -> tuple[list[str], str]:
    """The CWE's payload list, then <cwe><extra>.txt if a language names one (Task 100, D-104)."""
    name = cwe.lower().replace("-", "")
    path = CORPUS_DIR / f"{name}.txt"
    if not path.is_file():
        return [], "none"
    files = [path]
    more = CORPUS_DIR / f"{name}{extra}.txt"
    if extra and more.is_file():
        files.append(more)
    payloads, versions = [], []
    for f in files:
        raw = f.read_bytes()
        payloads += [
            line
            for line in raw.decode("utf-8").splitlines()
            if line.strip() and not line.startswith("# ")
        ]
        versions.append(f"{f.name}:sha256:{hashlib.sha256(raw).hexdigest()[:16]}")
    return payloads, "+".join(versions)


def _load_artifact(artifact_dir: Path, ref: str) -> tuple[str | None, str | None]:
    digest = ref.rsplit(":", 1)[-1]
    path = artifact_dir / digest
    if not ref.startswith("artifact:sha256:") or not path.is_file():
        return None, None
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        return None, None  # tampered artifact
    return data.decode("utf-8"), digest


def _run_tests(
    tree: Path,
    tests: dict[str, str],
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    plan: TestPlan,
) -> UnitTestRun:
    plan.pack.prepare_test_dir(tree / SCRATCH)
    for name, source in tests.items():
        (tree / SCRATCH / name).write_text(source, "utf-8")
    spec = plan.sandbox_spec(tree, plan.command(SCRATCH), 120.0)
    result = runner(spec)
    usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
    return plan.parse(result)


# ---------- Gate 2 helpers: substitute payload literals in RED's test ----------


def _red_assertion_variants(
    red_src: str, corpus: list[str], category: str, plan: TestPlan
) -> dict[str, str]:
    """Today's Gate 2 input: RED's test with each corpus payload substituted."""
    variants: dict[str, str] = {}
    for i, payload in enumerate(corpus):
        mutated = checks_for(plan.language).mutate_test(red_src, payload, category)
        if mutated is not None:
            variants[plan.pack.test_file(f"mut_{i:03d}")] = mutated
    return variants


def _unobservable_reason(output: str) -> str | None:
    """Why the SQLi rule skipped, from its skip messages; None if it never said."""
    marker = sqli_oracle.UNOBSERVABLE + ": "
    for line in output.splitlines():
        if marker in line:
            return line.split(marker, 1)[1].strip(" '\"")[:120]
    return None


def page_doubt(output: str) -> str:
    """Task 116 (D-127): why a page whose attack did not run is still not a pass."""
    markup = re.search(r"^AUTOSP-SKIP autosp-page-markup: (.*)$", output, re.M)
    if markup and "AUTOSP-TEST" in output and '"status":"errors"' not in output:
        return (
            f"browser: {markup[1][:200]}. The fix may use a sanitizer that keeps harmless tags (a "
            "good fix); a human checks its settings"
        )
    problem = re.search(r'"status":"errors","message":"((?:[^"\\]|\\.)*)"', output)
    return f"browser: {problem[1][:300] if problem else 'the page could not be judged'}"


_SETUP_DIRS = frozenset(
    {"migrations", "migration", "migrate", "seeds", "seed", "seeders", "seeder", "alembic",
     "prisma"}
)  # fmt: skip


def setup_files(setup: tuple[tuple[str, ...], ...], changed: Iterable[str]) -> list[str]:
    """The changed files a repo's setup commands (Task 109) likely use: a path one of them names,
    anything below it, or a migration or seed folder. Such a fix could pass by changing the data
    the tests start from, so a person looks."""
    if not setup:
        return []
    named = set()
    for arg in (a for cmd in setup for a in cmd):
        path = PurePosixPath(arg.rpartition("=")[2])  # --migrations-path=db/migrations
        if path.parts and ".." not in path.parts and not path.is_absolute():
            named.add(path)
    return sorted(
        rel for rel in changed
        if (p := PurePosixPath(rel)) in named
        or named & set(p.parents)
        or _SETUP_DIRS & {part.lower() for part in p.parts[:-1]}
    )  # fmt: skip


def _gates_hold(gates: list[GateResult]) -> bool:
    """Gate 1 passed; Gate 2 passed, or all its variants ran and none failed or reached SQL."""
    g1, g2 = gates[0], gates[1]
    ran = re.match(r"variants=([1-9]\d*) ran=(\d+) failures=0 errors=0$", (*g2.details, "")[0])
    return g1.status == "pass" and (
        g2.status == "pass" or (g2.status == "n/a" and ran is not None and ran[1] == ran[2])
    )


# ---------- verifier ----------


def _worst(outcomes: list[VerificationOutcome]) -> VerificationOutcome:
    return min(outcomes, key=_PRECEDENCE.index) if outcomes else VO.VERIFIED_FIXED


def verify(
    finding: Finding,
    job: Job,
    original: Path,
    patch: BluePatch,
    regression: RegressionReport,
    *,
    red_test_ref: str,
    artifact_dir: Path,
    usage: UsageLog,
    runner: Runner = sandbox_run,
    scanner: ScannerConfig | None = None,
    plan: TestPlan | None = None,
) -> VerificationResult:
    if job.state is not State.RETEST:
        raise ValueError(f"job must be in RETEST, not {job.state}")
    plan = (plan or TestPlan()).for_finding(finding, original)
    checks = checks_for(plan.pack.id)
    red_file = plan.pack.test_file("red")
    transition(job, State.VERIFICATION)
    gates: list[GateResult] = []
    red_src, red_sha = _load_artifact(artifact_dir, red_test_ref)
    patch_sha = patch.digest()

    # Gate 1
    if red_src is None:
        gates.append(GateResult("gate1", "inconclusive", VO.INCONCLUSIVE, ["RED artifact missing"]))
    else:
        with job_workspace(prefix="autosp-g1o-") as ws:
            shutil.copytree(
                original, ws, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED)
            )
            on_orig = _run_tests(
                ws, {red_file: red_src}, runner, usage, job.job_id, finding.finding_id, plan
            )
        with job_workspace(prefix="autosp-g1p-") as ws:
            build_patched_tree(original, patch, ws)
            on_patch = _run_tests(
                ws, {red_file: red_src}, runner, usage, job.job_id, finding.finding_id, plan
            )
        detail = [
            f"original: ran={on_orig.ran} failures={on_orig.failures} errors={on_orig.errors}",
            f"patched: ran={on_patch.ran} failures={on_patch.failures} errors={on_patch.errors}",
        ]
        if not (on_orig.ran >= 1 and on_orig.failures >= 1 and on_orig.errors == 0):
            gates.append(
                GateResult(
                    "gate1",
                    "inconclusive",
                    VO.INCONCLUSIVE,
                    [*detail, "RED test no longer reproduces on original"],
                )
            )
        elif on_patch.all_passed and not (plan.page and on_patch.skipped):
            gates.append(GateResult("gate1", "pass", VO.VERIFIED_FIXED, detail))
        elif plan.page and not on_patch.failures:  # Task 116 (D-127): the attack did not run
            doubt = page_doubt(on_patch.output)
            gates.append(
                GateResult("gate1", "inconclusive", VO.NEEDS_HUMAN_REVIEW, [*detail, doubt])
            )
        else:
            gates.append(GateResult("gate1", "fail", VO.NOT_FIXED, detail))

    # Gate 2
    corpus, corpus_version = load_corpus(finding.category, checks.corpus_extra)
    variants: dict[str, str] = {}
    gate2_output = ""  # Task 119: what Gate 2's run says about the repo code it loaded (PHP)
    expected = 0  # how many variant tests must run
    gate2_rule = "red-assertions"
    if red_src is not None and finding.category == "CWE-79" and corpus:
        # D-041: XSS variants are judged by the code-owned, context-aware rule, not RED's asserts.
        gate2_rule = checks.xss_rule
        built = checks.xss_test(red_src, corpus)
        if built is not None:
            variants[plan.pack.test_file("gate2_oracle")], expected = built
    elif red_src is not None and finding.category == "CWE-78" and corpus:
        # D-055: judged by which processes would start and with what, not RED's assertions.
        gate2_rule = checks.cmdi_rule
        built = checks.cmdi_test(red_src, corpus)
        if built is not None:
            variants[plan.pack.test_file("gate2_cmdi")], expected = built
    elif red_src is not None:
        variants = _red_assertion_variants(red_src, corpus, finding.category, plan)
        expected = len(variants)
        sql_base = checks.mutate_test(red_src, sqli_oracle.MARK, finding.category)
        if finding.category == "CWE-89" and variants and sql_base is not None:
            # D-042: SQLi variants are judged by query shape, not RED's assertions.
            gate2_rule = checks.sql_rule
            pairs = [
                (p, m)
                for p in corpus
                if (m := checks.mutate_test(red_src, p, finding.category)) is not None
            ]
            sql = checks.sql_test(sql_base, pairs)
            src, expected = sql or ("", 0)  # no rule for this language: never a pass
            variants = {plan.pack.test_file("gate2_sqli"): src} if sql else {}
    if red_src is None:
        gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, ["RED artifact missing"]))
    elif plan.pack.payload_unused(red_src):  # D-045: never a pass
        gates.append(
            GateResult(
                "gate2", "n/a", VO.NEEDS_HUMAN_REVIEW, [f"rule={gate2_rule}", PAYLOAD_UNUSED]
            )
        )
    elif not corpus or not variants:
        gates.append(
            GateResult(
                "gate2",
                "n/a",
                VO.NEEDS_HUMAN_REVIEW,
                [
                    "no corpus or no substitutable payload literal"
                    if gate2_rule == "red-assertions"
                    else f"rule={gate2_rule}: RED's test has no call that takes PAYLOAD"
                ],
            )
        )
    else:
        with job_workspace(prefix="autosp-g2-") as ws:
            build_patched_tree(original, patch, ws)
            run = _run_tests(ws, variants, runner, usage, job.job_id, finding.finding_id, plan)
        gate2_output = run.output
        fallback: list[str] = []
        unreachable = False
        if plan.page:
            if not run.failures and (run.skipped or run.errors):
                unreachable, fallback = True, [page_doubt(run.output)]  # a human, never a pass
        elif gate2_rule in (checks.cmdi_rule, checks.xss_rule) and run.skipped:
            cmdi = gate2_rule == checks.cmdi_rule
            if run.skipped == expected and not (run.failures or run.errors):
                unreachable = True  # nothing observed for the harmless marker either
                fallback = [NO_PROCESS if cmdi else NO_OUTPUT]
            else:
                shape = "argv-shape" if cmdi else "markup-structure"
                fallback = [f"some variants skipped by the {shape} rule; cannot judge"]
        elif gate2_rule == checks.sql_rule and run.skipped:
            reason = _unobservable_reason(run.output)
            if reason is None or run.skipped != expected or run.failures or run.errors:
                fallback = ["some variants skipped by the query-shape rule; cannot judge"]
            elif not reason.startswith((NO_STATEMENTS, INTERPOLATED)):
                # D-045: SQL ran but the payload reached none of it -> the variants cannot reach
                # the code under test. Never fall back to equally hollow RED-assertion variants.
                unreachable = True
                fallback = [f"query-shape rule: {reason}", PAYLOAD_UNUSED]
            else:  # D-042 (a) / Task 060: today's Gate 2, and the record says why
                interpolated = reason.startswith(INTERPOLATED)
                gate2_rule = SQL_INTERPOLATED_RULE if interpolated else SQL_FALLBACK_RULE
                fallback = [f"query-shape rule not applicable: {reason}"]
                variants = _red_assertion_variants(red_src, corpus, finding.category, plan)
                expected = len(variants)
                with job_workspace(prefix="autosp-g2f-") as ws:
                    build_patched_tree(original, patch, ws)
                    run = _run_tests(
                        ws, variants, runner, usage, job.job_id, finding.finding_id, plan
                    )
        detail = [
            f"variants={expected} ran={run.ran} failures={run.failures} errors={run.errors}",
            f"rule={gate2_rule}",
            *fallback,
        ]
        code_rule = not gate2_rule.startswith("red-assertions")
        if unreachable:
            gates.append(GateResult("gate2", "n/a", VO.NEEDS_HUMAN_REVIEW, detail))
        elif fallback and gate2_rule in (checks.sql_rule, checks.cmdi_rule, checks.xss_rule):
            gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, detail))
        elif run.timed_out or run.ran < expected or (code_rule and run.errors and not plan.page):
            gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, detail))
        elif run.failures or run.errors:
            gates.append(GateResult("gate2", "fail", VO.NOT_FIXED, detail))
        else:
            gates.append(GateResult("gate2", "pass", VO.VERIFIED_FIXED, detail))

    # Gate 3
    scanner = scanner or load_scanner()
    rules = rules_for("javascript/browser" if plan.page else plan.language)

    verify = plan.on_node or plan.on_php  # Task 103: the files are checked in the container

    def scan_with(build: Callable[[Path], None], rule_dir: Path) -> Scan:
        return scan_tree(
            build, runner=runner, usage=usage, job_id=job.job_id,
            finding_id=finding.finding_id, scanner=scanner, rules=rule_dir, verify=verify,
        )  # fmt: skip

    problems = checks.audit_diff(original, patch, finding.category, scan_with)
    if plan.on_node:  # Task 104 (D-110): a pnpm repo's undeclared imports go to a human
        from autosp.verifier.javascript_checks import undeclared

        problems += undeclared(original, patch, red_src)
    functions: list[tuple[int, int]] | None = None
    fixed: dict[str, list[Token]] = {}
    if plan.on_php:  # Task 119 (D-130): what a fix may hold, read by PHP's own tokenizer
        reading = php_guard.check(
            original, patch, finding.category, image=plan.image, runner=runner,
            record=lambda r, spec: usage.record(SandboxUsage(
                job.job_id, finding.finding_id, STAGE, r.wall_seconds, float(spec.cpus)
            )),
            folder=plan.test_folder, supplied=plan.built_paths,
            loaded=php_runners.loaded(gate2_output),
        )  # fmt: skip
        problems = reading.problems
        functions = reading.functions.get(finding.location.rpartition(":")[0], [])
        fixed = {path: f.tokens for path, f in reading.after.items()}
    if touched := setup_files(plan.setup, patch.patched_files):  # Task 109 (D-116)
        problems.append((VO.NEEDS_HUMAN_REVIEW, f"the fix changes what the test setup uses: "
                         f"{', '.join(touched[:5])}"))  # fmt: skip
    if plan.build and (hits := touches_build(plan.build, original, patch.patched_files)):
        problems.append(
            (
                VO.NEEDS_HUMAN_REVIEW,
                f"the fix changes what the build uses or writes: {', '.join(hits[:5])}",
            )
        )  # fmt: skip  (Task 116, D-124)
    problems += [(VO.NEEDS_HUMAN_REVIEW, why) for why in regression.review]  # Task 116, D-125
    followed: list[str] = []
    if plan.follow_calls and not plan.page:  # Task 116, D-126: only ever a reason against the fix
        from autosp.node.flow import recheck

        flow = recheck(
            finding, original, patch, runner=runner, usage=usage, job_id=job.job_id
        )  # fmt: skip
        problems += flow.problems
        followed = flow.notes
    if plan.on_php:  # Task 120 (D-135): the same, always: it can only add reasons against the fix
        from autosp.php.flow import recheck as php_recheck

        flow = php_recheck(finding, original, patch, runner=runner, usage=usage, job_id=job.job_id)
        problems += flow.problems
        followed = flow.notes
    reg = regression.outcome
    scan = scanner_rescan(
        finding, original, patch, runner=runner, usage=usage, job_id=job.job_id, scanner=scanner,
        rules=rules, verify=verify, functions=functions,
        exact=plan.language in ("javascript", "php"),  # Task 111 (D-118), Task 119 (D-130)
    )  # fmt: skip
    g3_details = [
        f"regression={reg.value}",
        *regression.reasons,
        *(p for _, p in problems),
        *followed,
        *scan.details,
    ]
    g3_outcomes = [o for o, _ in problems] + [scan.outcome]
    if (
        plan.language in ("javascript", "php")
        and reg is RegressionOutcome.PASS
        and scan.status != "error"
        and _gates_hold(gates)
    ):
        # Task 115 (D-122), 119 (D-132): a strictly checked sort column goes to a human, never to
        # a pass
        hits_left = scan.record.get("finding_still_reported", [])
        hits_new = scan.record.get("new_error_hits", [])
        why = (
            php_allowlist.for_a_human(finding, fixed, problems, hits_left, hits_new)
            if plan.on_php
            else js_allowlist.for_a_human(finding, patch, problems, hits_left, hits_new)
        )
        if why:
            if gates[1].status != "pass":
                why.append(js_allowlist.NOT_REACHED)
            g3_details[1:1] = why
            g3_outcomes = [VO.NEEDS_HUMAN_REVIEW]
    if reg is RegressionOutcome.FAIL:
        g3_outcomes.append(VO.REGRESSION)
    elif reg is RegressionOutcome.INCONCLUSIVE:
        g3_outcomes.append(VO.INCONCLUSIVE)
    g3 = _worst(g3_outcomes)
    status = (
        "pass"
        if g3 is VO.VERIFIED_FIXED
        else ("inconclusive" if g3 in (VO.INCONCLUSIVE, VO.NEEDS_HUMAN_REVIEW) else "fail")
    )
    gates.append(GateResult("gate3", status, g3, g3_details))

    outcome = _worst([g.outcome for g in gates])
    result = VerificationResult(
        outcome=outcome,
        gates=gates,
        corpus_version=corpus_version,
        red_test_sha256=red_sha,
        patch_sha256=patch_sha,
        at=datetime.now(UTC).isoformat(),
        rescan=scan.record,
        gate2_rule=gate2_rule,
        tests_left_out=plan.left_out if plan else (),
    )
    job.verification = outcome
    finding.verification_record = record_json(result)

    if outcome is VO.VERIFIED_FIXED:
        transition(job, State.MERGE_REVIEW)
    elif outcome in (VO.NOT_FIXED, VO.REGRESSION):
        try:
            transition(job, State.REMEDIATION)
        except TransitionError:
            transition(job, State.ESCALATED)
    else:
        transition(job, State.ESCALATED)
    return result
