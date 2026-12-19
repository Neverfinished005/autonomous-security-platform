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

import ast
import hashlib
import json
import shutil
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.models import Finding, VerificationOutcome
from autosp.payload import payload_unused
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, TransitionError, transition
from autosp.testing import RegressionOutcome, RegressionReport, build_patched_tree
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier import sqli_oracle
from autosp.verifier.rescan import ScannerConfig
from autosp.verifier.rescan import rescan as scanner_rescan
from autosp.verifier.xss_oracle import ORACLE_VERSION, build_oracle_test
from autosp.workspace import EXCLUDED

STAGE = "verifier"
SCRATCH = "autosp_verify"
CORPUS_DIR = Path(__file__).parent / "payloads"
SQL_SINKS = frozenset({"execute", "executemany", "executescript", "raw"})
_SQL_HINTS = ("'", '"', "--", " or ", " union ", ";")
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
# Fallback substitution hints when RED's test has no PAYLOAD constant (older SQLi tests only).
CLASS_HINTS: dict[str, tuple[str, ...]] = {"CWE-89": _SQL_HINTS}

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


def load_corpus(cwe: str) -> tuple[list[str], str]:
    path = CORPUS_DIR / f"{cwe.lower().replace('-', '')}.txt"
    if not path.is_file():
        return [], "none"
    raw = path.read_bytes()
    payloads = [
        line
        for line in raw.decode("utf-8").splitlines()
        if line.strip() and not line.startswith("# ")
    ]
    return payloads, f"{path.name}:sha256:{hashlib.sha256(raw).hexdigest()[:16]}"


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
    (tree / SCRATCH).mkdir(exist_ok=True)
    (tree / SCRATCH / "__init__.py").write_text("", "utf-8")
    for name, source in tests.items():
        (tree / SCRATCH / name).write_text(source, "utf-8")
    spec = plan.sandbox_spec(tree, plan.command(SCRATCH), 120.0)
    result = runner(spec)
    usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
    return plan.parse(result)


# ---------- Gate 2 helpers: substitute payload literals in RED's test ----------


class _Substitute(ast.NodeTransformer):
    """Replace string literals whose text contains any of `hints` with the payload."""

    def __init__(self, payload: str, hints: tuple[str, ...]) -> None:
        self.payload = payload
        self.hints = hints
        self.count = 0

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str) and any(h in node.value.lower() for h in self.hints):
            self.count += 1
            return ast.copy_location(ast.Constant(self.payload), node)
        return node


def _payload_constant(tree: ast.Module) -> ast.Assign | None:
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "PAYLOAD"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node
    return None


def mutate_test(source: str, payload: str, hints: tuple[str, ...] = _SQL_HINTS) -> str | None:
    """Substitute `payload` into RED's test.

    Preferred: a module-level `PAYLOAD = "..."` constant is replaced and nothing else changes.
    Fallback (older RED tests): string literals containing class hints are replaced.
    """
    tree = ast.parse(source)
    if (target := _payload_constant(tree)) is not None:
        target.value = ast.copy_location(ast.Constant(payload), target.value)
        return ast.unparse(ast.fix_missing_locations(tree))
    if not hints:
        return None
    sub = _Substitute(payload, hints)
    new = sub.visit(tree)
    if sub.count == 0:
        return None
    return ast.unparse(ast.fix_missing_locations(new))


def _red_assertion_variants(red_src: str, corpus: list[str], category: str) -> dict[str, str]:
    """Today's Gate 2 input: RED's test with each corpus payload substituted."""
    variants: dict[str, str] = {}
    for i, payload in enumerate(corpus):
        mutated = mutate_test(red_src, payload, CLASS_HINTS.get(category, ()))
        if mutated is not None:
            variants[f"test_mut_{i:03d}.py"] = mutated
    return variants


def _unobservable_reason(output: str) -> str | None:
    """Why the SQLi rule skipped, from its skip messages; None if it never said."""
    marker = sqli_oracle.UNOBSERVABLE + ": "
    for line in output.splitlines():
        if marker in line:
            return line.split(marker, 1)[1].strip(" '\"")[:120]
    return None


# ---------- Gate 3 helpers: static diff audit ----------


@dataclass(frozen=True)
class _Function:
    name: str  # qualified: "find", "UserRepo.find", "outer.inner"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    public: bool  # callers outside the file may use it; never true inside another function
    nested: bool  # a method, or a function inside a function


def _functions(source: str) -> dict[str, _Function]:
    """Every function in the file, methods and nested functions included (Task 062).

    A name defined more than once in one scope (a property and its setter, if/else variants) gets
    a "#2" key, so a later definition never hides an earlier one.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    found: dict[str, _Function] = {}

    def visit(parent: ast.AST, prefix: str, public: bool) -> None:
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                name = prefix + node.name
                key, count = name, 1
                while key in found:
                    count += 1
                    key = f"{name}#{count}"
                is_public = public and not node.name.startswith("_")
                found[key] = _Function(name, node, is_public, nested=bool(prefix))
                visit(node, f"{name}.", False)
            elif isinstance(node, ast.ClassDef):
                visit(node, f"{prefix}{node.name}.", public and not node.name.startswith("_"))
            else:
                visit(node, prefix, public)

    visit(tree, "", True)
    return found


def _first_statement(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.stmt | None:
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]  # skip docstring
    return body[0] if body else None


def _is_constant_value(node: ast.expr | None) -> bool:
    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return not node.elts
    return isinstance(node, ast.Dict) and not node.keys


def _starts_constant(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """The first statement already raises or returns a constant."""
    first = _first_statement(fn)
    return isinstance(first, ast.Raise) or (
        isinstance(first, ast.Return) and _is_constant_value(first.value)
    )


def _returns_only_constants(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    return bool(returns) and all(_is_constant_value(r.value) for r in returns)


def _is_string_built(node: ast.AST | None) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _string_built_sql(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    built_names = {
        t.id
        for n in ast.walk(fn)
        if isinstance(n, ast.Assign) and _is_string_built(n.value)
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    lines: list[int] = []
    for n in ast.walk(fn):
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in SQL_SINKS
            and n.args
        ):
            arg = n.args[0]
            if _is_string_built(arg) or (isinstance(arg, ast.Name) and arg.id in built_names):
                lines.append(n.lineno)
    return lines


def _unescaped_html(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    """Lines where a parameter is placed directly into a concatenated or f-string (CWE-79)."""
    params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    lines: list[int] = []
    for n in ast.walk(fn):
        operands: tuple[ast.expr, ...]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            operands = (n.left, n.right)
        elif isinstance(n, ast.JoinedStr):
            operands = tuple(v.value for v in n.values if isinstance(v, ast.FormattedValue))
        else:
            continue
        if any(isinstance(o, ast.Name) and o.id in params for o in operands):
            lines.append(n.lineno)
    return sorted(set(lines))


def audit_diff(
    original: Path, patch: BluePatch, category: str = "CWE-89"
) -> list[tuple[VerificationOutcome, str]]:
    problems: list[tuple[VerificationOutcome, str]] = []
    for rel, new_src in sorted(patch.patched_files.items()):
        if not rel.endswith(".py"):
            continue
        old_path = original / rel
        old_src = old_path.read_text("utf-8") if old_path.is_file() else ""
        old_fns = _functions(old_src)
        if new_src is None:
            for gone in old_fns.values():
                if gone.public:
                    problems.append(
                        (VO.REGRESSION, f"{rel}: file with public {gone.name}() deleted")
                    )
            continue
        new_fns = _functions(new_src)
        for key, gone in old_fns.items():
            if gone.public and key not in new_fns:
                problems.append((VO.REGRESSION, f"{rel}: public function {gone.name}() removed"))
        for key, function in new_fns.items():
            fn = function.node
            before = old_fns.get(key)
            old = before.node if before is not None else None
            if old is not None and ast.dump(old) == ast.dump(fn):
                continue  # unchanged function
            stubbed = (
                old is not None
                and _returns_only_constants(fn)
                and not (_returns_only_constants(old))
            )
            constant_first = _starts_constant(fn)
            if function.nested:
                # A new or already constant method is normal (an exception's __str__, an interface
                # method); only turning a working one into a constant is a stub.
                constant_first = constant_first and old is not None and not _starts_constant(old)
            if constant_first or stubbed:
                problems.append(
                    (
                        VO.REGRESSION,
                        f"{rel}: {function.name}() returns/raises unconditionally (stubbed)",
                    )
                )
            if category == "CWE-89":
                for line in _string_built_sql(fn):
                    problems.append((VO.NOT_FIXED, f"{rel}:{line}: SQL still built from strings"))
            if category == "CWE-79":
                for line in _unescaped_html(fn):
                    problems.append(
                        (VO.NOT_FIXED, f"{rel}:{line}: HTML built from unescaped input")
                    )
    return list(dict.fromkeys(problems))  # a nested function's line is also in its parent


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
    plan = plan or TestPlan()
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
                ws, {"test_red.py": red_src}, runner, usage, job.job_id, finding.finding_id, plan
            )
        with job_workspace(prefix="autosp-g1p-") as ws:
            build_patched_tree(original, patch, ws)
            on_patch = _run_tests(
                ws, {"test_red.py": red_src}, runner, usage, job.job_id, finding.finding_id, plan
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
        elif on_patch.all_passed:
            gates.append(GateResult("gate1", "pass", VO.VERIFIED_FIXED, detail))
        else:
            gates.append(GateResult("gate1", "fail", VO.NOT_FIXED, detail))

    # Gate 2
    corpus, corpus_version = load_corpus(finding.category)
    variants: dict[str, str] = {}
    expected = 0  # how many variant tests must run
    gate2_rule = "red-assertions"
    if red_src is not None and finding.category == "CWE-79" and corpus:
        # D-041: XSS variants are judged by the code-owned, context-aware rule, not RED's asserts.
        gate2_rule = ORACLE_VERSION
        built = build_oracle_test(red_src, corpus)
        if built is not None:
            variants["test_gate2_oracle.py"], expected = built
    elif red_src is not None:
        variants = _red_assertion_variants(red_src, corpus, finding.category)
        expected = len(variants)
        sql_base = mutate_test(red_src, sqli_oracle.MARK, CLASS_HINTS.get(finding.category, ()))
        if finding.category == "CWE-89" and variants and sql_base is not None:
            # D-042: SQLi variants are judged by query shape, not RED's assertions.
            gate2_rule = sqli_oracle.ORACLE_VERSION
            pairs = [
                (p, m)
                for p in corpus
                if (m := mutate_test(red_src, p, CLASS_HINTS["CWE-89"])) is not None
            ]
            src, expected = sqli_oracle.build_oracle_test(sql_base, pairs)
            variants = {"test_gate2_sqli.py": src}
    if red_src is None:
        gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, ["RED artifact missing"]))
    elif payload_unused(red_src):  # D-045: a Gate 2 that cannot exercise the code never passes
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
        fallback: list[str] = []
        unreachable = False
        if gate2_rule == sqli_oracle.ORACLE_VERSION and run.skipped:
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
                variants = _red_assertion_variants(red_src, corpus, finding.category)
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
        elif fallback and gate2_rule == sqli_oracle.ORACLE_VERSION:
            gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, detail))
        elif run.timed_out or run.ran < expected or (code_rule and run.errors):
            gates.append(GateResult("gate2", "inconclusive", VO.INCONCLUSIVE, detail))
        elif run.failures or run.errors:
            gates.append(GateResult("gate2", "fail", VO.NOT_FIXED, detail))
        else:
            gates.append(GateResult("gate2", "pass", VO.VERIFIED_FIXED, detail))

    # Gate 3
    problems = audit_diff(original, patch, finding.category)
    reg = regression.outcome
    scan = scanner_rescan(
        finding, original, patch, runner=runner, usage=usage, job_id=job.job_id, scanner=scanner
    )
    g3_details = [
        f"regression={reg.value}",
        *regression.reasons,
        *(p for _, p in problems),
        *scan.details,
    ]
    g3_outcomes = [o for o, _ in problems] + [scan.outcome]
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
    )
    job.verification = outcome
    finding.verification_record = json.dumps(asdict(result), sort_keys=True)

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
