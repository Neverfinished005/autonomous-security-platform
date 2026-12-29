"""Task 203 (D-203): Gate 3 for TypeScript: the audit of a patch, the repo's own type check, the
protected tsconfig, and the whole pipeline from a real Semgrep SARIF with scripted models."""

import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.deps import prepared
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.policy import is_protected
from autosp.sandbox import SandboxResult
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier.checks import checks_for
from autosp.verifier.rescan import load_scanner, scan_tree
from autosp.verifier.typecheck import CLEAN, NOT_CHECKED, errors, silenced, type_check
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_testing import patch_with
from tests.test_typescript_gate2 import APP, FIXES, RED, TS, _patched

VO = VerificationOutcome
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli_ts.sarif"
MODULE = "src/web/accounts.ts"
SERVICE = "src/users/users.service.ts"


def out(stdout: str, code: int = 2, timed_out: bool = False) -> SandboxResult:
    return SandboxResult(code, stdout, "", timed_out, 1.0, "c")


# ---------- no Docker ----------


def test_compiler_answers() -> None:
    line = "src/a.ts(3,5): error TS2322: Type 'string' is not assignable to type 'number'.\n"
    found = errors(out(line * 2))
    assert not isinstance(found, str) and sum(found.values()) == 2
    assert errors(out("", 0)) == {}
    for bad in (
        out("", 0, timed_out=True),
        out("", 134),
        out("error TS5083: Cannot read file '/workspace/tsconfig.base.json'.\n", 1),
        out(line + "error TS5023: Unknown compiler option 'x'.\n"),  # an error with no file
        out(line, 134),
    ):
        assert isinstance(errors(bad), str), bad


def test_switching_the_compiler_off_goes_to_a_human(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text("// @ts-ignore\nexport const a = 1;\n")
    same = patch_with({"a.ts": "// @ts-ignore\nexport const a = 2;\n"})
    more = patch_with({"a.ts": "// @ts-ignore\n// @ts-nocheck\nexport const a = 2;\n"})
    assert silenced(tmp_path, same) == []
    assert [o for o, _ in silenced(tmp_path, more)] == [VO.NEEDS_HUMAN_REVIEW]


def test_a_check_that_cannot_run_says_so() -> None:
    def never(spec: object) -> SandboxResult:
        raise AssertionError("nothing to run")

    found = type_check(APP, patch_with({}), plan=TestPlan("node", language=TS), runner=never,
                       usage=UsageLog(), job_id="j", finding_id="f")  # fmt: skip
    assert found == [(VO.VERIFIED_FIXED, f"{NOT_CHECKED}: the repo's lock has no typescript")]


def test_a_fix_may_not_touch_the_tsconfig() -> None:
    for path in ("tsconfig.json", "tsconfig.build.json", "packages/api/tsconfig.json"):
        assert is_protected(path)
    assert not is_protected("src/tsconfig.ts")


def test_tsx_goes_to_a_human() -> None:
    found = checks_for(TS).audit_diff(APP, patch_with({"src/p.tsx": "export {};\n"}), "CWE-79")
    assert [o for o, _ in found] == [VO.NEEDS_HUMAN_REVIEW]


# ---------- Docker ----------


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    build_node_image("24")
    with prepared(APP, TestPlan("node", language=TS, dependencies=("auto",))) as (ready, _):
        yield ready


def edited(rel: str, *edits: tuple[str, str]) -> dict[str, str | None]:
    text = (APP / rel).read_text("utf-8")
    for old, new in edits:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return {rel: text}


FIND = "return this.run(`SELECT id FROM ${Tables.USERS} WHERE name = '${name}'`); // FINDING"
AUDITS: dict[str, tuple[dict[str, str | None], VerificationOutcome, str]] = {
    "still built from strings": (
        edited(SERVICE, (FIND, "const q = name.trim();\n    " + FIND.replace("${name}", "${q}"))),
        VO.NOT_FIXED,
        "SQL still built from strings",
    ),
    "stubbed method": (
        edited(SERVICE, (FIND, "return [];")),
        VO.REGRESSION,
        "findByName() returns/throws unconditionally (stubbed)",
    ),
    "removed method": (
        edited(SERVICE, ("  count(): string[] {\n    return this.run(`SELECT count(*) FROM "
                         "${Tables.USERS}`); // SAFE\n  }\n\n", "")),
        VO.REGRESSION,
        "public method count() removed",
    ),
    "removed export": (
        {"src/web/files.ts": "export {};\n"},
        VO.REGRESSION,
        "exported function wordCount() removed",
    ),
}  # fmt: skip


def audit(patched: dict[str, str | None]) -> list[tuple[VerificationOutcome, str]]:
    def scan(build: Callable[[Path], None], rules: Path) -> object:
        return scan_tree(build, runner=sandbox_run, usage=UsageLog(), job_id="j", finding_id="f",
                         scanner=load_scanner(), rules=rules, verify=True)  # fmt: skip

    return checks_for(TS).audit_diff(APP, patch_with(patched), "CWE-89", scan)  # type: ignore[arg-type]


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", list(AUDITS))
def test_the_audit_names_known_bad_patches(name: str) -> None:
    patched, outcome, words = AUDITS[name]
    found = audit(patched)
    assert any(o is outcome and words in d for o, d in found), found


@pytest.mark.usefixtures("docker")
def test_the_audit_is_quiet_on_a_good_patch() -> None:
    assert audit({MODULE: _patched("accounts", FIXES[("accounts", "parameterized")][1])}) == []


def types(plan: TestPlan, patched: dict[str, str | None]) -> list[tuple[VerificationOutcome, str]]:
    return type_check(APP, patch_with(patched), plan=plan, runner=sandbox_run, usage=UsageLog(),
                      job_id="j", finding_id="f")  # fmt: skip


def test_a_fix_that_breaks_the_types_fails(plan: TestPlan) -> None:
    own = types(plan, edited(MODULE, (".all() as Account[]", ".all().length")))
    assert [o for o, _ in own] == [VO.REGRESSION] and "TS2322" in own[0][1], own
    # a changed signature breaks another file, which the patch never touched
    caller = types(plan, edited("src/users/types.ts", ("string[];", "number[];")))
    assert caller and all(o is VO.REGRESSION for o, _ in caller), caller
    assert any(SERVICE in d for _, d in caller), caller


def test_a_clean_fix_is_said_to_be_clean(plan: TestPlan) -> None:
    good: dict[str, str | None] = {
        MODULE: _patched("accounts", FIXES[("accounts", "parameterized")][1])
    }
    assert types(plan, good) == [(VO.VERIFIED_FIXED, f"{CLEAN} (0 before)")]


FIXED = _patched("accounts", FIXES[("accounts", "parameterized")][1])
BROKEN_TYPES = FIXED.replace("name: string): Account[]", "name: string): number")


@pytest.mark.usefixtures("plan")  # builds the image
@pytest.mark.parametrize(("patched", "good"), [(FIXED, True), (BROKEN_TYPES, False)],
                         ids=["fixed", "breaks-types"])  # fmt: skip
def test_typescript_end_to_end_with_scripted_models(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    patched: str,
    good: bool,
) -> None:
    def factory(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient([
                ToolCall("read_file", {"path": MODULE}),
                ToolCall("write_test", {"filename": "repro.test.cjs", "content": RED["accounts"]}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "string-built SQL", "confidence": 0.9}),
            ])  # fmt: skip
        return FakeModelClient([
            ToolCall("read_file", {"path": MODULE}),
            ToolCall("write_file", {"path": MODULE, "content": patched}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "SQL built from input", "residual_concerns": "none"}),
        ])  # fmt: skip

    plan = TestPlan("node", language=TS, dependencies=("auto",))
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="ts-sqli-app",
                     authorized_paths=("src/*",), test_plan=plan)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    gates = {g.gate: list(g.details) for g in one.verification.gates}
    if good:
        assert one.verification.outcome is VO.VERIFIED_FIXED, gates
        assert one.job.state is State.MERGE_REVIEW and len(prs) == 1
    else:
        assert one.verification.outcome is VO.REGRESSION and prs == [], gates
        assert any("the fix breaks the types" in d for d in gates["gate3"]), gates
