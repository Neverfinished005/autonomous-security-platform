# Task 017: dependency upgrades (SCA) as a vulnerability class

Status: DONE (2026-10-13); option (b) per D-012a. Pipeline wiring is a follow-up.
Window: Days 61-90. Depends on: 002, 009, 011.

## Goal
Remediate known-vulnerable Python dependencies by upgrading to a fixed version, verified by the
project's tests and a re-check of the lockfile. No LLM is needed for the upgrade itself.

## Files to touch
- src/autosp/ingest/sca.py (new; SCA SARIF/JSON from a scanner such as osv-scanner or Snyk Open
  Source, choice confirmed in the task; fixture-based, no new runtime dependency)
- src/autosp/remediate_deps.py (new; deterministic pin bump in requirements*.txt / lockfile)
- src/autosp/verifier/trigate.py (SCA verification profile)
- testapps/sca_app/ (new; pins a dependency version with a public advisory, vendored metadata only,
  no network at test time)
- tests/test_sca_loop.py (new)

## Acceptance criteria
- Reproduction for SCA = evidence that the vulnerable version is pinned (E1-equivalent, recorded as
  "static: vulnerable version pinned"); no exploit is run.
- Upgrade is the smallest version that the advisory lists as fixed; never a downgrade; never an
  unpinned range.
- Gate 1 = the vulnerable version is no longer resolvable from the pinned files; Gate 2 is recorded
  "N/A", never "pass"; Gate 3 = full regression must pass.
- Works offline in the sandbox (no package index access): upgrade candidates come from the finding
  data, and installing a new version is left to the customer's CI in v1.

## Decision needed
With Gate 2 N/A, today's verifier caps the outcome at NEEDS_HUMAN_REVIEW, which escalates and never
opens a PR. Options: (a) keep that, so SCA findings produce a report and an escalation only; or
(b) add an SCA verification profile where Gate 1 + Gate 3 can yield VERIFIED_FIXED, with the PR and
report stating "mutation gate not applicable to dependency upgrades". (b) is recommended; it changes
D-012's wording, so it needs your approval.

## Proof
`bash scripts/verify.sh` exits 0; tests cover a correct upgrade, a refused downgrade, an unpinned
range rejected, and a regression-breaking upgrade.

## Out of scope
Transitive-dependency resolution, reachability analysis, non-Python ecosystems.
