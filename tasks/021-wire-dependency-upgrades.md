# Task 021: wire dependency upgrades into the end-to-end pipeline and `run` command

Status: NOT STARTED, awaiting user approval.
Window: Days 61-90 follow-up (from Task 017). Depends on: 013, 017, 019.

## Goal
Let one `python -m autosp run` take osv-scanner output and carry each dependency finding through
the same persisted, audited flow as code findings: triage -> upgrade plan -> regression -> D-012a
verification -> PR (only if verified) -> human approval -> merge -> report.

## Files to touch
- src/autosp/pipeline.py (new `_process_dependency` path; dispatch by input type)
- src/autosp/cli.py (`--osv <file>` as an alternative to `--sarif`; `SCA` must be listed in
  `--cwes` to be remediated, same opt-in rule as other classes)
- src/autosp/triage.py (accept the `SCA` category under the same rules; no new rule types)
- tests/test_pipeline_sca.py (new; real sandbox + Postgres + fake GitHub)

## Acceptance criteria
- Scope check, ingest audit entry and triage decisions are recorded exactly as for SARIF input.
- No model is called for dependency findings (asserted with a model factory that fails if used).
- State path: CREATED -> SCOPE_VALIDATION -> INGESTION -> TRIAGE -> INVESTIGATION -> REMEDIATION ->
  TESTING -> RETEST -> VERIFICATION -> MERGE_REVIEW, persisted with audit entries; an
  `UpgradeRefused` plan goes INVESTIGATION -> CLOSED_INCONCLUSIVE with the refusal reason in the
  report.
- PR opens only for VERIFIED_FIXED under D-012a; the PR body says the mutation check does not apply
  and lists the checks that passed. No exercising test -> NEEDS_HUMAN_REVIEW -> ESCALATED, no PR.
- The PR record is saved, so the Task 019 webhook service completes and finalizes it unchanged.
- Cost entries are recorded (sandbox time only) and the report is written.

## Proof
`bash scripts/verify.sh` exits 0. End-to-end test: osv fixture -> sca_app -> PR opened -> signed
approval + merge webhooks through the service -> COMPLETED, finding verified, report written. Plus:
no-exercising-test repo escalates with no PR; range-pinned manifest closes inconclusive; the
failing model factory is never called.

## Out of scope
Lockfile formats other than requirements*.txt, transitive dependencies, installing the upgraded
package inside the sandbox (still validated by the customer's CI).
