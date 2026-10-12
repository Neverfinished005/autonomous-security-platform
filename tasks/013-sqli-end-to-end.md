# Task 013: SQLi end to end, from SARIF to human-approved merge

Status: CODE DONE (2026-10-12); real provider adapter + real-model run open.
Window: Days 31-60. Depends on: 002-012.

## Goal
One command runs the whole loop for a SQLi finding and produces an honest report. This is the
Days 31-60 exit criterion: one real finding end to end to a human-approved, verified outcome.

## New dependencies (approval needed)
- Real model provider adapter implementing `ModelClient`: Anthropic API over stdlib HTTP or the
  official `anthropic` SDK (decide in the task; state why). Model names and prices come from config
  (D-003). Requires a commercial API key, never the Claude Code subscription.

## Files to touch
- src/autosp/pipeline.py (new; deterministic orchestrator wiring Tasks 002-012)
- src/autosp/cli.py (new; `python -m autosp run --sarif <file> --repo <path> --project <id>`)
- src/autosp/agents/anthropic_client.py (new; used only when AUTOSP_MODEL_PROVIDER is set)
- src/autosp/report.py (new; Markdown + JSON report)
- tests/test_pipeline.py (new)

## Acceptance criteria
- Pipeline order is fixed in code: scope check -> ingest -> triage -> RED -> BLUE -> regression ->
  Tri-Gate -> PR + MERGE_REVIEW -> wait for approval/merge -> COMPLETED, with every step persisted and
  audited (Task 011). Models never choose the next step.
- Budgets enforced per finding: max 3 remediation attempts, wall-clock limit, token/cost ceiling from
  config. Exhaustion -> ESCALATED or unresolved, never a pass.
- Report includes: finding, evidence tier, RED test hash, patch diff hash, each gate's result, PR
  link, approver, cost_to_close by component, false-closure caveat, stated limitations, and no SOC 2
  or PCI "satisfaction" claims.
- CI runs the full pipeline with fake models, the real sandbox, real Postgres and the fake GitHub
  server, ending COMPLETED after a simulated approval and merge, and ESCALATED for a tampering
  model.
- A manual run with the real model adapter on testapps/sqli_app (and on a design-partner finding if
  one is signed) is recorded in PROGRESS.md with its measured cost.

## Proof
`bash scripts/verify.sh` exits 0 including the fake-model end-to-end test. Manual real-model run
evidence (report file + cost) pasted in PROGRESS.md.

## Out of scope
Queue/worker deployment and durable workflow engine (post-launch); multiple findings in parallel.
