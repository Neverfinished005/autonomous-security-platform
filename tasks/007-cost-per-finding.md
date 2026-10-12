# Task 007: cost-per-finding instrumentation

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 001; consumes usage events from 005 and 006.

## Goal
A cost ledger that turns every model call and sandbox run into a cost entry from the very first run, and
sets `Finding.cost_to_close` when a finding reaches a terminal outcome.

## Files to touch
- src/autosp/cost.py (new)
- config/model_prices.toml (new): $/M input and output tokens per model, with an "as of" date. No prices
  hard-coded in code (D-003).
- tests/test_cost.py (new)

## Acceptance criteria
- Ledger entry kinds: llm (model, tokens in/out, cached tokens), sandbox (cpu-seconds, wall-seconds) and
  human (review minutes, entered later). Each entry carries finding_id, job_id, stage and timestamp.
- `cost_to_close` is the sum of a finding's entries, reported by component and set only at a terminal
  state. Retries and failed attempts are included, not hidden.
- A model missing from the price table gives an entry with cost None and a flag, never priced as 0.
- Prices load from config/model_prices.toml with stdlib `tomllib`; changing a price needs no code change.
- A per-assessment summary (count, total, mean and max per finding) can be produced from the ledger.

## Proof
`bash scripts/verify.sh` exits 0. A test replays the usage events from a Task 005/006 fake run and
asserts the computed total and per-component breakdown.
