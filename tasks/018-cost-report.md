# Task 018: cost report across runs

Status: NOT STARTED, awaiting user approval.
Window: Days 61-90. Depends on: 007, 011, 013.

## Goal
Turn the recorded cost entries into the numbers pricing decisions need (D-014): cost per finding,
per outcome and per stage, across all assessments so far.

## Files to touch
- src/autosp/cost_report.py (new; SQL aggregation over cost_entries / findings / jobs)
- src/autosp/cli.py (new `costs` subcommand)
- scripts/benchmark.sh (new; runs the pipeline over the test apps N times with a given model
  factory, so 20-30 assessments can be produced on demand)
- tests/test_cost_report.py (new; real Postgres)

## Acceptance criteria
- `python -m autosp costs --tenant T [--since DATE] --out DIR` writes CSV + Markdown with: count,
  total, mean, median, p90 and max cost per finding; split by final outcome (verified, unresolved,
  inconclusive, escalated) and by stage (red, blue, testing, verifier, human).
- Findings with unpriced entries are counted separately and excluded from averages, never treated
  as $0.
- Shows cost per verified fix (total spend including failed attempts / verified fixes), the number
  pricing is based on.
- The benchmark script refuses to run without an explicit model factory and a spend ceiling.

## Proof
`bash scripts/verify.sh` exits 0; tests seed known cost entries and assert every aggregate.

## Out of scope
Billing, invoices, customer-facing pricing pages.
