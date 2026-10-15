# Task 034: pilot evidence pack (one summary across a tenant's assessments)

Status: DONE (2026-10-15; approved as recommended: summary + per-fix table in one file, all
assessments by default, Markdown + JSON).
Window: design-partner pilot. Depends on: 015, 018, 024, 028, 029, 032.

## Why
- Today each job has a report, and each assessment has an export (015).
- A pilot partner, or the founder in a pilot review, needs **one document per tenant** that answers:
  - what autosp fixed and how each fix was verified;
  - what it didn't fix, and why;
  - whether verified fixes held up under human audit;
  - what the evidence doesn't prove.
- That document is the main artefact for converting a pilot. It has to be honest by construction,
  like the per-job report.

## What it contains
`python -m autosp evidence-pack --tenant <uuid> [--since YYYY-MM-DD] [--until YYYY-MM-DD]`
writes `artifacts/evidence/<tenant>-<date>.md` and `.json`. Everything is read through a tenant
session (RLS). There are no model calls and no writes except one audit entry recording that the
pack was generated (with its content hash).

1. **Scope:**
   - the assessments included (ids, dates, repositories);
   - the scanner inputs and their sha256;
   - the authorization basis recorded for each;
   - the date range;
   - the generation time.
2. **Headline numbers**, each with its denominator:
   - findings ingested;
   - suppressed, with reasons grouped and none hidden;
   - attempted;
   - verified and merged;
   - escalated;
   - closed inconclusive.
   Split by class (SQLi, XSS, IDOR, dependency).
3. **Fixes verified** (one row each): finding, class, location, PR link, approver, merge commit,
   evidence tier, Gate 1/2/3 status, Gate 2 rule version (including the D-042 fallback, shown as
   such), scanner re-scan result, and retention status (032: regression-test PR opened, merged, or
   not opened with the reason).
4. **Escalations and why.** Grouped by a fixed reason category, each listing its jobs and the
   recorded reason text:
   - no reproduction (RED E0/E1, with the tool log from the `red.completed` entry);
   - BLUE produced no acceptable patch;
   - NOT_FIXED after the retry budget;
   - REGRESSION;
   - NEEDS_HUMAN_REVIEW (e.g. Gate 2 n/a, no single dependency version);
   - budget exceeded;
   - rejected by a human.
5. **False-closure audit status**, from `false_closure.summary`:
   - sampled, audited, pending and false closures found;
   - the rate with its 95% interval, or "sample too small to state a rate" below 10 audited;
   - the pending jobs listed, so the reader can see what hasn't been checked yet.
6. **Cost:** totals per class and per verified fix when priced. Dev-model usage is shown as
   "dev model, not for pricing" and never as $0.
7. **Audit chain:** the tenant's `verify_chain` result and head hash. A broken chain is printed
   first and makes the command exit non-zero (as 015 does).
8. **Honest limitations.** Always present, generated from the data where possible:
   - the classes and the language covered (Python only);
   - Gate 2 fallback counts (how many SQLi fixes used RED's assertions because no SQL was
     observable);
   - the false-closure sample size;
   - free-tier or dev-model runs, if any;
   - "verification covers the tested scope only";
   - "supports evidence for a security review; it is not a compliance attestation".

## Decisions needed
- **(1) Granularity:** the summary plus a per-fix appendix table in one file, or the summary only
  with links to job reports. I recommend the **summary plus appendix**: it's one file that's easy to
  send, and the per-fix row is short.
- **(2) Default range:** all of a tenant's assessments unless `--since/--until` is given. I recommend
  all, so nothing is left out by default.
- **(3) Format:** Markdown and JSON now, with PDF later if partners ask. Markdown converts cleanly,
  and no new dependency is needed.

## Files to touch
- src/autosp/evidence_pack.py (new: queries, grouping, rendering)
- src/autosp/cli.py (`evidence-pack`)
- src/autosp/report.py (reuse LIMITATIONS and gate2_rule_lines)
- docs/architecture.md, README (command)
- tests/test_evidence_pack.py (new)

## Tests (real Postgres, fake GitHub, no model)
- A tenant with verified, escalated (each reason category), inconclusive and suppressed jobs across
  two assessments: every job appears exactly once, in the right section, and the counts add up to
  findings ingested.
- Another tenant's data never appears (RLS).
- False-closure block: below 10 audited shows no rate. Pending jobs are listed. A recorded
  false_closure is shown in the fix's row.
- A Gate 2 fallback fix is labelled, and counted in the limitations.
- Dev-model usage is never shown as $0. A broken chain gives exit non-zero, with the chain reported
  first.
- The pack contains no secrets, no file contents and no payload bodies, only ids, hashes, reason
  text and tool-log lines.
- Generation writes one audit entry with the content hash.

## Acceptance
- One command produces the pack for any tenant.
- Every number has a denominator, and every escalation has its recorded reason. Limitations are
  always present.
- No migration and no model calls. `bash scripts/verify.sh` exits 0; pushed via push.sh with CI
  green.
