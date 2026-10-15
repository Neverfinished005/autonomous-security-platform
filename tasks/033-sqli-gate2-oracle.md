# Task 033: SQLi Gate 2 judged by a code-owned rule (query-shape invariance)

Status: DONE (2026-10-15; D-042, no-SQL fallback option (a); before/after in docs/reliability/2026-10-15-sqli-gate2.md).
Window: reliability for the design-partner pilot. Depends on: 010, 027, 031.

## Why
Since D-041, XSS Gate 2 uses a code-owned rule. SQLi Gate 2 still judges mutation variants with
**RED's own assertions**, which has the same weakness 027 found for XSS: a RED test that asserts
payload-specific text can reject a correct fix, and in principle a weak one could accept a bad
fix. The SQLi live runs so far all passed Gate 2 (18/18, e.g. the 2026-10-15 baseline, 4/4), so this
is a hardening task, not a fix for an observed failure. That's why it's measured before and after.

## The rule: the payload must never change the SQL that runs
A correct SQLi fix keeps untrusted input out of the SQL text: it travels only as a bound parameter.
So Gate 2 for CWE-89 checks query shape, not RED's assertions:

1. **Capture.** The generated test (our template, run in the sandbox) runs RED's test body with
   `sqlite3.connect` wrapped so every connection is created with a recording `Connection`/`Cursor`
   subclass. That records each statement's SQL text and its parameters as they're executed.
   RED's own `assert*` calls are removed from this copy (they decide Gate 1 only).
2. **Baseline.** Run once with a harmless marker as `PAYLOAD`, and record the statements.
3. **Variants.** Run once per corpus payload (cwe89.txt), recording the same way.
4. **Verdict.** A variant passes only if:
   - **the same statement texts ran, in the same order**, so the payload appeared only in bound
     parameters, never in SQL text;
   - **no `sqlite3` error was raised by a statement**, because a payload that breaks the SQL's
     syntax means it reached the SQL text;
   - **the payload text doesn't appear in any statement's SQL text**, even quoted or escaped. This is
     why a quote-doubling "escape" counts as not fixed: it's still string-built SQL.
5. **Recording:** the rule's version (`sqli-queryshape-v1`) goes into the verification record and
   the Gate 2 details, as with D-041.

**Gate 1 is unchanged:** RED's test with RED's assertions and RED's payload must fail on the
original and pass on the fix. **Recorded as D-042**, amending D-012 for CWE-89, and approved with
this brief.

## Decision needed: what if no query can be observed?
The capture covers Python's `sqlite3` (DB-API), which is what our testapps and RED's tests use. A
customer app on psycopg, an ORM over another driver, or an HTTP-only entry point would show **no
captured statements**. Options:
- **(a) Fall back to today's Gate 2** (RED-assertion variants), with the record and report stating
  `rule=red-assertions (no observable SQL)`, so the weaker check is never hidden. **I recommend
  (a):** it keeps today's coverage everywhere and makes the stronger rule visible where it applies.
- **(b) NEEDS_HUMAN_REVIEW**, which is stricter but would send every non-sqlite SQLi fix to a human.

Extending capture to psycopg/SQLAlchemy is a follow-up, not part of this task.

## Re-checking known-bad fixes (must still be rejected)
These already exist as fixtures in tests/test_verifier.py, and each is re-run through the full
verifier with the new rule:

| Bad fix | Today | Required with the rule |
|---|---|---|
| Denylist (`" or "` filter, still string-built) | NOT_FIXED | NOT_FIXED: payload in SQL text, statement differs |
| f-string query | NOT_FIXED (diff audit) | NOT_FIXED: the rule alone must also catch it, tested without the diff audit |
| Quote-doubling "escape" | NOT_FIXED (diff audit) | NOT_FIXED: the payload is in the SQL text |
| Early-return stub | REGRESSION | REGRESSION (Gate 3; the rule doesn't change it) |
| Removed public function | REGRESSION | REGRESSION |
| Correct parameterized query | VERIFIED_FIXED | VERIFIED_FIXED |

Plus:
- a RED test that asserts payload-specific text (the SQLi analogue of the 027 XSS case) with a
  correct fix: VERIFIED_FIXED under the rule;
- an app with no sqlite3 calls: falls back per the decision above, and says so.

## Before/after
Re-run the 5 SQLi free-tier runs: same model, testapps/sqli_app, the real Semgrep SARIF, no GitHub.
For every final patch, re-judge it under the **old** rule too, and report:
- verified fixes before and after;
- every case where the new rule passed something the old rule rejected, and why;
- every case where the new rule **rejected** something the old rule passed. For SQLi this is the
  more important direction: it would mean RED's assertions had let a weak fix through.

Results get added as a dated section in docs/reliability, labelled dev model, not for pricing.

## Files to touch
- src/autosp/verifier/sqli_oracle.py (new: test-body transform, recording connection, compare)
- src/autosp/verifier/trigate.py (CWE-89 Gate 2 via the rule, fallback per the decision)
- docs/decisions.md (D-042), docs/architecture.md
- tests/test_sqli_oracle.py (new), tests/test_verifier.py (known-bad table)

## Acceptance
- Every known-bad fix above keeps its outcome. Correct parameterized fixes verify even when RED's
  test asserts payload-specific text.
- A SQLi fix passes Gate 2 under the rule only if no payload ever reaches SQL text. Where no query
  can be observed, the fallback is applied and stated in the record and report.
- Gate 1 is unchanged, D-042 is recorded, and the rule version is in every record. No new
  dependency (stdlib `sqlite3`), no migration. Before/after numbers are committed.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Capture for drivers other than `sqlite3`, ORM-specific query building, and stored procedures.
