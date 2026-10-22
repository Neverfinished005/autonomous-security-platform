# Task 039: Gate 2 must never pass without exercising a variant (D-045)

Status: DONE (2026-10-22; re-check and re-runs in docs/reliability/2026-10-22-hollow-gate2-recheck.md;
6 jobs closed REJECTED, founder-approved; IDOR re-run 5/5).

## The bug (found in the Task 038 baseline, SQLi run 1)
- RED's test set `PAYLOAD = "'; DROP TABLE users; --"` but called `find_user(conn, "' OR 1=1 --")`
  with a hard-coded string. Gate 2 substitutes each corpus payload through `PAYLOAD`, so all 18
  variants ran the same fixed input.
- The query-shape rule (D-042) correctly saw that the payload reached no statement, but it **fell
  back** to RED-assertion variants. Those were equally hollow and "passed" 18/18.
- The record's label was also wrong: it said `red-assertions (no observable SQL)`, but SQL *was*
  observed; the payload just never reached it.
- The fix in that run was correct (parameterized), but Gate 2 proved nothing. A verified fix must
  never rest on a gate that tested nothing.

## Change
1. **A static check before any Gate 2 run (all classes):** RED's test assigns `PAYLOAD` at module
   level but never reads it. In that case Gate 2 is **n/a, NEEDS_HUMAN_REVIEW**, with the reason
   "payload not used by RED's test: Gate 2's variants cannot reach the code under test". The job then
   escalates; it can never be VERIFIED_FIXED.
   - This covers SQLi and IDOR, which use RED-assertion variants.
   - XSS already ends up n/a for such a test (no call takes `PAYLOAD`); it now gets this clearer
     reason too.
2. **The SQLi query-shape rule's runtime check:**
   - **"Payload not seen in any statement"** (statements were captured, but the marker reached none
     of them) now gives **NEEDS_HUMAN_REVIEW**, not the fallback. The variants can't reach the code
     under test.
   - **Only "no sqlite3 statement captured"** keeps the D-042 (a) fallback, with the label
     `red-assertions (no observable SQL)`. Rule 1 still applies first, so the fallback's variants do
     use `PAYLOAD`.
3. **RED is told at E2 time,** like the Task 037 nudge. When RED calls `finish` and its test assigns
   `PAYLOAD` without using it, the finish is deferred **once** with: "your test defines PAYLOAD but
   never uses it; pass PAYLOAD to the code under test (autosp substitutes attack variants through
   it), or call finish again to stop".
   - It uses the same step budget, and the tool log records `finish: deferred (PAYLOAD not used)`.
   - It is independent of the "does not fail yet" deferral: each can fire once.
4. **D-045** records this, amending D-042 and D-012.

## Re-check of existing records
- Scan every verification record in the dev database, and every report JSON under artifacts/.
- For each record where Gate 2 passed, load RED's test by its hash and apply rule 1. Also flag
  SQLi records whose fallback reason was "payload not seen".
- Report every hit: the job, the state, whether it was merged, and whether its record needs
  correcting.
- **Records are not changed without the founder's approval.** Corrections are append-only, as with
  the overstated 027 job.

## Tests
- **Unit:** a test with PAYLOAD assigned but unused gives Gate 2 n/a / NEEDS_HUMAN_REVIEW for SQLi,
  IDOR and XSS, never a pass, and the outcome is never VERIFIED_FIXED.
- **Query-shape rule:**
  - a test whose payload reaches no captured statement gives NEEDS_HUMAN_REVIEW, with that reason;
  - an app with no sqlite3 at all still falls back, with the label "no observable SQL";
  - the SQLi run 1 test itself (copied as a fixture) is not verified.
- **RED:** an unused PAYLOAD causes one deferral and a revised test reaches E2. A second finish is
  accepted. A test that uses PAYLOAD isn't deferred.
- **Known-bad fixes still rejected** (denylist, f-string, quote-doubling, stub), and correct fixes
  still verify. These are the existing tests, re-run.

## Measurement
Re-run the 5 SQLi free-tier runs (`--scan`, testapps/sqli_app, dev model), and report verified
counts, deferrals and any Gate 2 n/a.

## Acceptance
- No path lets Gate 2 pass when the variants can't reach the code under test.
- Fallback labels state their real reason. The re-check results are reported.
- The known-bad fixes stay rejected. `bash scripts/verify.sh` exits 0; pushed via push.sh with CI
  green.
