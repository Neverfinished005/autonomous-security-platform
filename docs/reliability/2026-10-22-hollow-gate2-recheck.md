# Re-check: verified fixes whose Gate 2 never exercised a variant (Task 039, D-045), 2026-10-22

**Dev model (Gemini free tier), not for pricing (D-038).**

## Method
1. Every stored RED test (the 117 content-addressed artifacts under `artifacts/`) was checked for
   the D-045 condition: `PAYLOAD` assigned but never read.
2. Each hit was matched to its job by timestamp. A RED artifact is written within 0.1 s of its
   job's `red.completed` audit entry, and every match below is within 0.1 s.
3. The jobs' outcomes and approvals were then read from the dev database.

Two further checks:
- the dev database's verification records, and the 13 report JSON files, were checked for SQLi
  fallbacks after "payload not seen", with no other hits;
- per-job verification records are mostly not kept: the finding record holds only its latest run,
  and jobs waiting at MERGE_REVIEW get no report file. So the RED artifacts were the only complete
  source.

## Result: 6 verified records rest on a hollow Gate 2. None was approved or merged.
| Job | Class | Run set | State | Approved / merged |
|---|---|---|---|---|
| job-live-idor-20261014-2-f-993121038d9494f5c46b | IDOR | Task 027 free-tier (2026-10-14) | MERGE_REVIEW, VERIFIED_FIXED | no / no |
| job-live-idor-20261014-5-f-993121038d9494f5c46b | IDOR | Task 027 free-tier | MERGE_REVIEW, VERIFIED_FIXED | no / no |
| job-base-idor-20261015-2-f-993121038d9494f5c46b | IDOR | 2026-10-15 baseline | MERGE_REVIEW, VERIFIED_FIXED | no / no |
| job-base-idor-20261015-3-f-993121038d9494f5c46b | IDOR | 2026-10-15 baseline | MERGE_REVIEW, VERIFIED_FIXED | no / no |
| job-base-idor-20261015-5-f-993121038d9494f5c46b | IDOR | 2026-10-15 baseline | MERGE_REVIEW, VERIFIED_FIXED | no / no |
| job-scan038-sqli-20261022-1-f-d842f0e9dabbf9ea7bd3 | SQLi | Task 038 baseline (2026-10-22) | MERGE_REVIEW, VERIFIED_FIXED | no / no |

- No SQLi or XSS run before Task 038 is affected.
- The only fix merged so far (live run 2, PR #3) used a RED test without the defect.
- IDOR is hit hardest: RED often writes `PAYLOAD = "2"` and then calls `get_record("alice", "2")`.

## What this corrects in earlier reliability notes
Each note is corrected here rather than rewritten. Corrected counts count only fixes whose Gate 2
exercised its variants.

| Note | Published | Corrected |
|---|---|---|
| 2026-10-14 free-tier (Task 027) | IDOR 4/5 | **IDOR 2/5** |
| 2026-10-15 baseline | IDOR 5/5; total 14/16 | **IDOR 2/5; total 11/16** |
| 2026-10-22 built-in scanning (Task 038) | SQLi 4/5 | **SQLi 3/5** |

The patches themselves may well be correct; Gates 1 and 3 passed for all six. The correction is
that Gate 2 gave them no evidence, so under D-045 each is NEEDS_HUMAN_REVIEW, not VERIFIED_FIXED.

## Correcting the records (needs founder approval, not done)
The six jobs sit at MERGE_REVIEW. The only transitions out of it are COMPLETED, which needs human
approval, or REJECTED. I propose closing each one the way the overstated Task 027 dependency job
was closed:
- an append-only MERGE_REVIEW -> REJECTED transition;
- an audit entry `job.rejected_hollow_gate2` naming D-045 and this note.

Nothing is deleted or edited.

## After the fix: 5 SQLi free-tier runs
Setup: code `ff9144b`, `run --scan` on testapps/sqli_app, dev model. Raw evidence:
`artifacts/evidence/fix039-20261022/`.

| Run | Outcome | Gate 2 rule | RED used PAYLOAD | Deferrals | Model calls |
|---|---|---|---|---|---|
| 1 | VERIFIED_FIXED | sqli-queryshape-v1 | yes | none | 9 |
| 2 | VERIFIED_FIXED | sqli-queryshape-v1 | yes | none (RED rewrote its passing test unprompted) | 11 |
| 3 | VERIFIED_FIXED | sqli-queryshape-v1 | yes | **"test does not fail yet" (Task 037) fired, and RED then reached E2** | 12 |
| 4 | VERIFIED_FIXED | sqli-queryshape-v1 | yes | none | 8 |
| 5 | VERIFIED_FIXED | sqli-queryshape-v1 | yes | none | 8 |

- **5/5 verified, every one on a Gate 2 that exercised all 18 variants.** None used the D-042
  fallback.
- Run 3 is the first time the Task 037 deferral rescued a run that would otherwise have stopped
  at E1.
- The new "PAYLOAD not used" deferral didn't fire in this sample. It is covered by
  tests/test_hollow_gate2.py.
- **Known-bad fixes are still rejected** under D-045 (the existing tests, re-run): the denylist,
  f-string and quote-doubling fixes are NOT_FIXED and the stub is REGRESSION. That is 121 verifier
  and RED tests passing, including the known-bad tables in tests/test_sqli_oracle.py and
  tests/test_verifier.py.
- With 5 runs, ±1 is within the free model's variation. IDOR, the class most affected by the
  hollow Gate 2, has not been re-run yet. I recommend 5 IDOR runs next.

## Records corrected (founder-approved, 2026-10-22)
- All 6 jobs above were closed MERGE_REVIEW -> REJECTED through the normal append-only transition.
  Each got a `job.rejected_hollow_gate2` audit entry citing D-045 and this note.
- Nothing was edited or deleted. The tenant's audit chain verifies (1608 rows).

## IDOR after the fix: 5 free-tier runs
Setup: code `934f51a`, the hand-written IDOR SARIF (the built-in rules don't detect IDOR, by
design), testapps/idor_app, dev model. Raw evidence: `artifacts/evidence/fix039-idor-20261022/`.

| Run | Outcome | Gate 2 rule (variants) | RED used PAYLOAD | Nudge fired | Model calls |
|---|---|---|---|---|---|
| 1 | VERIFIED_FIXED | red-assertions (7/7) | yes | none | 11 |
| 2 | VERIFIED_FIXED | red-assertions (7/7) | yes | none (rewrote its passing test unprompted) | 13 |
| 3 | VERIFIED_FIXED | red-assertions (7/7) | yes, after the nudge | **"PAYLOAD not used"**: RED rewrote its test to use PAYLOAD | 15 |
| 4 | VERIFIED_FIXED | red-assertions (7/7) | yes, after the nudge | **"PAYLOAD not used"**: RED rewrote its test to use PAYLOAD | 15 |
| 5 | VERIFIED_FIXED | red-assertions (7/7) | yes | none | 14 |

- **IDOR's real rate is 5/5.** Every Gate 2 ran its variants through a PAYLOAD the test actually
  uses.
- The "PAYLOAD not used" nudge fired in 2 of 5 runs, and both times RED fixed its test. Without
  D-045 those two would have been hollow passes again, which matches the earlier failure rate
  (5 of 10 IDOR runs).
- **Limit:** IDOR Gate 2 still judges variants with RED's own assertions, because there is no
  code-owned IDOR rule. D-045 guarantees the variants reach the code, not that RED's assertion is a
  strong one.
- **The nudges cost model calls:** 11-15 per run, against 12 per run in the 2026-10-15 IDOR
  baseline.
