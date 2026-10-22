# Built-in scanning baseline (Task 038, D0.1), 2026-10-22

> **Correction (2026-10-22, D-045):** counting only fixes whose Gate 2 exercised its variants, SQLi 4/5 is **3/5** (run 1's Gate 2 was hollow). See [2026-10-22-hollow-gate2-recheck.md](2026-10-22-hollow-gate2-recheck.md).

**Dev model (Gemini free tier), not for pricing (D-038).**
- Setup: testapps only, no GitHub delivery; code as of `feb8411`.
- Each run is the `run --scan` path: autosp ran Semgrep (its 2 committed rules) and osv-scanner
  itself, with no customer-supplied scanner output.
- Raw evidence (not committed): `artifacts/evidence/scan038-20261022/runs.jsonl`.

## Discovery
| App | Runs | Semgrep | osv-scanner | Scanner errors |
|---|---|---|---|---|
| sqli_app | 5 | 1 finding (CWE-89) every run | no manifest | 0 |
| xss_app | 5 | 1 finding (CWE-79) every run | no manifest | 0 |
| sca_app | 1 | no findings from these scanners and rules | 1 finding (setuptools, 4 advisories) | 0 |

- **Deterministic:** the same findings every run.
- Every record carried the coverage statement.

## Pipeline results on those findings
| Class | Runs | Verified | Not verified | Model calls per run | Gate 2 rule |
|---|---|---|---|---|---|
| SQLi | 5 | **4** | 1× CLOSED_INCONCLUSIVE (RED E1) | 8-13 | 3× `sqli-queryshape-v1`, 1× fallback (see below) |
| XSS | 5 | **5** | none | 9-12 | `xss-structure-v1` |
| Dependency | 1 | **1** | none | 0 | n/a (D-012a) |

- **Compared with the 2026-10-15 baseline** (uploaded SARIF): SQLi 4/5 then and now, XSS 4/5 then
  and 5/5 now, dependency 1/1 both times. That's within the free model's variation.
- **The input source made no difference:** built-in findings went through the pipeline exactly as
  uploaded ones.

## Two things this run surfaced
**1. The Task 037 deferral fired for the first time (SQLi run 2), and didn't rescue the run.**
- RED wrote three tests in turn. All of them **passed** on the vulnerable code (`failures=0`).
- RED then called finish. The finish was deferred ("the test does not fail yet"), and the 8-step
  budget then ran out, so the result was E1.
- The behaviour was exactly as designed: one deferral, no extra steps, and the tier decided by the
  independent run.
- In this case the model simply never produced a failing test.

**2. A verifier weakness: Gate 2 can be hollow when RED declares `PAYLOAD` but doesn't use it (SQLi
run 1).**
- RED's test set `PAYLOAD = "'; DROP TABLE users; --"` but called `find_user(conn, "' OR 1=1 --")`
  with a hard-coded string.
- Gate 2 puts each corpus payload into the test through `PAYLOAD`, so all 18 variants ran the same
  fixed input.
- The query-shape rule (D-042) correctly saw that the payload never reached any SQL and fell back.
  But the fallback (RED-assertion variants) was just as hollow, and it "passed" 18/18 without
  testing any variant.
- The patch itself was a correct parameterized query: Gate 1, Gate 3 and the Semgrep re-scan passed
  and the record is labelled as the fallback. **But Gate 2 proved nothing for that run.**
- The record's wording also misleads: the label says "no observable SQL", but SQL was observed; the
  payload just wasn't in it.

**Recommendation (a reliability fix, not built; needs your go-ahead):**
- If RED's test assigns `PAYLOAD` but never reads it, or Gate 2's variants can't reach the code
  under test, Gate 2 becomes **NEEDS_HUMAN_REVIEW**, never a pass.
- The fallback label should give its real reason ("payload not used by RED's test" vs "no SQL
  statement observed").
- Optionally, RED gets told at E2 time that `PAYLOAD` must be used, like the Task 037 deferral.
- This affects SQLi and IDOR. The XSS rule already refuses a test with no call that takes `PAYLOAD`
  (it marks Gate 2 n/a and sends the fix to human review).
