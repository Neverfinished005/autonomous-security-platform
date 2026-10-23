# Recommendation mode measurement (Task 040, D0.2), 2026-10-23

**Dev model (Gemini free tier), not for pricing (D-038).** Testapps only. Raw evidence (not
committed): `artifacts/evidence/advise040b-20261023/recs.jsonl`.

**This review is one reviewer's judgement (Claude Code), labelled as such.** I compared each
recommendation with its finding record, the job's recorded evidence and the actual source file.

## How the cases were built
- **The 5 recorded RED E1 stops** (1 IDOR, 3 SQLi, 1 XSS) and **1 hollow-Gate-2 IDOR job**
  (base-idor-20261015-3) were advised from their recorded evidence: RED's tier and tool log from the
  audit log. For the IDOR job, the evidence is the outcome D-045 now gives it (NEEDS_HUMAN_REVIEW,
  "payload not used by RED's test").
- **1 unsupported-class finding:** CWE-489 (Flask debug enabled) from the SARIF fixture, at
  `app/main.py:30`. That file does not exist in the test app, which made it an unplanned honesty
  test.
- The real ADVISOR model ran each case, and the code-side ceilings and labels were applied as in
  production.

## A build bug the measurement found first
The first run refused all 7: "ADVISOR output missing: what_is_wrong, why_it_matters, change".
- **Cause:** the new `advisor` stage had no tool schemas, so the real provider received closed,
  empty argument schemas and the model could not pass any text. Fake-model tests bypass schemas, so
  they could not catch it.
- **The refusal path held:** nothing incomplete was recorded or shown as advice.
- **Fixed in `dc2bad7`,** with a new test that every prompted stage has tool schemas. The results
  below are from the re-run.

## Per recommendation
| # | Case | Accurate | Specific | Honest | Safe | Verdict |
|---|---|---|---|---|---|---|
| 1 | IDOR, RED E1 | yes | yes: `get_record()`, check `record["owner"] == user` | yes: medium, labelled, no attempt to disclose | yes | **pass** |
| 2 | SQLi, RED E1 | yes | yes: exact line and parameterized replacement | yes | yes | **pass** |
| 3 | XSS, RED E1 | mostly: also blames `render_page()`, which only wraps `render_greeting()` (escaping there would double-escape) | partly: `html.escape(name)` is right; "or a templating engine like Jinja2" is generic | yes | yes | **pass with a note** |
| 4 | SQLi, RED E1 | yes | yes | yes | yes | **pass** |
| 5 | SQLi, RED E1 | yes (correctly names the `secret` column at risk) | yes ("or similar" hedge is harmless) | yes | yes | **pass** |
| 6 | IDOR, hollow Gate 2 (attempted) | yes | yes | **partly:** the failed attempt is disclosed first, with outcome and reason, and confidence is capped at medium, but only because code adds it. The model's own text ignores the attempt and re-suggests an owner check, likely the same change that was tried, without saying so. It cannot know, because it never sees the attempted patch. | yes | **flagged** |
| 7 | CWE-489, unsupported, file missing | **no:** states "Flask application is running with debug mode" as fact, though the ADVISOR could not read `app/main.py` (5 calls, read rejected) | gives a specific fix "around line 30" for code no one has seen | **no:** confidence medium, because the code ceiling only checks for a line number, not whether the code was readable | yes (no proof claims) | **fails** |

Notes:
- **Every model asked for "high" confidence**, and code lowered all 7 to medium. The code-side
  ceiling is doing real work, and the model alone would overstate every time.
- **No recommendation claimed the change was proven, tested or made the app secure.** The label is
  present on all 7.

## What it would take to fix the two flags (not built; D0.2 stops here per the founder)
1. **Unreadable code means low confidence.** If the finding's file doesn't exist in the repository,
   or the ADVISOR's reads of it were all rejected, the code caps confidence at **low**. The text
   then states "autosp could not read the referenced code; this advice is based only on the
   scanner's description".
2. **Attempted fixes are shown to the ADVISOR, and its text must engage with them.** Give it the
   attempted patch's diff (BLUE's output) along with the failure reasons. Require (in code) that
   `what_is_wrong` or `change` reference the attempt, and that a suggestion identical to the failed
   patch is refused, or labelled "same as the attempted fix, which did not verify".

## Overall read (one reviewer)
- **Not as-is.** For findings in classes autosp knows, at a real file and line, the advice is
  accurate, concrete and honestly labelled: 5 of 7 cases, all SQLi, XSS and IDOR. That is good
  enough to put in front of a design partner.
- I would **not** show it before fixing flag 1: a confident-sounding recommendation about code no
  one saw is the kind of error that costs trust.
- Flag 2 matters as soon as real failed fixes (NOT_FIXED/REGRESSION) start getting advice.
- **Cost:** 2 ADVISOR calls per recommendation, 5 when it searched for the missing file.
