# Task 031: XSS Gate 2 judged by a code-owned, context-aware rule

Status: DONE (2026-10-15). Approved with D-041; rule runs in the sandbox; before/after in docs/reliability/2026-10-14-free-tier.md.
Window: hardening. Depends on: 010, 016, 025, 027.

## Problem (found in 027)
Gate 2 builds mutation variants by swapping RED's `PAYLOAD` constant, then judges each variant with
**RED's own assertions**. RED's XSS tests assert payload-specific text, e.g.
`assertIn("&lt;script&gt;", result)`. For `<img src=x onerror=alert(1)>` there's no `&lt;script&gt;`
in correctly escaped output, so a **correct** `html.escape` fix fails Gate 2. In 027 this happened in
4 of 5 XSS runs: a safe failure, but it rejects good fixes and triples the retries.

## Proposed change (recorded as **D-041**, amending D-012 for CWE-79; approved with this brief)
- **Gate 1 is unchanged.** RED's test, with RED's assertions and RED's original payload, must fail on
  the original and pass on the patch.
- **Gate 2 for CWE-79 uses a rule owned by our code**, not RED's assertions:
  1. **Entry points.** From RED's test (AST), take each call that receives `PAYLOAD` as an argument,
     e.g. `render_greeting(PAYLOAD)`. If there are none, Gate 2 is "n/a" with NEEDS_HUMAN_REVIEW,
     as today when no variant can be built.
  2. **Baseline.** Call each entry point on the patched tree with a harmless marker
     (`autospMARK7`) and parse the output with Python's `html.parser` into tags and attributes.
  3. **Variant.** Call it with each corpus payload and parse the same way.
  4. **Context-aware verdict.** The variant passes only if its parsed structure matches the
     baseline's:
     - **HTML body:** no tag, comment or other markup that isn't in the baseline. A payload that
       becomes a `<script>`, `<img>` or `<svg>` element fails.
     - **Attributes:** the same attribute names on the same tags. A payload that breaks out of a
       quoted value and adds `onfocus=` or `autofocus`, or closes the tag, fails.
     - **URL attributes** (`href`, `src`, `action`, `formaction`): a value the payload controls must
       not start with `javascript:` or `data:`, after entity decoding and trimming whitespace.
     - **Event-handler attributes already in the baseline** (`on*`): a payload landing inside one
       fails, since escaping can't make that context safe.
     - **Raw text** (`<script>`/`<style>` content): a payload landing there fails.
  5. Escaped text that merely looks like markup (`&lt;script&gt;`) is plain data and passes.
- **Where it runs:** the rule is a generated test file built from our template, with only the
  entry-point calls taken from RED's test. It runs in the sandbox like today's variants. The template
  and `html.parser` usage are code-owned and versioned; the version is stored in the verification
  record.
- **Other classes:** SQLi and IDOR keep the current Gate 2 for now. Whether SQLi should get a
  code-owned rule too is a follow-up question, not part of this brief.

## IDOR fix, folded in
RED already keeps each rejected tool call's reason (`rejected_tool_calls`). It just isn't saved
anywhere. Add the reasons to the `red.completed` audit entry and the report's notes. That would have
explained 027's IDOR E1 run.

## Before/after comparison
- **Before:** 027's 5 XSS runs: 1 verified, 4 NOT_FIXED at Gate 2.
- **After:** re-run the same 5 XSS free-tier runs: same model, testapps/xss_app, the same SARIF, no
  GitHub.
- **Reported:** verification rate, Gate 2 results, model calls, tokens and failure modes. I'll add
  them to docs/reliability as a dated follow-up section, labelled dev model, not for pricing.
- **What to expect:** correct `html.escape` fixes should now pass Gate 2. The bar is that no fix the
  rule passes would fail a manual review. The false-closure audit (024) is how we'd catch it if one
  did.

## Files to touch
- src/autosp/verifier/xss_oracle.py (new: entry-point extraction, test template, structural compare)
- src/autosp/verifier/trigate.py (CWE-79 Gate 2 uses the oracle; version in the record)
- src/autosp/pipeline.py, src/autosp/report.py (rejected tool-call reasons)
- docs/decisions.md (D-041), docs/architecture.md
- tests/test_xss_oracle.py (new), tests/test_xss_loop.py

## Tests
- **The rule itself, as unit tests with small render functions:**
  - **Body:**
    - `html.escape` passes every payload in cwe79.txt;
    - raw concatenation fails;
    - an escape that strips only `<script>` fails on `<img onerror>`.
  - **Attribute:**
    - `html.escape(quote=True)` inside `value="..."` passes;
    - `quote=False` fails on `" onfocus="…`;
    - an unquoted attribute fails on `x onmouseover=…`.
  - **URLs:** `href` built from input fails on `javascript:alert(1)` (and with entities or leading
    spaces), and passes when the scheme is filtered.
  - **Raw text:** a payload inside `<script>` content fails even when escaped.
  - **Regression:** the exact 027 diagnostic case (the RED test with `assertIn("&lt;script&gt;")`
    and BLUE's `html.escape` patch) gives Gate 2 pass.
- **Extraction:** RED tests that call through `render_page(PAYLOAD)`, or several functions, work.
  No call with `PAYLOAD` gives "n/a" / NEEDS_HUMAN_REVIEW, never a pass.
- **Real Docker:** the generated oracle test runs in the sandbox, and the existing XSS loop tests
  still pass.
- **IDOR fix:** a RED run with a rejected call has its reason in the audit entry and the report.

## Acceptance
- An XSS fix passes Gate 2 only if every corpus payload leaves the output's structure unchanged in
  every context the rule covers. RED's payload-specific assertions no longer decide Gate 2.
- Gate 1 is unchanged. D-041 is recorded, and the rule's version is in every verification record.
- Before/after numbers are committed. No new dependency (`html.parser` is stdlib), no migration.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
DOM-based XSS and JavaScript execution (we don't run a browser), template-engine-specific contexts
beyond what `html.parser` sees, and SQLi/IDOR Gate 2 changes.

## Build notes (2026-10-15)
- Rule version `xss-structure-v1` (src/autosp/verifier/xss_oracle.py), recorded per verification as
  `gate2_rule` and in the Gate 2 details. Generated test runs in the sandbox like other variants.
- Before/after: 1/5 -> 5/5 verified; BLUE attempts 13 -> 5; model calls 114 -> 52. Re-judging every
  final patch with the old rule: the only old failures (48, runs 1 and 4) were RED's
  payload-specific `assertIn("&lt;script&gt;")`; zero cases where the new rule passed something the
  old one rejected for another reason.
- IDOR follow-up folded in: RED's rejected tool-call reasons are in the `red.completed` audit entry
  and the report notes (tests/test_red_rejections.py).
- Found while sanity-checking: reusing a test file name in quick succession can let Python load a
  stale .pyc; irrelevant in the sandbox (PYTHONDONTWRITEBYTECODE=1, fresh workspace per run).
