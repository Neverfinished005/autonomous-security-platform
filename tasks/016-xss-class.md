# Task 016: XSS (CWE-79) as the second vulnerability class

Status: NOT STARTED, awaiting user approval.
Window: Days 61-90. Depends on: 005, 006, 009, 010.

## Goal
Run the same reproduce -> patch -> verify loop for reflected XSS, reusing every stage, with
class-specific evidence and verification rules.

## Files to touch
- testapps/xss_app/ (new; stdlib-only app that renders a query parameter into HTML without
  escaping, its own unittest suite, README "do not deploy")
- src/autosp/verifier/payloads/cwe79.txt (new; fixed corpus: tag, attribute, event-handler,
  javascript: URL, encoded and mixed-case variants)
- src/autosp/verifier/trigate.py (Gate 3 audit rule for CWE-79)
- src/autosp/triage.py (enable CWE-79 by policy, still off by default)
- tests/fixtures/sarif/semgrep_xss.sarif, tests/test_xss_loop.py (new)

## Acceptance criteria
- RED evidence (E2) is a failing test asserting that untrusted input appears in the response only in
  escaped form.
- Gate 2 substitutes every cwe79.txt payload into RED's test; all must pass on the patch.
- Gate 3 rejects patches that still build HTML by string concatenation/f-strings with unescaped
  input, and denylist-style "strip <script>" fixes are caught by Gate 2 (tested).
- Verifier precedence and state rules are unchanged; SQLi tests keep passing.
- Triage enables CWE-79 only when the policy lists it.

## Proof
`bash scripts/verify.sh` exits 0. Real-Docker tests: `html.escape` fix -> VERIFIED_FIXED; a
"remove <script>" denylist fix -> NOT_FIXED via Gate 2; stubbed renderer -> REGRESSION.

## Out of scope
Stored/DOM XSS, template-engine-specific auto-escaping detection.
