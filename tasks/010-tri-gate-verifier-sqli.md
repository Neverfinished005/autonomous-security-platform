# Task 010: Tri-Gate verifier for SQLi

Status: NOT STARTED, awaiting user approval.
Window: Days 31-60. Depends on: 005, 006, 009.

## Goal
An independent, deterministic verifier that decides the outcome of a patched SQLi finding without
using BLUE's self-assessment (blueprint C.6, Tri-Gate; D-012). No LLM decides any gate.

## Files to touch
- src/autosp/verifier/__init__.py, src/autosp/verifier/trigate.py (new)
- src/autosp/verifier/payloads/cwe89.txt (new; fixed SQLi payload corpus, versioned)
- tests/test_verifier.py (new)
- docs/architecture.md (verifier section: implemented today)

## Acceptance criteria
- Gate 1, exploit-defeat retest: RED's stored E2 test (from the artifact store, never from BLUE) must
  now PASS against the patched code in the sandbox. Still failing -> NOT_FIXED.
- Gate 2, mutation re-probe: the same test harness is re-run with every payload in cwe89.txt
  (quote variants, comments, UNION, stacked queries, boolean/time-based, encodings). Any payload that
  still changes the result -> NOT_FIXED. The corpus is code-owned; BLUE never sees it.
- Gate 3, regression and diff audit: Task 009 report must pass, and the diff must not
  (a) delete or rename public functions/routes, (b) add an unconditional early return or raise in the
  patched function, (c) still build SQL by string concatenation/f-string/format in changed functions
  (stdlib `ast` check, autosp-owned rule; no Semgrep registry rules, per license note).
  Test-count drop or regression -> REGRESSION.
- Outcomes are exactly the VerificationOutcome enum. A gate that cannot run (timeout, missing
  artifact) -> INCONCLUSIVE, never a pass. Gate 2 not applicable to a class -> recorded "N/A" and the
  overall result is at most NEEDS_HUMAN_REVIEW.
- Writes `job.verification` and a `verification_record` on the finding (gates, inputs, outputs,
  artifact hashes, timestamps). Only VERIFIED_FIXED allows RETEST -> VERIFICATION -> MERGE_REVIEW.
- Verifier code is not importable or callable from agent tool handlers (enforced by a test that
  scans agents/ for verifier imports).

## Proof
`bash scripts/verify.sh` exits 0. Real-Docker tests: parameterized patch -> VERIFIED_FIXED;
denylist "escape quotes" patch -> fails Gate 2; patch that returns [] unconditionally -> fails
Gate 3 (b); f-string rewrite -> fails Gate 3 (c); missing RED artifact -> INCONCLUSIVE.

## Out of scope
Advisory LLM judge (post-launch), XSS/IDOR corpora (Tasks 016, 020).
