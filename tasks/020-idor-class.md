# Task 020: IDOR (CWE-639) - stretch

Status: NOT STARTED, awaiting user approval. Stretch: only if 015-019 are done.
Window: Days 61-90 (else post-launch). Depends on: 016.

## Goal
Extend the loop to insecure direct object references, where a user can read another user's record
by changing an id.

## Files to touch
- testapps/idor_app/ (new; stdlib app with two users and a record lookup that skips the ownership
  check; its own unittest suite)
- src/autosp/verifier/payloads/cwe639.txt (new; id-swap variants: neighbour ids, other user's id,
  negative/zero, string-encoded)
- src/autosp/verifier/trigate.py (CWE-639 profile)
- tests/test_idor_loop.py (new)

## Acceptance criteria
- RED evidence (E2) is a failing test where user A retrieves user B's record through the app's own
  functions with a two-user fixture.
- Gate 2 runs every id variant from the corpus; all must be refused on the patch.
- Gate 3 rejects fixes that refuse everyone (owner can no longer read their own record) via a
  regression test in the app suite.
- If a scanner finding lacks enough context to build the two-user fixture, the outcome is
  INCONCLUSIVE, never a guess.

## Proof
`bash scripts/verify.sh` exits 0; real-Docker tests: ownership-check fix -> VERIFIED_FIXED;
"deny all" fix -> REGRESSION; id-obfuscation-only fix -> NOT_FIXED via Gate 2.

## Out of scope
Multi-tenant authorization models, role hierarchies, API gateway policies.
