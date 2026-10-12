# Task 012: GitHub App pull-request flow with the human merge gate

Status: CODE DONE (2026-10-12); live demo pending user GitHub App.
Window: Days 31-60. Depends on: 010, 011.

## Goal
Deliver a VERIFIED_FIXED patch to the customer as a pull request from a bot branch with a check run,
and complete the job only after a human approves the exact patch. Merging happens through the
customer's own branch protection, never by autosp.

## Prerequisites (user actions)
- Register a private GitHub App on a test org/repo you own. Permissions: Contents read/write,
  Pull requests read/write, Checks read/write, Metadata read. Never Administration (an admin app can
  bypass branch protection). Webhook events: pull_request, pull_request_review, check_run.
- Enable branch protection on the test repo's default branch requiring 1 approving review.
- Store the App private key and webhook secret outside the repo (env vars / local secrets file in
  .gitignore).

## New dependencies (approval needed)
- `PyJWT[crypto]`: RS256 JWT for GitHub App authentication (pulls in `cryptography`).
- HTTP: stdlib `urllib.request` to avoid another dependency; revisit if it gets painful.

## Files to touch
- src/autosp/github/__init__.py, app_auth.py, client.py, webhooks.py, pr_flow.py (new)
- tests/test_github_*.py (new; recorded fixtures and a local fake GitHub HTTP server)
- docs/tools.md, docs/architecture.md

## Acceptance criteria
- Installation tokens are requested per job, scoped to the single repo and minimum permissions, and
  never logged or stored.
- PR flow: create branch `autosp/fix/<finding_id>`, commit the verified diff, open a PR whose body
  is the evidence summary (gates, artifact hashes, cost so far, limitations, no compliance claims),
  and create a check run pinned to the App reporting the verifier outcome.
- Webhooks: HMAC-SHA256 signature verified with constant-time compare before any parsing; invalid or
  replayed deliveries rejected and audited.
- Approval: a `pull_request_review` with state APPROVED by a non-bot user, on the head commit whose
  diff hash equals the verified patch hash, is recorded in merge_approvals (Task 011). New commits to
  the PR invalidate the approval.
- MERGE_REVIEW -> COMPLETED only when the PR is merged by GitHub after an approval recorded for that
  patch hash. PR closed without merge -> REJECTED. autosp never calls the merge API.
- App manifest/permissions checked in as config; a test fails if `administration` appears.

## Proof
`bash scripts/verify.sh` exits 0 using the fake GitHub server only (no live calls in CI). A manual
demo on the test repo is recorded in PROGRESS.md: PR opened, check run shown, approval, merge, job
COMPLETED.

## Out of scope
Marketplace packaging and multi-tenant installs (Task 019), GitHub Enterprise Server.
