# Task 019: GitHub App packaging for design partners (private install)

Status: CODE DONE (2026-10-13) against mocked webhooks; live App run pending.
Window: Days 61-90. Depends on: 011, 012, 013.

## Goal
Make the GitHub flow usable by a design partner: a small webhook service that receives GitHub
events, finds the matching job, and applies them, with state that survives restarts.

## Files to touch
- migrations/0002_pull_requests.sql (new; pull_requests table: tenant, job, repo, number, branch,
  head sha, patch hash, check run id; webhook_deliveries table for persistent replay protection)
- src/autosp/github/service.py (new; stdlib `http.server` endpoint POST /github/webhook; no web
  framework dependency in v1)
- src/autosp/db/repo.py (save/load PR records, record delivery ids)
- src/autosp/pipeline.py (persist the PR record when opened)
- docs/design-partner-setup.md (new; App registration with the exact permissions in
  config/github_app.json, branch protection, secrets via environment, what data leaves their repo)
- tests/test_github_service.py (new; real Postgres + signed requests)

## Acceptance criteria
- Signature verified before parsing; delivery ids stored in Postgres so replays are rejected across
  restarts.
- Each event is matched to exactly one job through the stored PR record; unknown PRs are audited and
  ignored.
- Approval and merge handling reuse github.pr_flow.handle_event; on COMPLETED the service calls
  finalize_completed.
- Service never logs tokens, secrets or payload bodies; logs delivery id, event and outcome only.
- Setup doc lists every permission and why, and states that autosp never merges.

## Prerequisite (user action)
A private GitHub App and a test repo (same as Task 012) for the live run, recorded in PROGRESS.md.

## Proof
`bash scripts/verify.sh` exits 0 with signed-request tests: approval + merge completes a job;
replayed delivery rejected after a service restart; bad signature rejected without parsing.

## Out of scope
Public Marketplace listing, multi-region hosting, AWS deployment (post-launch).
