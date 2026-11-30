# Task 051: read-only web dashboard

Status: BUILT, NOT YET VERIFIED WITH DOCKER (2026-11-30). Built in a copy of the repo from the
2026-11-29 zip, so it may need rebasing onto main. `bash scripts/verify.sh` has not been run: the
build machine had no Docker. Run it before merging.

## Goal
A local web dashboard over one tenant's assessments that shows what autosp recorded, and nothing
it did not: each finding's outcome, its three gates, Gate 2's variants, the patch and pull request,
and the hash-chained audit log with the chain check. It never writes.

## What was built
- `src/autosp/dashboard/view.py`: pure functions from `export.collect()` output to the dashboard
  JSON. Outcome labels come from job state, approvals and `evidence_pack._category`, so the
  dashboard and the evidence pack name escalations the same way.
- `src/autosp/dashboard/server.py`: stdlib `ThreadingHTTPServer`, like the webhook service.
  `GET /api/assessments`, `GET /api/assessments/<id>`, and the built app from `dashboard/dist`.
  Every request is one tenant session (RLS). GET and HEAD only; other methods get 405. Binds to
  127.0.0.1 by default and warns when bound elsewhere: there is no login.
- `python -m autosp dashboard --tenant <uuid> [--host] [--port 8787]`.
- `dashboard/`: React 18 + Vite + TypeScript. Overview (findings, proof ring, Gate 2 bars, gate
  tiles, outcome card with the PR link), Proof (finding, gates, variants or gate details), Audit log.
- `tests/test_dashboard_view.py`, `tests/test_dashboard_server.py`; `tests/dashboard_sample.py`
  with `scripts/dashboard-sample.py` for a local preview with made-up data.

## Rules kept
- Nothing is upgraded. A short or inconclusive Gate 2 is never "held". The record keeps Gate 2
  totals, not a result per payload, so a partial failure is drawn as "mixed" for every variant and
  the UI says the record does not say which failed.
- Payload text is shown only when the run's `corpus_version` matches the current corpus file.
- "Merged" needs a recorded human approval; a COMPLETED job without one reads "Completed" with
  that reason. The merge button is a link to the PR on GitHub. The dashboard has no approve action.
- The "Explain" answers are assembled by the server from the job's own record. No model is called.
- The first limitation from `report.LIMITATIONS` is always on screen.

## Dependencies
- Python: none added (stdlib server; FastAPI was considered and dropped because of the
  no-new-dependencies rule and the repo's no-pydantic stance).
- Node, dashboard only: react, react-dom, @fontsource-variable/inter-tight, @fontsource/ibm-plex-mono
  (fonts are bundled so the page makes no third-party requests; the server's CSP allows 'self'
  only), and dev tools vite, @vitejs/plugin-react, typescript, @types/react(-dom).

## Acceptance criteria
- [x] ruff check, ruff format --check, mypy (strict) pass.
- [x] Dashboard unit and server tests pass; the database test passed against a real Postgres 16
      when run directly (it skips under pytest without Docker).
- [x] `npm run build` and `tsc` pass; the app renders all three views against the sample data.
- [ ] `bash scripts/verify.sh` passes on a machine with Docker.
- [ ] Founder reviews the views on real assessments from the dev database.

## Open
- No login. Before it is reachable beyond localhost it needs authentication and per-user tenants.
- CI does not build the frontend yet.
