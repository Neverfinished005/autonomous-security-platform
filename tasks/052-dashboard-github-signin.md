# Task 052: GitHub sign-in for the dashboard

Status: DONE (2026-12-03), merged in pull request #1. Real GitHub sign-in and sign-out work (below).
`bash scripts/verify.sh` passed with the tests run one at a time (`CI=true`) and CI was green. With 8
parallel workers on that PC, 9 Docker tests failed; all 9 passed when re-run one at a time.

## Goal
Only people who can access a repository where the tenant's AUTOSP GitHub App is installed may
read that tenant's dashboard.

## Plan
1. Tests first: sign-in flow, access rule, session lifetime, config, server routes.
2. `src/autosp/dashboard/auth.py`: GitHub App web flow (state + PKCE), in-memory sessions.
3. Server: `/auth/login`, `/auth/callback`, `/auth/logout`, `/api/session`; 401 for other `/api/*`.
4. CLI: read the three settings, refuse a partial or invalid configuration.
5. App: sign-in screen, signed-in name, sign out.
6. Setup docs, `.env.example`, D-046, PROGRESS.md.
7. `bash scripts/verify.sh`.

## Access rule
The signed-in user's installations (`GET /user/installations`, suspended ones dropped) must share
at least one id with `github_installations` rows for the dashboard's tenant. GitHub lists an
installation when the user has explicit read, write or admin access to a repository in it. Access
to one repository shows the whole tenant: the dashboard has no per-repository filtering.

## Settings
- `AUTOSP_GITHUB_CLIENT_ID`, `AUTOSP_GITHUB_CLIENT_SECRET`: both set turns sign-in on; both unset
  leaves the dashboard as before; one alone is a configuration error.
- `AUTOSP_DASHBOARD_URL`: the address people open (default `http://<host>:<port>`). The GitHub
  App's callback URL must be this plus `/auth/callback`.

## Acceptance criteria
- [x] With sign-in on, every `/api/*` route except `/api/session` returns 401 without a session.
- [x] A callback with a missing or different `state` never reaches GitHub.
- [x] A user with no installation mapped to the tenant gets no session.
- [x] Sessions expire after one hour, end on sign out, and stop working when the installation is
      unmapped.
- [x] No GitHub token is stored after the sign-in request or written to any output.
- [x] With sign-in off, the dashboard behaves as in Task 051.
- [x] `bash scripts/verify.sh` passes on a machine with Docker.
- [x] A real sign-in with a GitHub App installation: 2026-12-03, `yug0973`, app
      `autosp-dev-jaymin`, installation 171107036 mapped to the sample tenant. Data answered 200
      signed in and 401 after sign out.

## Not covered
- Sessions are in memory: restarting the dashboard signs everyone out.
- Access removed on GitHub takes effect at the next sign-in (at most one hour).
- No HTTPS in this server. Over a network, put it behind a TLS proxy.

## Found in the live test
- A private GitHub App could not be authorized by an account other than its owner's (GitHub
  answered 404). Sign-in worked after the app was made public. `config/github_app.json` still says
  `"public": false`: decide which is intended before a client uses it.
