# node_workspace_app (Task 116, D-125)

Deliberately vulnerable (SQL injection in `packages/db`, which `api` uses directly, `web` through it).
`locks/` holds the same repo's pnpm and yarn 1 locks for the tests. Never deploy it.
