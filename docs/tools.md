# Tools and capabilities

## Available now (verified on the dev machine)
| Tool | Use |
|---|---|
| `uv` 0.11.x | env + deps + running tools: `uv run ...` |
| Python 3.11+ | runtime |
| `pytest`, `ruff`, `mypy` | dev group in pyproject.toml; invoked via verify.sh |
| `bash scripts/verify.sh` | the single evidence command (also run by CI) |
| git | version control |
| Docker 29.x | sandbox (busybox, python:3.11.9-slim) and test Postgres (postgres:16.4) |
| psycopg 3 | PostgreSQL driver (runtime dependency, Task 011) |
| PyJWT[crypto] | RS256 GitHub App JWTs (runtime dependency, Task 012) |
| tests/fake_github.py | local fake GitHub REST server for CI (no live GitHub calls) |
| Node 24 / npm | only for a future frontend; not used yet |

## Proposals (NOT installed; need approval)
| Tool | Why | When |
|---|---|---|
| `gh` CLI | PR creation, CI status checks from the terminal | when we start opening PRs |
| GitHub MCP server | structured PR/issue/CI access | alternative to gh |
| Postgres MCP server | inspect schema/data while building persistence | once a database exists |
| pnpm | package manager for the Next.js frontend | only when the frontend starts |
| Semgrep CLI | generate real findings to test the Semgrep adapter | when building the first adapter |
