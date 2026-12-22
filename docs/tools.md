# Tools and capabilities

## Available now (verified on the dev machine)
| Tool | Use |
|---|---|
| `uv` 0.11.x | env + deps + running tools: `uv run ...` |
| Python 3.11+ | runtime |
| `pytest`, `ruff`, `mypy` | dev group in pyproject.toml; invoked via verify.sh |
| `pytest-xdist` | dev group; verify.sh runs tests with 8 workers locally, serial in CI (a local run took 31-34 minutes) |
| `bash scripts/verify.sh` | the single evidence command (also run by CI) |
| git | version control |
| Docker 29.x | sandbox (busybox, autosp-python test images for 3.10-3.14, built by scripts/setup-test-images.sh) and test Postgres (postgres:16.4) |
| psycopg 3 | PostgreSQL driver (runtime dependency, Task 011) |
| PyJWT[crypto] | RS256 GitHub App JWTs (runtime dependency, Task 012) |
| tests/fake_github.py | local fake GitHub REST server for CI (no live GitHub calls) |
| `gh` 2.102 (installed 2026-10-13) | CI run status; authenticated by the user with a fine-grained token: this repo only, Actions + Contents read |
| `bash scripts/push.sh` + `.githooks/pre-push` | verify-then-push; a push of only PROGRESS.md or .md files in docs/ or tasks/ skips local verify (`scripts/docs-only.sh`), CI still runs; hook enabled with `git config core.hooksPath .githooks` |
| Node 24 / npm | only for a future frontend; not used yet |

## Proposals (NOT installed; need approval)
| Tool | Why | When |
|---|---|---|
| GitHub MCP server | structured PR/issue/CI access | alternative to gh |
| Postgres MCP server | inspect schema/data while building persistence | once a database exists |
| pnpm | package manager for the Next.js frontend | only when the frontend starts |
| Semgrep CLI | generate real findings to test the Semgrep adapter | when building the first adapter |
