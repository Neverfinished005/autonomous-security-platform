# PROGRESS

Resume from: AGENTS.md, then this file.

## Done
- Harness: AGENTS.md, CLAUDE.md, docs/ (product, architecture, decisions, tools), skills/README.md,
  tasks/001, scripts/verify.sh, CI workflow, pyproject.toml.
- Core code: models.py (Finding, enums), state_machine.py (transitions + human merge gate).
- Tests: tests/test_smoke.py, tests/test_merge_gate.py (COMPLETED without human approval fails).
- verify.sh passes locally (Git Bash, Windows): ruff check OK, 15 files formatted, mypy 5 files OK,
  pytest 13 passed, exit 0. CI has not run yet (nothing pushed).

## In progress
- Nothing.

## Next
- Await user approval, then start tasks/001-finding-schema-and-state-machine.md.

## Blockers
- None.

## Open decisions (see docs/decisions.md)
- D-001 ICP phase, D-002 hosting/data residency, D-003 model pricing basis.

## Notes
- Added .gitattributes (LF for *.sh) so verify.sh runs on Windows checkouts and Ubuntu CI.
- Nothing pushed to origin yet.
