# Task 063: RED and BLUE can search the repo; a BLUE retry is told why it failed

Status: BUILT 2026-12-19 on branch `red-blue-search-and-feedback`, local only, not pushed. Ported from
the branch `local-language-packs` onto the current code. No migration, no new dependency. No live model
run: tests use scripted models.

## Why
- RED and BLUE could only read a file by exact path, so on a real repo they had to guess.
- BLUE already got up to 3 attempts, but each retry started blind.

## As built
- `list_files(path)` and `search(query, path)` for both agents (src/autosp/agents/repo_tools.py), plus a
  list of file names in the first message. Read-only, inside the workspace, symlinks never followed,
  output capped, plain-text search (no regular expressions). Results arrive as untrusted data.
- After a failed attempt BLUE gets the gates' reasons and its own failed diff
  (src/autosp/retry_feedback.py). Only known kinds of line pass, and any line containing RED's attack
  input or a Gate 2 payload is dropped. For a group, every member's input is filtered.
- `blue.completed` audit entries record the attempt number and whether it had feedback.
- Prompt versions: `red-v3`, `blue-v2`.

## Acceptance criteria
- [x] The tools refuse paths outside the workspace, links, and unusable queries.
- [x] A failed first fix is followed by a second attempt that has the reasons and reaches
      VERIFIED_FIXED, without RED's input in the message (Docker, whole pipeline).
- [x] `bash scripts/verify.sh`: 1419 passed, ALL CHECKS PASSED (2026-12-19, with Task 062).
- [ ] Effect on a real model: not measured (P5 waits for a paid key).
