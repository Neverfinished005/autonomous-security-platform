# Task 064: language packs, with Python as the only one

Status: BUILT 2026-12-19 on branch `language-packs`, not merged. Item 7 of the ordered
sequence. The plan had it waiting for P5 and for a partner (PROGRESS.md, docs/ROADMAP.md); it was built
now at the user's request, to make a second language possible. No migration, no new dependency.

## As built
- `autosp.lang` (agents' half): RED's test kind, file-name rule and test folder, attack-input checks,
  and the tracer behind E2 (D-050).
- `autosp.verifier.checks` (verifier's half): substituting payloads, the code-owned Gate 2 tests and the
  Gate 3 audit. Kept apart so that RED and BLUE never import the code that judges them.
- `TestPlan.language` picks both; an unknown language is refused, never run as Python.
- Python's verifier code moved from trigate.py to verifier/python_checks.py with no change in logic.
  RED's prompt is identical for unittest and pytest (compared with the previous version).
- A language with no Gate 2 rule for a class gets NEEDS_HUMAN_REVIEW, never a pass.
- tests/test_language_packs.py runs a made-up language through RED and all three gates.

## Still Python-only (first work of the second language's brief)
- `TestPlan` itself: image, version, test command and output parsing (the test uses a subclass).
- Dependencies (deps.py), check-repo, dependency upgrades, retention's test file and the `write_test`
  tool schema (file pattern and description).
- Protected paths and suppression markers are one shared list; a new language adds its own to it.

## Acceptance criteria
- [x] Every existing test passes; only moved names changed in the tests.
- [x] No Python-specific text left in red.py, trigate.py or retry_feedback.py (tested).
- [x] `bash scripts/verify.sh`: 1429 passed, ALL CHECKS PASSED (2026-12-19).
