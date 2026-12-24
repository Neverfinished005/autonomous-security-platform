# Task 307: SARIF paths and CWE choice, normalised for other scanners' output

Status: BUILT 2026-12-22 as Task 068; renumbered to 300 (D-100), then 307, because the Java
plan holds 300-306. Increment 1 of the ingestion plan
(D:\autosp-validation\bench\INGESTION-PLAN.md section 5), paths and CWE only. No new decision:
this hardens the existing ingest path (Task 002, Task 014) for SARIF from customers' scanners
(D-053's direction). No migration, no new dependency, no model call.

## Why
Code findings are to come from customers' scanners (CodeQL, Semgrep, Snyk Code, Bandit), not
autosp's own rules. `parse_sarif` was written against autosp's own Semgrep output and has gaps
that other tools' SARIF hits:
- **Paths.** Only `artifactLocation.uri` is read, verbatim.
  - A `uriBaseId` resolved through `run.originalUriBaseIds` loses its base.
  - A `file:///…` URI, a Windows path (`C:\…`), a percent-encoded name (`my%20app.py`) or a
    leading `./` never matches a file in the repo.
  - So RED, BLUE and the verifier look for a file that isn't there, and triage's path globs judge
    the wrong string.
- **CWE.** `_cwe` takes the first CWE in the rule's tags. CodeQL often lists several:
  `py/path-injection` carries CWE-22, 23, 36, 73 and 99; `py/reflective-xss` carries CWE-79 and
  116. So a finding's class depends on tag order, and a finding tagged with an enabled class can be
  refused as an unsupported one.

## Acceptance criteria
1. **Paths are normalised before the finding id is computed:**
   - `\` becomes `/`;
   - a leading `./` is removed;
   - percent-escapes are decoded;
   - a `file:` URI becomes its path (`file:///C:/x` becomes `C:/x`).
2. **A `uriBaseId` defined in `run.originalUriBaseIds`** is resolved, and the chain followed:
   - a relative base (`"src/"`) is put in front of the uri;
   - a `file:` base gives an absolute path, which criterion 3 then handles;
   - an id with no definition (CodeQL's `%SRCROOT%`) means the repository root, as today;
   - a chain longer than 8, or a loop, is a warning and the uri is used as written.
3. **An absolute path** is made repository-relative when the caller passes the repository's file
   list:
   - the longest repository path that the absolute path ends with (on a `/` boundary) wins, and a
     warning records the change;
   - with no match, the path is kept as reported, with a warning;
   - nothing is dropped.
4. **Finding ids for clean relative paths do not change.** Every committed SARIF fixture gives the
   same ids as before this task, with a test.
5. **All the rule's CWEs are collected**, in tag order. The finding's category is the first that the
   caller prefers (the pipeline passes its enabled classes), otherwise the first, otherwise
   `unknown`. Zero-padded forms (`cwe-089`) normalise as today.
6. **`run_pipeline` passes its enabled classes and the repository's file list.** A CodeQL finding
   tagged CWE-116 then CWE-79 proceeds when only CWE-79 is enabled, with a test.
7. `bash scripts/verify.sh` passes.

## Plan
1. `workspace.repo_paths(root)`: every regular file's posix path under root, excluded folders
   and symlinks skipped. Unlike `snapshot`, it reads no file contents.
2. `ingest/sarif.py`: `_normalise_uri`, `_resolve_base` and `_relative_to_repo`, and an
   enabled-first `_cwe`. `parse_sarif(raw, assessment_id, *, prefer_cwes=(), repo_files=None)`;
   the defaults keep every current caller unchanged.
3. Tests first: `tests/test_ingest_sarif.py` gets one test per row of the plan's location table,
   the CWE-choice tests and the fixture-id golden test.
4. `pipeline.run_pipeline` passes `cfg.enabled_cwes` and `repo_paths(cfg.repo)`.
5. Docs: architecture's ingest paragraph, PROGRESS.

## Not in this task
- Merging duplicates across scanners on the enclosing function (plan section 5): it needs the
  source, and gets its own task.
- The shared `findings` row for one finding id in two projects: its own task, with a migration.
- End line and columns, and a recorded severity source: nothing reads them yet.
- GitHub code-scanning alerts (plan increments 2–4).
