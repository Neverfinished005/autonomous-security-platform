# Task 062: CodeQL discovery for public open-source repositories

Status: BUILT 2026-12-17 on local branch feat/sandbox-deps, not pushed. Requested by the Phase 1
brief ("AUTOSP: verifier fix, CodeQL switch, SARIF ingestion"; D-044 reversal approved there).
Decision: D-052 (amends D-031 for this one use). Licensing: counsel to confirm (see "Licence").

## Goal
For autosp's own open-source outreach, an operator can have autosp run CodeQL on a public GitHub.com
repository released under an OSI-approved licence, and send its findings through the unchanged
pipeline. autosp's two Semgrep rules keep running beside it; their counts are reported separately.

## Licence: what the CodeQL CLI terms allow, and how the code enforces it
From github/codeql-cli-binaries LICENSE.md (read 2026-12-17):
- Analysis is allowed only on an *Open Source Codebase*: one released under an OSI-approved licence.
  -> GitHub's API must report a licence whose SPDX id is on the OSI list in config/codeql.toml.
- Generating CodeQL databases "for or during automated analysis" is allowed only if that codebase is
  "hosted and maintained on GitHub.com".
  -> GitHub's API must report the repository public and not archived; the checkout must be clean
  (no modified or untracked files) and its HEAD commit must exist in that GitHub repository, so the
  code analysed is the code hosted there.
- The Software may not be made available "as a hosted solution ... for others to use".
  -> Only an operator's explicit `--codeql OWNER/NAME` on `scan` or `run` starts it. The webhook
  service, tenant policy and repo files cannot. Customer use stays SARIF the customer produced
  (D-031 unchanged for customers).
- The Software may not be shared or distributed.
  -> The image is built locally by scripts/setup-codeql.sh and run with `--pull never`; never pushed.
Open for counsel: whether outreach by a commercial company (findings and fix PRs sent to
maintainers) is "analysis on the Open Source Codebase" or a use the terms don't authorise.

## Acceptance criteria
1. `autosp scan --codeql OWNER/NAME` and `autosp run --scan --codeql OWNER/NAME` run CodeQL beside
   the built-in scanners; findings enter through the existing `parse_sarif` (CodeQL profile).
2. Any failed licence or provenance check refuses the CodeQL run before any container starts. The
   refusal is an `error:` status in the discovery record with the reason, never zero findings, and
   the CLI exits 7 as for any scanner error.
3. CodeQL runs in the sandbox: network `none`, non-root, cap-drop ALL, read-only root, a copy of the
   repository, the image built from a bundle whose sha256 matches config/codeql.toml.
4. The discovery record names the CodeQL version, bundle sha256, query suite, and the licence evidence
   (SPDX id, visibility, commit checked).
5. CodeQL SARIF as `codeql database analyze` writes it (rules under `tool.extensions`) is mapped to
   CWE categories; a test uses real CodeQL output.
6. `bash scripts/verify.sh` passes.

## Plan
1. config/codeql.toml (version, bundle URL and sha256, suite, limits, OSI list); docker/codeql/.
2. src/autosp/codeql.py: config, licence/provenance check, image build, sandbox spec.
3. discovery.py: optional CodeQL run, SARIF from both code scanners merged into one document,
   coverage statement names CodeQL when it ran.
4. cli.py: `--codeql OWNER/NAME` on `scan` and `run`.
5. ingest/sarif.py: read rules from `tool.extensions` as well as `tool.driver` (if real output needs it).
6. Tests; docs (D-052, architecture, PROGRESS); scripts/setup-codeql.sh.
