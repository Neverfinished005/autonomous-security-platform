# SARIF fixtures

- `semgrep_sqli_real.sarif`: **real** Semgrep CE 1.179.0 output (`semgrep scan --config p/default
  --sarif` on testapps/sqli_app, pinned image from config/scanners.toml, 2026-10-14). Only change:
  `tool.driver.rules` trimmed from 1074 rules to the one the result references (and `ruleIndex`
  dropped), to keep the file small. The result itself is untouched.
- `codeql_2.27.7_real.sarif`: **real** CodeQL 2.27.7 output (`codeql database analyze` with
  `python-code-scanning.qls`, run by autosp's sandbox on amin-ale/vibe-playground @ 23b0b03, MIT
  licence, 2026-12-17, Task 065). Trimmed to two of its five results (py/sql-injection and one
  py/path-injection), the rules they reference (help text and code flows dropped) and one artifact.
  Structure (rules under `tool.driver`, `rule.index`, both partial fingerprints) is CodeQL's own.
- The other files are hand-written to the SARIF spec and cover cases real runs don't: CodeQL and Snyk
  Code profiles, injection payloads in messages, and the XSS / IDOR findings. No Semgrep CE registry
  pack (p/default, p/python, p/security-audit, p/owasp-top-ten, p/xss, p/sql-injection) reports the
  XSS or IDOR in our test apps, so those fixtures stand in for what another scanner would report.
- `semgrep_cmdi.sarif`: hand-written, for CWE-78 on testapps/cmdi_app (skills/new-vuln-class).
  Used by tests/test_cmdi_loop.py (Task 067).
- `semgrep_sqli_node.sarif`: **real** Semgrep CE 1.179.0 output (pinned image, `--sarif`) of
  autosp's own rule `rules/javascript/cwe89.yml` on testapps/node_sqli_app/src/db/sqlite.js
  (2026-12-23, Task 100 push 5), untouched. Used by tests/test_node_pipeline.py.
- `semgrep_cmdi_node.sarif`: **real** Semgrep CE 1.179.0 output (pinned image, `--sarif`) of
  autosp's own rule `rules/javascript/cwe78.yml` on testapps/node_cmdi_app/src/files.js
  (2026-12-23, Task 101), untouched. Used by tests/test_node_cmdi.py.
- `semgrep_xss_node.sarif`: **real** Semgrep CE 1.179.0 output (pinned image, `--sarif`) of
  autosp's own rule `rules/javascript/cwe79.yml` on testapps/node_xss_app/src/render.js
  (2026-12-23, Task 101), untouched. Used by tests/test_node_xss.py.

`semgrep_sqli_ts.sarif` (Task 203): the pinned Semgrep with rules/typescript on testapps/ts_sqli_app,
kept to the one finding in src/web/accounts.ts.
