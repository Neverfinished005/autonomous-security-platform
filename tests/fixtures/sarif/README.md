# SARIF fixtures

- `semgrep_sqli_real.sarif`: **real** Semgrep CE 1.179.0 output (`semgrep scan --config p/default
  --sarif` on testapps/sqli_app, pinned image from config/scanners.toml, 2026-10-14). Only change:
  `tool.driver.rules` trimmed from 1074 rules to the one the result references (and `ruleIndex`
  dropped), to keep the file small. The result itself is untouched.
- `codeql_2.27.7_real.sarif`: **real** CodeQL 2.27.7 output (`codeql database analyze` with
  `python-code-scanning.qls`, run by autosp's sandbox on amin-ale/vibe-playground @ 23b0b03, MIT
  licence, 2026-12-17, Task 062). Trimmed to two of its five results (py/sql-injection and one
  py/path-injection), the rules they reference (help text and code flows dropped) and one artifact.
  Structure (rules under `tool.driver`, `rule.index`, both partial fingerprints) is CodeQL's own.
- The other files are hand-written to the SARIF spec and cover cases real runs don't: CodeQL and Snyk
  Code profiles, injection payloads in messages, and the XSS / IDOR findings. No Semgrep CE registry
  pack (p/default, p/python, p/security-audit, p/owasp-top-ten, p/xss, p/sql-injection) reports the
  XSS or IDOR in our test apps, so those fixtures stand in for what another scanner would report.
- `semgrep_cmdi.sarif`: hand-written, for the CWE-78 worked example in
  skills/new-vuln-class (testapps/cmdi_app). Not used by any pipeline test: CWE-78 is not wired.
