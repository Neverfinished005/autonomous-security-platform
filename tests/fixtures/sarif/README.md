# SARIF fixtures

- `semgrep_sqli_real.sarif`: **real** Semgrep CE 1.179.0 output (`semgrep scan --config p/default
  --sarif` on testapps/sqli_app, pinned image from config/scanners.toml, 2026-10-14). Only change:
  `tool.driver.rules` trimmed from 1074 rules to the one the result references (and `ruleIndex`
  dropped), to keep the file small. The result itself is untouched.
- The other files are hand-written to the SARIF spec and cover cases real runs don't: CodeQL and Snyk
  Code profiles, injection payloads in messages, and the XSS / IDOR findings. No Semgrep CE registry
  pack (p/default, p/python, p/security-audit, p/owasp-top-ten, p/xss, p/sql-injection) reports the
  XSS or IDOR in our test apps, so those fixtures stand in for what another scanner would report.
- `semgrep_cmdi.sarif`: hand-written, for the CWE-78 worked example in
  skills/new-vuln-class (testapps/cmdi_app). Not used by any pipeline test: CWE-78 is not wired.
