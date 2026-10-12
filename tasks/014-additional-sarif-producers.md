# Task 014: additional SARIF producers (CodeQL, Snyk Code) via the same adapter

Status: NOT STARTED, awaiting user approval.
Window: Days 31-60. Depends on: 002, 003.

## Goal
Accept SARIF from CodeQL and Snyk Code without new adapters, using per-tool profiles for severity,
CWE and fingerprint mapping, and deduplicate the same issue reported by different tools.

## Files to touch
- src/autosp/ingest/profiles.py (new; per-tool mapping profiles)
- src/autosp/ingest/sarif.py (select profile by tool.driver.name)
- tests/fixtures/sarif/codeql_sqli.sarif, snyk_code_sqli.sarif (new; spec-conformant samples of the
  same vulnerable line in testapps/sqli_app)
- tests/test_ingest_profiles.py (new)

## Acceptance criteria
- Profiles: Semgrep (existing behavior unchanged), CodeQL (`partialFingerprints.primaryLocationLineHash`,
  CWE from `external/cwe/cwe-NNN` tags, `security-severity`), Snyk Code (Snyk fingerprints, CWE from
  rule properties, level mapping). Unknown tools fall back to the generic profile and are flagged.
- autosp only ingests CodeQL SARIF the customer produced; it never runs the CodeQL CLI on customer
  code (license restriction, recorded in docs/decisions.md).
- The same SQLi at app/db.py:15 from all three tools yields three findings with distinct source_tool
  and triage suppresses two as "duplicate of <id>", keeping the earliest.
- Raw-payload provenance refs and determinism guarantees from Task 002 hold for every profile.

## Proof
`bash scripts/verify.sh` exits 0; the cross-tool dedup test passes.

## Out of scope
Snyk Open Source (SCA JSON) and ZAP adapters (post-launch / Task 017 for dependency upgrades).
