# Task 002: Semgrep SARIF ingestion adapter -> normalized findings

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 001.

## Goal
Turn a Semgrep SARIF 2.1.0 report into normalized `Finding` objects, with the raw payload kept immutable
and every finding traceable back to it.

## Files to touch
- src/autosp/ingest/__init__.py, src/autosp/ingest/sarif.py (new; stdlib json only, no new dependency)
- tests/fixtures/sarif/semgrep_sqli.sarif (new; from a Semgrep CE run on the Task 005 test app, or
  hand-written to the SARIF 2.1.0 spec until that app exists)
- tests/fixtures/sarif/malformed_*.sarif (new)
- tests/test_ingest_sarif.py (new)

## Acceptance criteria
- `parse_sarif(raw: bytes, assessment_id) -> IngestResult` returns findings plus the SHA-256 of the raw
  bytes; each finding's `evidence_refs` contains `raw:sha256:<hash>#run/<i>/result/<j>`.
- Mapping: source_tool from `runs[].tool.driver.name`; title/category from rule id + CWE tag; location
  `path:line`; severity from SARIF `level` / `security-severity`; confidence kept separate (default 0.5,
  never derived from severity); status SUSPECTED.
- Fingerprint = SARIF `fingerprints` / `partialFingerprints` when present, else a hash of
  (rule id, path, normalized snippet). Same input twice gives identical finding_ids.
- Scanner text (message, snippet) is stored as data only; nothing in it is ever interpreted.
- Malformed or oversized input (> 20 MB, wrong version, missing runs) raises `IngestError`; never a
  partial silent success.
- No network and no subprocess in this module.

## Proof
`bash scripts/verify.sh` exits 0; tests cover: valid fixture -> expected findings, determinism,
malformed cases, provenance ref present.
