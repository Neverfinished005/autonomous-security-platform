# Task 042: compliance evidence mapping (Phase B1)

Status: APPROVED to build (founder, 2026-10-29: "brief first, then build, then stop for my
approval"). The freeze is lifted for B1 only. Depends on: 011, 012, 015, 024, 032, 034.

## Goal
Map each **verified, merged** fix and its audit trail to the SOC 2 and ISO/IEC 27001 controls it
can support, and export a bundle an auditor can read on its own. It's supporting evidence for a
team preparing for an audit. It is never a certification, an attestation or an audit opinion, and it
never claims the application is secure (AGENTS.md: "supports evidence for", never "satisfies").

## What counts as a fix here
- **Included:** only jobs that reached COMPLETED, i.e. Tri-Gate or D-012a VERIFIED_FIXED, approved
  by a human on the exact patch hash, and merged.
- **Excluded:**
  - fixes awaiting review (MERGE_REVIEW, not merged);
  - rejected, escalated or inconclusive jobs;
  - recommendations (advice, not fixes);
  - suppressed findings.
- The bundle states how many jobs were excluded, and why, so nothing is silently left out.

## Control mappings: in config, not code
`config/compliance_controls.toml` holds:
- `status = "pending compliance-advisor review"`. This is printed prominently on every export page
  until the founder changes it, after advisor review, to `"advisor-reviewed"` plus a reviewer and a
  date.
- The **controls**, starting from the blueprint's list, each with a short title, a
  framework/version, and the **evidence kinds** that support it:

  | Control | Evidence kinds (what autosp recorded) |
  |---|---|
  | SOC 2 (2017 TSC) CC7.1: detection/monitoring of vulnerabilities | `finding_detected` (scanner input + hash), `reproduced` (RED E2 test hash) |
  | SOC 2 CC8.1: change management | `human_approved` (reviewer, exact patch hash), `merged` (merge commit/head), `verified` (gate results) |
  | ISO/IEC 27001:2022 A.8.8: management of technical vulnerabilities | `finding_detected`, `reproduced`, `verified`, `merged` |
  | ISO/IEC 27001:2022 A.8.28: secure coding | `verified` (code fix proven by Gates 1-3), `regression_test_retained` (032, if merged) |
  | ISO/IEC 27001:2022 A.8.32: change management | `human_approved`, `merged` |

  Each mapping also carries a one-sentence "how this evidence relates".
- **The control titles are short names, not quoted control text.** The exact wording is
  **UNVERIFIED** until the advisor checks it.
- Unknown evidence kinds or missing fields are refused when the config loads.

## The bundle
`python -m autosp compliance-export --tenant <uuid> [--since/--until] --out <dir>` writes a
directory and a zip of it:
- `README.md`:
  - the disclaimer, first;
  - the mapping status;
  - what's included and excluded, and the method;
  - the audit chain result and head hash.
- `controls.md`: for each control, every included fix with its evidence, by job id and hash.
- `fixes/<job_id>.json`: that job's verification record, approval, merge, retention status, and its
  audit-log entries with their sequence numbers and hashes.
- `audit-chain.json`: the `verify_chain` result.
- `mapping.toml`: a copy of the config as used, plus its sha256.
- `manifest.json`: the sha256 of every file. The bundle can be checked offline.

**The disclaimer** is fixed in code and appears at the top of README.md and controls.md and in
every JSON file:
> Supporting evidence only. This is not a certification, attestation or audit opinion, and it does
> not show that the application is secure. Control mappings: <status>.

Other rules:
- A broken audit chain is printed first and the command exits 4, as with the export and evidence
  pack.
- Generating a bundle writes one audit entry (`compliance_export.generated`) with the manifest hash.
- No model calls and no migration.

## Decisions needed from you (sensible defaults built; easy to change)
1. **The control list:** the blueprint's five above.
2. **Fixes waiting at merge review:** excluded (I recommend this; B1 says verified, merged).
3. **Format:** a directory plus a zip. PDF later, if auditors ask.

## Tests
- **Config:** loads; unknown evidence kinds and a missing status are refused; the pending status
  shows on every page.
- **Selection:** only COMPLETED jobs are included; MERGE_REVIEW, REJECTED, ESCALATED and
  recommendations are excluded and counted with reasons; another tenant's data never appears.
- **Wording:** the disclaimer is in every file, and no file says "certified", "compliant",
  "satisfies", "attests" or "is secure", outside the disclaimer's own negations.
- **Integrity:** the manifest hashes match the files; a broken chain gives exit 4 with the warning
  first; generation is audited with the manifest hash.

## Measurement
Generate a bundle for the dev tenant, whose one completed fix is live-run PR #3 on autosp-test, and
review it by hand against these rules. Free tier and testapps only, and no model is involved.

## Out of scope
Other frameworks (PCI DSS, HIPAA), control text, auditor portals, and any claim beyond "supports
evidence for".
