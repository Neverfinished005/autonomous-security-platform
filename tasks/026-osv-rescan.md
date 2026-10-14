# Task 026: osv-scanner re-scan for dependency upgrades

Status: NOT STARTED (brief, awaiting approval).
Window: hardening (gap item 3). Depends on: 017, 021, 025.

## Goal
Today a dependency upgrade is verified (D-012a) by checking the manifest text: the vulnerable
version is gone and an advisory-listed fixed version is pinned. Task 017 also called for a
**re-scan**, which was never built. This task re-runs osv-scanner on the original and the upgraded
manifest and compares the advisories. That proves:
- the advisory is gone, and
- the new version doesn't bring a known advisory of its own.

## How osv-scanner runs: pinned image, offline, inside the sandbox
- osv-scanner runs as the official `ghcr.io/google/osv-scanner` image, pinned by digest in
  `config/scanners.toml` next to Semgrep. Nothing is installed on the host.
- osv-scanner normally calls the OSV API. Our sandbox has no network, so it uses osv-scanner's
  **offline vulnerability database** instead:
  - A separate step, `scripts/update-osv-db.sh`, downloads the PyPI database into a local cache.
    It runs with network access but never sees customer code.
  - The scan then runs in the sandbox with network `none`, `--offline`, and a read-only copy of the
    database placed in the job workspace. The sandbox policy only allows mounts inside the
    workspace; whether a copy, a hardlink, or a scoped exception to that policy is right for a
    database this size gets measured during the build. Any policy change comes back to you first.
- **Freshness:** the record keeps the database's download date. A database older than 7 days
  (set in `config/scanners.toml`) is an error, not a pass. A stale database could miss a new
  advisory against the upgraded version.

## Verification rule (amends D-012a; recorded as **D-040**, approved with this brief)
Scan the original and the upgraded manifest with the same database and compare by advisory ID,
counting aliases (GHSA and CVE) as the same advisory.

| Re-scan result | Outcome |
|---|---|
| Finding's advisory gone, no new advisory for any package | Gate 1 pass (with the existing manifest check) |
| Finding's advisory still reported on the upgraded manifest | NOT_FIXED |
| The upgraded version has a different known advisory | NEEDS_HUMAN_REVIEW, listing the advisories: no PR, a human decides whether to pick another version |
| Scanner can't run, the database is missing or stale, or output fails to parse | NEEDS_HUMAN_REVIEW, never a pass |
| osv-scanner doesn't report the finding's advisory on the original manifest | Re-scan "n/a: osv-scanner did not report this advisory, so it was not re-checked", stated in the report and PR body like 025's n/a. The manifest check still decides. |

Gate 2 stays "n/a" (D-012a) and Gate 3 is unchanged. The verification record gains
`gate1.rescan`: image digest, database date, advisories before and after, and the match. Reports and
PR bodies state the result explicitly, with the same wording rules as 025.

**On the "new advisory" row:** I chose NEEDS_HUMAN_REVIEW rather than REGRESSION. The upgrade still
fixes the reported finding; whether a different advisory is acceptable is a judgment call. Say if
you'd rather treat it as REGRESSION, which would mean retry and then escalate.

## Real osv-scanner fixture
Run the pinned image against testapps/sca_app with network access (our own code, so the free-tier
and customer-code rules aren't involved). Commit the JSON as `tests/fixtures/osv/osv_sca_real.json`,
next to the hand-written one. The osv adapter must parse it, with a test.

## Files to touch
- config/scanners.toml (osv-scanner image and digest, database max age)
- scripts/update-osv-db.sh (new)
- src/autosp/verifier/osv_rescan.py (new: run, parse, compare by advisory and aliases)
- src/autosp/verifier/dependency.py (wire into Gate 1 and outcome precedence)
- src/autosp/report.py, src/autosp/github/pr_flow.py (explicit re-scan lines)
- docs/decisions.md (D-040), docs/architecture.md
- tests/test_osv_rescan.py (new), tests/fixtures/osv/osv_sca_real.json

## Tests
- **Unit, no Docker:**
  - compare: gone; still there; aliased ID (GHSA vs CVE) treated as the same advisory; new advisory
    on the upgraded version; not reported on the original (n/a); stale database; missing database;
    bad JSON.
  - The scan's sandbox spec: network `none`, read-only, non-root, pinned digest.
- **Real Docker, with a small test database fixture so CI doesn't download the whole PyPI database
  each run:**
  - sca_app upgraded to the fixed version gives VERIFIED_FIXED.
  - Bumped to a still-vulnerable version gives NOT_FIXED.
  - Bumped to a version with a different advisory gives NEEDS_HUMAN_REVIEW, with no PR.
  - The scanner image missing, or the database stale, gives NEEDS_HUMAN_REVIEW.
- **Regression:** the Task 021 end-to-end test (osv input through human-approved merge) still
  completes.

## Acceptance criteria
- A dependency upgrade can't be VERIFIED_FIXED unless the osv re-scan ran with a fresh database and
  passed, or was recorded "n/a" with that stated explicitly.
- The scan runs offline in the sandbox with a pinned image, and the record shows the database date.
- No new Python dependency, no migration, no model calls. Any sandbox-policy change needed for the
  database comes back to you before it's built.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Lockfiles other than requirements*.txt, transitive dependencies, reachability analysis, and
ecosystems other than PyPI.
