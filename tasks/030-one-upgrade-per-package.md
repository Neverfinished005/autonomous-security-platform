# Task 030: one upgrade per package that fixes every advisory

Status: DONE (2026-10-14). Approved with the D-040 amendment (recorded as D-040a); major jumps (a) with a per-tenant switch.
Window: hardening. Depends on: 017, 021, 026, 027.

## Problem (found in 027)
osv-scanner reports each advisory on a package as a separate result. Our adapter turned each into a
finding, and triage's duplicate rule (same category + location) suppressed every finding after the
first as a "duplicate".

On testapps/sca_app (setuptools 65.5.0, four real advisories):
- the kept finding was planned to its own fixed version, 78.1.1, and verified;
- CVE-2026-59890, fixed only in 83.0.0, stayed open, recorded only as a "duplicate".

A run marked verified while a known advisory on the same package stays open behind a suppression is
effectively a false closure.

## Re-check of existing results (2026-10-14)
- **Exactly one verified dependency result exists:** `job-live-sca-20261014-1-f-914564502a3408ba3596`
  in the dev database, MERGE_REVIEW, VERIFIED_FIXED for CVE-2025-47273.
- **It overstates what was fixed.** Of its three "duplicate" findings, two (CVE-2022-40897,
  CVE-2024-6345) really are fixed by 78.1.1. One (CVE-2026-59890) is not.
- **Where it lives:** only in that DB row and the local export under artifacts/evidence. No PR was
  opened (027 had no GitHub), and no report file exists (reports are written at close).
- **Nothing else is affected:** the dev DB was reset on 2026-10-14, the autosp-test PRs were all
  SQLi, and the CI dependency tests use a made-up advisory in throwaway databases.
- **Proposed handling:** once 030 is built, close that job as REJECTED, with a note pointing here and
  an audit entry. MERGE_REVIEW → REJECTED is an allowed transition. It's an append-only state change;
  no row is edited or deleted. I'd do it only with your OK, because it's a manual change to recorded
  state.

## Proposed change
1. **One finding per package, not per advisory.**
   - The osv adapter emits one dependency finding per (manifest, package, pinned version), carrying
     every advisory reported for it.
   - Each advisory keeps its alias IDs and its **affected ranges** (introduced/fixed events), not
     just a list of fixed versions.
   - There's nothing left for triage to collapse. Triage's duplicate rule is otherwise unchanged, and
     a test proves it can no longer suppress one advisory of a package behind another.
2. **The planner picks one version that fixes them all.**
   - Candidates: every fixed version across the package's advisories that's above the current pin.
   - It picks the **smallest candidate that no advisory's affected ranges include**. With ranges
     rather than bare fixed lists, multi-branch advisories (e.g. fixed in 1.2.5 and 2.0.3) are
     handled correctly.
   - Same existing safety rules: exact `==` pins only, no downgrades, numeric versions.
3. **No single version: NEEDS_HUMAN_REVIEW, no PR.**
   - This covers an advisory with no fixed version, and candidates that each leave an advisory
     affected.
   - Path: INVESTIGATION → REMEDIATION → ESCALATED (the existing D-028 transition), with verification
     NEEDS_HUMAN_REVIEW. The report lists each advisory and why no version clears it.
   - No state-machine change.
4. **Verification checks every grouped advisory.**
   - The 026 osv re-scan's "finding's advisories" become **all** the grouped advisory IDs. Any of
     them still reported after the upgrade gives NOT_FIXED.
   - The "pre-existing, still present" list can no longer contain an advisory of the package being
     fixed.
   - The manifest check (Gate 1, D-012a) requires the pinned version to clear every grouped
     advisory's ranges.
   - This sharpens D-012a/D-040; it's recorded as an amendment to D-040.

## Open question for you: major-version jumps
The planner has no rule about major versions today. On sca_app the one version that fixes all four
advisories is 83.0.0, from 65.5.0, which is 18 majors. Options:
- **(a) Allow it, and say it prominently** in the PR and report: "major version change 65 → 83; your
  CI on this PR is what validates it". The regression suite still has to pass and import the package
  (D-012a). This is the current behaviour.
- **(b) Require a human:** any major-version jump gives NEEDS_HUMAN_REVIEW, no PR.

I'd suggest (a) for v1, since the customer's own CI and the human merge gate both stand between this
and production, but it's your call. The brief builds (a) unless you say (b).

## Files to touch
- src/autosp/ingest/sca.py (one finding per package; advisories with ranges)
- src/autosp/remediate_deps.py (one-version selection over ranges)
- src/autosp/verifier/dependency.py, src/autosp/verifier/osv_rescan.py (all grouped advisories)
- src/autosp/pipeline.py (no-single-version → ESCALATED)
- src/autosp/report.py, src/autosp/github/pr_flow.py (advisory list, chosen version, major-change note)
- docs/decisions.md (D-040 amendment), tests

## Tests
- **Adapter:** the real osv output (`osv_sca_real.json`) gives **1** finding, with 4 advisories and
  their ranges. The hand-written fixture still parses.
- **Triage:** no same-package advisory is ever suppressed as a duplicate.
- **Planner:**
  - sca_app picks 83.0.0;
  - a two-branch advisory fixed in 1.2.5 and 2.0.3 picks correctly from 1.2.0 and from 2.0.0;
  - an advisory with no fix, and conflicting ranges, both refuse with a reason.
- **Pipeline end to end** (real Docker, fixture osv database):
  - the 4-advisory package gives VERIFIED_FIXED at 83.0.0, with the osv re-scan showing **none** of
    the four;
  - a no-single-version case gives ESCALATED / NEEDS_HUMAN_REVIEW with no PR.
- **Verification:** an upgrade that clears 3 of 4 grouped advisories gives NOT_FIXED.
- **Regression:** the Task 021 and 026 tests still pass, with fixtures updated where they encode
  per-advisory findings.

## Acceptance
- A dependency fix is VERIFIED_FIXED only if every advisory reported for that package is cleared.
- No advisory is ever hidden behind a duplicate suppression.
- No migration and no new dependency. The D-040 amendment is recorded.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Transitive dependencies, lockfiles other than requirements*.txt, and reachability.

## Build notes (2026-10-14)
- Major-version jumps: allowed by default, with "> **Major version jump: pkg X -> Y (N majors).**"
  as the first line of the PR body and the report. Per-tenant switch without a migration:
  config/tenant_policies.toml (`major_version_jumps = "allow" | "review"`, default "allow");
  "review" sends any major jump to NEEDS_HUMAN_REVIEW with no PR. D-012a still applies.
- **Second hiding path found and fixed:** triage's duplicate key (category, location) would also
  have collapsed two *different* packages in the same requirements.txt, since a dependency finding's
  location is the manifest. Dependency findings now dedupe by finding id only (one per package).
- No single acceptable version (no fix above the pin, conflicting ranges, or a major jump under
  "review") raises NeedsHumanChoice: REMEDIATION -> ESCALATED (D-028), verification
  NEEDS_HUMAN_REVIEW, finding unresolved, report lists why. Other planner refusals (range pins,
  missing manifest) still close inconclusive.
- Verification: Gate 1 requires the pin to clear every grouped advisory's ranges; the record
  carries `upgrade` (from, to, major_jump, advisories).
- sca_app: 65.5.0 -> 83.0.0 (18 majors), all four real advisories cleared, osv re-scan pass.
