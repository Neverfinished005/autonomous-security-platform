# Task 027: free-tier live runs for XSS, IDOR and dependency upgrades

Status: DONE (2026-10-14). Approved; no GitHub. Results: docs/reliability/2026-10-14-free-tier.md.
Window: after 026. Depends on: 016, 020, 021, 024-026. Runs under D-038 (no paid key).

## Goal
So far, only SQLi has run with a real model. Run the other three classes for real, on testapps
only, and measure **pipeline reliability**: verification rate, outcomes, failure modes, model calls
and tokens. This is not cost or pricing data (D-038). Everything is labelled dev model.

## What runs

| Class | Input | Model | App |
|---|---|---|---|
| XSS (CWE-79) | `tests/fixtures/sarif/semgrep_xss.sarif`, hand-written: no Semgrep CE pack detects it (025) | Gemini free tier (RED + BLUE) | testapps/xss_app |
| IDOR (CWE-639) | `semgrep_idor.sarif`, hand-written, same reason | Gemini free tier | testapps/idor_app |
| Dependency upgrade | `osv_sca_real.json`: **real** osv-scanner output, 4 setuptools advisories | none (deterministic path) | testapps/sca_app |

- **Repetitions:** 5 runs per model class (XSS, IDOR) and 1 for dependencies, which is
  deterministic. Each run gets its own assessment ID: `live-<class>-<date>-<n>`.
- **No GitHub delivery.** The run stops at MERGE_REVIEW with the patch awaiting review, because
  testapps aren't in a GitHub repo of their own. Putting them in autosp-test would mean non-autosp
  PRs there, and I'd ask you first (your note about self-approval). Webhooks and merge were already
  proven live with SQLi.
- **Scanners:**
  - The Gate 3 Semgrep re-scan runs for XSS and is "n/a" for IDOR, which has no rule (025).
  - The Gate 1 osv re-scan runs for dependencies against the dev database, refreshed by
    `scripts/update-osv-db.sh` on the day of the run (026).
- **False-closure sampling** (024) applies only when a job completes after a merge, so these runs
  won't be sampled. The report says so.
- **Free-tier guard:** every model run is on `testapps/`, which `check_repo` already enforces.
  Nothing else is sent to Gemini.

## Expected, and worth checking
For the dependency run, the real advisories have different fixed versions:
- CVE-2022-40897: 65.5.1
- CVE-2024-6345: 70.0.0
- CVE-2025-47273: 78.1.1
- CVE-2026-59890: 83.0.0

Each finding is planned independently. Every upgrade lands on that advisory's own fixed version, so
in the re-scan the higher advisories remain "already present", which is expected. Whether autosp
should pick a single version that fixes all of them is a real product question this run will show.
I'll report it, not fix it here.

## Output
- `artifacts/evidence/live-reliability-<date>/`: per-run reports and the exported assessment
  bundles, not committed.
- A committed summary, `docs/reliability/2026-10-<dd>-free-tier.md`, with for each class:
  - runs, and how many reached VERIFIED_FIXED / NOT_FIXED / REGRESSION / NEEDS_HUMAN_REVIEW /
    ESCALATED / CLOSED_INCONCLUSIVE;
  - RED evidence tiers, BLUE attempts, the re-scan results, model calls, and input/output tokens;
  - every failure mode, with the run it came from.

  It's headed "dev model (Gemini free tier), not for pricing".
- PROGRESS gets a two-line result.

## Code
None expected. It's a script in the scratchpad driving `run_pipeline` / `run_pipeline_osv`, like
the SQLi live run. If a run turns up a bug, I stop, report it, and propose a fix as a separate brief
or small commit. No fixes get folded into the run.

## Acceptance
- All 11 runs completed or failed with a recorded reason, and the summary is committed via push.sh
  with CI green.
- No paid model, no customer code, no GitHub changes, no migration.

## Out of scope
SQLi (already done), more repetitions, pricing data, and opening PRs.

## Build notes (2026-10-14)
- 11 runs, no exceptions. XSS 1/5 verified, IDOR 4/5, dependency 1/1.
- One extra **diagnostic** XSS run (labelled `diag-xss-*`, testapps, free tier) saved BLUE's patch
  and RED's test. It showed the XSS failures are a Gate 2 oracle problem (correct `html.escape`
  fix rejected), not a patch problem.
- The dependency run processed 1 of 4 findings: triage suppressed the other 3 as same-package
  duplicates, including CVE-2026-59890, which the chosen version (78.1.1) does not fix. Reported,
  with the one-version-per-package recommendation; not changed here.
