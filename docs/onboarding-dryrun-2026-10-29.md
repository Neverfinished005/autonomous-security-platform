# Onboarding dry run, 2026-10-29 (runbook Part B followed literally)

Setup: JA7M1N/autosp-test, the dev GitHub App `autosp-dev-jaymin` (installation 171107036), the
dev model (free tier), and the dev database.

**Goal:** could someone onboard a partner from docs/onboarding-runbook.md alone?
**Answer: not yet.** Ten gaps are listed below; two of them would cause real mistakes.

## What was run, step by step
| Step | Result |
|---|---|
| B0 `python -m autosp doctor` | 12 PASS, 1 SKIP (model: no live call, by design) |
| B0 OSV database | 6.7 days old (7-day limit); refreshed with `scripts/update-osv-db.sh` |
| B0 Semgrep image | present |
| B1 `tenant add --name "Dry-run partner 2026-10-29"` | created `d84ed10e-...` |
| B1 `tenant map-installation` | **refused (exit 6):** the dev App's only installation is already mapped to the dev tenant. The rest of the run used the dev tenant |
| B2 `run --scan ... --github-repo JA7M1N/autosp-test`, no `AUTOSP_GITHUB_TOKEN` | **token minted automatically**; verified with a read-only call that it works on autosp-test and is **refused for another repo** (scoped). Scan: "no findings from these scanners and rules" |
| B3-B5 (PR, merge, retention, audit, evidence pack) | **not reached:** autosp-test's main is already fixed (PR #3, live run 2), so there is nothing to fix |

## Gaps (unclear or missing in the runbook)
1. **Wrong pass condition (B0).** The runbook says every `doctor` line must be PASS, but the model
   line is always SKIP by design. Literal readers would think they are blocked. Fix: "all PASS
   except the model line, which is SKIP".
2. **`doctor` doesn't check three B0 prerequisites:** Docker running, the OSV database's age, and
   the Semgrep image. The operator must check each by hand, and the OSV age has no command at all
   (I read a JSON file). Suggest adding all three to `doctor` (small code change).
3. **No procedure to move or unmap an installation (B1).** The CLI rightly never re-routes, but a
   mistaken mapping has no documented fix, and an unused tenant can't be removed. The dry-run
   tenant `d84ed10e-...` is now an orphan. The runbook should say "one installation per partner;
   dry runs use a separate test installation", and say what to do after a mistake.
4. **Stale checkout risk (B2), serious.** `--repo` takes a local checkout, and mine was 2 commits
   behind GitHub. autosp would have scanned and patched **old code**, then opened a PR against the
   new main. The runbook must say "pull the default branch first". Better, `run` should refuse when
   the checkout's HEAD isn't the remote default branch's head (small code change).
5. **The authorization value (B2) is unexplained.** `--authorization <signed scope doc id>` gives
   no format and no place where the signed document is recorded. It's free text today.
6. **Free tier versus partners (B0/B2).** Nothing says the free-tier model refuses any repo outside
   testapps/autosp-test, or that a partner run needs the paid model configured (D-038).
7. **The dev relay is missing (B3).** B3 covers the production service behind TLS only. A dry run
   or pre-hosting pilot needs `scripts/dev-webhook.ps1` (smee), which is documented only in
   GITHUB_APP_DEV_SETUP.md.
8. **No seeded target for a dry run.** A dry run needs a repo with a known open finding. The runbook
   should name one, or say how to restore the test baseline. Your PR #2 did this before live run 2.
9. **`tenant list` shows no policy.** There's no way to see a tenant's effective policies (retention,
   major jumps, issues) without reading the TOML file.
10. **Fyi:** GitHub reports autosp-test as **public**. That's fine for a deliberately vulnerable
    test repo, but worth knowing.

## Verified live this run
- Automatic installation-token minting (Task 035): works on the real GitHub API, scoped to one
  repository.

## Still not exercised live
- The retention loop (Task 032) needs an autosp fix PR merged on autosp-test, which first needs a
  vulnerable baseline (gap 8).

## Resolutions (founder-approved, same day)
| Gap | Resolution |
|---|---|
| 1 doctor pass condition | Runbook B0: all PASS except "model provider", which is always SKIP |
| 2 local prerequisites | `doctor` now checks docker, osv database age and the semgrep image (code) |
| 3 installation move/unmap | Runbook B1: one installation per partner; mistakes go to the founder, never by hand; dry runs use the dev tenant. Backlog: an audited unmap/re-route procedure |
| 4 stale checkout | `run --github-repo` refuses unless the checkout is at the remote default branch's head with no local changes (exit 3, with the pull command) (code). Runbook B2: "Pull first" |
| 5 authorization value | Runbook B2: a free-text reference to the signed document, which the founder keeps outside autosp. Backlog: link to the D0.3 authorization record |
| 6 free tier versus partners | Runbook B0: partners need the paid model; the free tier refuses partner repos |
| 7 dev relay | Runbook B3: `scripts/dev-webhook.ps1` before hosting; it must be running at merge time |
| 8 seeded target | Runbook B8a: autosp-test, and how to restore its baseline (PR #4 opened for this run) |
| 9 policy view | Runbook B1: effective policies = defaults + the tenant's section. Backlog: `tenant show` |
| 10 public repo | Noted in runbook B8a |

**Orphan dry-run tenant `d84ed10e-...`:** not removed. Its only record is a `tenant.created`
audit entry, and the audit log is append-only by design, so there is no safe deletion. It has no
installation, jobs or data, and is left as is.

## Completed end to end (2026-10-30)
After the baseline restore (autosp-test#4, merged by the founder), the remaining runbook steps
were followed literally:
| Step | Result |
|---|---|
| B2 pull | the clone is at main's head and clean; the new stale-checkout guard let the run through |
| B0 doctor | 15 PASS, model SKIP (as the runbook now says) |
| B3 dev relay | `scripts/dev-webhook.ps1` started detached (logs in `%LOCALAPPDATA%\autosp\`); it received every webhook |
| B2 `run --scan --github-repo` (token minted automatically) | Semgrep found the CWE-89 finding; RED reached E2 first try; Gates 1-3 passed (Gate 2 `sqli-queryshape-v1`, 18/18 variants); Semgrep re-scan passed; **fix PR autosp-test#5** |
| Founder approval and merge | the review was on autosp's exact commit `ec2c343`; job **COMPLETED**; report written (`artifacts/reports/job-dryrun-20261030-1-f-d842f0e9dabbf9ea7bd3.md`, which includes the retention section); false-closure sampling recorded; audit chain verifies (1817 rows) |
| Retention loop (Task 032) | RED's test re-run on the merge commit passed; **follow-up PR autosp-test#6** contains only `tests/autosp/__init__.py` and `tests/autosp/test_f_d842f0e9dabbf9ea7bd3.py`. Awaiting founder review |

The **retention loop has now run live for the first time**. Its approval and merge are recorded as
`retention.*` audit entries when the founder acts on #6.
