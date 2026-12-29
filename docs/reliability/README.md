# Reliability runs

Free-tier (Gemini) live runs on testapps, measuring pipeline reliability: verification rate,
outcomes and failure modes. **Dev model, not for pricing (D-038).** Raw evidence for each run stays
local under artifacts/evidence/ (not committed).

| Date | Doc | What |
|---|---|---|
| 2026-10-14 (+ follow-up 2026-10-15) | [2026-10-14-free-tier.md](2026-10-14-free-tier.md) | Task 027: XSS, IDOR, dependency upgrade; follow-up: XSS after Task 031 |
| 2026-10-15 | [2026-10-15-baseline.md](2026-10-15-baseline.md) | Baseline across SQLi, XSS, IDOR (x5) and dependency (x1) after Tasks 023-031: 14/16 verified |
| 2026-10-15 | [2026-10-15-sqli-gate2.md](2026-10-15-sqli-gate2.md) | Task 033: SQLi Gate 2 query-shape rule before/after, 4/5 both ways, no disagreement; RED tool log explains the E1 miss |
| 2026-10-15 | [2026-10-15-red-not-failing-yet.md](2026-10-15-red-not-failing-yet.md) | Task 037: 10/10 verified (SQLi, XSS x5) but the deferral never fired; effect not measurable from this sample |
| 2026-10-22 | [2026-10-22-built-in-scanning.md](2026-10-22-built-in-scanning.md) | Task 038: `run --scan` on testapps: SQLi 4/5, XSS 5/5, dependency 1/1; found a hollow-Gate-2 case (unused PAYLOAD) |
| 2026-10-22 | [2026-10-22-hollow-gate2-recheck.md](2026-10-22-hollow-gate2-recheck.md) | Task 039: 6 verified records had a hollow Gate 2 (5 IDOR, 1 SQLi; none merged); corrected counts; SQLi 5/5 after the fix |
| 2026-10-23 | [2026-10-23-recommendations.md](2026-10-23-recommendations.md) | Task 040: 7 recommendations hand-reviewed (one reviewer): 5 pass, 1 flagged (attempted fix not engaged), 1 fails (advice on unreadable code); schema bug found and fixed first |
| 2026-10-23 | (same file, Task 041 section) | Re-run of #6 and #7 after Task 041: both pass |
| 2026-10-31 | [2026-10-31-grouping.md](2026-10-31-grouping.md) | Task 046: 13/15 findings verified across 5 groups (one PR each); split path did not fire live; 6 of 11 attempts interrupted by provider failures, not counted |
| 2026-11-02 | [2026-11-02-provider-resilience.md](2026-11-02-provider-resilience.md) | Task 048: 5/5 unpaced runs finished, 15/15 verified; 5 retries, all HTTP 429; the interruption path did not fire live |
| 2026-12-28 | [2026-12-28-task-110-free-preparation.md](2026-12-28-task-110-free-preparation.md) | Task 110, no model: 6 planted JavaScript bugs with scripted answers. Known-bad fixes 6/6 rejected; correct fixes 3/6 verified, 3 wrongly rejected; 0 real findings confirmed |
| 2026-12-30 | [2026-12-30-published-bugs-scan.md](2026-12-30-published-bugs-scan.md) | autosp's own rules on published bugs, no model: 0 of 10 unseen; 5 of 5 on the four apps the rules were changed for |
