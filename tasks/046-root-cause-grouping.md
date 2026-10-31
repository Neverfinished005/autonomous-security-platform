# Task 046: root-cause grouping (Phase A3)

Status: DONE (2026-10-31). Run set: 13 of 15 findings verified across 5 groups, see
docs/reliability/2026-10-31-grouping.md. Approved with all five defaults: same class and
function; verified members keep the PR, the rest re-run alone once; shared cost split equally;
off for every tenant except the dev tenant; no live GitHub run.
Window: Phase A (docs/BLUEPRINT_V2.md), freeze lifted for Phase A only. Depends on: 023 (job ids),
030 (one upgrade per package), 032 (retention), 044, 045. Includes migration 0006 (below); approving
this brief approves that migration.

## Corrections made while building (brief text below is the original)
- **Same file:line never reaches grouping.** Triage already suppresses the second finding as a
  duplicate, with its reason recorded (rule 2). So a group is always different lines in one
  function, and `sqli_group_app` has three sinks in one helper rather than one sink reported three
  times.
- **BLUE does not see RED's tests.** The brief said it would; that breaks BLUE's rule of never
  seeing RED's exploit payload. BLUE gets every member's class and location only.
- **`job_groups` also stores `finding_id`**, which the webhook needs to complete each member, and
  uses three append-only roles: `member`, `left` (no reproduction), `split` (not verified).
- **A protected-path edit by BLUE escalates every member** to a human, with no re-run. It is a
  policy violation, not a partial result.
- **A partial fix usually splits everyone.** Gate 3's re-scan keys hits by rule, file and function,
  so one fixed sink beside an unfixed one in the same function still reads as reported. The result
  errs safe: no member verifies and all re-run alone.
- **Known limit:** a split member's solo PR touches the same function as the group's PR, so the
  second to merge can conflict. A human resolves it; autosp never merges.

## Goal
Fewer, better PRs: when several findings share one root cause (the same vulnerable helper), one
fix closes all of them. **Each finding is still reproduced and verified on its own**, and grouping
never hides or suppresses a finding.

## What is grouped (decided in code, never by a model)
- Code findings only (SQLi, XSS, IDOR). Dependency findings are already one per package (030).
- Same class **and** the reported location sits in the same enclosing function, found with Python's
  `ast` (decision 1). Findings at the exact same file:line are the simplest case of this.
- Unparseable file, location outside any function, or a different class: no group (runs alone, as
  today).
- At most 10 findings per group, so the PR stays reviewable; larger sets split into groups of 10.
- Every grouping decision is an audit entry (`group.formed`: members, key, reason), visible in the
  report.

## How a group runs
1. **RED per member.** Each finding gets its own reproduction test, as today. A member without an
   E2 reproduction leaves the group (CLOSED_INCONCLUSIVE with its own reason). If fewer than 2
   members remain, the rest run alone.
2. **BLUE once for the group.** BLUE sees every member's location and RED test and must fix the
   shared root cause. The same protected-file rules apply (no test edits, D-028/D-029).
3. **Regression once** on the patch.
4. **Tri-Gate per member.** Gates 1-3 run for each member with that member's own RED test, payload
   variants and re-scan. No result is shared between members.
5. **All members VERIFIED_FIXED:** one PR names every finding, with a per-finding verification
   table. Each member's job enters MERGE_REVIEW bound to the same patch hash.
6. **Partial result: the group splits** (decision 2). Members that verified keep the group PR
   (renamed to list only them). Each member that didn't is taken out with its gate reasons recorded
   (`group.split`) and re-run alone, once, through the normal per-finding flow. The PR never claims
   a finding it didn't verify.

## Human gate, retention, rollback
- One human approval on the PR's exact commit is recorded for every member (same patch hash). A
  human merge completes every member job. autosp never merges.
- Retention: one follow-up PR adds every member's regression test (one file each).
- Rollback (045): rolling back any member rolls back the whole group, since it's one patch. All
  members become ROLLED_BACK and all their findings reopen.

## Data (migration 0006)
New table `job_groups (tenant_id, group_id, job_id, role)` with RLS and app grants like the other
tables, append-only. Each member keeps its own job (one finding, one job, as today), so every
existing report keeps working. The group PR maps to its members through this table.

## Reports
- Per-finding report: "fixed as part of group `g-...` (N findings, one PR)" plus its own gates.
- Evidence pack: a group column on fixes; headline counts stay per finding; also "PRs opened" vs
  "findings fixed", so the reduction is visible.
- Cost (decision 3): each member's own RED and verification cost, plus an equal share of the
  group's BLUE and regression cost, marked "shared".
- Speed (044): per-finding timelines, unchanged.

## Policy
A per-tenant `grouping` setting in config/tenant_policies.toml: `off` or `same_function` (decision 4).

## Decisions needed from you
1. **Grouping key.** (a) Recommended: same class and same enclosing function of the reported
   location (catches a vulnerable helper reported several times). (b) Exact same file:line only
   (safer, but groups much less).
2. **A partial result.** (a) Recommended: the verified members keep the group PR; the others are
   re-run alone once, with reasons. (b) The unverified members are escalated directly, without a
   re-run.
3. **Cost of shared work.** (a) Recommended: split equally across members, marked "shared".
   (b) Charge it all to the first member.
4. **Default.** (a) Recommended: `off` for every tenant until the testapp run set below shows it
   works; on for the dev tenant only. (b) `same_function` by default.
5. **Live GitHub test.** (a) Recommended: no live run for A3. The PR, approval and merge path is
   tested against the fake GitHub, and the grouping itself on a new testapp. (b) Also add a grouped
   helper to autosp-test through a baseline PR that you merge, then run live and stop at the
   group PR.

## Test app and tests
- New `testapps/sqli_group_app`: one helper builds SQL by string concatenation and is called from
  three functions; a SARIF reports three findings in the helper.
- Pure: grouping key (same function, different functions, unparseable file, the 10 cap); grouping
  never drops a finding (members in = members out, across all outcomes).
- Pipeline with fake models:
  - all three verify: one PR, three jobs in MERGE_REVIEW, same patch hash;
  - a **known-bad partial fix** (it sanitises one caller instead of the helper): only that member
    verifies, the other two split with reasons and re-run alone;
  - a member without reproduction leaves the group;
  - never VERIFIED_FIXED as a group unless every remaining member is.
- Webhook: one approval plus merge completes all members; a merge without approval completes none;
  retention opens one PR with every member's test; rollback of one member rolls back all.
- Reports: group shown, "PRs opened" vs "findings fixed", shared cost labelled.
- Run set: 5 free-tier runs on `sqli_group_app`, dev-model labelled, with a reliability note
  (group verified / split / inconclusive, per run).

## Acceptance
Grouping never suppresses a finding; a group is VERIFIED_FIXED only if every member is; partial
results split the group with reasons; one human approval and merge per group PR; everything
audited.
