# Task 050: evidence pack polish and static HTML view (Phase A5)

Status: DONE (2026-11-05). The founder approved the page. REJECTED repair run on the dev database
after the founder saw the dry run: 1 job (PR #10's), evidence kept, chain verified. Approved with: `unresolved`; `--assessment` added; HTML always written; `path:line`
shown. D-022 note added.

Corrections made while building:
- The rollback table has no "who requested it": the CLI records no user identity. It shows the
  reason, revert PR, who merged it and when.
- Checking the real page found two faults the tests had missed, both fixed and now tested: "PRs
  opened" counted only standing fixes, so a rolled-back fix read as 0; and a free-tier run still in
  review showed "$0.0000 priced spend" with no dev-model label, because cost entries are written at
  close. Dev use now comes from usage events, and an unclosed cost reads "No cost closed yet."
- A rolled-back fix keeps its measured time, since it was merged first.
Window: Phase A (docs/BLUEPRINT_V2.md), the last Phase A item. Depends on: 034, 044, 045, 046, 048,
049. The HTML view is the founder's addition (2026-11-02), for use in the demo. No migration.

## Goal
One pack a reviewer can read in a minute, with the evidence behind it one step down, and a page
that's safe to show in a demo. Every number comes from the data the pack already collects.

## 1. REJECTED status fix
Closing a PR without merging moves the job to REJECTED, but the job's own record keeps saying
`remediation-ready`, because the webhook never updates it.

- On an unmerged close, each job (every member of a group) gets a new `job_records` version with
  status `unresolved` (decision 1), and the `findings` row takes the same value as the latest event.
- `unresolved` is the status the pipeline already gives a fix that didn't complete.
- **Existing rows:** `backfill-records` gains a repair step: a REJECTED job whose latest record says
  `remediation-ready` gets one new version, audited. Today that is 1 job: PR #10's. The other REJECTED
  jobs have a null status from the backfill and stay null, because nothing proves more. `--dry-run`
  shows the count first.

## 2. Pack additions (Markdown, JSON and HTML)
- **Executive summary, first thing after any chain warning:** one page with the scope, findings in,
  PRs opened, the outcome counts, time, audit chain status and limits.
- **Interrupted column** in the headline table. Task 048 added the section but not the column, so
  today the row's percentages don't sum.
- **Group column** on the fix tables, and PRs opened against findings fixed.
- **Rollback history table:** job, reason, who requested it, revert PR, who merged it, when. Replaces
  today's short line.
- **Time:** autosp time and time waiting on a human stay apart. Below 10 completed jobs there is still
  no median; each fix shows its own measured time instead.

## 3. Filter to one assessment (decision 2)
`evidence-pack` can only filter by date, so a dev-tenant pack today covers all 123 jobs, including
run sets and 72 jobs with unrecoverable gates. For the demo that would bury the story.

`python -m autosp evidence-pack --tenant <id> --assessment <id>` (repeatable) limits the pack and its
speed section to those assessments. **The page names the filter**, so a filtered view can't pass as
the whole tenant.

## 4. Static HTML view
Written next to the `.md` and `.json` (decision 3). Built from the same collected data, so the
numbers can't differ from the Markdown.

**What it shows:**
- findings in against PRs opened;
- each finding's outcome and its gates 1, 2 and 3;
- cost and time, labelled dev model where that applies (dev-model cost shows "not priced", never $0);
- audit chain status and head hash;
- limitations, and the wording "supports evidence for", never "secure" or "certified".

**What it is:**
- One self-contained file: inline CSS, standard library only. It opens by double-clicking and makes
  no network requests. It uses no fonts, images or scripts from anywhere.
- **No JavaScript at all.** No forms, buttons, inputs, login or server. Sections fold with plain HTML
  `<details>`.
- The only links are to GitHub PRs, and they must pass the same check as Slack links. A link that
  fails is shown as "link left out".
- Readable on a projector and when printed, in light and dark mode, and at phone width.

**Honesty rules:**
- A broken audit chain is a red banner at the very top: "Do not rely on this pack."
- `not-recoverable` shows "gate details not recoverable", never an empty row that reads as "no gates
  ran". `report-file` is labelled as not hash-chained.
- Interrupted findings are shown as no result either way, never as failures of the code.
- A filtered page says so at the top.
- Every value is HTML-escaped. Scanner titles, code, payloads and RED tests are not in the page, as
  in the pack today.
- The page's sha256 joins the `evidence_pack.generated` audit entry.

The file stays local: it isn't uploaded or published anywhere. It holds tenant data, so sharing it is
your call each time.

D-022 defers the frontend. This is a file written by Python, not a frontend, so I don't read it as
conflicting, but it's your decision record to overrule.

## Decisions needed from you
1. **A rejected job's status.** (a) Recommended: the existing `unresolved`. (b) A new `rejected`
   status; more exact, but every reader must learn it, and the job state already says REJECTED.
2. **Assessment filter.** (a) Recommended: add `--assessment`; without it the demo page shows every
   dev test run. (b) Dates only.
3. **When the HTML is written.** (a) Recommended: always, with the `.md` and `.json`. (b) Only with an
   `--html` flag.
4. **File and line on the page.** (a) Recommended: show `path:line`, as the Markdown pack does; a
   reviewer needs it and this isn't a shared channel. (b) Leave them out, as in Slack.

## Tests
- **REJECTED:** unmerged close appends `unresolved` for each job, including every group member; a
  merge doesn't; the repair changes only the `remediation-ready` job, is safe to re-run, and `--dry-run`
  writes nothing.
- **Summary:** counts add up to findings in, including interrupted and rolled back; headline
  percentages sum.
- **Filter:** only the named assessments and their speed data appear; another tenant's never do; an
  unknown assessment is refused; the page states the filter.
- **HTML:** every number matches the JSON; no `<script`, `<form`, `<button`, `<input`, event handlers
  or external `src`/`href`, checked by parsing the file; planted `<script>`, a payload, code and a
  scanner title in every field never reach it unescaped; bad chain banner comes first; dev-model and
  not-recoverable labels show; no "secure" or "certified" claim.

## Live check
Generate the page for one real assessment, open it in a browser, and check it at projector and phone
width. Then stop for you to look at it before the demo.

## Acceptance
A rejected job's record says `unresolved`. The pack opens with a one-page summary. The HTML works
offline, has no scripts or actions, and its numbers match the pack. Nothing in it overstates what
was verified.
