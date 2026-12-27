# Task 107: lock-refresh pull requests for JavaScript

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-27 (the founder asked for the
brief and the build in one session; small choices are the safest option and listed in section 4).
Builds on Tasks 100, 102, 104 and 105 (D-102, D-108, D-110, D-111). Decision: D-113. No model call,
no paid service. One push.

## 1. Goal
On 3 of the 5 real JavaScript repos of Task 105 (A, D, E), the first thing that stops autosp is an
old lock file: entries with only a sha1 hash, or with no download URL and hash at all. autosp
refuses them (D-102: sha512 required), and `npm install` or `yarn install` alone keeps them. Today
the customer gets a manual fix line. This task lets the operator offer the fix as a pull request a
human reviews and merges.

## 2. What exists and what's missing
- Exists: the lock checks that name each old entry (`node/npm.py`, `node/locks.py`); a networked
  fetch sandbox that never sees the repo (`run_fetch`); the PR pattern of retention and rollback
  (new branch, one commit, a check run, never merged by autosp); the audit log.
- Missing: anything that produces a refreshed lock, and a PR not tied to a finding.
- Measured first (2026-12-27, A, D and E at Task 105's commits): 112 distinct old packages. Where
  the lock has a sha1 (110), today's registry tarball still matches it, every time. All 112 tarballs
  match the sha512 the registry publishes. So no version has to move.

## 3. Design
- **Hashes are upgraded in place; no package manager runs and no version changes.** Task 105's
  manual fix (delete the entries, reinstall) moved 7 versions on E. autosp instead edits only the
  `integrity` (and npm's missing `resolved`) of the old entries.
- **Before any download, in code** (`node/refresh.py`): the lock is read and the old entries are
  found. The lock with those entries filled in must pass Task 100's or Task 104's checks unchanged,
  so any other problem (another registry, git, a link, a workspace, lockfileVersion 1, berry) is
  refused by name first. Nothing to refresh is said plainly, with no PR.
- **Download** in the fetch sandbox, which gets only registry.npmjs.org URLs autosp rendered from
  name and version: for each old package, the registry's record of that version, and its tarball.
  Nothing is unpacked or run.
- **Every file is checked outside the sandbox:** its sha512 must equal the one the registry
  publishes, and it must match every hash the old lock had (the sha1 integrity, and yarn's `#sha1`
  in the URL). One mismatch refuses the whole refresh, naming the package: the registry's file is
  not the one the repo locked. An entry with no old hash has nothing to compare with; it takes the
  registry's sha512 and is listed separately, so the reviewer sees which ones they are.
- **The new lock is checked again:** the unchanged D-102 or D-110 checks must pass, and a
  comparison in code must show that only those fields of those entries changed.
- **The file keeps its own format** (indent, line endings, final newline), so the diff is only the
  changed lines. package-lock.json v2's second section (`dependencies`, for npm 6) is kept in step.
- **Operator command** `autosp refresh-lock --repo R --authorization A`: prints what would change
  and writes nothing in the repo. `--out FILE` saves the new lock elsewhere. `--open-pr` (with
  `--tenant` and `--github-repo`) opens the pull request. autosp never opens one by itself.
- **The pull request:** one commit on `autosp/lock-refresh/<hash>` from the exact commit that was
  read, changing only the lock file. The checkout must be clean, at the base branch's head, and the
  lock's bytes must be the committed ones. The text says: no version changed, how each entry was
  checked, which had no earlier hash, that the repo's tests were not run, that this fixes no
  vulnerability, and that a human merges. The check run is named `autosp lock refresh`, never
  `VERIFIED_FIXED`.
- **Audit:** `lock_refresh.opened` (authorization basis, commit, both lock hashes, every package) and
  `lock_refresh.refused`; the webhook records `lock_refresh.merged` (by whom, and whether it was
  autosp's exact commit) and `lock_refresh.closed_unmerged`. The same refresh is not offered twice.
- **check-repo's fix line** for old entries names the command first, then the manual fix.

## 4. Choices made (safest option each)
1. In-place hashes, not a re-resolve: the smallest diff, and no third-party tool runs. D-108 chose
   npm over editing the lock because autosp would then own npm's resolution rules; nothing is
   resolved here, so that reason doesn't apply.
2. An operator command only; no automatic PR from `run`, `check-repo` or the webhook, and no new
   tenant setting.
3. A sha512 the registry doesn't publish, or any hash mismatch, refuses everything: no partial PR.
4. A lock with other problems too is refused: the PR would not unblock the repo.
5. A package-lock.json not in npm's own JSON format (hand-edited) is refused, so the diff never
   hides anything in a reformat.
6. The repo's tests are not run first (they can't be: that lock is what refuses them). The PR says so.
7. npm-shrinkwrap.json is refused, as D-108 does.

## 5. Out of scope
Separate database settings, pre-test commands, Redis, a Babel build step, Node images with a newer
glibc (all follow-ups). Also: pnpm-lock.yaml (no real old one found, Task 105), lockfileVersion 1,
yarn berry, version upgrades (Tasks 102, 104), TypeScript parts (Rudra's; the base code is shared),
Python and Java, listing these PRs in the evidence pack or the dashboard.

## 6. Commits (one push at the end)
1. This brief.
2. `node/refresh.py`: find, download, check, rewrite; unit tests; the Docker tests with real npm and
   yarn.
3. The pull request, the command, the webhook audit, check-repo's fix line; tests.
4. Docs: D-113, gaps, architecture, runbook, PROGRESS.md, this file's results on A, D and E.

## 7. Acceptance criteria and tests
- **Refresh:** a sha1-only npm entry, an npm entry with no URL and hash, a sha1-only yarn entry and
  a yarn entry with no integrity line are refreshed; every version is unchanged; only those fields
  differ; indent, CRLF and v2's second section are kept; the result passes autosp's own lock checks.
- **Real managers (Docker):** npm accepts the refreshed package-lock.json and yarn 1.22 the refreshed
  yarn.lock (`--frozen-lockfile`), and neither changes it.
- **Refused, nothing written and no PR:** a tarball that doesn't match the old sha1; one that doesn't
  match the registry's sha512; a registry record with no sha512 or none at all; a failed or timed-out
  download; an unknown hash type; a non-registry entry; a workspace; lockfileVersion 1; pnpm; a
  shrinkwrap; a lock that is a symlink; a hand-formatted lock.
- **The sandbox** gets only the URL list (no repo file), and only registry.npmjs.org URLs.
- **PR:** one file, from the commit that was read, on a new branch; never merged; the text's claims
  as in section 3; not opened without authorization, on a stale or dirty checkout, with converted
  line endings, or twice.
- **Webhook:** merged and closed are audited; no job or finding changes; an unknown PR behaves as
  before.
- **Real repos A, D and E:** on copies, is the lock blocker cleared, and what comes next. No PR on
  them, and READY only if check-repo says it.

## 8. Cost and risk
Free: registry downloads only. The risk is trusting the registry today for a hash the repo never
had; the old sha1 covers almost all entries (sha1 collisions are possible to craft, but matching an
existing file's sha1 is not known to be), and the rest are named in the PR for the reviewer.
