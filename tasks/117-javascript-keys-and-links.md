# Task 117: two small JavaScript fixes, cache keys and links on React 19

Owner: founder (JavaScript pack). Status: requested by the founder 2026-12-30, brief and build in one session. Decision D-128. No model call, no paid service.

## 1. Goal
1. Gate 3's audit reads ``redis.get(`user:${id}`)`` as SQL built from strings, so a correct SQL fix in a function that also uses a cache is NOT_FIXED. A key is not SQL.
2. `--scan` (with `browser_pages`) reports `javascript:` links that React 19 already blocks. Those are false alarms (Task 116, K1).

## 2. A key is not SQL (Gate 3's audit)
A call is no longer "SQL built from strings" only when **all** of this holds:
- the method is `get`, `all`, `each`, `run` or `exec`. `query`, `execute`, `prepare` and `raw` are as before;
- the whole first argument is one template literal, inline or in a `const`;
- it starts like a key (`user:`) or a path (`/users/`), the word is not one of SQL's, and it has no space, quote, bracket, `*`, `;` or comment;
- the object is not named like a database, is not `this`, and is not made in this file as `{...}` or from this file's own class, nor given the method there. Its method could build the SQL itself.

Anything else keeps today's result. No library is named in the rule, and none may be added (D-120).

## 3. Links React blocks (`--scan` only)
A `javascript:` link is left out only when **all** of this holds:
- the lock file the code installs from (npm, pnpm 9 to 11 or yarn 1) has react **and** react-dom, every copy 19.0.0 or later, from the npm registry under their own names;
- the code's own package.json is that lock's root or one of its workspace packages, and one of the two names react;
- no other JSX library (Preact, Solid and so on) and no JSX setting is named there or in the file;
- the value is `href`, `formAction` or an iframe's `src` on a **plain HTML element** in JSX.

Still reported: React 18 or older, an unknown version, and links set without React (`el.href`, `setAttribute`, `location`). Also a component (`<Link href>`) and a custom element (`<my-link href>`): React 19 blocks nothing on a custom element (checked with react-dom 19.0.0).

What is left out is counted and named in the scan's record and on its line. The coverage statement says so.

## 4. Small choices (the safest option taken)
1. **Template literals only,** as asked. `"user:" + id` is still SQL to the audit.
2. **One older copy anywhere in the lock** means reported: autosp doesn't work out which copy a file loads.
3. **A prerelease** (`19.0.0-rc.1`), an alias, a patched, bundled or local copy, bun, yarn 2 or later and lockfileVersion 1 are unknown: reported.
4. **Gate 3 doesn't use the React check.** A fix that only edits the lock file can't clear a finding, and an uploaded report's link finding is handled as before.
5. **A library's own lock shows what it is tested with,** not what its users install. The founder's rule is the lock file, so a library tested with React 19 has these links left out even if it also supports 18.

## 5. Shared code
None. `node/`, the JavaScript rules, `testapps/` and tests only. No migration, no new dependency, no change to what VERIFIED_FIXED means.

## 6. Acceptance criteria
1. Every line of `testapps/audit_cases/keys.js` is read as marked: keys, real SQL, and unclear ones as SQL.
2. A correct SQL fix beside a cache key: VERIFIED_FIXED. Four bad fixes that hide SQL behind a key: NOT_FIXED.
3. React 19 or later in an npm, pnpm or yarn lock: left out and counted. React 18, unknown, and links without React: reported.
4. Three bad link fixes that lean on React: NOT_FIXED.
5. All 6 planted bugs, T1 and K2: the same verdicts as Task 116.

## 7. Rollback
Revert the pull request: both results are as in Task 116.

## 8. Results (2026-12-30; scripted answers, no model called)

| Case | Before (Task 116) | After |
|---|---|---|
| Correct SQL fix beside ``redis.get(`user:${id}`)`` | NOT_FIXED | **VERIFIED_FIXED** |
| 4 bad fixes that hide SQL behind a key | - (new) | NOT_FIXED |
| react-big-calendar (React 19), K1's planted link | reported, a false alarm | not reported, counted |
| The same link in the React 18 test app | reported | reported |
| 3 bad link fixes that lean on React | - (new) | NOT_FIXED |
| T1 and K2: correct fixes / 3 bad fixes | VERIFIED_FIXED / NOT_FIXED | the same |
| 6 planted bugs, 13 fixes | | the same, gate by gate |

19 public React repos, unchanged copies: no link is left out, because none of them had one reported.

One of the 13 runs (A1, correct fix) first ended with no verdict: its database was not ready in time while other scans ran on the same machine. Run alone, it matches.

**Limits, stated rather than hidden:**
1. A key built with `+` (`"user:" + id`) is still SQL to the audit, and so is a plain word (`user${id}`).
2. A link given to a component (`<Link href>`) is still reported on React 19, although most of them end in a plain `<a>`.
3. A React repo without a lock autosp reads (bun, yarn 2 or later, lockfileVersion 1) still gets these reports.
4. A bundler setting that swaps React for another library is seen only when package.json names that library.
