# Task 112: `--scan` finds JavaScript bugs

Owner: founder (JavaScript pack). Status: requested and approved by the founder 2026-12-29, brief and build in one session. Decision D-119. No model call, no paid service.

## 1. Goal
Today `run --scan` and `autosp scan` use Python's rules on every repo, so a JavaScript repo always gets "no findings". For a repo whose language setting is JavaScript, run autosp's own JavaScript rules, say exactly what was checked, and send the findings through the normal pipeline.

## 2. Scope
- **Rules:** the existing `rules/javascript/cwe89.yml` and `cwe79.yml`, unchanged. No public Semgrep rule is copied.
- **Command injection stays out,** as decided for Python (founder, 2026-12-22). `cwe78.yml` is still used by Gate 3's re-scan only.
- **Chosen by the language setting** (`--language` or `config/tenant_policies.toml`), never guessed from the repo's files. `autosp scan` gets `--language` and `--repo-policy`, because it had no way to read the setting.
- **Findings** go into the same SARIF ingest, scope check, deduplication and pipeline as an uploaded report.

## 3. What is left out, and counted
Every scan prints the number of files checked and the number left out for each reason. The record keeps the counts and up to 20 paths per reason.

| Reason | How autosp decides |
|---|---|
| Test | A folder named `test`, `tests`, `__tests__`, `spec`, `fixtures`, `e2e`, `cypress` and similar, or a name like `x.test.js` |
| Bundled or minified | `.min.js`, `.bundle.js`, `.chunk.js`; a folder named `dist`, `vendor`, `bower_components`, `coverage`, `.next`; a bundler's marker or source map line; most of the code on lines over 1,000 characters; a file over 1 MB |
| Browser | Uses `window`, `document`, `localStorage` and so on, is under `public`, `static`, `assets` or `wwwroot`, or ends in `.jsx`, **and** shows no sign of server code (a Node module, a server or database package, `process.env`) |
| Not plain JavaScript | TypeScript, Vue, Svelte, templates (EJS, Handlebars, Pug and others), Node scripts with no `.js` ending |
| Symbolic link | Never followed: it can point outside the repo |

`node_modules` is not scanned, as today; the coverage statement says so.

## 4. Never silent
Measured on the pinned Semgrep before building. It leaves files out without saying so:

| What Semgrep does by itself | What autosp does |
|---|---|
| Obeys the repo's own `.semgrepignore` | Gives it an empty one |
| Skips files over 1 MB | No limit; autosp's own rule in section 3 counts them |
| Has a default ignore list (tests, `dist`, `.min.js`) | Same empty file; autosp decides and counts |
| Gives a warning and no results for a file it can't parse | Scanner error naming the file (exit code 7). Findings in the other files are kept |
| Honours `// nosemgrep` in the repo's code | Reported anyway |

autosp also compares Semgrep's own list of the files it read with the files it was given, and checks their sha256 inside the container, as the re-scan does (Task 103).

- A repo with no server-side JavaScript file left to check is a scanner error, not "no findings".
- The coverage statement names what is and isn't checked for JavaScript, and ends with "No findings does not mean the code is secure."

## 5. Small choices (the safest option taken)
1. **Mixed evidence means the file is checked.** A false alarm costs a run; a skipped file could hide a bug.
2. **`public/` alone doesn't make a file browser code** if it loads a Node module, a server or database package, or reads `process.env`.
3. **Fixtures count as tests.** Counted, so visible.
4. **A partly read repo exits with 7** even when other files had findings.
5. **`--codeql` is refused for JavaScript.** Its queries here are for Python only (D-053), and its coverage line would be wrong.
6. **The evidence pack prints the latest coverage statement for each language,** not only the latest one. A Python-only pack doesn't change.
7. **`autosp scan --language` accepts `python` and `javascript` only.** Other languages have no scan rules.
8. **No new setting** to add or remove folders. Later, if a customer needs it.

## 6. Shared code and other languages
| File | Change | Python, TypeScript, Java |
|---|---|---|
| `discovery.py` | `discover(language=...)`: JavaScript goes to `node/discover.py` | Same rules, hash, command, record and coverage text |
| `cli.py` | `scan --language`, `scan --repo-policy`; the run's language is passed on | Same without the flags |
| `verifier/rescan.py` | The in-container file check becomes a function both use | Same command |
| `evidence_pack.py` | Choice 6 | Same output |

New, JavaScript only: `node/scan_files.py`, `node/discover.py`. No migration, no new dependency, no change to what VERIFIED_FIXED means.

## 7. Out of scope
- A2 (the sort column), command injection in `--scan`, browser XSS, TypeScript, template files, new or wider rules.
- Python's scan has the same silent gaps as section 4. Not changed here; reported as a follow-up.

## 8. Acceptance criteria
1. A JavaScript repo is scanned with the 2 JavaScript rules only; Python's results, rules hash and coverage text don't change (tests).
2. Each reason in section 3, each row of section 4 and the "nothing to check" case has a test. Hostile files can't hang the file picker.
3. On the 6 planted copies: A1, A2, B2, C1 and C2 are found by `--scan`; B1 is named as not covered.
4. Clean copies of A, B and C: every hit is reported and judged by hand.
5. One planted bug goes from `--scan` to VERIFIED_FIXED with scripted answers, and a known-bad fix ends NOT_FIXED.
6. Full checks pass; one push; one pull request; not merged by autosp's builder.

## 9. Rollback
Revert the pull request. Nothing is stored in a new format.

## 10. Results
On the same local copies as Task 110, with scripted answers and a fake GitHub. No model was called.

**The 6 planted bugs, `--scan` only:**

| Bug | Class | Found | Where |
|---|---|---|---|
| A1 | CWE-89 | Yes | `order-repository.js:55` |
| A2 | CWE-89 | Yes | `order-repository.js:55` |
| B1 | CWE-78 | No, not covered: the coverage statement names command injection | |
| B2 | CWE-79 | Yes, on two lines (9 and 10) | `report.js` |
| C1 | CWE-79 | Yes, plus the safe line 165 beside it | `addressController.js:163` |
| C2 | CWE-89 | Yes | `HelperService.js:13` |

**The clean copies, every hit judged by reading the code:**

| Repo | JavaScript files checked | Left out: test, bundled, browser, not plain JavaScript | Hits | Verdict |
|---|---|---|---|---|
| A | 18 | 10, 0, 0, 15 | `order-service.js:68`, CWE-89 | False alarm: a web request, `axios.get(url)`, taken for a database call |
| B | 11 | 12, 0, 0, 3 | `detect.js:34`, CWE-79 | False alarm: a message containing `<body>`; its values are counts |
| C | 26 | 14, 2, 6, 36 | `addressController.js:148`, CWE-89 | False alarm: `axios.get(url)` again |

So 3 hits on clean code, 3 false alarms. No file was unreadable.

**From `--scan` to a verdict** (scope: the planted file):

| Bug | Correct fix | Task 110's known-bad fix |
|---|---|---|
| A1 | VERIFIED_FIXED | NOT_FIXED |
| B2 | VERIFIED_FIXED | NOT_FIXED |

## 11. Known limits
- **False alarms cost a run.** Each one starts RED, which should fail to reproduce it. The two `axios.get` ones have one cause. A follow-up could stop the rule from matching web clients. It isn't done here because Gate 3 uses the same rule.
- **One bug can be two findings,** and then two pull requests: B2 is reported where the list is built and where the page is built. Python has the same limit.
- **Misses:** a value passed from one function or file to another, anything in the left-out files, and any database call with a name outside the rule's list.
- **The file picker is a set of rules of thumb.** The counts and paths are there so a person can check them.
- **Python's `--scan` still has the silent gaps in section 4.** Follow-up for whoever owns Python.
