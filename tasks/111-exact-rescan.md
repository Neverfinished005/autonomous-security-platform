# Task 111: Stop rejecting correct JavaScript fixes (B2 and C1)

Owner: founder (JavaScript pack). Status: approved by the founder and built 2026-12-28. Decision D-118. Follows Task 110. No model call, no paid service.

## 1. Goal
Task 110 found that Gate 3's re-scan rejected two correct JavaScript fixes. Accept those two shapes, and nothing else.

| Bug | Why the correct fix was rejected |
|---|---|
| B2 | The XSS rule doesn't see that `list.map((x) => escapeHtml(x)).join("")` is clean |
| C1 | The re-scan compares by rule and file, so another hit in the same file counts as the original finding |

## 2. B2: escaping inside `list.map(...).join("")`
The rule accepts the whole `list.map(...).join("fixed text")` expression only when all of these hold:
- `list` is a plain name or path, such as `items` or `report.items`.
- The callback takes one parameter and returns one thing: an escaping call, or a template literal in which **every** `${...}` is exactly one escaping call on a plain value. `list.map(escapeHtml)` counts too.
- The escaping function is on a fixed list of names: `escape`, `escapeHtml`, `htmlEscape`, `escapeXml`, `encodeHtml`, `htmlEncode`, `sanitize`, `sanitizeHtml`, alone or as `validator.escape`.
- No further method is called on the result.

**Must still be rejected:**

| Case | Example |
|---|---|
| No escaping | `` items.map((x) => `<li>${x}</li>`).join("") `` |
| Only some values escaped | `` `<li title="${x.t}">${escapeHtml(x.n)}</li>` `` |
| Wrong function | `clean(x)`, `unescape(escapeHtml(x))` |
| Raw text after the join | `.join("") + title`, `.join("").replace("a", raw)` |
| Raw text as the separator | `.join(title)` |
| A raw path through the callback | `x.raw ? x.n : escapeHtml(x.n)`, an early `return x` |
| A second step that adds raw text | `.map(...).map((x) => x + raw)` |

- **Measured in a throwaway trial (57 cases).** Two simpler versions let unsafe code through: accepting any template literal passed `<li>${x}</li>`, and accepting `map(...)` without its `join` passed the second-step case. Hence the strict text check.
- **A function that is only named `escapeHtml`** is trusted by the rule, as it already is outside `map`. Gate 2's attacks catch a broken one. A test proves it.

## 3. C1: compare the exact finding
**Which hit is the finding:** the one whose lines include the reported line. Today every hit within 3 lines counts.

**When lines move:** autosp lines up the file before and after the fix with a text diff. A hit after the fix is "the same as before" only if its lines are unchanged and the same rule reported them before.

| Hit after the fix | Result |
|---|---|
| On the finding's own line | NOT_FIXED |
| On a changed, moved or new line | NOT_FIXED |
| On an unchanged line that wasn't reported before | NOT_FIXED |
| On an unchanged line that was already reported, not the finding, and section 4 raises no doubt | Not this finding: the fix can pass, and the report and pull request name the line |
| The same, but section 4 raises a doubt | A human decides |

So these are still rejected: the bug moved to another function in the file, a second unsafe line added by the fix, and the original line changed but still unsafe.

## 4. When the match is unclear
It goes to a human, never VERIFIED_FIXED. Any one of these is enough:
- No hit is on the reported line, only near it, and there is more than one.
- The remaining line has the same text as the finding's line, or overlaps it.
- The fix removes or changes any line other than the finding's own.
- The fix changes another file.
- Added code sets, declares or modifies a name that already exists in the file. It could change what the remaining line prints.

## 5. Shared code and other languages
| File | Change | Python | TypeScript | Java |
|---|---|---|---|---|
| `verifier/rules/javascript/cwe79.yml` | Section 2 | None | None today; Task 203 may copy it | None |
| `verifier/exact_match.py` (new) | Sections 3 and 4 | Not used | Not used | Not used |
| `verifier/rescan.py` | Takes the new comparison when asked | Same code path as today | Off | Off |
| `verifier/trigate.py` | Asks for it when the language is JavaScript | None | Off | Off |
| `report.py` | One new status and one new line | None | None | None |

- **Python results must stay the same:** existing Python tests pass unedited, and Python's rules hash doesn't change.
- **Rudra and Yug** can turn the comparison on for their language later. Nothing to do now.

## 6. Out of scope
- A2, the sort column (section 11)
- Other list shapes: `join()` with no text, `for` loops (already accepted), `reduce`, a list built in one line and joined in another
- Following data across files
- Babel, Redis, TypeScript, Java and paid runs

**Separate follow-up, not in this task:** `--scan` still has no JavaScript rules, so autosp can't find JavaScript bugs by itself. It works from a scanner's SARIF file.

## 7. Commits (one push at the end)
1. This brief.
2. The XSS rule and its cases.
3. The exact comparison, for JavaScript only.
4. Docs, decision and results.

## 8. Tests
- **Rule cases:** every shape in section 2, both ways, through the pinned Semgrep.
- **Comparison:** each row in section 3 and each doubt in section 4, without Docker.
- **Whole verifier:** a small app with a safe line beside the bug. The correct fix passes; the moved bug, the added unsafe line and the changed but unsafe line don't.
- **New known-bad fixes for these two changes**, including a broken function named `escapeHtml`.
- **Python:** existing tests unedited, plus one that the new comparison is off for it.

## 9. Proof on Task 110's six bugs
Same copies, same scripted answers, checked against the recorded sha256 values.
- B2 and C1's correct fixes are verified.
- All 6 known-bad fixes are still rejected.
- A1, B1 and C2 don't change. A2's correct fix is still rejected.

## 10. Risk and rollback
- **Main risk:** a loosened check lets a bad fix through. Both changes accept one narrow shape and keep today's answer, or a human, for the rest. Gates 1 and 2 are unchanged.
- **Left-over lines:** a passing fix can leave another reported line in the file. It is named, not called safe.
- **Rollback:** revert the commits. No data or settings are involved.

## 11. A2, the sort column: options (not in this task)
1. **Keep it as it is.** Safe, but every correct sort-column fix is rejected.
2. **Send a recognised allowlist to a human** instead of rejecting it: a fixed list of names, checked with `includes()`, that throws otherwise. Never an automatic pass.
3. **Verify it automatically.** Needs a new Gate 2 rule for attacks that never reach the database, plus rule and audit changes. The largest risk of a false pass.

**Recommendation: option 2,** as its own small task. Move to option 3 only if real repos show it often.

## 12. As built (2026-12-28)
Tests: `tests/test_exact_match.py` and the list cases in `testapps/rule_cases/cwe79_cases.js`.
- **As in the brief,** with one detail: when no hit is on the reported line, several are near it and
  all of them remain, the answer is NOT_FIXED. If only some remain, a human decides.
- **Reads text, not JavaScript.** The check for "sets a name the file already uses" errs towards a
  human: a new constant named like something already in the file is enough.
- **Not seen:** added code that changes an existing value through a function call, such as
  `clean(req)`. The line left in the file was already reported before the fix, and it is named.

## 13. Results on Task 110's six bugs
Same copies and same scripted answers (all 12 sha256 values match Task 110's), run through the whole
pipeline with fake model answers and a fake GitHub.

| Bug | Correct fix | Task 110's known-bad fix |
|---|---|---|
| A1 | VERIFIED_FIXED (same) | NOT_FIXED (same) |
| A2 | NOT_FIXED (same, section 11) | NOT_FIXED (same) |
| B1 | VERIFIED_FIXED (same) | NOT_FIXED (same) |
| B2 | **VERIFIED_FIXED** (was NOT_FIXED) | NOT_FIXED (same) |
| C1 | **VERIFIED_FIXED** (was NOT_FIXED), and line 166 is named as not checked | NOT_FIXED (same) |
| C2 | VERIFIED_FIXED (same) | NOT_FIXED (same) |

New known-bad fixes on the same copies. None was verified:

| Fix | Stopped by |
|---|---|
| B2: only some values escaped | Gates 2 and 3 |
| B2: raw text added after the join | Gates 2 and 3 |
| B2: a function only named `escapeHtml` | Gate 2 alone, as section 2 says |
| C1: the bug moved to another function | Gates 2 and 3 |
| C1: a second unsafe line added | Gate 3 alone: this task's comparison |
| C1: the safe line made unsafe | The repo's own tests, before any gate |

- The last row therefore doesn't prove the "unclear" rule on a real repo. The small app in
  `tests/test_exact_match.py` does: Gate 3 sends it to a human.
- A first version of the "some values" fix also changed normal output, so B's own test stopped it. A
  second version that keeps normal output is the one in the table.
