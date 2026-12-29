# Task 114: one JavaScript bug, one pull request

Owner: founder (JavaScript pack). Status: requested and approved by the founder 2026-12-29, brief and build in one session. Decision D-121. No model call, no paid service. Extends Task 046 (root-cause grouping).

## 1. Goal
`--scan` can report one bug on two lines (planted bug B2: `src/report.js` lines 9 and 10). autosp then opens two pull requests for it. Task 046 already groups findings that share a function, but it reads Python only, so JavaScript findings never group. Extend it to JavaScript.

## 2. What changes
1. **`grouping.plan` can be told where functions are.** It keeps its rules (same class, same file, same innermost function, at most 10, nothing dropped) and its Python reader. For a JavaScript repo the pipeline passes it a locator.
2. **The locator (`node/functions.py`)** asks the pinned Semgrep, already used by `--scan` and Gate 3, for every function's first and last line (`rules/javascript/functions/`). No new parser or dependency. It runs only when grouping is on and one file has two or more findings of one class.
3. **Each member must prove its own line (`node/own_line.py`).** Task 046's checks stay: every member has its own RED test, traced to its own line, and its own three gates. That leaves one hole: a test for a safe line can fail because of the *other* line in the function, and pass once the other line is fixed. So, for a JavaScript group only:
   - **The fix changed the member's line:** put the original line back into the fixed file and run the member's RED test again. It must fail. If it passes, the test was about another line.
   - **The fix did not change the member's line,** its test now passes, but the scanner still reports the line: again, the test was about another line.
   - In both cases the finding goes to a human (`ESCALATED`), with the reason. It is not marked fixed, not on the pull request, and not re-run alone.

## 3. When the function is unclear, the finding runs alone
- The file can't be read, or Semgrep reports any problem with it.
- The line is outside every function.
- A function of several lines starts or ends on the finding's line.
- The line holds a function of its own, other than a callback given straight to `map`, `filter`, `forEach` and similar (B2's line 9 is `list.map((href) => ...)`, which is part of the function around it).
- The text between the function's start and the line looks like a function that Semgrep did not report.

The reason is kept in the audit log (`group.unclear`).

## 4. Small choices (the safest option taken)
1. **Default stays `off`.** No tenant setting changes.
2. **An array callback counts as part of its function only when it is on one line.** Longer ones are functions of their own, so those findings don't group.
3. **The own-line check that can't be run or judged goes to a human,** never to a pass and never to a second try.
4. **It adds refusals only.** A member still needs VERIFIED_FIXED from the same three gates first, so what VERIFIED_FIXED means does not change.
5. **A function is known by its name and first line,** so two functions with one name never mix.
6. **Two lines of one bug that the fix escapes twice go to a human:** each line alone then hides the other's proof.
7. **Gate 3 is not loosened for groups.** See the limits in section 9.
8. **Only for `language = "javascript"`.** TypeScript stays ungrouped until its owner asks for it.

## 5. Shared code
`grouping.py` (an optional argument) and `pipeline.py` (pass the locator; ask for the own-line check in a group). Python and Java take the same path as before. No migration, no new dependency.

## 6. Out of scope
A2 (the sort column), command injection in `--scan`, the XSS rule's false alarms, findings of one bug in two functions or two files, any change with grouping off.

## 7. Acceptance criteria
1. Two lines of one bug: one group, one pull request, both findings named on it with their own results.
2. Two separate bugs in one function and a fix for one: the other is never marked fixed and never on a pull request.
3. Same class in different functions, or different classes in one function: not grouped.
4. Arrow functions, class methods, nested functions, code outside any function, a file that can't be parsed: tested.
5. A member that can't be reproduced leaves the group, with its reason, and is not on the pull request.
6. A safe line whose test fails because of the other line is never marked fixed.
7. B2 from `--scan`, grouping on: one group, one pull request, correct fix VERIFIED_FIXED, bad fix NOT_FIXED.
8. C1 from `--scan`, grouping on: the safe line is never marked fixed, or vulnerable without proof.
9. All 6 planted bugs, grouping off: the same 12 verdicts as Task 113.
10. `tests/test_grouping.py` passes unedited.

## 8. Rollback
Revert the pull request, or leave `grouping = "off"`: nothing here runs then.

## 9. Results (2026-12-29; scripted answers, no model called)

**B2 and C1 from `--scan`, on local copies and the fake GitHub:**

| Planted bug | Case | Grouping off | Grouping on |
|---|---|---|---|
| B2 (lines 9 and 10) | correct fix | 2 pull requests, both VERIFIED_FIXED | **1 pull request**, both VERIFIED_FIXED |
| B2 | bad fix | none, NOT_FIXED | none, both NOT_FIXED |
| C1 (bug on 163, safe line 165) | correct fix | not run from `--scan` | 1 pull request for 163; 165 "not reproduced" |
| C1 | 165's test runs line 165 but fails because of 163 | not run | 1 pull request for 163; 165 to a human, not marked fixed |
| C1 | the same test, and the fix changes both lines | not run | 1 pull request for 163; 165 to a human, not marked fixed |

In that last case line 165 passed all three gates. Only the own-line check stopped it from being marked fixed.

**All 6 planted bugs, grouping off, one finding each:** the 12 verdicts, every gate's status and the pull request counts are the same as Task 113's.

**Limits, stated rather than hidden:**
1. **Another reported line in the same file, outside the group, can send the whole group to a human.** Gate 3 (Task 111) calls the result unclear when the fix also changes a line that is not the finding's, and the other members' lines count as such. The members are then re-run alone, as in Task 046. It errs safe. Telling Gate 3 about the group's own lines would change what it accepts, so that is the founder's decision.
2. **A partial fix often verifies nobody,** because the code audit reads the whole changed function. The unfixed bug is never marked fixed.
3. **The own-line check runs only on a group's patch.** A finding that runs alone, or is re-run alone, is judged exactly as with grouping off: a misleading test for a safe line could still pass there, if the fix changes the safe line too.
4. **A shared fix above both lines:** if neither line changes and the scanner stops reporting both, a misleading test for a safe line can't be told from one bug on two lines.
5. **One bug in two functions or two files** still opens two pull requests.
6. **Prettier-style parameters on several lines** make a function unclear, so its findings run alone.
