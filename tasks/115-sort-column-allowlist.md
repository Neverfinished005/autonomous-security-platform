# Task 115: a correct allowlist fix for a sort column goes to a human

Owner: founder (JavaScript pack). Status: requested by the founder 2026-12-30, brief and build in one session. Decision D-122. No model call, no paid service.

## 1. Goal
A column name can't be a bound value, so the right fix for `ORDER BY "${sortBy}"` is a fixed list of allowed names. The SQL is still built from a string, so Gate 3 rejects even a correct fix as NOT_FIXED (planted bug A2). It should be **NEEDS_HUMAN_REVIEW**: autosp says what it recognised and what to check. It is **never VERIFIED_FIXED** automatically.

## 2. The one shape recognised
All in the finding's own file, in one function:

    const SORT_COLUMNS = ["id", "totalPrice"];          // or Object.freeze([...])
    ...
    if (!SORT_COLUMNS.includes(sortBy)) {
      throw new Error("...");
    }
    db.query(`SELECT ... ORDER BY "${sortBy}"`, ...);

1. **The list:** a `const` array of plain names (`[A-Za-z_][A-Za-z0-9_]*`) written in the code, at the top of the file or in the same function before the check. It is not exported, and it is used for nothing but `.includes(` and `.join(`.
2. **The check:** exactly `if (!LIST.includes(value))`, whose first and only statement throws. It is a statement of its own and the query always comes after it: same block, or a `try`/`if`/`else` block inside it.
3. **The value:** a parameter or a `const` of that function, used only in the check, in its error message and in the SQL. So it can't change after the check.
4. **The SQL:** a template literal given directly to the query call. Every `${...}` in it is a checked value, and each sits in the `ORDER BY`.
5. **ASC/DESC from input** needs the same check, with a list holding only `ASC` and `DESC` (any case).

## 3. What changes in the verdict
Only Gate 3's two rejections of that one statement ("SQL still built from strings", "original finding still reported") become a human's decision, and only when all of this holds: Gate 1 passes; Gate 2 passes, or every variant ran without a failure and none reached SQL; the repo's own tests pass; no other Gate 3 rejection. Otherwise nothing changes. The scanner's own record is kept as it was.

The report shows why a human is needed, the line, the allowed names, and what to check.

## 4. Must stay NOT_FIXED
Check ignored or only logged; check after the query or on another variable; value changed after the check; partial match (`includes()` on a string, `startsWith`, a loose regex); a list from input or changeable at run time; another raw value in the same SQL; an object lookup (accepts `constructor`); anything that lets an array through.

## 5. Small choices (the safest option taken)
1. **Unclear means NOT_FIXED,** as today. The code is read by a small tokenizer; anything it can't read for certain is not recognised.
2. **`throw` only.** A `return` or a fallback to a default is not recognised.
3. **`Set`, `indexOf`, a ternary for ASC/DESC, a list imported from another file, SQL put in a variable first, and `+`** are not recognised.
4. **Only `ORDER BY`,** not table names or `GROUP BY`.
5. **A2's fix from Task 110 is not the strict shape.** It reads the names from the database model at run time, so it stays NOT_FIXED. The proof adds a correct fix with a written list.
6. **JavaScript only.** Python, Java and TypeScript are not touched.

## 6. Shared code
`verifier/trigate.py`: one call after Gate 3's checks, only for JavaScript SQL injection. No migration, no new dependency, no change to what VERIFIED_FIXED means.

## 7. Acceptance criteria
1. A2, correct fix with a written list: NEEDS_HUMAN_REVIEW, no pull request. A2's bad fix: NOT_FIXED.
2. The other 5 planted bugs: the same verdicts as Task 114.
3. Every shape in section 4 is a permanent test: not recognised, and never NEEDS_HUMAN_REVIEW or VERIFIED_FIXED through the real gates.
4. A recognised fix whose Gate 1, Gate 2 or own tests fail is still rejected.
5. The report shows the reason, the line, the names and the checklist.

## 8. Rollback
Revert the pull request: the fix is NOT_FIXED again.

## 9. Results (2026-12-30; scripted answers, no model called)

| Planted bug | Fix | Before (Task 114) | After |
|---|---|---|---|
| A2 | correct, names written in the code | rejected by the same Gate 3 checks | **NEEDS_HUMAN_REVIEW**, no pull request |
| A2 | Task 110's: names read from the model at run time | NOT_FIXED | NOT_FIXED |
| A2 | bad | NOT_FIXED | NOT_FIXED |
| A1, B1, B2, C1, C2 | correct | VERIFIED_FIXED, 1 pull request each | the same |
| A1, B1, B2, C1, C2 | bad | NOT_FIXED | the same |

The 12 earlier fixes have the same outcome and pull request count as in Task 114, and the same status for every gate. `tests/test_node_allowlist.py`: 18 bad shapes NOT_FIXED through the real gates, and 60 more not recognised.

**Limits, stated rather than hidden:**
1. **Correct fixes in other forms stay NOT_FIXED:** `Set`, `indexOf`, a `return` or a default instead of a throw, a ternary for ASC/DESC, a list imported from another file, SQL put in a variable first, `+`, `GROUP BY` and table names.
2. **A file the tokenizer can't read for certain** (for example two `/` on a line after a `)`) is not recognised. In the 6 planted copies that was 4 of 194 file copies, none of them server code.
3. **autosp can't tell whether the listed names are right.** The human checks that.
4. **In a group (Task 114)** the own-line note can also say that the test does not prove this line, because this fix leaves the line as it was. The finding goes to a human either way.
