# Gate 3 re-scan rules (Task 025, D-039; taint mode since Task 066)

Pinned, committed Semgrep CE rules, one file per class autosp remediates. They run offline inside
the sandbox; registry rules are never fetched. Changing a rule changes the rules hash recorded in
every verification record.

All three rules are taint rules. The source is a value a caller or a request can choose: a function
parameter (not `self`/`cls`, not one annotated `int`, `float` or `bool`) or a request object
(`flask.request`, `bottle.request`, `self.request`). A module-level constant is never a source.

- `cwe89.yml`: SQL text built from that value with `+`, `%`, `.format()` or an f-string, inline or
  through variables and lists, reaching `execute`, `executemany`, `executescript` or `raw`. A
  wrapper that passes its own parameter straight to `execute()` builds no SQL and is not reported.
- `cwe79.yml`: the value reaching HTML built with `+`, `%`, `.format()` or an f-string whose
  literal text has an HTML element tag, or reaching `mark_safe()`, `Markup()` or `HttpResponse()`
  (without `content_type`). Only an HTML-escaping call, a number conversion or URL quoting clears
  it; `strip()`, `replace()` and `str()` do not.

- `cwe78.yml` (Task 067, D-055): the value reaching a shell command (`shell=True`, `os.system`,
  `os.popen`, `asyncio.create_subprocess_shell`, `sh -c`) or choosing the program a process runs.
  `shlex.quote` and number conversions clear it; an argument in an argv list is not a sink. Gate 3
  re-scan only: discovery (`--scan`) leaves it out (founder, 2026-12-22).

`testapps/rule_cases/` holds the cases (`# ruleid:` / `# ok:`); `tests/test_rules.py` runs the
pinned image on them and requires the hits to match exactly.

Known limits, stated rather than hidden:
- Taint is followed within one function. A helper's return value counts as unescaped when its
  argument was, so one flow through two functions gives two hits.
- Taint is not followed into comprehensions and generator expressions that build text (for
  example `", ".join(f"{k} = ?" for k in payload)`); such SQL is not reported.
- A value checked against an allow-list is still a source; the check is not recognised.
- A hand-written escape (`replace("<", "&lt;")`, doubling quotes) is not recognised, so a fix
  written that way is reported as not fixed: a false alarm, never a false pass.

There is no CWE-639 (IDOR) rule on purpose: a missing ownership check is not a syntactic pattern,
and a rule that pretended to find it would be noise. IDOR fixes therefore record the re-scan as
"n/a: the finding's rule is not in autosp's pinned set", and the report and PR body say so.
