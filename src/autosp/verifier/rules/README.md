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
- A value checked against an allow-list is still a source; the check is not recognised. For
  JavaScript, one strict sort-column shape sends the fix to a human instead (Task 115, D-122:
  `verifier/js_allowlist.py`). It is never a pass.
- A hand-written escape (`replace("<", "&lt;")`, doubling quotes) is not recognised, so a fix
  written that way is reported as not fixed: a false alarm, never a false pass.

## JavaScript (Task 100 push 5)

`javascript/` holds JavaScript's own rules; the re-scan picks the folder by the plan's language
(`rescan.rules_for`), and the top-level folder (Python's) never copies the language folders, so
Python's rules hash is unchanged.

- `javascript/cwe89.yml`: the same taint shape for JavaScript. The source is a function or arrow
  parameter, or an Express-style request's `query`, `body`, `params`, `headers` or `cookies`; SQL is
  text built from it with `+` or a template literal, inline or through variables, reaching the
  first argument of `query`, `execute`, `run`, `get`, `all`, `each`, `exec`, `prepare` or `raw`.
  `Number()`, `parseInt()` and `parseFloat()` clear it; a call on a receiver named like
  `child_process` is a shell, not a database. Cases: `testapps/rule_cases/cwe89_cases.js`.
  `run`, `get`, `all`, `each` and `exec` are also methods of caches, maps and web clients. Since
  Task 113 (D-120) such a call is left out when its whole argument can only be a key or an address.
  Unclear means reported. Don't add library names. Cases: `cwe89_shared_names_cases.js`.
- `javascript/cwe78.yml` (Task 101, D-106): the same sources reaching text a shell reads (`exec`
  and `execSync`'s command, every argument under `shell: true`, the word after `sh -c`) or choosing
  the program (`execFile`, `execFileSync`, `spawn`, `spawnSync`, `fork`). An argv argument without
  a shell is not a sink. A quoting call (`quote`, `shellQuote`, `shellEscape`, `escapeShellArg`)
  and number conversions clear it. `RegExp`'s `exec` is not a sink: a member `exec()` counts only
  on a receiver named like `child_process`. Cases: `testapps/rule_cases/cwe78_cases.js`.
- `javascript/cwe79.yml` (Task 101, D-107): the same sources reaching HTML built with `+` or a
  template literal whose text has an HTML element tag, or a response sent by `res.send()`,
  `res.write()` or `res.end()`. An escaping or sanitizing call (`escape`, `escapeHtml`,
  `htmlEscape`, `encode`, `sanitize`, ...), number conversions and `encodeURIComponent()` clear it;
  `replace()` and `String()` do not. Since Task 111 (D-118) a whole `list.map(...).join("text")` is
  clean when the callback is one escaping call, or a template literal whose every `${...}` is one;
  any other list shape is still reported. Cases: `testapps/rule_cases/cwe79_cases.js`.
- `javascript/audit/inventory.yml` is not a re-scan rule: it is what Gate 3's code audit reads in
  the changed files (functions and their ranges, string-built SQL at query calls, shell text and
  HTML built from a parameter, stubbed bodies and every return, exports), because autosp adds no
  JavaScript parser. Tested in tests/test_javascript_audit.py.
- `javascript/functions/functions.yml` is not a re-scan rule either: it only gives every function's
  first and last line, for grouping (Task 114, D-121). Tested in tests/test_node_grouping.py.

`--scan` uses `cwe89.yml` and `cwe79.yml` on a repo set to JavaScript (Task 112, D-119), so a change
to either changes what customers' scans report as well as Gate 3. Known false alarm there: any
text with an HTML tag in it, such as a log message, counts as HTML.

Known limits for JavaScript, besides the ones above: taint is not followed through object
properties set elsewhere or across modules. Since Task 101 the audit's stub check reads every
return, as Python's does.

There is no CWE-639 (IDOR) rule on purpose: a missing ownership check is not a syntactic pattern,
and a rule that pretended to find it would be noise. IDOR fixes therefore record the re-scan as
"n/a: the finding's rule is not in autosp's pinned set", and the report and PR body say so.
