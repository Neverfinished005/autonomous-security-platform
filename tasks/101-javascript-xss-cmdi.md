# Task 101: XSS and command injection for JavaScript

Owner: founder (JavaScript pack, D-100). Status: built, one push (founder, 2026-12-23: build
without waiting; one push for the whole task). Builds on Task 100 (D-101 to D-105). Decisions:
D-106, D-107.

## Goal
Two more fixable classes for JavaScript repos, each opt-in (`--cwes CWE-79` / `--cwes CWE-78`);
the default stays SQL injection. Same pass rules as Python's (D-041 for XSS, D-055 for command
injection), judged by code-owned rules in the Node image. No success rate is claimed.

## Design
- **One driver for every Node rule.** `docker/node-test/autosp/red-driver.cjs`: the part of
  `sqli-oracle.cjs` that runs RED's test with a stand-in node:test and an assert that never fails.
  The SQL, command and XSS oracles all use it; the Gate 2 file autosp writes holds only data
  (D-104's shape).
- **Command injection (CWE-78), rule `cmdi-argv-node-v1`.** `cmdi-oracle.cjs` replaces every
  child_process start before the repo's code loads: exec, execSync, execFile, execFileSync, spawn,
  spawnSync, fork, the `shell` option (true or a shell path), and the util.promisify forms. Nothing
  runs: the recorder returns empty output and exit code 0. Python's checks, ported line for line:
  refused (no process) passes; the same processes in the same order, each with or without a shell;
  in a shell command the input only as `shlex.quote(input)` would give it; the program never from
  the input; the input one whole argument; option injection only after `--`. No process for the
  harmless marker: every variant skipped, Gate 2 NEEDS_HUMAN_REVIEW (D-055), never a pass.
- **XSS (CWE-79), rule `xss-structure-node-v1`.** Python's scope is the HTML an entry point returns.
  The Node rule captures the same thing for JavaScript: what an app function returns when RED's test
  calls it with the input (app modules RED requires are wrapped), and every body written to a real
  `http.ServerResponse` (node:http, Express, and anything else built on it). Python's checks, with
  an HTML tokenizer written to match Python's `html.parser` (no new dependency): no new tag,
  comment or declaration; the same attributes; no javascript:/data:/vbscript: in a URL attribute; no
  input in an `on*` attribute or in script/style text. Nothing observed for the marker: skipped,
  NEEDS_HUMAN_REVIEW, never a pass. Browser-only code (React in the browser, DOM sinks) is out of
  scope (gaps doc L5).
- **Attack lists:** Python's `cwe78.txt` and `cwe79.txt` unchanged, plus `cwe79_node.txt` (bare
  javascript:/data: URLs, which Python's list lacks; read for JavaScript only via `corpus_extra`).
- **Gate 3, per class:** a taint re-scan rule (`rules/javascript/cwe78.yml`, `cwe79.yml`, with
  `// ruleid:` cases) and audit inventory rules: a shell command built from a parameter
  (NOT_FIXED), a parameter put straight into concatenated or template text in a changed function
  for XSS (NOT_FIXED), as Python's audit does.
- **Stronger stub check (all classes):** besides the first statement, a changed function whose
  every return is a constant (and that has one) is REGRESSION, as Python's `_returns_only_constants`.
- **Shared code (small; Rudra affected, Yug not):** `LanguageChecks` gains `xss_rule` and
  `cmdi_rule` (Python's are its current rule ids); trigate reads them instead of Python's modules,
  and treats skipped XSS variants like skipped command variants. Python's XSS rule never skips, so
  Python's verdicts don't change.

## Commits (one push at the end)
1. This brief, and AGENTS.md: one task, one push.
2. Shared: `xss_rule`/`cmdi_rule`, the XSS skip handling; the Node driver split out of the SQL rule.
3. Command injection: oracle, `cmdi_test`, test app `testapps/node_cmdi_app`, known-bad and good
   fix tables, Gate 3 rules and cases, pipeline test with scripted models.
4. XSS: the same set, test app `testapps/node_xss_app`.
5. The stronger stub check.
6. Docs: D-106 (command injection) and D-107 (XSS) amending D-055/D-041 for Node, gaps doc, rules
   README, PROGRESS.md.

## Acceptance
- Each class: known-bad fixes NOT_FIXED, correct fixes VERIFIED_FIXED, nothing observed goes to a
  human; Gate 3 rule cases match exactly; a scripted pipeline run opens a PR for a good fix only.
- Python's tests unchanged and passing; every test touching the changed shared code run first.
- No paid call: scripted model responses; images and npm packages are free.

## As built (2026-12-23)
Commits: 1173189 (this brief), 579a75c (shared: rule ids, one driver), aa84c46 (command injection,
with the stronger stub check), cad3f0f (XSS), then the docs. Tests: tests/test_node_cmdi.py,
tests/test_node_xss.py, and new cases in test_javascript_audit.py and test_rules.py.

Differences from the brief:
- **The stub check landed with command injection** (commit 5 folded into 3): the audit's test
  table and inventory were already open there.
- **XSS decodes an attribute once, as a browser does.** Python's rule decodes twice, which turns a
  harmless `java&#x09;script:` link into `javascript:` and rejects correct fixes (a `new URL()`
  protocol check, for one). Checked against Python's rule on 432 cases (every attack in six HTML
  contexts, three escapings): the answers match except those two links. D-107.
- **An XSS attack that makes the call throw passes for that call** (the input was refused, nothing
  was rendered), as refusing does for command injection. Python's rule makes the run INCONCLUSIVE.
- **"Nothing observed" for XSS means no HTML output contains the marker,** not just no output: a
  fix whose output no longer carries the input can't be judged by the structure rule either.
- **Gate 3's `html-built` audit also reads one field of a parameter** (`${user.name}`) and any `+`
  operand, as Python's does for bare names. JavaScript passes objects, so a bare-name rule missed
  this app's own finding.
- **The SQL rule (Task 100) no longer reads `child_process.exec` as a database call**: the new
  command-injection cases showed the false hit. tests/test_rules.py now lets annotations stack, so
  one line can be `ok` for one rule and `ruleid` for another.
- **The evidence pack's language note** (shared, wording only) now lists the two opt-in classes.

For TypeScript (Rudra): `LanguageChecks` now also needs `xss_rule` and `cmdi_rule` (with Task
100's `sql_rule` and `corpus_extra`). `cmdi-oracle.cjs` and `xss-oracle.cjs` take the same data
file as `sqli-oracle.cjs` and drive whatever `red-driver.cjs` can load; the Gate 3 rules in
`rules/javascript/` are JavaScript rules, so TypeScript's go in `rules/typescript/`.

Not covered: XSS in browser-only code (React in the browser, DOM writes; gaps doc L5); HTML a
function returns inside an object rather than as a string (goes to a human); Gate 3 taint from one
function or module into another; regression-test PRs for JavaScript; any success rate on real
JavaScript repos (waits for the paid key).
