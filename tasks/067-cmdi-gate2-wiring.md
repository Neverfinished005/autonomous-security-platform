# Task 067: wire the command-injection Gate 2 rule (CWE-78) into the pipeline

Status: APPROVED 2026-12-22 with the founder's answers (section "Founder's answers"); BUILT
2026-12-22. Item 8, next step (skills/new-vuln-class, step 6). No migration, no new dependency, no
model call in the build or its tests, no spending.

## Why
The CWE-78 worked example exists but nothing runs it: `cmdi-argv-v1-draft`
(src/autosp/verifier/cmdi_oracle.py) is not imported by trigate, its attack list sits in
`payloads/drafts/` where `load_corpus` doesn't look, and CWE-78 is not a class triage accepts.
tests/test_cmdi_oracle.py has a guard, `test_draft_is_not_wired`, that keeps it that way. This task
turns the class on, opt-in, with the code-owned rule as its Gate 2.

## Where it goes (after Task 064)
Task 064 split each language pack in two. Gate 2 rules are reached through the verifier's half,
`autosp.verifier.checks.LanguageChecks`, which Python implements in
`verifier/python_checks.py` (`xss_test`, `sql_test`, `audit_diff`). trigate.py calls
`checks.xss_test(...)` and `checks.sql_test(...)` and never imports a rule for one language. CWE-78
follows the same layout:
- `LanguageChecks.cmdi_test(red_src, corpus) -> tuple[str, int] | None`; Python returns
  `cmdi_oracle.build_oracle_test(red_src, corpus)`. None means "no rule for this language", and
  Gate 2 goes to a human, as for XSS and SQLi.
- trigate.py: a `finding.category == "CWE-78"` branch beside the CWE-79 one, with the test file
  named by `plan.pack.test_file("gate2_cmdi")`.
- `autosp.lang` (RED and BLUE's half) does not change. RED still supplies only the entry points
  (calls that take `PAYLOAD`), as for XSS. No item 7 work: the second language stays out of scope.

## Proposed build
1. **Attack list.** Move `payloads/drafts/cwe78.txt` to `payloads/cwe78.txt` (its sha256 goes
   into each verification record through `load_corpus`, as for the other classes). Delete
   `payloads/drafts/` if it is then empty.
2. **Rule version.** `ORACLE_VERSION = "cmdi-argv-v1"` (no "-draft"), written as `rule=` in
   Gate 2's details, the report and the PR body, as for SQLi and XSS.
3. **Gate 2 outcomes** (same as the SQLi rule, D-042/D-045):
   - every variant passes: VERIFIED_FIXED;
   - any variant fails (a shell that gets the input unquoted, a program or option taken from
     the input, an argument split or changed): NOT_FIXED;
   - no process started with the harmless marker, so every variant is skipped as UNOBSERVABLE:
     NEEDS_HUMAN_REVIEW ("the input reaches no process start"), never a pass and no fallback to
     RED's assertions;
   - some variants skipped, or errors, timeouts or fewer runs than expected: INCONCLUSIVE.
4. **Gate 3.**
   - `audit_diff` for CWE-78 in python_checks.py: a changed function that still builds a shell
     command from a parameter (`shell=True`, `os.system`, `os.popen` with concatenation, an
     f-string or `%`/`.format` of that parameter) is NOT_FIXED. Same shape as the CWE-79 check
     (`_unescaped_html`).
   - Scanner re-scan: `verifier/rules/cwe78.yml` in Semgrep taint mode, built like Task 066's
     CWE-79 and CWE-89 rules (D-054). Sources: function parameters and request objects. Sinks:
     the command of `subprocess.*(..., shell=True)`, `os.system` and `os.popen`, and the program
     (argv[0]) of any process start. Sanitiser: `shlex.quote`. A wrapper that passes its own
     parameter on is not reported. Cases go in `testapps/rule_cases/cwe78_cases.py`, and
     tests/test_rules.py requires the hits to equal the `# ruleid:` lines exactly.
5. **Turning it on.**
   - Opt-in only: `--cwes CWE-78` or the tenant's enabled classes. The default stays `CWE-89`.
   - CWE-78 is not added to `discovery.DEFAULT_SCAN_CWES` unless the founder says so (question
     3). Findings already arrive tagged CWE-78 from customers' SARIF and from CodeQL outreach
     (Task 065, D-053: `py/command-line-injection`); today triage stops them as an unsupported
     class, and with this task they go through only where CWE-78 is enabled.
   - BLUE gets a class line in agents/blue.py ("Command injection: untrusted input reaches a
     shell or a process's arguments").
   - "Command injection" is added to `CLASS_NAMES` in evidence_pack.py and speed.py, and to the
     dashboard's `_CORPUS_CLASSES`.
6. **Records and docs.**
   - A new decision D-055 "CWE-78 Gate 2 rule", worded like D-041/D-042: what passes, what fails,
     and UNOBSERVABLE.
   - The onboarding runbook's "Supported today" and the evidence pack's class wording. The
     partner limits sheet doesn't exist yet (docs/product-gaps-and-roadmap.md, item 25); it lists
     the class when it is written.
   - tests/fixtures/sarif/README.md no longer says "not wired".
   - skills/new-vuln-class/SKILL.md marks step 6 done for CWE-78.

## Acceptance criteria
- [ ] `test_draft_is_not_wired` is replaced by a test that CWE-78 is wired: the rule is reached
      through `checks.cmdi_test`, `load_corpus("CWE-78")` reads `payloads/cwe78.txt`, and triage
      refuses CWE-78 unless it is enabled.
- [ ] Docker, testapps/cmdi_app, whole pipeline with scripted models (no model calls): the
      correct fix (argv list, or `shlex.quote`) reaches VERIFIED_FIXED with `rule=cmdi-argv-v1`.
      Every known-bad fix in tests/test_cmdi_oracle.py's `KNOWN_BAD` table ends NOT_FIXED with
      `rule=cmdi-argv-v1` in Gate 2's details.
- [ ] A RED test whose input reaches no process start ends NEEDS_HUMAN_REVIEW, never
      VERIFIED_FIXED.
- [ ] The made-up language in tests/test_language_packs.py (no `cmdi_test` rule) gets
      NEEDS_HUMAN_REVIEW for CWE-78.
- [ ] The attacks never run: the existing proof in tests/test_cmdi_oracle.py still passes through
      the wired path.
- [ ] `bash scripts/verify.sh`, then `bash scripts/push.sh`, unpiped, CI green.

## Not in this task
- The 5-run baseline (skill step 7). It needs model calls, and P5 is on hold until a paid key
  (Task 058). See question 4.
- A second language, and any other item 7 work.
- `asyncio.create_subprocess_exec` / `create_subprocess_shell`: the draft doesn't record them (a
  `shortcut:` comment in cmdi_oracle.py). Code that starts processes only that way is
  UNOBSERVABLE (NEEDS_HUMAN_REVIEW), never a pass. See question 2.

## Questions for the founder
1. **UNOBSERVABLE:** NEEDS_HUMAN_REVIEW when every variant is skipped, as proposed (point 3)?
   Or INCONCLUSIVE?
2. **asyncio:** record `asyncio.create_subprocess_*` in this task (about 20 lines in the
   recorder, plus tests), or leave it as a known limit?
3. **Built-in scan:** the taint rule from point 4 is needed for Gate 3's re-scan either way.
   Should `--scan` also use it to find CWE-78 (put it in `DEFAULT_SCAN_CWES`)? Or should the class
   come only from customer SARIF and CodeQL outreach for now?
4. **Baseline:** confirm it waits for P5 (no model calls now, not even free tier). Until then a
   CWE-78 VERIFIED_FIXED in a real run has only the Docker tests and scripted models behind it.

## Founder's answers (2026-12-22)
1. No process start for the input: NEEDS_HUMAN_REVIEW. The fix may have replaced the shell command
   with plain code, which is a good fix, but Gate 2 can't prove that by itself. The reason is
   stated in the report.
2. `asyncio.create_subprocess_*`: included (FastAPI apps use it). Both the `_exec` and `_shell`
   forms are tested, each with one bad fix rejected and one correct fix passing.
3. `--scan`: not now. CWE-78 findings come only from customers' SARIF and CodeQL; recorded in the
   gaps doc (L8).
4. Baseline: waits for P5, no model calls now, not even free tier. Until then no document or
   report claims a success rate for command injection.
CWE-78 stays opt-in; the default class stays SQL injection. Decision: D-055.

## As built (2026-12-22)
- `payloads/cwe78.txt` (moved from drafts/); `ORACLE_VERSION = "cmdi-argv-v1"`.
- `LanguageChecks.cmdi_test` (verifier/checks.py), Python's in python_checks.py; trigate's CWE-78
  branch writes `test_gate2_cmdi.py` (through `plan.pack.test_file`). All variants skipped for the
  marker: Gate 2 `n/a`, NEEDS_HUMAN_REVIEW, with `rule=cmdi-argv-v1` and the reason (trigate
  `NO_PROCESS`) in its details, which the report and PR body list under Gates. Some skipped:
  INCONCLUSIVE.
- asyncio: the recorder replaces `asyncio.create_subprocess_exec/shell` (and the same names in
  `asyncio.subprocess`), and an entry point that returns a coroutine is run with `asyncio.run`.
- Gate 3: `audit_diff` reports "shell command built from unquoted input" (a shell sink whose
  command carries a parameter outside `shlex.quote`); `rules/cwe78.yml` (taint mode) with
  `testapps/rule_cases/cwe78_cases.py`, 10 required hits and 5 quiet lines, exact match.
- Discovery leaves `cwe78.yml` out (`discovery.RESCAN_ONLY_RULES`), and its rules hash is now of
  the rules it actually ran.
- BLUE's class line, `CLASS_NAMES` (evidence pack, speed), the dashboard's corpus classes; the
  runbook, gaps doc, rules README, SARIF README and the skill.
- Tests:
  - tests/test_cmdi_oracle.py: the 4 asyncio forms, and the wiring (replacing the "not wired"
    guard).
  - tests/test_cmdi_loop.py, Docker:
    - the argv fix is VERIFIED_FIXED under the rule;
    - all 7 known-bad fixes are NOT_FIXED with Gate 2 `fail` and `rule=cmdi-argv-v1`;
    - a fix that starts no process is NEEDS_HUMAN_REVIEW with the reason;
    - the whole pipeline with scripted models reaches VERIFIED_FIXED / MERGE_REVIEW and the PR
      body names the rule.
  - tests/test_discovery.py: `--scan` never runs the rule.
  - tests/test_language_packs.py: CWE-78 without a rule is NEEDS_HUMAN_REVIEW.
  - tests/test_rules.py: the new cases.

## Differences from the brief
- The reason says "plain code", not "plain Python": shared stages hold no language-specific text
  (Task 064's test).
- `--scan` is kept off in two ways, not one: CWE-78 is out of `DEFAULT_SCAN_CWES` and discovery
  doesn't load the rule, so `--scan --cwes CWE-78` finds nothing either.
- Known limit: a correct fix by allow-list that keeps the shell (`shell=True` after a regex check)
  passes Gate 2 but is flagged by Gate 3 (audit and re-scan don't recognise the check): NOT_FIXED,
  a false alarm, never a false pass. The diff audit follows one level of variables and doesn't
  read `sh -c` argv lists; the re-scan rule covers those.
