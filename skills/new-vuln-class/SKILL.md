# Skill: add a vulnerability class

When to use: autosp should fix a new class of bug (a CWE it doesn't handle). The recipe produces a
test app, an attack list, a code-owned Gate 2 rule, known-bad fixes that must be rejected, and a
5-run baseline. Worked example throughout: **OS command injection (CWE-78)**, wired in Task 067
(D-055); step 7, the baseline, waits for P5 (files listed at the end).

The class is not supported until every step is done, the founder has approved the wiring, and the
baseline is published. Policy lives in code (AGENTS.md): the rule, the attack list and the known-bad
table are code-owned and never shown to BLUE.

## 0. Before anything: brief and decision record
A new class changes what VERIFIED_FIXED means, so it gets a decision record (docs/decisions.md) and a
task brief, and both STOP for founder approval. The record states the invariant Gate 2 checks (step
3), what is out of scope, and what the rule cannot see (its UNOBSERVABLE case).

## 1. Test app: `testapps/<class>_app/`
- One deliberately vulnerable function, reachable from a plain unit test (RED must be able to call
  it), in an otherwise ordinary module. Mark it: module docstring "DELIBERATELY VULNERABLE (CWE-x) -
  test target only", and a README that says DO NOT DEPLOY and that it runs only in the sandbox.
- Standard library only, or a hash-pinned lock (Task 054). Functional tests under `tests/` that
  pass on the original code, run offline, and must keep passing after a correct fix (the regression
  gate uses them).
- CWE-78: `testapps/cmdi_app/app/files.py::word_count` runs `"wc -w " + path` with `shell=True`.
  Its test counts the words of a temp file (needs `wc`, which the test images have).

## 2. Attack list: `src/autosp/verifier/payloads/cwe<N>.txt`
- One payload per line; `# ` lines are comments. The header says what a correct fix must do with
  each one. No payload may be a legitimate value for the field, so a correct fix treats each as plain
  data. load_corpus records the file's sha256 in every verification.
- Cover each way the class is exploited and each common wrong fix, not one example of each.
- Keep it in `payloads/drafts/` until the class is wired: load_corpus only reads `payloads/`.
- CWE-78 (`payloads/cwe78.txt` since Task 067, 15 lines): command separators (`;`, `|`, `&&`, `||`, `&`),
  substitution (`$(id)`, backticks, mid-word `x$(id)`), quote break-outs for hand-made single and
  double quoting, redirection, and option injection (`-oProxyCommand=id`,
  `--files0-from=/etc/passwd`, `-e id`) for fixes that drop the shell but not the options.

## 3. Gate 2 rule: `src/autosp/verifier/<class>_oracle.py`
The rule is an invariant between a harmless marker and each attack, checked by code we own; RED's
test only supplies the entry points (calls that take `PAYLOAD`) or drives the code. Requirements:
- Generated from a template into a unittest file that runs in the sandbox like every other gate,
  with a version string (`ORACLE_VERSION`) that appears in the record and the PR body.
- The attack must never take effect: record, don't execute (the SQLi rule records SQL; the CWE-78
  rule replaces every process launcher with a recorder that runs nothing and returns empty output).
- Run the marker once as a warm-up, then as the baseline, then each attack.
- Nothing observed with the marker: **skip as UNOBSERVABLE**, never pass. The verifier then falls
  back, or asks a human, and says so (D-042, D-045).
- Unit-test the rule's checks as plain functions, and the generated test against app versions in a
  temp dir with `sys.executable` (no Docker). The checks must also reject what they can't parse.
- CWE-78 rule (`cmdi_oracle.py`, `cmdi-argv-v1`): records `subprocess.Popen` (so `run`,
  `call`, `check_output`), `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`,
  `asyncio.create_subprocess_exec/shell` (async entry points are run to completion);
  `sh -c "..."` counts as a shell. A variant passes if no process started (the input was refused),
  or: the same processes in the same order, each with or without a shell as before; a shell
  command contains the input only as `shlex.quote(input)` in the marker's place; the program never
  comes from the input; the input stays exactly one whole argument; other arguments don't change;
  and an argument that starts with "-" because of the input has a `--` before it.

## 4. Known-bad fixes: the table the rule must reject
Each entry is a fix a model plausibly writes that looks right and isn't. The rule must fail at least
one attack for each; correct fixes must pass every attack. Both live in the rule's test file.

CWE-78, in `tests/test_cmdi_oracle.py`:

| Fix | Why it's wrong | Rejected by |
|---|---|---|
| strip `;`, `\|`, `&` (denylist) | `$(id)`, backticks, redirection still work | shell text is not `shlex.quote(input)` |
| wrap in `'...'` by hand | `'; id; '` breaks out | same |
| wrap in `"..."` | `$(id)` expands inside double quotes | same |
| `shlex.split("wc -w " + path)`, no shell | the input becomes several arguments | argument count changed |
| `["wc", "-w", path]`, no `--` | `--files0-from=/etc/passwd` is read as an option | option without `--` |
| `"wc -w " + shlex.quote(path)` | quoted, but `-e id` is still an option to `wc` | option without `--` (quoted words) |
| `re.match(r"[\w./]+", path)` then shell | `match` checks only a prefix: `x; id` passes | shell text check |

Correct fixes that pass every attack: `["wc", "-w", "--", path]`;
`"wc -w -- " + shlex.quote(path)` with `shell=True`; a `re.fullmatch` allowlist that raises.

## 5. Reference RED test
Write the RED test you'd accept for the test app (it fails on the original, passes on a correct
fix, calls the vulnerable function with `PAYLOAD`). It is the fixture for the rule tests and the
yardstick for judging real RED output. CWE-78: `REPRO_TEST` in tests/test_cmdi_oracle.py patches
`subprocess.run` and asserts no call used `shell=True`.

## 6. Wiring (its own task, after approval; done for CWE-78 in Task 067)
- Move the attack list to `payloads/`; dispatch the rule in verifier/trigate.py by category, with
  the fallback for UNOBSERVABLE; add class hints for `mutate_test` if RED names the payload
  differently.
- Turn the class on: triage's enabled classes and `--cwes`, per tenant where it applies.
- Gate 3: a Semgrep rule that finds the class in the re-scan (`verifier/rules/`), or a stated "n/a".
- State the rule in the report and PR body (as `rule=` for SQLi and XSS); add the class to the
  runbook's "Supported today", the partner limits sheet and the evidence pack's wording.
- Docker tests as for SQLi and XSS: the correct fix reaches VERIFIED_FIXED under the rule; every
  known-bad fix ends NOT_FIXED with `rule=<version>` in the Gate 2 details.

## 7. The 5-run baseline (after wiring; free tier is fine on testapps)
```
export AUTOSP_DATABASE_URL=...            # the dev database
python -m autosp doctor                   # every line PASS (model provider SKIP)
for i in 1 2 3 4 5; do
  python -m autosp run --sarif tests/fixtures/sarif/semgrep_cmdi.sarif \
    --repo testapps/cmdi_app --tenant <dev tenant> --project baseline-cmdi \
    --assessment baseline-cmdi-$(date +%Y%m%d%H%M%S)-$i --authorization internal-baseline \
    --paths 'app/*' --cwes CWE-78 --model-factory env --max-cost-usd 2.50 \
    --artifacts artifacts/evidence/baseline-cmdi-$i
done
python -m autosp costs --tenant <dev tenant> --out artifacts/costs
```
- Five runs, one at a time, no GitHub (no `--github-repo`): each stops at MERGE_REVIEW.
- Record per run: RED tier (E2 or not, and why), outcome, each gate's result and reason (Gate 2's
  `rule=` and variants run, failed, skipped), BLUE attempts, model calls, tokens, cost, wall time.
- Read every E2 test and every patch: does the test fail because of the bug, and does the patch fix
  it? A VERIFIED_FIXED a person judges wrong stops the class.
- Publish `docs/reliability/<date>-<class>.md` in the format of 2026-10-15-baseline.md, failures
  included, and state the model (dev model results are not for pricing, D-038).

## Files for CWE-78 (wired in Task 067)
- `testapps/cmdi_app/` (app, tests, README)
- `src/autosp/verifier/payloads/cwe78.txt`
- `src/autosp/verifier/cmdi_oracle.py`, reached through `LanguageChecks.cmdi_test`
- `src/autosp/verifier/rules/cwe78.yml` and `testapps/rule_cases/cwe78_cases.py` (re-scan only)
- `tests/test_cmdi_oracle.py` (rule checks, generated test vs. app versions, known-bad table,
  asyncio forms, a proof that attacks never run, the UNOBSERVABLE case, and the wiring)
- `tests/test_cmdi_loop.py` (Docker: the verifier on each fix, and the whole pipeline)
- `tests/fixtures/sarif/semgrep_cmdi.sarif` (hand-written)

How to verify: `bash scripts/verify.sh`.
