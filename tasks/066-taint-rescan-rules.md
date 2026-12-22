# Task 066: Gate 3 re-scan rules in Semgrep taint mode

Status: BUILT 2026-12-18 on local branch feat/sandbox-deps, not pushed. Requested by Phase 2 of the
brief "AUTOSP: verifier fix, CodeQL switch, SARIF ingestion". Decision: D-054 (amends D-039's
rules; the comparison, outcomes and pinning are unchanged).

## Why
Phase 0 showed a verifier false pass. A patch that strips `<script>` and switches `+` to an
f-string (`xss-fstring-strip`) passed all three gates and reached MERGE_REVIEW, with 12 of 16 corpus
payloads still live. Gate 3's re-scan passed it because the CWE-79 rule matched only
`"<tag" + name`. The detector benchmark had already measured the same rule at 2 of 8 XSS forms and
the CWE-89 rule at 6 of 8. On memegen, both CWE-79 findings were a hard-coded style block
concatenated into a `<title>` line.

## Acceptance criteria
1. Both rules are taint rules. Their sources are function parameters (not self/cls or
   int/float/bool-annotated) and request objects. A module-level constant is never a source.
2. Each catches `+`, f-string, `.format()` and `%`, inline and through a variable, from a request and
   from a parameter.
3. Constants are not flagged: the memegen `"<title>…</title>\n" + COLUMNS_STYLE` shape is a
   regression case, as are parameterised queries, constant table names and escaped output.
4. The Phase 0 false pass fails: the re-scan of `xss-fstring-strip` is NOT_FIXED, with a test.
   The full pipeline run of that scenario no longer reaches MERGE_REVIEW.
5. `tests/test_rules.py` runs the pinned image on `testapps/rule_cases/` and requires the hits to
   equal the `# ruleid:` lines exactly.
6. `bash scripts/verify.sh` passes.

## Design
- **CWE-89:** taint labels. INPUT comes from parameters and requests. SQL is a `+`, `%`, `.format()`
  or f-string expression that carries INPUT (`requires: INPUT`). The sink is the first argument
  of `execute|executemany|executescript|raw` and requires SQL. A wrapper that hands its own
  parameter to `execute()` is therefore not reported. List `append`/`extend` propagate.
  `int`, `float`, `bool`, `len` and `uuid.UUID` sanitise.
- **CWE-79:** sinks are `+`, `%` and `.format()` with a literal containing an HTML element tag, an
  f-string containing one, and the arguments of `mark_safe`, `Markup` and `HttpResponse` (without
  `content_type`). Escaping calls, `bleach.clean`, URL quoting and number conversions sanitise;
  `strip`, `replace` and `str` do not.
  - The tag test is a list of HTML element names, so prompt delimiters like `<untrusted_content>`
    do not count.
  - Semgrep anchors `metavariable-regex` at the start. The old rule's `<[a-zA-Z/!]` therefore never
    matched `"Hello <b>"` or any f-string, and the new regex starts with `.*`.
- Rule ids are unchanged, so records and SARIF stay comparable; the rules hash changes.

## Measured (Semgrep CE 1.179.0, pinned image, WSL)
Old vs new on the testapps, the benchmark blind-spot files, the Phase 0 apps, memegen and the
three Phase 1 repos:
- **Benchmark forms:**
  - CWE-89: 8/8, was 6/8.
  - CWE-79: 8/8, was 2/8.
  - Django sink shapes: 3/3, was 0/3.
- **memegen:**
  - The 2 false positives (html.py:132, :153) are gone.
  - Now reported: the f-strings carrying `url`/`extra` from the `items` parameter (:122, :142,
    :163). The page built from those lists is also reported (:133/:135, :154/:156, :176).
- **vibe-playground:**
  - The :145 false positive is gone.
  - The real SQLi at :130 (`%` two-step) is now caught.
- **testapps:** `route_sqli_app` and `sqla_pg_sqli_app`, both deliberately vulnerable and marked
  `# FINDING`, are now caught. They were missed before.
- **xss_app** now gives 2 hits for one flow (the helper and its caller); see limits.

## Limits (also in src/autosp/verifier/rules/README.md)
- Taint is followed within one function, so one flow through a helper gives a hit in each function.
- Text built in a comprehension or generator expression is not followed. This means
  `", ".join(f"{k} = ?" for k in payload)` is missed. vibe-playground :145 is not reported for
  this reason, not because its allow-list is understood.
- Allow-list checks and hand-written escapes are not recognised. The latter gives a false alarm
  (NOT_FIXED), never a false pass.
