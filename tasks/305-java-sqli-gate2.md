# Task 305: SQL injection Gate 2 for Java (push 4)

Status: WAITING for task 304 and tasks/301's S4, S5. This changes what VERIFIED_FIXED means for Java:
D-304 must be approved and in docs/decisions.md first.
Copy the pattern of: src/autosp/verifier/javascript_checks.py, docker/node-test/autosp/sqli-oracle.cjs,
tests/test_node_sqli.py. Read D-042, D-045 and Task 060 before writing any of it.

## The rule: `sqli-queryshape-java-v1`
Run RED's test once with a harmless marker as warm-up, once as the baseline, then once per payload.
A variant passes only if:
1. the same SQL texts ran in the same order as in the baseline,
2. the payload, raw or quote-doubled, is in no SQL text, and
3. the database reported no error for any statement.

If the marker itself is in a SQL text, every variant fails. The skip reasons must use the exact texts
trigate.py matches (`autosp-sql-unobservable: ...`, NO_STATEMENTS, INTERPOLATED in sqli_oracle.py):
- no statement captured: skipped, falls back as D-042 (a);
- statements ran but the marker reached none, as text or bound value: skipped, a human decides (D-045);
- values were put into the text by an escaping helper: INTERPOLATED.

trigate.py should need no change. If you think it does, stop and ask.

## Capture (the agent, second job)
| Call | Record |
|---|---|
| `Connection.prepareStatement`, `prepareCall`, `nativeSQL` | SQL text |
| `Statement.execute`, `executeQuery`, `executeUpdate`, `executeLargeUpdate`, `addBatch(String)` | SQL text |
| `PreparedStatement.set*` | bound values, to know the marker arrived |
| `SQLException` from those or from the prepared `execute*` | error, unless it is a connection problem |

- Outermost call per thread only, so pools and driver internals don't count twice. S4 did it by a
  stack check against the set of instrumented methods (no try/finally, so no frame recomputation);
  without it, 4 statements gave 11-13 records.
- Escaping helpers that mean INTERPOLATED: pgjdbc `escapeLiteral` / `escapeIdentifier`, `Utils.escapeLiteral`,
  Connector/J client-side escaping helpers, OWASP ESAPI `encodeForSQL`. Check the names in the
  installed jars.
- Capture is on only in the oracle's run.

## How it runs
`JavaChecks.sql_test` writes one small class that holds only data (base64 JSON) and calls the oracle in
the image. The oracle compiles each variant alone and runs it in a fresh loader. RED's assertions must
not end a run early, or the statement lists differ for the wrong reason: use a stand-in
`org.junit.jupiter.api.Assertions` that never throws, first on that loader's path. `assertThrows`
and similar must still run the code they are given.

`JavaChecks`: `sql_rule`, `corpus_extra = "_java"`, `mutate_test`, `sql_test`; `xss_test` and `cmdi_test`
return None; `audit_diff` returns NEEDS_HUMAN_REVIEW until task 306 (mark it `shortcut:` as JavaScript
did). Register it in `checks_for`. `payloads/cwe89.txt` stays byte-identical; add `cwe89_java.txt` only for
forms it lacks (check cwe89_node.txt first).

## Services (shared: founder, Rudra)
Java gets `jdbc:postgresql://db:5432/postgres?user=...&password=...` or the MySQL form, in a variable
the operator names (`postgres_url_env`, `mysql_url_env`). Python and Node URLs stay byte-identical. MySQL
8.4's login method may need an extra Connector/J URL option without TLS: in S4,
`allowPublicKeyRetrieval=true&useSSL=false` worked with Connector/J 26.10.0; check its docs. The network
isolation tests must also pass with a Java test container.

## Fixes the rule must judge correctly (tests/test_java_sqli.py)
| Fix | Expected |
|---|---|
| `prepareStatement("... = ?")` + `setString` | pass |
| `jdbcTemplate.query("... = ?", mapper, name)` | pass |
| allowlist that throws before any SQL | same as Python's rule: check what it does, match it |
| `prepareStatement("... = '" + name + "'")` | fail |
| `String.format`, `StringBuilder`, text block with `formatted()` | fail |
| `replace("'", "''")` | fail |
| removing `'`, `--`, `;` | fail |
| `?` for the value, but a table or `ORDER BY` column from input | fail |
| `escapeLiteral` in a built string | INTERPOLATED fallback, stated in the record |
| query removed | never a pass |

Run on H2, PostgreSQL and MySQL. For each bad fix, name the payload that catches it.

## Done when
- [ ] The table passes on all three databases; the oracle's checks also have tests without Docker.
- [ ] D-304 in docs/decisions.md; verify.sh output pasted; "As built" and PROGRESS.md updated.
