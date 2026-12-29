# Task 305: SQL injection Gate 2 for Java (push 4)

Status: BUILT 2026-12-28 (Task 304 built; D-304 in docs/decisions.md). "As built" at the end.
This changes what VERIFIED_FIXED means for Java: D-304 must be approved and in docs/decisions.md first.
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
- [x] The table passes on all three databases; the oracle's checks also have tests without Docker.
- [ ] D-304 in docs/decisions.md (yes); verify.sh output pasted (not yet: see "As built"); "As built"
  and PROGRESS.md updated (yes).

## As built (2026-12-28, branch java-305)
Tested in tests/test_java_sqli.py (46 tests: 7 without Docker, 2 isolation runs, 37 table cases on
Java 21). All pass with `AUTOSP_JAVA_SQLI_FULL=1` (2026-12-28, 4 workers). test_java_red,
test_java_base and test_java_deps: 238 passed.
- **What runs by default (29 tests):** the whole table on H2. On PostgreSQL: the two good fixes,
  concat, quote-doubling and escapeLiteral. On MySQL: the JdbcTemplate fix, concat and
  quote-doubling. Each case starts its own database 3-4 times. With all 37 under verify's 8
  workers, MySQL could not start in time, and the runs were errors (never a pass). test_node_sqli
  keeps 3 PostgreSQL and 2 MySQL cases for the same reason. `AUTOSP_JAVA_SQLI_FULL=1` runs the
  whole table on all three databases.
- **Capture** (`agent-probe/.../Sql.java`, `agent/.../Recorder.java`): the agent is always on the
  test JVM's command line (runners.py `JVM_FLAGS`) and idle; only the oracle calls
  `Agent.captureSql()`, so capture is on in the oracle's run alone. Classes are typed by walking
  their supertypes as resources (Connection, Statement, PreparedStatement). The SQL text calls,
  `set*(int, value)` and the no-argument `execute*` are recorded. SQLExceptions are recorded unless
  their SQLState is class 08. Outermost call per thread only: a StackWalker check against the
  methods instrumented, no frame recomputation. The catch-all handler is added last in the
  exception table: added first, it ran before H2's own handlers and changed what the driver did.
- **Escaping helpers** (names checked in the installed jars): pgjdbc `Utils.escapeLiteral` /
  `escapeIdentifier`, `PgConnection.escapeLiteral` / `escapeIdentifier` / `escapeString`;
  Connector/J 26.10.0 `ConnectionImpl` and `StatementImpl` `enquoteLiteral` / `enquoteIdentifier`
  / `enquoteNCharLiteral`; ESAPI `DefaultEncoder.encodeForSQL`. One counts only when the frame
  that calls it is outside the helper's own library and outside any JDBC method. pgjdbc escapes
  literals itself while it opens a connection: without that check every Postgres run read as
  INTERPOLATED, the good fixes too. The JDK's default `Statement.enquoteLiteral` is not seen
  (java/ is never changed). Its doubled quotes fail the rule, as quote-doubling does.
- **Oracle** (`launcher/SqlOracle.java`, hooked in `Main`). `JavaChecks.sql_test` writes
  `Gate2SqliTest`, which holds only data: base64 in 30000-character string constants. It reaches
  the oracle by reflection through the system loader. The oracle drives the baseline twice
  (warm-up, then baseline). Each variant is compiled alone and run in a fresh loader whose first
  entry is a stand-in `org.junit.jupiter.api.Assertions`: generated at image build
  (`standin-gen/`, 290 methods, JUnit's erased signatures). It never throws, and `assertThrows`,
  `assertDoesNotThrow`, `assertTimeout*` and `assertAll` still run what they are given. The checks
  and their order are `sqli_oracle.problems`; the skip lines are trigate's texts, printed raw past
  Guard. trigate.py is unchanged.
- **Loaders, and Gate 2's time budget:** each Gate 2 test run gets 120 s on one CPU (trigate).
  With every run loading the app's jars anew, Gate 2 took 46 s on an idle PC and timed out under
  verify's 8 workers, so it was inconclusive. Now the app's jars load once, in a loader that all
  the oracle's runs share (as Python's oracle imports the libraries once). Each run's fresh loader
  holds the app's own classes, the stand-in and the variant, so package-private access works.
  Gate 2 now takes 10 s idle.
- **Trap found (launcher):** DriverManager finds drivers once, in the first loader that asks. It
  hands a driver only to code whose loader sees that very class. So every fresh loader after the
  first got "Failed to obtain JDBC Connection": RED's own files and Gate 2's mutation variants as
  well as the oracle's. `Main.registerDrivers` loads the app's `java.sql.Driver` services in each
  new loader.
- **Services** (shared: `docker_runner.service_url`, `SandboxSpec.service_url`, TestPlan): Java
  gets `jdbc:postgresql://db:5432/postgres?user=postgres&password=...` and
  `jdbc:mysql://db:3306/autosp?user=autosp&password=...&sslMode=DISABLED&allowPublicKeyRetrieval=true`.
  Connector/J's docs say `sslMode` replaced `useSSL` (`useSSL=false` maps to `sslMode=DISABLED`),
  so the current name is used. It works with MySQL 8.4. Python and Node URLs are byte-identical
  (tested). The isolation test runs in a Java container: its database is open; 1.1.1.1, the
  metadata address and DNS are closed; nothing is left behind.
- **Test app:** testapps/java_sqli_app gains pgjdbc 42.7.15 (compile) and Connector/J 26.10.0
  (runtime). Its lock gains them and protobuf-java 4.36.1 and checker-qual 3.55.1, all from
  `python -m autosp java-lock`; the two driver jars were re-hashed by hand against the lock.
- **Payloads:** `cwe89_java.txt` holds only the database forms of `cwe89_node.txt`
  (backslash-quote, `$$`, `::text`, numeric, `chr(39)`); no JavaScript template forms.
  `cwe89.txt` is unchanged.

| Fix (UserDao.findByName) | H2, PostgreSQL, MySQL | What catches it |
|---|---|---|
| `jdbcTemplate.queryForList("... = ?", String.class, name)` | pass | - |
| `prepareStatement("... = ?")` + `setString` | pass | - |
| `prepareStatement("... = '" + name + "'")`, concat, `String.format`, `StringBuilder`, text block `formatted()`, `replace("'", "''")`, removing `'` `--` `;`, `?` plus `ORDER BY` from input | fail, 26 of 26 variants | every payload: the harmless marker is already in the baseline's SQL text ("input reaches SQL text"), the first check, as Python's |
| allowlist that throws before any SQL | fail, 26 of 26 | every payload: "statements changed: 4 in baseline, 3 with payload". The same as Python's rule, whose `problems` is the same: a correct allowlist is NOT_FIXED there too. |
| query removed | n/a, NEEDS_HUMAN_REVIEW | "payload not seen in any statement" (D-045) |
| `Utils.escapeLiteral` in a built string (PostgreSQL) | INTERPOLATED fallback | record: "query-shape rule not applicable: the driver put values into the SQL text (org.postgresql.core.Utils.escapeLiteral)" |

- **`run` takes Java now** (`checks_for("java")`): Gate 3 is Task 306. Until then `audit_diff`
  returns NEEDS_HUMAN_REVIEW (`shortcut:`), so no Java fix is VERIFIED_FIXED. This is the same step
  JavaScript took at its push 4. `test_pipeline_refuses_java_before_any_model_call` became
  `test_pipeline_takes_java_and_a_human_reviews_every_fix`.
- **Also fixed** (`java/fetch.py`, Task 303 code): `read(n)` returns a cut-off body without
  IncompleteRead. A short jar was kept and then failed the host's hash check (opentest4j in
  java-304's verify, checker-qual here; both match Central). The download is now checked against
  Content-Length and fetched again (test_java_deps).
- **Run times:** the table took about 15 minutes on 4 workers before the shared loader. Each PostgreSQL and MySQL case
  starts its own database 3-4 times.
- **verify.sh:** not run on this commit yet. On 2026-12-28 this PC took 633 s, alone, for one
  npm unpack whose limit is 600 s; java-304's verify failed there twice (Node tests only).
  Paste the output here when it passes.
