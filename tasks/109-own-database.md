# Task 109: Tests that expect their own database

Owner: founder (JavaScript pack). Status: approved by the founder 2026-12-27 with both suggestions in section 13 (D-116), built the same day. Builds on Tasks 100 to 108. Amends D-051 and D-105 (database services). No model call, no paid service.

## 1. Goal
Run test suites that expect a database at a fixed address with a fixed login, need a setup command first, or need more memory than autosp gives them today.

## 2. What was measured
Measured on 2026-12-27 on local copies with refreshed locks and install scripts skipped where needed. autosp was changed only in a throwaway script.

| Repo | What its tests expect | Result today | Result in the trial |
|---|---|---|---|
| A | Postgres at `localhost:54310`, user `myuser`, database `shop` | NOT READY, 0 tests ran | **READY**: 50 ran, 0 failures, 12 skipped, same on both runs |
| D | Postgres at `localhost:5432`, user `postgres` | NOT READY, 101 ran | NOT READY: 177 ran, 56 failures, 3 skipped. The connection works |
| E | Postgres at `127.0.0.1`, user `kails_tester`, from its config | NOT READY | Not run: Babel and Redis block it first |

- **A needed three things:** the database on localhost, migrations with seed data, and more memory. With today's 768 MB, Node crashed or its workers were killed. With 3 GB it passed. The smallest amount that works isn't known.
- **A without the setup command** hit my 170-second limit with 3 GB, so that run proves nothing.
- **D's failures aren't explained.** With Postgres off, 29 tests also fail in a plain Node container without autosp.

## 3. Settings
All are set by the operator in `tenant_policies.toml`, never read from the customer's repo. Without them, nothing changes.

| Setting | Meaning | Example |
|---|---|---|
| `service_address` | `"db"` (today's behaviour) or `"localhost"` | `"localhost"` |
| `service_port` | Port the database listens on | `54310` |
| `service_user`, `service_password`, `service_database` | Throwaway login the tests expect | `"myuser"` |
| `test_setup` | Commands to run before the tests, as argument lists | `[["node", "node_modules/sequelize-cli/lib/sequelize", "db:migrate"]]` |
| `test_memory_mb` | Memory for a test run, with a fixed maximum | `3072` |

Suites that read separate variables, as E can, get them through the existing `test_env` setting, because the values are now known in advance.

## 4. Design
- **Localhost:** the database container gets no network at all, and the test container shares its private localhost. The tests can reach only that database.
- **Setup:** runs in the same locked-down container as the tests, just before them, on every run. Each run starts with an empty database.
- **A failed setup** is an error with its own message in `check-repo`. It is never a pass and never counts as a reproduced bug.
- **Memory:** the default stays 768 MB. `check-repo` suggests the setting when Node reports running out.

## 5. Safety rules
1. Setup runs customer code, so it gets no internet, no extra rights and a time limit.
2. No shell: commands are argument lists, so nothing is interpreted.
3. Setup runs without the tracer. Otherwise a vulnerable line run during setup could count as proof that the test reached it.
4. Setup output is never read as test results.
5. If a fix changes a file that setup uses, such as a migration, it goes to a human.
6. The password is a throwaway test value. The docs will say never to use a real one.

## 6. Impact on others
- **Shared code:** the sandbox, test plan and tenant settings are used by every language. Existing settings must behave exactly as before.
- **Rudra and Yug:** nothing to rebuild. TypeScript and Java can use the settings later; this task tests JavaScript, plus one Python check that nothing changed.

## 7. Out of scope
- Redis, the Babel build step, MongoDB and more than one service per repo
- Running docker-compose or any container a repo asks for
- Guessing these settings from repo files
- Fixing D's own failing tests

## 8. Commits (one push at the end)
1. This brief.
2. Database address and login.
3. Setup commands.
4. Memory setting.
5. `check-repo` messages, decision, docs and the results for A, D and E.

## 9. Acceptance criteria
- Repos without the new settings behave as today, and existing tests pass unchanged.
- In localhost mode, tests reach their database but not the internet, DNS or another run's database.
- A failed or timed-out setup is never a pass.
- A's copy is READY through the real command, not the trial script.
- D gets past its database connection, and the result names what's next. E's next blocker is stated.
- READY is only claimed when `check-repo` says so.

## 10. Tests
- **Settings:** bad ports, names, commands and memory values are refused by name.
- **Isolation:** the existing database tests, repeated in localhost mode for Postgres and MySQL.
- **Setup:** success, failure, timeout, fake test results in its output, and a vulnerable line run only during setup.
- **End to end:** a small test app with a hard-coded database address and a migration, through all three gates with scripted model responses.

## 11. Cost and risk
- **Cost:** free. Setup repeats on every test run, so slow migrations make runs slower.
- **Main risk:** setup is new customer code running before every check. Section 5 covers it.
- **Smaller risk:** more memory per run means fewer runs at once on a small machine.

## 12. Rollback
Remove the settings from a repo's entry and it behaves as before. Reverting the commits removes the feature; no data is involved.

## 13. Questions for the founder (answered: yes to both)
1. **Maximum memory per run?** I suggest 4 GB.
2. **Is MySQL included?** I suggest yes, since it uses the same code, but I've only tried Postgres.

## 14. As built (2026-12-27)
Tested in tests/test_own_database.py, with testapps/node_localdb_app for the whole pipeline.
- **Localhost** (`docker_runner._with_database`): the database container has network none and the
  test container joins its network namespace. Tests show the loopback interface is the only one, the
  database answers at `localhost`, and the internet, the metadata address and DNS don't. Without
  `service_address` a run is as before (`db`, a random login, its own `--internal` network).
- **Login values** are checked before they reach a command: port 1024 to 65535, plain names, a
  printable password. Not set: the service's default port and names, and a random password. MySQL's
  `root` works as the user.
- **Setup** (`docker_runner._run_with_setup`): autosp quotes each argument, so nothing in one is
  interpreted. All commands together have 120 s, on top of the tests' own limit. Setup's output goes
  to a file. A failed, missing or hanging setup gives `SandboxResult.setup_error`, which
  `TestPlan.parse` turns into "0 tests, 1 error" without reading any output, so forged results in
  setup's output count for nothing.
- **Tracer:** setup sees the plan's own variables only. A line that only setup ran is not E2.
- **Human review:** Gate 3 sends a fix to a person when it changes a path a setup command names,
  anything below it, or a file in a migration or seed folder (`trigate.setup_files`). A file setup
  loads in another way isn't noticed.
- **check-repo** names the new settings when a suite looks for its database at localhost or runs out
  of memory, and says which setup command failed. It never prints the password.
- **Also fixed:** check-repo called A flaky. It compares the last 4000 characters of two runs, and
  Jest finishes files in a different order each time, so each end held other tests. When output was
  cut, only tests in both ends are compared now; the counts must still match.
- **Differences from the brief:** the login settings are refused unless `service_address` is
  `"localhost"`, so there is one mode for them. `node_modules/.bin` isn't in the unpacked tree, so a
  setup command names the tool's own file (check-repo's fix line says so).
- **Shared code (Rudra and Yug):** `SandboxSpec` (`service_login`, `setup`, `setup_env`),
  `SandboxResult.setup_error`, `TestPlan` (`service_login`, `setup`, `memory_mb`), Gate 3's setup
  check. All are off by default. Java's fixed JVM heap doesn't grow with `test_memory_mb`.

## 15. Real repos (check-repo on copies with refreshed locks; nothing changed on GitHub)

| Repo | Before | After | What blocks it next |
|---|---|---|---|
| A | NOT READY, 0 tests ran | **READY**: 50 tests, 0 failures, 12 skipped by the repo, same twice | Nothing on the copy; its own lock still needs the refresh pull request |
| D | NOT READY, 101 ran | NOT READY: 177 ran, 56 failures, 3 skipped | 2 faults in its own tests; the same 56 fail without autosp (section 17) |
| E | NOT READY | NOT READY, 0 ran | A Babel build step, then Redis |

A needs 3072 MB: with 1536 and 2048 MB, Jest workers were lost. Settings for A and D are in the dev
tenant's entries of config/tenant_policies.toml.

## 16. Not covered
- No real repo was tried with MySQL at localhost, only the sandbox tests.
- Setup runs before every test run (RED, each gate, retention), so a slow one slows every run.
- Python and Java suites can use the settings; only the sandbox tests cover Python, and nothing
  tests Java with them.

## 17. Repo D's 56 failures are its own (checked 2026-12-27, after the build)
D's own `npm test` was run without autosp: official Node images, plain Postgres 16.4 with the same
login, `npm ci` from D's original lock at 2a33ed2.

| Run | Passed | Failed | Skipped |
|---|---|---|---|
| autosp, Node 26 | 118 | 56 | 3 |
| Plain Node 26 | 118 | 56 | 3 |
| Plain Node 24 (D's release workflow) | 118 | 56 | 3 |
| Plain Node 26, D's no-Postgres script | 91 | 29 | 3 |

On Node 26 all 177 tests have the same status with and without autosp.
- **54 (`test/unit/routes/context_spec.js`):** the test helper sends DELETE as JSON with an empty body.
  Fastify 5.12.7 answers 400 (`FST_ERR_CTP_EMPTY_JSON_BODY`), so data is never cleared and later tests
  go over the quota or read old data. With that header removed at run time (no file edited), all 54
  pass: 172 passed, 2 failed, 3 skipped.
- **2 (`file_spec.js`, "Should fail if quota is exceeded"):** they save 1,500 bytes and expect 200, but
  the suite's own setup sets a limit of 1,000, so the app answers 413.

autosp has nothing to fix here, and NOT READY is the right answer for D.
