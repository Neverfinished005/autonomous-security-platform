# Task 304: RED and E2 for Java (push 3)

Status: BUILT 2026-12-26 (Task 303 built, S3 passed). "As built" at the end.
Copy the pattern of: src/autosp/lang/javascript.py, docker/node-test/autosp/trace.cjs,
tests/test_node_red.py.

## What RED writes
```java
package com.acme.users;                       // the app's package, so package-private code is reachable

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;

class ReproTest {                             // never public (tasks/300 trap 1)
  static final String PAYLOAD = "' OR '1'='1";

  @Test
  void rejectsInjection() { ... }
}
```
`red_note` states: one top-level class, not public; Jupiter's `Assertions` only (no AssertJ, no
Mockito); PAYLOAD on its own line exactly as above; no Spring context: construct the class directly
with a DataSource or JdbcTemplate; no network and no files outside the test.

`write_test`'s schema already comes from the pack (`tool_schemas.schema_for`), so nothing changes there.

## JavaPack
- `payload_value`, `payload_unused`, and later `mutate_test`: exactly one line matching
  `static final String PAYLOAD = "...";`. None or two: not usable, a human decides.
- `json.dumps(payload)` is a valid Java string literal for the cases tried (quotes, backslash before
  `u`, NUL, U+2028, accents). Keep a test that compiles every line of the attack lists and compares
  the value at run time.
- `load_problem`: compile error in the app (name the first), missing class, class version. Never
  report RED's own compile error as the app's problem.
- `target_lines`: the finding's line if it holds code, as JavaScript does; else None.

## The agent (`autosp-agent.jar`, D-303)
- Set through JAVA_TOOL_OPTIONS by `install_tracer`; nothing is written to the workspace.
- For classes whose source file and package match the target, insert a call at the first instruction
  of the finding's line. It records the moment the line starts, so a line that throws counts and a
  return before it does not. Emit the call after the label's stack map frame, never at the
  line-number event (trap 10: VerifyError in S3). An operand line of a multi-line `+` concatenation
  has no entry, so it gives "unknown" (trap 13). Filter classes cheaply before reading supertypes:
  S5's run took 19.7 s with the agent and 7.2 s without.
- At exit, one line: `AUTOSPTRACE<nonce> executed=0|1`. If the line has no entry in the line table
  (a continuation line, a comment), print `executed=unknown`: never E2.
- The JVM echoes JAVA_TOOL_OPTIONS on stderr, nonce included, so `executed()` matches the whole
  `<marker> executed=[01]` text (trap 9).
- Classes load again for each test file; any "1" counts.
- ASM is renamed into autosp's own package inside the jar, so it can't clash with the app's ASM.

## Tests (tests/test_java_red.py)
- Unit: file rule, payload line rules, `test_file`, each load problem.
- Docker on 17, 21, 25, mirroring D-050's list: test reaching the line, accepted; line throws,
  accepted; other method only, refused; class loaded but not called, refused; early return, refused;
  continuation line, unknown; garbled marker, unknown; `System.exit`, unknown.
- RED end to end with a scripted model on `testapps/java_sqli_app` reaches E2.

## Done when
- [x] The tests pass, "As built" added here, PROGRESS.md updated. verify.sh runs on the commit that
  carries this file, before the push.
- [x] `run` still refuses Java before any model call (Gate 2 isn't built):
  `test_pipeline_refuses_java_before_any_model_call` unchanged.

## As built (2026-12-26, branch java-304)
Tested in tests/test_java_red.py (51 tests; the Docker ones on 17, 21 and 25). With
test_java_base.py and test_java_deps.py: 234 passed, none skipped, before the literal test was added
(3 more, passed).
- **Agent** (`docker/java-test/autosp/agent/`, built into `/opt/autosp/java/autosp-agent.jar`,
  `Premain-Class: autosp.java.agent.Agent`): reads `AUTOSP_TRACE_FILE` (must be
  `src/main/java/<package>/<Name>.java`), `AUTOSP_TRACE_LINES` and `AUTOSP_TRACE_MARKER`
  (`AUTOSPTRACE` + 16 hex). Anything malformed leaves it off: no line, "unknown".
- **Probe** (`docker/java-test/autosp/agent-probe/`, compiled into `agent-probe-classes`): a
  `ClassFileTransformer` that passes over every class outside the target's package on its name
  alone, reads the SourceFile attribute of the rest (`SKIP_CODE`), and rewrites only the classes
  compiled from the finding's file (nested, anonymous, other top-level classes, lambdas). It emits
  `Recorder.line(n)` before the first instruction after each targeted line-number entry, so after
  the label's stack map frame (trap 10); the call is stack-neutral, so frames stay valid
  (`COMPUTE_MAXS` only). A line counts as probed only once its class was rewritten whole; a class
  the probe can't rewrite runs unprobed.
- **Result** (`Recorder`): `executed=1` if a targeted line started, `0` if its class was probed at
  that line and it never started, `unknown` if no class of the file was loaded or the line has no
  line-table entry (S3: a `+` continuation line, trap 13). Printed once on the real stderr by the
  launcher (`Main.trace()`, by reflection) just before `halt`, which skips shutdown hooks; so a run
  that ends through `System.exit` or a crash prints nothing: "unknown". Own files share one JVM, so
  any file reaching the line counts.
- **JavaPack** (`lang/java.py`): `install_tracer` sets `JAVA_TOOL_OPTIONS=-javaagent:...` (reserved
  for test_env since Task 302) and the three variables, replacing any of the same name; the marker
  is not in `JAVA_TOOL_OPTIONS`, which the JVM echoes (trap 9). `executed` counts only
  `<marker> executed=[01]`. `load_problem`: the launcher's own `AUTOSP-TEST` line for
  `compile src/main/java` (a test can't forge it: Guard defuses `autosp-`), with javac's first
  error; `NoClassDefFoundError`/`ClassNotFoundException` (named); `UnsupportedClassVersionError`.
  RED's own compile error (`compile ReproTest.java`) is never the app's problem.
- **Tests:** D-050's list on each JDK: reached, the line throws, a lambda body, another method only
  (no), the class loaded and not called (no), an early return (no), a continuation line (unknown),
  the class never loaded (unknown), two files with the second reaching the line (yes),
  `System.exit` (unknown), no agent (no line printed). Every payload of every attack list
  (`payloads/*.txt`, with `_node`) and the brief's edge cases (quote, backslash before `u`, NUL,
  U+2028, accents, an emoji) compiled as `json.dumps(p)` and compared code point by code point.
  RED end to end with a scripted model on `testapps/java_sqli_app` (jars from its lock) reaches E2
  on 17, 21 and 25; a failing test that never builds the query is E1 with "executed target: no".

Differences from the brief and D-303:
- **ASM is not renamed.** It is loaded by a class loader of the agent's own (autosp's ASM jar and
  the probe's classes, parent: the platform loader), so the app never sees autosp's ASM and
  autosp never sees the app's: the clash D-303's renaming prevents can't happen. No relocation
  tool runs in the build. Renaming with asm-commons' `ClassRemapper` (in the image) is possible if
  the founder wants D-303's wording exactly.
- The agent's set-up is read from environment variables, not agent arguments, so the nonce never
  appears in the JVM's `Picked up JAVA_TOOL_OPTIONS` echo.

Limit (as Node's tracer, D-301): RED's test shares the JVM, so it could call `Recorder` or print a
marker line it reads from its environment. Gate 3 and the human merge gate still stand after E2.

Not covered: the agent's run-time cost was not measured on a large suite (S5 measured 19.7 s
against 7.2 s for the spike's agent, which read every class's supertypes; this one reads nothing
outside the target's package). SQL capture at the driver is Task 305 (D-304).
