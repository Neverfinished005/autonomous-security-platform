# Task 304: RED and E2 for Java (push 3)

Status: WAITING for task 303 and tasks/301's S3.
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
- [ ] The tests pass, verify.sh output pasted, "As built" added here, PROGRESS.md updated.
- [ ] `run` still refuses Java before any model call (Gate 2 isn't built).
