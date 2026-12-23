# Task 306: Gate 3 for Java and the whole pipeline (push 5)

Status: WAITING for task 305.
Copy the pattern of: src/autosp/verifier/rules/javascript/, javascript_checks.audit_diff,
tests/test_javascript_audit.py, tests/test_node_pipeline.py, and testapps/rule_cases/cwe89_cases.js.

## Re-scan rule: `src/autosp/verifier/rules/java/cwe89.yml`
`rescan.rules_for("java")` finds the folder by itself. Taint mode, as D-054:
- Sources: method parameters; `HttpServletRequest` getters; Spring `@RequestParam`, `@PathVariable`,
  `@RequestBody`.
- Through: `+`, `String.format`, `formatted`, `concat`, `StringBuilder.append`, `String.join`.
- Sinks: SQL text of `Statement.execute*`, `addBatch`, `prepareStatement`, `prepareCall`; `JdbcTemplate`
  query, update and execute methods; `EntityManager.createQuery` and `createNativeQuery`.
- Sanitisers: numeric parsing, `UUID.fromString`, enum `valueOf`.
- `testapps/rule_cases/cwe89_cases.java`: hits must equal the `// ruleid:` lines exactly, with at least
  5 `// ok:` cases (constant concatenation, bound parameters, a parsed int).
- Python's and JavaScript's rules hashes unchanged.

## Code audit: `rules/java/audit/inventory.yml`
Task 062's rules, from an inventory of the changed files (original and patched):
| In a changed method | Outcome |
|---|---|
| SQL still built from strings | NOT_FIXED |
| Now only returns a constant or null, throws, or is empty | REGRESSION |
| A `public` or `protected` method removed, or its file deleted | REGRESSION |
| Scanner failed or could not parse the file | NEEDS_HUMAN_REVIEW |

Java has overloads: identify a method by class, name and parameter types, not by name alone. Include
constructors, nested classes, records and interface default methods. A stub that existed before the
patch is not a new problem.

## Whole pipeline (tests/test_java_pipeline.py, scripted models)
- Semgrep SARIF of `testapps/java_sqli_app` in; RED reproduces at E2; BLUE's `prepareStatement` patch is
  VERIFIED_FIXED with `sqli-queryshape-java-v1`; a fix PR is prepared for a human to merge.
- Each bad fix from task 305, a stub and a removed method: never verified, no PR.
- BLUE editing `src/test/java` or `pom.xml` is refused.

## Words the customer sees
Update evidence_pack.py's `LANGUAGE_NOTE` and the CLI help: Java 17, 21 or 25; JUnit; jars from
autosp-java.lock; SQL injection only; no regression-test PR yet. Add gaps to
docs/product-gaps-and-roadmap.md. No success rate and no "supports Spring Boot" claim: say
"code that uses JDBC or JdbcTemplate".

## Done when
- [ ] The tests pass; verify.sh output pasted; CI green through push.sh.
- [ ] D-305 in docs/decisions.md; "As built" here; tasks/300 acceptance ticked; PROGRESS.md updated.
- [ ] Next step proposed to the founder: a run on real open-source Java repos, which needs the paid key.
