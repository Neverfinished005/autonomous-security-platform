# Skill: work on the Java pack

When to use: any session on tasks 300-306. AGENTS.md's rules apply in full; this adds only what is
specific to Java.

## Start of a session
1. Read AGENTS.md, the top of PROGRESS.md, tasks/300-java-pack.md, then the one current task file.
2. `git fetch`; compare with origin/main. If shared files moved (testplan.py, docker_runner.py,
   policy.py, deps.py, check_repo.py, trigate.py, checks.py), read the changes before planning.
3. Check the task's Status. WAITING on something that hasn't happened: stop and say so.
4. Read the JavaScript files the task names under "Copy the pattern of".
5. Show a plan of at most 7 steps, naming every shared file it touches, then start. Stop only where
   START-HERE.md or the task file says to.

## While working
- One task per session, on branch `java-<task number>`. Tests before risky code.
- Java parts live in `src/autosp/java/`, `docker/java-test/`, `lang/java.py`,
  `verifier/java_checks.py`, `verifier/rules/java/`. Don't edit `src/autosp/node/` or `docker/node-test/`.
- Look up library APIs and versions in docs or the installed jar. Don't write a version, digest or
  hash from memory.
- Anything uncertain is INCONCLUSIVE, "unknown" or NEEDS_HUMAN_REVIEW, never a pass.
- `autosp.lang` must not import from `autosp.verifier`: RED and BLUE never see what judges them.
- The code differs from a task file: trust the code, tell Yug, correct the file in the same commit.

## End of a session
1. Commit, then `bash scripts/verify.sh`. Paste its real output.
2. Add "As built" to the task file: names, differences from the brief, what isn't covered.
3. Update PROGRESS.md: what was done, what is next.
4. Push the finished `java-...` branch only with `bash scripts/push.sh -u origin <branch>`, unpiped,
   and read its CI line. Without arguments the script pushes main: never do that, and never merge.
