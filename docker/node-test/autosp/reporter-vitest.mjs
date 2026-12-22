// autosp reporter for vitest 3-5 (Task 100, D-101): one AUTOSP-TEST line per test, a line per
// file that failed to load and per unhandled error, and one AUTOSP-SUMMARY line; autosp reads only
// those. Without onUserConsoleLog, the tests' console output is not printed at all.
const assertion = (err) => !!err && (err.name === "AssertionError" || err.code === "ERR_ASSERTION");

export default class AutospVitestReporter {
  onTestRunEnd(modules, unhandledErrors) {
    const counts = { passed: 0, failed: 0, errors: 0, skipped: 0 };
    const emit = (name, file, status, message) => {
      counts[status] += 1;
      const line = { name: String(name), file: String(file), status, message: String(message || "").slice(0, 300) };
      process.stdout.write(`AUTOSP-TEST ${JSON.stringify(line)}\n`);
    };
    for (const mod of modules) {
      for (const err of mod.errors?.() ?? []) emit(mod.moduleId, mod.moduleId, "errors", err?.message);
      for (const test of mod.children.allTests()) {
        const result = test.result();
        if (result.state === "passed") emit(test.fullName, mod.moduleId, "passed");
        else if (result.state === "failed") {
          const err = (result.errors || [])[0];
          emit(test.fullName, mod.moduleId, assertion(err) ? "failed" : "errors", err?.message);
        } else emit(test.fullName, mod.moduleId, "skipped");
      }
    }
    for (const err of unhandledErrors || []) emit("unhandled error", "", "errors", err?.message);
    process.stdout.write(`AUTOSP-SUMMARY ${JSON.stringify(counts)}\n`);
  }
}
