"use strict";
// autosp reporter for mocha 10-12 (Task 100, D-101): one AUTOSP-TEST line per test (a failing
// hook counts as an error) and one AUTOSP-SUMMARY line; autosp reads only those.
const assertion = (err) => !!err && (err.name === "AssertionError" || err.code === "ERR_ASSERTION");

class AutospMochaReporter {
  constructor(runner) {
    const counts = { passed: 0, failed: 0, errors: 0, skipped: 0 };
    const emit = (test, status, message) => {
      counts[status] += 1;
      const line = { name: test.fullTitle(), file: String(test.file || ""), status, message: String(message || "").slice(0, 300) };
      process.stdout.write(`AUTOSP-TEST ${JSON.stringify(line)}\n`);
    };
    runner.on("pass", (test) => emit(test, "passed"));
    runner.on("pending", (test) => emit(test, "skipped"));
    runner.on("fail", (test, err) =>
      emit(test, test.type === "test" && assertion(err) ? "failed" : "errors", err && err.message),
    );
    runner.once("end", () => process.stdout.write(`AUTOSP-SUMMARY ${JSON.stringify(counts)}\n`));
  }
}

module.exports = AutospMochaReporter;
