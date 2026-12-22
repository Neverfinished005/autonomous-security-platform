"use strict";
// autosp reporter for jest 29-30 (Task 100, D-101): one AUTOSP-TEST line per test and one
// AUTOSP-SUMMARY line; autosp.node.runners reads only those. Jest passes errors serialised, so an
// assertion is recognised by expect's matcherResult, or by the message jest writes for node:assert
// ("assert.strictEqual(received, expected)") or an "AssertionError" one.
const assertion = (detail, message) =>
  !!(detail && detail.matcherResult) || /^\s*(AssertionError\b|assert(\.\w+)?\()/.test(String(message || ""));

class AutospJestReporter {
  constructor() {
    this.counts = { passed: 0, failed: 0, errors: 0, skipped: 0 };
  }

  emit(name, file, status, message) {
    this.counts[status] += 1;
    const line = { name: String(name), file: String(file), status, message: String(message || "").slice(0, 300) };
    process.stdout.write(`AUTOSP-TEST ${JSON.stringify(line)}\n`);
  }

  onTestResult(test, result) {
    if (result.testExecError) this.emit(test.path, test.path, "errors", result.testExecError.message);
    for (const t of result.testResults) {
      if (t.status === "passed") this.emit(t.fullName, test.path, "passed");
      else if (t.status === "failed") {
        const message = (t.failureMessages || [])[0];
        const kind = assertion((t.failureDetails || [])[0], message) ? "failed" : "errors";
        this.emit(t.fullName, test.path, kind, message);
      } else this.emit(t.fullName, test.path, "skipped");
    }
  }

  onRunComplete() {
    process.stdout.write(`AUTOSP-SUMMARY ${JSON.stringify(this.counts)}\n`);
  }

  getLastError() {
    return undefined;
  }
}

module.exports = AutospJestReporter;
