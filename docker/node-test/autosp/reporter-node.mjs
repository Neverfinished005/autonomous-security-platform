// autosp reporter for `node --test` (Task 100, D-101). Prints one AUTOSP-TEST line per test, an
// AUTOSP-SKIP line per skip reason and one AUTOSP-SUMMARY line at the end; autosp.node.runners
// reads only those. Test files run in child processes, so their output reaches stdout only through
// this reporter: it is echoed with a prefix and "autosp-" defused, so a test can't forge a line.
const ASSERTION = (cause) =>
  !!cause &&
  (cause.code === "ERR_ASSERTION" || cause.name === "AssertionError" || !!cause.matcherResult);

const echo = (prefix, text) =>
  String(text)
    .replace(/autosp-/gi, "autosp_")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => `${prefix}${line.slice(0, 500)}\n`)
    .join("");

export default async function* reporter(source) {
  const counts = { passed: 0, failed: 0, errors: 0, skipped: 0 };
  for await (const event of source) {
    const data = event.data ?? {};
    if (event.type === "test:stdout") yield echo("| ", data.message);
    else if (event.type === "test:stderr") yield echo("! ", data.message);
    else if ((event.type === "test:pass" || event.type === "test:fail") && data.details?.type !== "suite") {
      let status = "passed";
      let message = "";
      if (data.skip !== undefined || data.todo !== undefined) {
        status = "skipped";
        if (typeof data.skip === "string") yield `AUTOSP-SKIP ${data.skip.replace(/\n/g, " ")}\n`;
      } else if (event.type === "test:fail") {
        const err = data.details?.error;
        const cause = err?.cause;
        status = err?.failureType === "testCodeFailure" && ASSERTION(cause) ? "failed" : "errors";
        message = String((typeof cause === "object" && cause?.message) || err?.message || "");
      }
      counts[status] += 1;
      const line = { name: String(data.name), file: data.file ?? "", status, message: message.slice(0, 300) };
      yield `AUTOSP-TEST ${JSON.stringify(line)}\n`;
    }
  }
  yield `AUTOSP-SUMMARY ${JSON.stringify(counts)}\n`;
}
