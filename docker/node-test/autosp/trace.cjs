"use strict";
// autosp's E2 tracer for Node (Task 100, D-103): did this process run the finding's lines?
// Preloaded with NODE_OPTIONS=--require, so it runs in node --test's parent, in every test file's
// process and in worker threads. V8 precise block coverage, taken at exit, gives the count of the
// innermost range holding each character; a line ran if one of its non-blank characters has a
// count above 0. One line on stderr: "<marker> executed=1|0". No line at all is "unknown".
const env = process.env;
const FILE = env.AUTOSP_TRACE_FILE;
const MARKER = env.AUTOSP_TRACE_MARKER;
let LINES = null;
try {
  LINES = new Set(JSON.parse(env.AUTOSP_TRACE_LINES || "null"));
} catch {
  LINES = null;
}

if (FILE && MARKER && LINES && LINES.size) {
  const fs = require("node:fs");
  const inspector = require("node:inspector");
  const { pathToFileURL } = require("node:url");
  let session = null;
  try {
    session = new inspector.Session();
    session.connect();
    session.post("Profiler.enable");
    session.post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
  } catch {
    session = null; // no line printed: "unknown", never "no"
  }

  const lineStarts = (source) => {
    const starts = [0];
    for (let i = 0; i < source.length; i += 1) if (source[i] === "\n") starts.push(i + 1);
    return starts;
  };
  const counter = (script) => {
    const ranges = script.functions.flatMap((f) => f.ranges);
    return (offset) => {
      let best = null;
      for (const r of ranges) {
        if (r.startOffset <= offset && offset < r.endOffset) {
          if (!best || r.endOffset - r.startOffset < best.endOffset - best.startOffset) best = r;
        }
      }
      return best ? best.count : 0;
    };
  };

  const ran = (script, source) => {
    const starts = lineStarts(source);
    const count = counter(script);
    for (const line of LINES) {
      const start = starts[line - 1];
      if (start === undefined) continue;
      const end = starts[line] ?? source.length;
      for (let o = start; o < end; o += 1) if (!/\s/.test(source[o]) && count(o) > 0) return true;
    }
    return false;
  };

  // Task 201 (D-200): a file ts-hooks.cjs compiled. V8 counts the compiled text, so the finding's
  // lines are read through its source map, only at the points the map itself names: text the
  // compiler added (helpers, export lines) belongs to no line of the repo's.
  const ranCompiled = (script, { code, map }) => {
    const sourceMap = new (require("node:module").SourceMap)(map);
    const count = counter(script);
    return lineStarts(code).some((start, row, starts) => {
      const end = starts[row + 1] ?? code.length;
      for (let o = start; o < end; o += 1) {
        const at = sourceMap.findEntry(row, o - start);
        if (at.generatedLine !== row || at.generatedColumn !== o - start) continue;
        if (LINES.has(at.originalLine + 1) && count(o) > 0) return true;
      }
      return false;
    });
  };

  process.on("exit", () => {
    if (!session) return;
    let result = null;
    session.post("Profiler.takePreciseCoverage", (err, r) => {
      if (!err) result = r;
    }); // in-process: the callback runs before post returns
    if (!result) return;
    let real = FILE;
    try {
      real = fs.realpathSync(FILE);
    } catch {
      // the file is gone: it can't have been loaded from this path
    }
    const url = pathToFileURL(real).href;
    const script = result.result.find((s) => s.url === url);
    let hit = false;
    if (script) {
      const made = globalThis[Symbol.for("autosp.ts.compiled")]?.get(url);
      if (made && !made.map) return; // compiled, but its lines can't be named: unknown
      try {
        hit = made
          ? ranCompiled(script, made)
          : ran(script, fs.readFileSync(real, "utf8").replace(/^\uFEFF/, ""));
      } catch {
        return; // unreadable now: unknown
      }
    }
    process.stderr.write(`\n${MARKER} executed=${hit ? 1 : 0}\n`);
  });
}
