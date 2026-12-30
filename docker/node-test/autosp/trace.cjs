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
let RANGES = null; // Task 116 (D-124): [line, first column, end column or null] of a built file
try {
  LINES = new Set(JSON.parse(env.AUTOSP_TRACE_LINES || "null"));
  RANGES = JSON.parse(env.AUTOSP_TRACE_RANGES || "null");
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

  const ran = (script, source) => {
    const starts = [0];
    for (let i = 0; i < source.length; i += 1) if (source[i] === "\n") starts.push(i + 1);
    const ranges = script.functions.flatMap((f) => f.ranges);
    const count = (offset) => {
      let best = null;
      for (const r of ranges) {
        if (r.startOffset <= offset && offset < r.endOffset) {
          if (!best || r.endOffset - r.startOffset < best.endOffset - best.startOffset) best = r;
        }
      }
      return best ? best.count : 0;
    };
    for (const [line, from, to] of RANGES || [...LINES].map((n) => [n, 0, null])) {
      if (starts[line - 1] === undefined) continue;
      const stop = starts[line] ?? source.length;
      const start = starts[line - 1] + from;
      const end = to === null ? stop : Math.min(stop, starts[line - 1] + to);
      for (let o = start; o < end; o += 1) if (!/\s/.test(source[o]) && count(o) > 0) return true;
    }
    return false;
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
      try {
        hit = ran(script, fs.readFileSync(real, "utf8").replace(/^\uFEFF/, ""));
      } catch {
        return; // unreadable now: unknown
      }
    }
    process.stderr.write(`\n${MARKER} executed=${hit ? 1 : 0}\n`);
  });
}
