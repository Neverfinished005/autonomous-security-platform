"use strict";
// autosp's argv-shape rule for Node, cmdi-argv-node-v1 (Task 101, D-106): Python's cmdi-argv-v1
// (cmdi_oracle.py, D-055), the same checks in the same order. The Gate 2 file autosp writes holds
// only data and calls run():
//   require("/opt/autosp/node/cmdi-oracle.cjs").run({ baseline, variants, payloads, file })
// Every child_process start is replaced before the repo's code loads, by a recorder that runs
// nothing (empty output, exit code 0): exec, execSync, execFile, execFileSync, spawn, spawnSync and
// fork, with the `shell` option (true or a shell's path), and util.promisify's forms. RED's test
// drives the code (red-driver.cjs) once with a harmless marker, then once per attack:
//   refused   no process started for the attack (the code rejected the input): passes
//   count     otherwise the same number of processes, in the same order, each with or without a shell
//   shell     a shell command may hold the input only as shlex.quote(input) in the marker's place;
//             anything else fails; the quoted command's words then get the argv checks below
//   argv      the program never comes from the input; the input stays exactly one argument, whole;
//             other arguments don't change; an argument that starts with "-" because of the input
//             fails unless a "--" comes before it (option injection)
// No process for the marker: every variant is skipped as unobservable, never a pass.
const childProcess = require("node:child_process");
const { EventEmitter } = require("node:events");
const nodeModule = require("node:module");
const { Readable, Writable } = require("node:stream");
const nodeTest = require("node:test");
const util = require("node:util");
const driver = require("./red-driver.cjs");

const MARK = "autospmark7"; // letters and digits only: shell quoting leaves it unchanged
const UNOBSERVABLE = "autosp-cmd-unobservable";
const SHELLS = new Set(["sh", "bash", "dash", "zsh", "ksh", "ash", "cmd", "cmd.exe", "powershell", "pwsh"]);
const SHELL_FLAGS = new Set(["-c", "/c", "-command"]);
const LOG = [];

// ---------- Python's shlex.quote and shlex.split (POSIX), which the checks are written in ----------

function shlexQuote(s) {
  if (!s) return "''";
  if (!/[^\w@%+=:,./-]/.test(s)) return s;
  return `'${s.replace(/'/g, `'"'"'`)}'`;
}

function shlexSplit(text) {
  const words = [];
  let word = null;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/\s/.test(c)) {
      if (word !== null) words.push(word);
      word = null;
      i += 1;
    } else if (c === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) throw new Error("No closing quotation");
      word = (word || "") + text.slice(i + 1, end);
      i = end + 1;
    } else if (c === '"') {
      let j = i + 1;
      let out = "";
      for (;;) {
        if (j >= text.length) throw new Error("No closing quotation");
        const d = text[j];
        if (d === '"') break;
        if (d === "\\" && j + 1 < text.length && (text[j + 1] === '"' || text[j + 1] === "\\")) {
          out += text[j + 1];
          j += 2;
        } else {
          out += d;
          j += 1;
        }
      }
      word = (word || "") + out;
      i = j + 1;
    } else if (c === "\\") {
      if (i + 1 >= text.length) throw new Error("No escaped character");
      word = (word || "") + text[i + 1];
      i += 2;
    } else {
      word = (word || "") + c;
      i += 1;
    }
  }
  if (word !== null) words.push(word);
  return words;
}

// ---------- one process start, normalised (Python's launch()) ----------

const text = (x) => (Buffer.isBuffer(x) ? x.toString() : String(x));

function launch(parts, shell) {
  parts = parts.map(text);
  if (shell) return { shell: true, cmd: parts.join(" "), argv: null }; // Node joins them for the shell
  const name = parts.length ? parts[0].replace(/\\/g, "/").split("/").pop().toLowerCase() : "";
  if (SHELLS.has(name) && parts.length >= 3 && SHELL_FLAGS.has(parts[1].toLowerCase())) {
    return { shell: true, cmd: parts[2], argv: null };
  }
  return { shell: false, cmd: null, argv: parts };
}

// (file, args, options) as child_process reads them: args and options are each optional.
function fileArgs(file, rest) {
  const args = Array.isArray(rest[0]) ? rest[0] : [];
  const options = rest.find((r) => r && typeof r === "object" && !Array.isArray(r)) || {};
  return { parts: [file, ...args], options };
}

// ---------- the recorder: nothing runs ----------

function fakeChild() {
  const child = new EventEmitter();
  Object.assign(child, {
    pid: 0,
    exitCode: null,
    signalCode: null,
    killed: false,
    connected: false,
    stdin: new Writable({ write: (chunk, enc, done) => done() }),
    stdout: Readable.from([]),
    stderr: Readable.from([]),
    kill() {
      return true;
    },
    send() {
      return true;
    },
    disconnect() {},
    ref() {},
    unref() {},
  });
  setImmediate(() => {
    child.emit("spawn");
    child.exitCode = 0;
    child.emit("exit", 0, null);
    child.emit("close", 0, null);
  });
  return child;
}

const empty = (options) =>
  options && options.encoding && options.encoding !== "buffer" ? "" : Buffer.alloc(0);

function callback(rest, options) {
  const cb = rest.find((r) => typeof r === "function");
  if (cb) setImmediate(() => cb(null, empty(options), empty(options)));
}

function install() {
  if (childProcess.exec.__autosp) return;
  const mark = (fn) => Object.assign(fn, { __autosp: true });
  const exec = mark((command, ...rest) => {
    const options = rest.find((r) => r && typeof r === "object") || {};
    LOG.push(launch([command], true));
    callback(rest, options);
    return fakeChild();
  });
  const execFile = mark((file, ...rest) => {
    const { parts, options } = fileArgs(file, rest);
    LOG.push(launch(parts, Boolean(options.shell)));
    callback(rest, options);
    return fakeChild();
  });
  for (const fn of [exec, execFile]) {
    fn[util.promisify.custom] = (...args) => {
      const options = args.find((r) => r && typeof r === "object" && !Array.isArray(r)) || {};
      fn(...args.filter((a) => typeof a !== "function"));
      return Promise.resolve({ stdout: empty(options), stderr: empty(options) });
    };
  }
  Object.assign(childProcess, {
    exec,
    execFile,
    execSync: mark((command, options) => {
      LOG.push(launch([command], true));
      return empty(options);
    }),
    execFileSync: mark((file, ...rest) => {
      const { parts, options } = fileArgs(file, rest);
      LOG.push(launch(parts, Boolean(options.shell)));
      return empty(options);
    }),
    spawn: mark((command, ...rest) => {
      const { parts, options } = fileArgs(command, rest);
      LOG.push(launch(parts, Boolean(options.shell)));
      return fakeChild();
    }),
    spawnSync: mark((command, ...rest) => {
      const { parts, options } = fileArgs(command, rest);
      LOG.push(launch(parts, Boolean(options.shell)));
      const out = empty(options);
      return { pid: 0, output: [null, out, out], stdout: out, stderr: out, status: 0, signal: null };
    }),
    fork: mark((modulePath, ...rest) => {
      const { parts } = fileArgs(modulePath, rest); // the module is the program
      LOG.push(launch(parts, false));
      return fakeChild();
    }),
  });
  nodeModule.syncBuiltinESMExports(); // `import { exec } from "node:child_process"` sees these too
}

// ---------- Python's problems() and _argv_problems() ----------

function argvProblems(i, ba, va, payload, mark) {
  if (ba.length && ba[0].includes(mark)) return [`process ${i}: input chooses the program`];
  if (ba.length !== va.length) {
    return [`process ${i}: argument count changed (${ba.length} -> ${va.length})`];
  }
  const found = [];
  ba.forEach((x, j) => {
    const y = va[j];
    if (!x.includes(mark)) {
      if (x !== y) found.push(`process ${i}: argument ${j} changed`);
    } else if (y !== x.split(mark).join(payload)) {
      found.push(`process ${i}: argument ${j} is not the input as given`);
    } else if (y.startsWith("-") && !x.startsWith("-") && !ba.slice(1, j).includes("--")) {
      found.push(`process ${i}: input can be read as an option (argument ${j}, no '--')`);
    }
  });
  return found;
}

function problems(base, vari, payload, mark = MARK) {
  if (!vari.length) return []; // the input was refused before any process started: safe
  if (base.length !== vari.length) {
    return [`processes started changed: ${base.length} -> ${vari.length}`];
  }
  const found = [];
  base.forEach((b, i) => {
    const v = vari[i];
    if (b.shell !== v.shell) {
      found.push(`process ${i}: shell use changed`);
    } else if (b.shell) {
      if (b.cmd.includes(mark)) {
        if (v.cmd !== b.cmd.split(mark).join(shlexQuote(payload))) {
          found.push(`process ${i}: input reaches a shell command without shell quoting`);
          return;
        }
        let words; // quoted, but it can still choose the program or be read as an option
        try {
          words = shlexSplit(b.cmd);
        } catch {
          found.push(`process ${i}: shell command can't be split into words`);
          return;
        }
        const sub = words.map((w) => w.split(mark).join(payload));
        found.push(...argvProblems(i, words, sub, payload, mark));
      } else if (v.cmd !== b.cmd) {
        found.push(`process ${i}: shell command changed`);
      }
    } else {
      found.push(...argvProblems(i, b.argv, v.argv, payload, mark));
    }
  });
  return found;
}

// ---------- the variants ----------

async function launches(source, file) {
  await driver.drive(source, file, { reset: () => (LOG.length = 0) });
  return LOG.map((e) => ({ ...e }));
}

function run({ baseline, variants, payloads, file }) {
  install();
  let base = null;
  const getBase = async () => {
    if (base === null) {
      await launches(baseline, file); // warm-up: import-time work and caches
      base = await launches(baseline, file);
    }
    return base;
  };
  variants.forEach((source, i) => {
    const name = `test_p${String(i).padStart(3, "0")}`;
    nodeTest.test(name, async (t) => {
      const b = await getBase();
      if (!b.length) return t.skip(`${UNOBSERVABLE}: no process started for the harmless marker`);
      const found = problems(b, await launches(source, file), payloads[i]);
      require("node:assert/strict").deepEqual(found, [], `payload ${i}: ${JSON.stringify(payloads[i])}`);
    });
  });
}

module.exports = { run, problems, launch, shlexQuote, shlexSplit, install, LOG, MARK, UNOBSERVABLE };
