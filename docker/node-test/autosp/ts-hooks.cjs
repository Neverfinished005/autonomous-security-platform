"use strict";
// autosp's TypeScript loading (Task 200, D-200; Rudra's TypeScript pack on the founder's Node base,
// D-100). Preloaded with NODE_OPTIONS=--require in every Node process of a TypeScript repo's run.
// Resolving: the imports TypeScript code writes that Node can't follow, "./util" and "./util.js"
// for util.ts, a folder's index.ts, and tsconfig `paths` / `baseUrl` aliases. It runs only after
// Node's own resolution has failed with "not found", and only returns files inside the repo's root
// (AUTOSP_TS_ROOT, default /workspace); otherwise Node's original error stands.
// Compiling (Task 201): the repo's own .ts files go through the repo's own `typescript`, one file at
// a time, under its tsconfig, as ts-node does. Node's own type stripping is the fallback when the
// repo has no compiler this can call: it refuses enums, decorators and parameter properties, and
// breaks a type imported without `type` and __dirname in a file that uses import. The source map of
// every compiled file is kept for trace.cjs, which reads the finding's own lines through it.
const Module = require("node:module");
const fs = require("node:fs");
const path = require("node:path");
const { fileURLToPath } = require("node:url");

const ROOT = path.resolve(process.env.AUTOSP_TS_ROOT || "/workspace");
const TS_EXTS = [".ts", ".mts", ".cts"];
const ALL_EXTS = [...TS_EXTS, ".js", ".mjs", ".cjs", ".json"];
const JS_TWIN = /\.(m|c)?js$/;
const NOT_FOUND = new Set(["ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND"]);
const MAX_EXTENDS = 10;
// Read by trace.cjs: file URL -> { code, map } of each file compiled in this process
const compiled = (globalThis[Symbol.for("autosp.ts.compiled")] ??= new Map());

const inside = (p) => p === ROOT || p.startsWith(ROOT + path.sep);
const isFile = (p) => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};

// ---------- tsconfig: JSON with comments and trailing commas ----------

function parseJsonc(text) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
    } else {
      out += c;
      i += 1;
    }
  }
  // a comma before } or ], outside strings (strings were copied whole above, so match around them)
  out = out.replace(/("(?:[^"\\]|\\.)*")|,(\s*[}\]])/g, (m, str, close) => str || close);
  return JSON.parse(out.replace(/^\uFEFF/, ""));
}

function nodeModulesFile(spec, fromDir) {
  for (let dir = fromDir; inside(dir); dir = path.dirname(dir)) {
    const base = path.join(dir, "node_modules", spec);
    for (const c of [base, base + ".json", path.join(base, "tsconfig.json")]) {
      if (isFile(c)) return c;
    }
    if (dir === ROOT) break;
  }
  return null;
}

function extendsFile(spec, fromDir) {
  if (typeof spec !== "string" || !spec) return null;
  if (spec.startsWith(".") || path.isAbsolute(spec)) {
    const p = path.resolve(fromDir, spec);
    const found = [p, p + ".json"].find(isFile);
    return found && inside(found) ? found : null;
  }
  return nodeModulesFile(spec, fromDir);
}

// { baseUrl, paths, pathsDir, options } from a tsconfig and its extends chain (the child wins;
// baseUrl is relative to the file that sets it, paths to baseUrl or else to the file that sets them)
function readConfig(file, depth = 0, seen = new Set()) {
  if (depth > MAX_EXTENDS || seen.has(file)) return {};
  seen.add(file);
  let data;
  try {
    data = parseJsonc(fs.readFileSync(file, "utf8"));
  } catch {
    return {};
  }
  if (!data || typeof data !== "object") return {};
  const dir = path.dirname(file);
  let merged = {};
  const parents = Array.isArray(data.extends) ? data.extends : [data.extends];
  for (const spec of parents) {
    const parent = extendsFile(spec, dir);
    if (!parent) continue;
    const from = readConfig(parent, depth + 1, seen);
    merged = { ...merged, ...from, options: { ...merged.options, ...from.options } };
  }
  const opts = data.compilerOptions && typeof data.compilerOptions === "object" ? data.compilerOptions : {};
  if (typeof opts.baseUrl === "string") merged.baseUrl = path.resolve(dir, opts.baseUrl);
  if (opts.paths && typeof opts.paths === "object") {
    merged.paths = opts.paths;
    merged.pathsDir = dir;
  }
  merged.options = { ...merged.options, ...opts };
  return merged;
}

const configs = new Map();
function configFor(fromDir) {
  for (let dir = fromDir; inside(dir); dir = path.dirname(dir)) {
    if (configs.has(dir)) return configs.get(dir);
    const file = path.join(dir, "tsconfig.json");
    if (isFile(file)) {
      const config = readConfig(file);
      configs.set(dir, config);
      return config;
    }
    if (dir === ROOT) break;
  }
  return {};
}

// ---------- candidates ----------

// The file TypeScript would mean by `base`: itself, its .ts twin, base + an extension, or base/index
function probe(base) {
  const tries = [];
  if (JS_TWIN.test(base)) tries.push(...TS_EXTS.map((e) => base.replace(JS_TWIN, e)));
  tries.push(base, ...ALL_EXTS.map((e) => base + e), ...ALL_EXTS.map((e) => path.join(base, "index" + e)));
  for (const c of tries) {
    if (inside(c) && isFile(c) && !c.endsWith(".d.ts")) return c;
  }
  return null;
}

function aliased(spec, config) {
  const found = [];
  if (config.paths) {
    const base = config.baseUrl || config.pathsDir;
    let best = null;
    for (const [pattern, targets] of Object.entries(config.paths)) {
      if (!Array.isArray(targets)) continue;
      const star = pattern.indexOf("*");
      let rest = null;
      if (star < 0) {
        if (pattern === spec) rest = "";
      } else {
        const pre = pattern.slice(0, star);
        const post = pattern.slice(star + 1);
        if (spec.length >= pre.length + post.length && spec.startsWith(pre) && spec.endsWith(post)) {
          rest = spec.slice(pre.length, spec.length - post.length);
        }
      }
      // TypeScript takes the pattern with the longest prefix before its "*"
      const weight = star < 0 ? Infinity : star;
      if (rest !== null && (!best || weight > best.weight)) best = { targets, rest, weight };
    }
    if (best) {
      for (const t of best.targets) {
        if (typeof t === "string") found.push(path.resolve(base, t.replace("*", best.rest)));
      }
    }
  }
  if (config.baseUrl) found.push(path.resolve(config.baseUrl, spec));
  return found;
}

function candidate(spec, parentURL) {
  if (!parentURL || !parentURL.startsWith("file:")) return null;
  const parentDir = path.dirname(fileURLToPath(parentURL));
  if (spec.startsWith("file:")) return probe(fileURLToPath(spec));
  if (spec.startsWith("./") || spec.startsWith("../") || spec === "." || spec === "..") {
    return probe(path.resolve(parentDir, spec));
  }
  if (path.isAbsolute(spec)) return probe(spec);
  if (spec.startsWith("node:") || spec.includes("\0")) return null;
  for (const base of aliased(spec, configFor(parentDir))) {
    const found = probe(base);
    if (found) return found;
  }
  return null;
}

// ---------- compiling with the repo's own typescript ----------

const CJS = 1; // ts.ModuleKind.CommonJS
const ESNEXT = 99; // ts.ModuleKind.ESNext and ts.ScriptTarget.ESNext
const ES2022 = 9; // ts.ScriptTarget.ES2022: every Node line autosp runs has it

// { major, transpile(text, options) }, or null when the repo has no typescript autosp can call.
// Up to 6.x the package is the compiler; 7.1 and later serve the same call from typescript/sync,
// and 7.0 has neither.
let found;
function compiler() {
  if (found !== undefined) return found;
  found = null;
  const load = Module.createRequire(path.join(ROOT, "package.json"));
  try {
    const ts = load("typescript");
    const major = Number.parseInt(ts.version, 10);
    if (typeof ts.transpileModule === "function") {
      found = { major, transpile: (text, options) => ts.transpileModule(text, options) };
    } else if (major >= 7) {
      const { API } = load("typescript/sync");
      if ("transpileModule" in API.prototype) {  // a getter: reading it here would throw
        const api = new API();
        process.on("exit", () => api.close());
        found = { major, transpile: (text, options) => api.transpileModule(text, options) };
      }
    }
  } catch {
    found = null; // not installed, or not usable: Node's own stripping, and its own errors
  }
  return found;
}

const packageTypes = new Map();
function packageType(dir) {
  if (packageTypes.has(dir)) return packageTypes.get(dir);
  let type = null;
  try {
    type = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).type || "commonjs";
  } catch {
    type = dir === ROOT || !inside(path.dirname(dir)) ? "commonjs" : packageType(path.dirname(dir));
  }
  packageTypes.set(dir, type);
  return type;
}

// What Node would run the built file as; import.meta exists only in an ES module.
function isModule(file, text) {
  if (file.endsWith(".mts")) return true;
  if (file.endsWith(".cts")) return false;
  return packageType(path.dirname(file)) === "module" || /\bimport\.meta\b/.test(text);
}

function transpileOptions(file, module, major) {
  const own = configFor(path.dirname(file)).options || {};
  const target = String(own.target || (major >= 6 ? "esnext" : "es5")).toLowerCase();
  const year = Number(/^es(\d{4})$/.exec(target)?.[1] || 0);
  const options = {
    module: module ? ESNEXT : CJS,
    target: ES2022,
    inlineSourceMap: true,
    // the repo's target decides this, not ES2022 above: it changes when a field is initialised
    useDefineForClassFields: own.useDefineForClassFields ?? (target === "esnext" || year >= 2022),
    esModuleInterop:
      own.esModuleInterop ?? (major >= 6 || /^(node|preserve)/i.test(String(own.module || ""))),
  };
  for (const name of ["experimentalDecorators", "emitDecoratorMetadata"]) {
    if (typeof own[name] === "boolean") options[name] = own[name];
  }
  if (module && own.verbatimModuleSyntax === true) options.verbatimModuleSyntax = true;
  return options;
}

const MAP_COMMENT = /\n\/\/# sourceMappingURL=data:application\/json;(?:charset=utf-8;)?base64,([\w+/=]+)\s*$/i;

// { format, source } of one repo file, or null to leave it to Node
function compile(url) {
  const file = fileURLToPath(url);
  if (!TS_EXTS.includes(path.extname(file)) || !inside(file)) return null;
  if (file.split(path.sep).includes("node_modules")) return null;
  const ts = compiler();
  if (!ts) return null;
  const text = fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "");
  const module = isModule(file, text);
  const compilerOptions = transpileOptions(file, module, ts.major);
  const made = ts.transpile(text, { fileName: file, compilerOptions, reportDiagnostics: true });
  // The compiler repairs broken syntax and still writes a file; that file is not the repo's code.
  // Only errors at a place in the text count: the others are about compiler options.
  const bad = (made.diagnostics || []).find((d) => d.category === 1 && (d.start ?? d.pos) >= 0);
  if (bad) {
    const at = text.slice(0, bad.start ?? bad.pos).split("\n").length;
    const err = new SyntaxError(`${file}:${at}: TypeScript syntax error TS${bad.code}`);
    err.code = "ERR_AUTOSP_TYPESCRIPT_SYNTAX";
    throw err;
  }
  const out = made.outputText;
  const m = MAP_COMMENT.exec(out);
  const map = m ? JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) : null;
  const code = m ? out.slice(0, m.index + 1) : out;
  compiled.set(url.split(/[?#]/)[0], { code, map });
  return { format: module ? "module" : "commonjs", source: code, shortCircuit: true };
}

Module.registerHooks({
  load(url, context, nextLoad) {
    // Task 202: typescript 7 runs as a child process. Start it before the command-injection rule
    // replaces child_process, which would record it as the repo's own and never let it run.
    if (url.endsWith("/cmdi-oracle.cjs")) compiler()?.transpile("", { compilerOptions: {} });
    return (url.startsWith("file:") && compile(url)) || nextLoad(url, context);
  },
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (!err || !NOT_FOUND.has(err.code)) throw err;
      const found = candidate(specifier, context.parentURL);
      if (!found) throw err;
      return nextResolve(found, context); // a path, not a file: URL (require() refuses those)
    }
  },
});
