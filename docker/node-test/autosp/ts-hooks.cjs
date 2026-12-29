"use strict";
// autosp's TypeScript loading (Task 200, D-200; Rudra's TypeScript pack on the founder's Node base,
// D-100). Preloaded with NODE_OPTIONS=--require in every Node process of a TypeScript repo's run.
// Node strips types itself (offsets kept, so the D-103 tracer reads .ts files as they are); this
// only resolves the imports TypeScript code writes that Node can't: "./util" and "./util.js" for
// util.ts, a folder's index.ts, and tsconfig `paths` / `baseUrl` aliases. It runs only after Node's
// own resolution has failed with "not found", and only returns files inside the repo's root
// (AUTOSP_TS_ROOT, default /workspace); otherwise Node's original error stands.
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

// { baseUrl, paths, pathsDir } from a tsconfig and its extends chain (the child's settings win;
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
    if (parent) merged = { ...merged, ...readConfig(parent, depth + 1, seen) };
  }
  const opts = data.compilerOptions && typeof data.compilerOptions === "object" ? data.compilerOptions : {};
  if (typeof opts.baseUrl === "string") merged.baseUrl = path.resolve(dir, opts.baseUrl);
  if (opts.paths && typeof opts.paths === "object") {
    merged.paths = opts.paths;
    merged.pathsDir = dir;
  }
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

Module.registerHooks({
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
