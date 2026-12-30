"use strict";
// Task 116 part 5 (D-127): one page script from a repo's browser modules and its installed packages.
//
// Reads files as text with the pinned @babel/parser; nothing of the repo's runs here. Each module
// becomes a function; imports are looked up by name when they are used (`with` around a strict
// function), so cyclic imports behave as they do in a browser. JSX becomes React.createElement.
// Anything it does not understand is an error, never a guess: the page then can't be rendered.
const fs = require("node:fs");
const path = require("node:path");
const { parse } = require(process.env.AUTOSP_PARSER || "/opt/autosp/tools/babel-parser");

const ENDINGS = ["", ".js", ".jsx", ".mjs", ".cjs", ".json", "/index.js", "/index.jsx", "/index.mjs", "/index.cjs"];
const CONDITIONS = new Set(["browser", "import", "module", "require", "default", "development"]);
const ASSET = /\.(?:svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|eot|mp[34]|webm)(?:\?.*)?$/i;
const STYLE = /\.(?:css|scss|sass|less|styl)(?:\?.*)?$/i;
const MAX_MODULES = 6000;
const MAX_BYTES = 60_000_000;

class CannotRender extends Error {}

const isFile = (p) => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};
const readJson = (p) => {
  try {
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return null;
  }
};

// ---------- finding files ----------

function withEnding(base) {
  for (const end of ENDINGS) if (isFile(base + end)) return base + end;
  const pkg = readJson(path.join(base, "package.json"));
  if (pkg) {
    for (const main of [typeof pkg.browser === "string" ? pkg.browser : null, pkg.module, pkg.main]) {
      if (typeof main === "string") {
        for (const end of ENDINGS) if (isFile(path.join(base, main) + end)) return path.join(base, main) + end;
      }
    }
  }
  return null;
}

function condition(entry) {
  if (typeof entry === "string") return entry;
  if (Array.isArray(entry)) return entry.map(condition).find(Boolean) || null;
  if (entry && typeof entry === "object") {
    for (const [k, v] of Object.entries(entry)) {
      const hit = CONDITIONS.has(k) ? condition(v) : null;
      if (hit) return hit;
    }
  }
  return null;
}

function exported(pkg, sub) {
  const map = pkg.exports;
  if (typeof map === "string" || Array.isArray(map) || !Object.keys(map).some((k) => k.startsWith("."))) {
    return sub === "." ? condition(map) : null;
  }
  if (map[sub] !== undefined) return condition(map[sub]);
  let best = null;
  for (const key of Object.keys(map)) {
    const star = key.indexOf("*");
    if (star < 0) continue;
    const [head, tail] = [key.slice(0, star), key.slice(star + 1)];
    if (sub.startsWith(head) && sub.endsWith(tail) && sub.length >= key.length - 1 && (!best || head.length > best.head.length)) {
      best = { head, tail, to: condition(map[key]) };
    }
  }
  return best && best.to ? best.to.replaceAll("*", sub.slice(best.head.length, sub.length - best.tail.length)) : null;
}

function resolve(from, spec, root) {
  const clean = spec.replace(/\?.*$/, "");
  if (/^\.{1,2}(?:\/|$)/.test(clean) || clean.startsWith("/")) {
    const base = clean.startsWith("/") ? path.join(root, clean) : path.resolve(path.dirname(from), clean);
    return remap(withEnding(base), root);
  }
  const m = /^((?:@[^/]+\/)?[^/]+)(\/.*)?$/.exec(clean);
  if (!m) return null;
  for (let dir = path.dirname(from); ; dir = path.dirname(dir)) {
    let at = path.join(dir, "node_modules", m[1]);
    const pkg = readJson(path.join(at, "package.json"));
    if (pkg) at = fs.realpathSync(at); // pnpm: a link; its own packages are beside the real folder
    if (pkg) {
      if (pkg.exports !== undefined && pkg.exports !== null) {
        const to = exported(pkg, `.${m[2] || ""}`);
        return to ? remap(withEnding(path.join(at, to)), root) : null;
      }
      return remap(withEnding(path.join(at, m[2] || "")), root);
    }
    if (dir === root || dir === path.dirname(dir)) return null;
  }
}

/** package.json "browser": { "./lib/node.js": "./lib/browser.js" } */
function remap(file, root) {
  if (!file || !file.includes("/node_modules/")) return file;
  for (let dir = path.dirname(file); dir.length > root.length; dir = path.dirname(dir)) {
    const pkg = readJson(path.join(dir, "package.json"));
    if (!pkg || !pkg.name) continue;
    if (pkg.browser && typeof pkg.browser === "object") {
      for (const [k, v] of Object.entries(pkg.browser)) {
        if (k.startsWith(".") && typeof v === "string" && withEnding(path.join(dir, k)) === file) return withEnding(path.join(dir, v)) || file;
      }
    }
    return file;
  }
  return file;
}

// ---------- one module as text ----------

const str = (s) => JSON.stringify(s).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

/** JSX text the way React's own compiler reads it: lines trimmed, empty lines dropped. */
function jsxText(value) {
  const lines = value.split(/\r\n|\n|\r/);
  let last = 0;
  lines.forEach((l, i) => {
    if (/[^ \t]/.test(l)) last = i;
  });
  let out = "";
  lines.forEach((l, i) => {
    let t = l.replace(/\t/g, " ");
    if (i > 0) t = t.replace(/^ +/, "");
    if (i < lines.length - 1) t = t.replace(/ +$/, "");
    if (t) out += i === last ? t : `${t} `;
  });
  return out;
}

function transform(source, file, hits) {
  let ast;
  let first;
  for (const plugins of [["jsx"], ["jsx", "flow"]]) {
    try {
      ast = parse(source, { sourceType: "unambiguous", allowReturnOutsideFunction: true, plugins });
      break;
    } catch (e) {
      first = first || e;
    }
  }
  if (!ast) throw new CannotRender(`${file}: ${first.message}`);
  const esm = ast.program.sourceType === "module";
  const imports = []; // [local name, module number, imported name or null for all]
  const deps = []; // [specifier, async]
  const exportsOut = []; // [exported name, expression]
  const stars = [];
  const dep = (spec, dynamic = false) => {
    let i = deps.findIndex((d) => d[0] === spec);
    if (i < 0) i = deps.push([spec, dynamic]) - 1;
    if (!dynamic) deps[i][1] = false;
    return i;
  };

  // the text of a node, with everything inside it rewritten
  const inner = (node, skipSelf = false) => {
    const reps = [];
    const visit = (n, top) => {
      if (!n || typeof n !== "object") return;
      if (Array.isArray(n)) return n.forEach((x) => visit(x, false));
      if (typeof n.type !== "string") return;
      if (!top || !skipSelf) {
        const r = special(n);
        if (r !== null) return reps.push([n.start, n.end, r]);
      }
      for (const k of Object.keys(n)) if (k !== "loc" && k !== "extra" && !k.endsWith("Comments") && k !== "tokens" && k !== "errors") visit(n[k], false);
    };
    visit(node, true);
    return splice(node.start, node.end, reps);
  };
  const splice = (a, b, reps) => {
    let out = "";
    let at = a;
    for (const [s, e, t] of reps.sort((x, y) => x[0] - y[0])) {
      out += source.slice(at, s) + t;
      at = e;
    }
    return out + source.slice(at, b);
  };

  // E2 (Task 059): say when an expression that starts on the finding's lines runs
  const VALUE = { ReturnStatement: "argument", ExpressionStatement: "expression", VariableDeclarator: "init", AssignmentExpression: "right", ArrowFunctionExpression: "body", JSXExpressionContainer: "expression", ObjectProperty: "value" };
  const traced = new Set();
  const mark = (n) => {
    const v = VALUE[n.type] && n[VALUE[n.type]];
    if (hits && v && /Expression$|Literal$|^Identifier$|^JSX(?:Element|Fragment)$/.test(v.type) && v.type !== "JSXEmptyExpression" && !traced.has(v)) {
      const line = n.type === "ExpressionStatement" ? n.loc.start.line : v.loc.start.line;
      if (hits.has(line) || (hits.has(n.loc.start.line) && n.type !== "ArrowFunctionExpression")) return v;
    }
    return null;
  };

  function special(n) {
    const v = mark(n);
    if (v) {
      traced.add(v);
      if (n.type === "JSXExpressionContainer" || (n.type === "ObjectProperty" && n.shorthand)) {
        return n.type === "ObjectProperty" ? `${source.slice(n.key.start, n.key.end)}: (__autosp.hit(), ${inner(v)})` : null;
      }
      return splice(n.start, n.end, [...rest(n, v), [v.start, v.end, `(__autosp.hit(), ${inner(v)})`]]);
    }
    switch (n.type) {
      case "JSXElement":
      case "JSXFragment":
        return jsx(n);
      case "ImportDeclaration": {
        if (n.importKind === "type" || n.importKind === "typeof") return "";
        const i = dep(n.source.value);
        for (const s of n.specifiers) {
          const name = s.type === "ImportNamespaceSpecifier" ? null : s.type === "ImportDefaultSpecifier" ? "default" : s.imported.name ?? s.imported.value;
          imports.push([s.local.name, i, name]);
        }
        return "\n".repeat(n.loc.end.line - n.loc.start.line);
      }
      case "ExportNamedDeclaration": {
        if (n.exportKind === "type") return "";
        if (n.source) {
          const i = dep(n.source.value);
          for (const s of n.specifiers) {
            const to = s.exported.name ?? s.exported.value;
            exportsOut.push([to, s.type === "ExportNamespaceSpecifier" ? `__autosp.all(__deps(${i}))` : `__autosp.get(__deps(${i}), ${str(s.local.name ?? s.local.value)})`]);
          }
          return "";
        }
        for (const s of n.specifiers) exportsOut.push([s.exported.name ?? s.exported.value, s.local.name]);
        if (!n.declaration) return "";
        const d = n.declaration;
        for (const name of d.type === "VariableDeclaration" ? d.declarations.flatMap((x) => names(x.id)) : [d.id.name]) exportsOut.push([name, name]);
        return splice(n.start, n.end, [[n.start, d.start, ""], [d.start, d.end, inner(d)]]);
      }
      case "ExportDefaultDeclaration": {
        const d = n.declaration;
        if ((d.type === "FunctionDeclaration" || d.type === "ClassDeclaration") && d.id) {
          exportsOut.push(["default", d.id.name]);
          return inner(d);
        }
        exportsOut.push(["default", "__autosp_default"]);
        if (d.type === "FunctionDeclaration") return `var __autosp_default = ${inner(d)};`;
        return `const __autosp_default = (${inner(d)});`;
      }
      case "ExportAllDeclaration":
        stars.push(dep(n.source.value));
        return "";
      case "MetaProperty":
        return n.meta.name === "import" ? "__autosp.meta" : null;
      case "CallExpression": {
        const a = n.arguments[0];
        if (n.callee.type === "Import") {
          if (!a || a.type !== "StringLiteral") throw new CannotRender(`${file}: an import() named when the page runs`);
          return `Promise.resolve().then(() => __autosp.all(__deps(${dep(a.value, true)})))`;
        }
        if (!esm && n.callee.type === "Identifier" && n.callee.name === "require" && a && a.type === "StringLiteral") dep(a.value, true);
        return null;
      }
      default:
        return null;
    }
  }
  /** Rewrites inside `n` but outside its value `v`, which is handled by itself. */
  function rest(n, v) {
    const reps = [];
    for (const k of Object.keys(n)) {
      const x = n[k];
      for (const y of Array.isArray(x) ? x : [x]) {
        if (y && typeof y === "object" && typeof y.type === "string" && y !== v && k !== "loc" && !k.endsWith("Comments")) reps.push([y.start, y.end, inner(y)]);
      }
    }
    return reps;
  }
  const names = (p) => {
    if (!p) return [];
    if (p.type === "Identifier") return [p.name];
    if (p.type === "ObjectPattern") return p.properties.flatMap((q) => names(q.type === "RestElement" ? q.argument : q.value));
    if (p.type === "ArrayPattern") return p.elements.flatMap((q) => names(q && q.type === "RestElement" ? q.argument : q));
    return p.type === "AssignmentPattern" ? names(p.left) : [];
  };

  function jsxName(n) {
    if (n.type === "JSXIdentifier") return /^[a-z]/.test(n.name) || n.name.includes("-") ? str(n.name) : n.name;
    if (n.type === "JSXMemberExpression") return `${jsxName2(n.object)}.${n.property.name}`;
    return str(`${n.namespace.name}:${n.name.name}`);
  }
  const jsxName2 = (n) => (n.type === "JSXIdentifier" ? n.name : `${jsxName2(n.object)}.${n.property.name}`);
  function expression(c) {
    const v = mark(c);
    if (v) traced.add(v);
    return v ? `(__autosp.hit(), ${inner(c.expression)})` : `(${inner(c.expression)})`;
  }
  function jsx(n) {
    const react = dep("react");
    const args = [];
    const onLine = hits && n.openingElement && hits.has(n.openingElement.loc.start.line);
    if (n.type === "JSXFragment") args.push("__R.Fragment", "null");
    else {
      args.push(jsxName(n.openingElement.name));
      const props = n.openingElement.attributes.map((a) => {
        if (a.type === "JSXSpreadAttribute") return `...(${inner(a.argument)})`;
        const key = a.name.type === "JSXNamespacedName" ? `${a.name.namespace.name}:${a.name.name.name}` : a.name.name;
        const v = a.value;
        const value = !v ? "true" : v.type === "StringLiteral" ? str(v.value) : v.type === "JSXExpressionContainer" ? expression(v) : jsx(v);
        return `${str(key)}: ${value}`;
      });
      args.push(props.length ? `{ ${props.join(", ")} }` : "null");
    }
    for (const c of n.children) {
      if (c.type === "JSXText") {
        const t = jsxText(c.value);
        if (t) args.push(str(t));
      } else if (c.type === "JSXExpressionContainer") {
        if (c.expression.type !== "JSXEmptyExpression") args.push(expression(c));
      } else if (c.type === "JSXSpreadChild") args.push(`...(${inner(c.expression)})`);
      else args.push(jsx(c));
    }
    const lines = "\n".repeat(n.loc.end.line - n.loc.start.line); // keeps later line numbers right
    return `((__R) => ${onLine ? "(__autosp.hit(), " : ""}__R.createElement(${args.join(", ")})${onLine ? ")" : ""})(__autosp.react(__deps(${react})))${lines ? `/*${lines}*/` : ""}`;
  }

  const body = inner(ast.program, true);
  const uses = imports.map(([local, i, name]) => `get ${local}() { return ${name === null ? `__autosp.all(__deps(${i}))` : `__autosp.get(__deps(${i}), ${str(name)})`}; }`);
  const strict = esm || ast.program.directives.some((d) => d.value.value === "use strict");
  const code = esm
    ? `with ({ ${uses.join(", ")} }) { (function () { "use strict";\n__autosp.esm(module.exports, { ${exportsOut.map(([k, e]) => `${str(k)}: () => ${e}`).join(", ")} }, [${stars.join(", ")}].map(__deps));\n${body}\n}).call(undefined); }`
    : `(function () { ${strict ? '"use strict";' : ""}\n${body}\n}).call(module.exports);`;
  return { code, deps, esm };
}

// ---------- the whole page script ----------

const RUNTIME = `
const __autosp = {
  hit: HIT,
  meta: { env: { MODE: "development", DEV: true, PROD: false, SSR: false, BASE_URL: "/" }, url: location.href, hot: undefined },
  get(m, name) {
    if (name in Object(m)) return m[name];
    if (name === "default" && !(m && m.__esModule)) return m;
    return undefined;
  },
  all(m) {
    if (m && m.__esModule) return m;
    return Object.assign(Object.create(null), typeof m === "object" ? m : {}, { default: m });
  },
  react(m) { return m && m.__esModule && m.default && m.default.createElement ? m.default : m; },
  esm(target, own, stars) {
    Object.defineProperty(target, "__esModule", { value: true });
    for (const [k, get] of Object.entries(own)) Object.defineProperty(target, k, { enumerable: true, get });
    for (const from of stars) for (const k of Object.keys(from)) if (k !== "default" && !(k in target)) Object.defineProperty(target, k, { enumerable: true, get: () => from[k] });
  },
};
`;

const CACHE = new Map(); // the same files are bundled once per attack: only the entry changes

/** entry: a repo-relative file; text: what to use instead of its content.
 *  hits: { file, lines, name } calls window[name]() when one of those lines runs. */
function bundle(root, entry, { text = null, hits = null } = {}) {
  const ids = new Map();
  const parts = [];
  let size = 0;
  const add = (file) => {
    if (ids.has(file)) return ids.get(file);
    const id = ids.size;
    ids.set(file, id);
    if (ids.size > MAX_MODULES) throw new CannotRender("the page needs too many files");
    const rel = path.relative(root, file);
    if (rel.startsWith("..")) throw new CannotRender("a file outside the repo");
    if (/\.json$/.test(file)) {
      parts[id] = `(module) => { module.exports = ${str(JSON.parse(fs.readFileSync(file, "utf8"))) || "null"}; }`;
      return id;
    }
    if (/\.(?:tsx?|mts|cts|vue|svelte)$/.test(file)) throw new CannotRender(`${rel}: not plain JavaScript`);
    const own = text !== null && rel === entry;
    const source = own ? text : fs.readFileSync(file, "utf8");
    size += source.length;
    if (size > MAX_BYTES) throw new CannotRender("the page is too large");
    const marked = hits && hits.file === rel; // the one file whose lines are watched is not cached
    const out = (!own && !marked && CACHE.get(file)) || transform(source, rel, marked ? hits.lines : null);
    if (!own && !marked) CACHE.set(file, out);
    const table = {};
    const numbers = out.deps.map(([spec, optional]) => {
      let to;
      if (STYLE.test(spec)) to = "style";
      else if (ASSET.test(spec)) to = "asset";
      else {
        const found = resolve(file, spec, root);
        if (found) to = add(found);
        else if (optional) to = "missing";
        else throw new CannotRender(`${rel}: ${JSON.stringify(spec)} was not found`);
      }
      table[spec] = to;
      return to;
    });
    parts[id] = `(module, exports, require, __deps) => {\n${out.code}\n}`;
    parts[id] = { code: parts[id], table, numbers };
    return id;
  };
  const start = path.join(root, entry);
  if (text === null && !isFile(start)) throw new CannotRender(`${entry}: no such file`);
  const id = add(start);
  const modules = parts.map((p) => (typeof p === "string" ? `[${p}, {}, []]` : `[${p.code}, ${JSON.stringify(p.table)}, ${JSON.stringify(p.numbers)}]`));
  // sloppy code: \`with\` needs it. Every module is a function that sees only these names.
  return `var process = { env: { NODE_ENV: "development" }, browser: true, nextTick: (f, ...a) => queueMicrotask(() => f(...a)) };
var global = globalThis;
var __autospPage = (() => {
${RUNTIME.replace("HIT", () => (hits ? `((f) => () => f("line"))(globalThis[${str(hits.name)}])` : "() => {}"))}
const table = [${modules.join(",\n")}];
const cache = [];
const load = (to, spec) => {
  if (to === "style") return {};
  if (to === "asset") return "/asset/" + String(spec).split("/").pop();
  if (to === "missing") throw new Error("Cannot find module " + JSON.stringify(spec));
  if (cache[to]) return cache[to].exports;
  const module = (cache[to] = { exports: {} });
  const [run, names, numbers] = table[to];
  run(module, module.exports, (s) => load(s in names ? names[s] : "missing", s), (i) => load(numbers[i], Object.keys(names)[i]));
  return module.exports;
};
return { start: () => load(${id}) };
})();
`;
}

module.exports = { bundle, transform, resolve, CannotRender };
