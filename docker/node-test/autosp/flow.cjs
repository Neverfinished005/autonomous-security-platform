// Task 116 part 4 (D-126): follow request values through calls, returns, imports and exports.
//
// Parses the repo's files with the pinned @babel/parser and interprets them on abstract values: a
// value is where it came from, not what it is. The repo's code is never run, required or
// evaluated. Reads /workspace/src and a file list; writes one JSON document to stdout.
//
// Source: a request's query, body, params, headers or cookies. SQL (CWE-89): text built from it
// reaches a database call. HTML (CWE-79): it reaches a response unescaped. Only paths that cross a
// function or a file are reported: Semgrep's rules already read inside one function.
// A link it can't follow is counted in `gaps` with a reason, never dropped.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] || '/workspace/src';
const LIST = process.argv[3] || '/workspace/files.json';
const { parse } = require(process.env.AUTOSP_PARSER || '/opt/autosp/tools/babel-parser');
const INSIDE = process.argv[4] === 'inside'; // Gate 3: also the paths inside one function
const LIMITS = { seconds: 90, root: 150000, depth: 24, taints: 8, gaps: 2000, findings: 2000 };
const deadline = Date.now() + LIMITS.seconds * 1000;

const SQL_SURE = new Set(['query', 'execute', 'prepare', 'raw']);
const SQL_SHARED = new Set(['run', 'get', 'all', 'each', 'exec']);
const DB_NAME = /(?:db|database|sql|conn|pool|repo|knex|pg|stmt|statement|session|trx|tx|transaction|(?:^|\.)client$)/i;
const SQLISH = /\b(?:select|insert|update|delete|where|from|values|order\s+by|group\s+by|join|having|limit|union|set|like|and|or|in)\b/i;
const HTML = /<\/?(?:!doctype|a|abbr|article|aside|b|blockquote|body|br|button|caption|code|dd|details|div|dl|dt|em|embed|fieldset|figure|footer|form|h[1-6]|head|header|hr|html|i|iframe|img|input|label|legend|li|link|main|meta|nav|object|ol|option|p|pre|script|section|select|small|span|strong|style|sub|summary|sup|svg|table|tbody|td|template|textarea|tfoot|th|thead|title|tr|u|ul|video)\b/i;
const ESCAPER = /^(?:escape|escapeHtml|htmlEscape|escapeXml|encode|encodeHtml|htmlEncode|sanitize|sanitizeHtml|encodeURIComponent)$/i;
const TO_NUMBER = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean', 'BigInt', 'isNaN', 'isFinite']);
const REQ_NAME = /^(?:req|request)$/;
const RES_NAME = /^(?:res|resp|response|reply)$/;
const CTX_NAME = /^ctx$/;
const REQ_FIELD = new Set(['query', 'body', 'params', 'headers', 'cookies']);
const REQ_CALL = new Set(['get', 'header', 'param']);
const GUARD = new Set(['includes', 'has', 'test', 'match', 'indexOf', 'hasOwnProperty', 'hasOwn', 'isInteger', 'isSafeInteger', 'isNaN', 'isFinite', 'some', 'every', 'find', 'startsWith', 'isUUID', 'validate', 'isValid', 'isNumeric', 'isInt']);
const QUIET = new Set(['log', 'error', 'warn', 'info', 'debug', 'trace', 'json', 'jsonp', 'status', 'redirect', 'set', 'header', 'cookie', 'sendStatus', 'type', 'on', 'once', 'next']);
const KEEP = new Set(['trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr', 'padStart', 'padEnd', 'repeat', 'toString', 'normalize', 'at', 'charAt', 'concat', 'reverse', 'sort', 'flat', 'values', 'entries', 'valueOf', 'fill', 'splice', 'toSorted', 'toReversed', 'with']);
const REPLACE = new Set(['replace', 'replaceAll']);

class Limit extends Error {}
class TooLong extends Error {}

const modules = new Map();
const findings = new Map();
const gaps = new Map();
const errors = [];
let steps = 0;
let writes = 0;
let log = null; // the open branch's writes: undone, then merged with the other branch's

// ---------- abstract values ----------

const val = (o) => ({ t: [], f: null, el: null, fns: [], cls: null, ext: '', str: null, req: false, res: false, safe: false, ...o });
const clean = () => val();
const known = (str) => val({ str });

const clip = (s) => String(s).replace(/[^\w$.]+/g, ' ').trim().slice(0, 60);
const taintKey = (t) => `${t.src.file}:${t.src.line}:${t.src.col}|${t.sql ? `${t.sql.file}:${t.sql.line}:${+t.sql.ish}` : ''}|${t.html ? `${t.html.file}:${t.html.line}` : ''}|${+t.esc}${+t.guard}${+t.touched}${+(t.hops > 0)}`;

function taints(...lists) {
  const seen = new Map();
  for (const t of lists.flat()) {
    const k = taintKey(t);
    if (!seen.has(k)) seen.set(k, t);
  }
  const all = [...seen.values()];
  if (all.length > LIMITS.taints) {
    gap('limit', all[0].src, 'more request values than it follows at once');
    return all.slice(0, LIMITS.taints);
  }
  return all;
}

function join(a, b, depth = 0) {
  if (!a || a === b) return b || clean();
  if (!b) return a;
  let f = a.f || b.f;
  if (a.f && b.f && a.f !== b.f) {
    f = new Map(a.f);
    if (depth < 3) for (const [k, v] of b.f) f.set(k, f.has(k) ? join(f.get(k), v, depth + 1) : v);
  }
  return val({
    t: taints(a.t, b.t), f, el: a.el && b.el ? join(a.el, b.el, Math.min(depth + 1, 4)) : a.el || b.el,
    fns: [...new Set([...a.fns, ...b.fns])].slice(0, 6), cls: a.cls || b.cls, ext: a.ext || b.ext,
    str: a.str === b.str ? a.str : a.str ?? b.str, req: a.req || b.req, res: a.res || b.res,
  });
}

/** Everything tainted inside a value: what a call into unread code would carry away. */
function deep(v, depth = 0) {
  if (!v || depth > 3) return [];
  const out = [...v.t];
  if (v.el) out.push(...deep(v.el, depth + 1));
  if (v.f && !v.req) for (const x of v.f.values()) out.push(...deep(x, depth + 1));
  return out;
}

function signature(v, depth = 0) {
  if (!v) return '-';
  let s = v.t.map(taintKey).join('&') + (v.req ? 'Q' : '') + (v.res ? 'S' : '') + v.ext;
  s += v.fns.map((f) => f.id).join('+') + (v.str === null ? '' : JSON.stringify(v.str.slice(0, 80)));
  if (depth < 3) {
    if (v.el) s += `[${signature(v.el, depth + 1)}]`;
    if (v.f) s += `{${[...v.f].map(([k, x]) => `${k}:${signature(x, depth + 1)}`).join(',')}}`;
  } else if (v.f || v.el) s += `#${++writes}`; // too deep to compare: never the same
  return s;
}

const step = (t, at, what) => ({ ...t, steps: t.steps.length > 40 ? t.steps : [...t.steps, { file: at.file, line: at.line, what }] });
const hop = (v, at, what, depth = 0) => {
  if (!v || (!v.t.length && !v.f && !v.el)) return v;
  if (!deep(v).length) return v;
  // an object keeps its identity (a callee may add to it); what it holds is marked as it is read
  if (v.f || (v.el && depth === 0)) return val({ ...v, t: v.t.map((t) => ({ ...step(t, at, what), hops: t.hops + 1 })), via: { at, what, prior: v.via } });
  return val({ ...v, t: v.t.map((t) => ({ ...step(t, at, what), hops: t.hops + 1 })), el: v.el });
};
function out(holder, v) {
  // a value read out of an object that was passed on: it crossed the same calls
  const chain = [];
  for (let x = holder.via; x && chain.length < 10; x = x.prior) chain.unshift(x);
  let r = v;
  for (const { at, what } of chain) r = hop(r, at, what, 1);
  return r;
}

function gap(reason, at, detail) {
  const key = `${reason}|${at.file}|${at.line}`;
  if (gaps.has(key)) return;
  if (gaps.size >= LIMITS.gaps) return void (gaps.full = true);
  gaps.set(key, { reason, file: at.file, line: at.line, detail: clip(detail) });
}

// ---------- modules ----------

const files = new Set();
const ENDINGS = ['', '.js', '.cjs', '.mjs', '.jsx', '/index.js', '/index.cjs', '/index.mjs', '/index.jsx'];

function resolveFile(from, spec) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(from), spec));
  for (const end of ENDINGS) if (files.has(base + end)) return base + end;
  return null;
}

function parseFile(file) {
  const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
  const common = { sourceType: 'unambiguous', allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowSuperOutsideMethod: true, allowUndeclaredExports: true };
  let first;
  for (const plugins of [['jsx', 'flow', 'decorators-legacy'], ['jsx', 'decorators-legacy'], ['decorators-legacy']]) {
    try {
      return { ast: parse(text, { ...common, plugins }), text };
    } catch (e) {
      first = first || e;
    }
  }
  throw first;
}

function load(file) {
  if (modules.has(file)) return modules.get(file);
  const mod = { file, exports: val({ f: new Map() }), esm: false, text: '' };
  modules.set(file, mod);
  let parsed;
  try {
    parsed = parseFile(file);
  } catch (e) {
    errors.push({ file, error: clip(e.message) });
    return mod;
  }
  mod.text = parsed.text;
  const scope = newScope(null, true);
  scope.vars.set('module', val({ f: new Map([['exports', mod.exports]]) }));
  scope.vars.set('exports', mod.exports);
  const frame = { mod, ret: null, self: clean(), guards: new Set(), fn: { name: 'module' } };
  const saved = log;
  log = null;
  try {
    block(parsed.ast.program.body, scope, frame);
  } catch (e) {
    if (!(e instanceof Limit)) throw e;
    gap('limit', { file, line: 1 }, 'the file is too large to follow');
  }
  log = saved;
  if (!mod.esm) mod.exports = scope.vars.get('module').f.get('exports') || mod.exports;
  return mod;
}

function imported(from, spec, at) {
  if (!/^\.{1,2}(?:\/|$)/.test(spec)) return val({ ext: spec.replace(/^node:/, '') });
  if (/\.json$/.test(spec)) return clean();
  const file = resolveFile(from, spec);
  if (file === null) {
    return val({ ext: './unread', unread: { at, spec } });
  }
  return load(file).exports;
}

function named(v, name) {
  if (name === 'default') return v.f && v.f.has('default') ? v.f.get('default') : v;
  return member(v, name);
}

// ---------- scopes, with branches that can be undone and merged ----------

const newScope = (parent, fn = false) => ({ vars: new Map(), parent, fn });

function put(map, key, v) {
  if (log && !log.some((w) => w.map === map && w.key === key)) log.push({ map, key, had: map.has(key), old: map.get(key) });
  map.set(key, v);
}
function lookup(scope, name) {
  let inner = false;
  for (let s = scope; s; s = s.parent) {
    if (s.vars.has(name)) return { map: s.vars, v: s.vars.get(name), inner: inner && s.parent !== null };
    if (s.fn) inner = true;
  }
  return null;
}
function assignName(scope, name, v) {
  const at = lookup(scope, name);
  if (at) return put(at.map, name, v);
  let s = scope;
  while (s.parent) s = s.parent;
  put(s.vars, name, v);
}

/** Run each branch from the same state, then join what the branches that go on have written. */
function branches(runs) {
  const outer = log;
  const ends = [];
  for (const run of runs) {
    log = [];
    let done;
    let mine;
    try {
      done = run();
    } finally {
      mine = log;
      log = outer;
      ends.push({ done, now: mine.map((w) => ({ ...w, v: w.map.get(w.key) })) });
      for (const w of mine) w.had ? w.map.set(w.key, w.old) : w.map.delete(w.key);
    }
  }
  const going = ends.filter((e) => e.done !== 'exit');
  const seen = [];
  for (const e of going) {
    for (const w of e.now) {
      if (seen.some((s) => s.map === w.map && s.key === w.key)) continue;
      seen.push(w);
      let merged = null;
      for (const g of going) {
        const x = g.now.find((n) => n.map === w.map && n.key === w.key);
        merged = join(merged, x ? x.v : w.had ? w.old : clean());
      }
      put(w.map, w.key, merged);
    }
  }
  return going.length ? 'next' : 'exit';
}

// ---------- functions ----------

let ids = 0;
const queue = [];
const nodeIds = new WeakMap();
const seenRoots = new Map();
const memo = new Map();
const stack = [];

function makeFn(node, scope, frame, name, self) {
  if (!nodeIds.has(node)) nodeIds.set(node, ++ids);
  const fn = { node, scope, mod: frame.mod, name: name || (node.id && node.id.name) || 'function', id: `${nodeIds.get(node)}`, self: self || (node.type === 'ArrowFunctionExpression' ? frame.self : null) };
  const asks = node.params.some(asksRequest);
  const n = seenRoots.get(node) || 0;
  if (n < (asks ? 4 : 1)) {
    seenRoots.set(node, n + 1);
    if (n) fn.id += `.${n}`;
    queue.push(fn);
  }
  return fn;
}
const paramName = (p) => (p.type === 'AssignmentPattern' ? paramName(p.left) : p.type === 'Identifier' ? p.name : '');
const asksRequest = (p) => REQ_NAME.test(paramName(p)) || CTX_NAME.test(paramName(p));

/** The value a parameter has when nobody known calls the function. */
function rootArg(params, i) {
  const name = paramName(params[i]);
  if (CTX_NAME.test(name)) return val({ req: true, res: true, ctx: true });
  if (REQ_NAME.test(name)) return val({ req: true });
  if (RES_NAME.test(name)) return val({ res: true });
  // function ({ query, body }, res)
  if (i === 0 && params[0].type === 'ObjectPattern' && params[1] && RES_NAME.test(paramName(params[1]))) return val({ req: true });
  return clean();
}

const place = (frame, node) => ({ file: frame.mod.file, line: node.loc.start.line, col: node.loc.start.column });
const textOf = (frame, node) => clip(frame.mod.text.slice(node.start, Math.min(node.end, node.start + 200)));

function call(fn, args, self, at) {
  if (stack.includes(fn.node)) {
    if (args.some((a) => deep(a).length)) gap('recursion', at, `${fn.name} calls itself`);
    return clean();
  }
  if (stack.length >= LIMITS.depth) {
    if (args.some((a) => deep(a).length)) gap('limit', at, 'calls nested too deeply');
    return clean();
  }
  const inside = self || fn.self;
  const key = `${fn.id}(${args.map((a) => signature(a)).join(',')})${inside ? signature(inside) : ''}`;
  if (memo.has(key)) return memo.get(key);
  const w = writes;
  const scope = newScope(fn.scope, true);
  const frame = { mod: fn.mod, ret: null, self: inside || clean(), guards: new Set(), fn };
  stack.push(fn.node);
  let result;
  try {
    const what = `into ${clip(fn.name)}`;
    const given = args.map((a) => (at ? hop(a, at, what) : a));
    scope.vars.set('arguments', val({ el: given.reduce((a, b) => join(a, b), null) }));
    fn.node.params.forEach((p, i) => {
      if (p.type === 'RestElement') return bind(p.argument, val({ el: given.slice(i).reduce((a, b) => join(a, b), null) }), scope, frame, true);
      bind(p, given[i] || clean(), scope, frame, true);
    });
    if (fn.node.body.type === 'BlockStatement') {
      block(fn.node.body.body, scope, frame);
      result = frame.ret || clean();
    } else {
      result = ev(fn.node.body, scope, frame);
      frame.retAt = place(frame, fn.node.body);
    }
    if (at) result = hop(result, frame.retAt || at, `returned by ${clip(fn.name)}`);
  } finally {
    stack.pop();
  }
  if (w === writes) memo.set(key, result);
  return result;
}

function bind(p, v, scope, frame, declare) {
  switch (p.type) {
    case 'Identifier':
      frame.guards.delete(p.name);
      if (declare) put(scope.vars, p.name, v);
      else assignName(scope, p.name, v);
      return;
    case 'AssignmentPattern':
      return bind(p.left, v.t.length || v.f || v.el || v.fns.length || v.req || v.res || v.ext || v.str !== null ? v : join(v, ev(p.right, scope, frame)), scope, frame, declare);
    case 'ObjectPattern':
      for (const q of p.properties) {
        if (q.type === 'RestElement') bind(q.argument, v, scope, frame, declare);
        else {
          const name = keyName(q);
          bind(q.value, name === null ? anyField(v) : member(v, name, place(frame, q), v.t.length || v.req ? name : ''), scope, frame, declare);
        }
      }
      return;
    case 'ArrayPattern':
      for (const q of p.elements) if (q) bind(q.type === 'RestElement' ? q.argument : q, q.type === 'RestElement' ? v : element(v), scope, frame, declare);
      return;
    case 'MemberExpression':
      return setMember(p, v, scope, frame);
    default:
      return;
  }
}

// ---------- objects ----------

const keyName = (n) => (!n.computed && n.key.type === 'Identifier' ? n.key.name : n.key.type === 'StringLiteral' || n.key.type === 'NumericLiteral' ? String(n.key.value) : n.key.type === 'PrivateName' ? `#${n.key.id.name}` : null);
const element = (v) => out(v, join(v.el, v.t.length ? val({ t: v.t }) : null));
const anyField = (v) => out(v, [...(v.f ? v.f.values() : []), v.el, v.t.length ? val({ t: v.t }) : null].reduce((a, b) => join(a, b), null) || clean());

function member(v, name, at, label) {
  if (v.f && v.f.has(name)) return out(v, v.f.get(name));
  if (v.ctx && (name === 'request' || name === 'req')) return val({ req: true });
  if (v.ctx && (name === 'response' || name === 'res')) return val({ res: true });
  if (v.req && REQ_FIELD.has(name) && at) {
    return val({ t: [{ src: { ...at, text: `req.${name}` }, sql: null, html: null, esc: false, guard: false, touched: false, hops: 0, steps: [{ file: at.file, line: at.line, what: `req.${name}` }] }] });
  }
  if (v.t.length) {
    if (name === 'length') return clean();
    // req.query -> req.query.id: name the exact field, while nothing has happened to it yet
    return val({ t: v.t.map((t) => (at && label && t.steps.length === 1 && t.src.file === at.file ? { ...t, src: { ...t.src, text: `${t.src.text}.${label}` }, steps: [{ ...t.steps[0], what: `${t.src.text}.${label}` }] } : t)) });
  }
  if (v.unread) return val({ ext: './unread', unread: v.unread });
  if (v.ext) return val({ ext: `${v.ext}.${name}` });
  if (v.el && /^\d+$/.test(name)) return element(v);
  return clean();
}

function setMember(p, v, scope, frame) {
  const o = ev(p.object, scope, frame);
  const at = place(frame, p);
  frame.guards.delete(textOf(frame, p));
  const name = !p.computed && p.property.type === 'Identifier' ? p.property.name : p.property.type === 'StringLiteral' ? p.property.value : p.property.type === 'PrivateName' ? `#${p.property.id.name}` : null;
  if (o.ctx && name === 'body') return sinkHtml(v, at, frame, 'ctx.body');
  if (o.res && name === 'body') return sinkHtml(v, at, frame, 'response.body');
  if (o.req && deep(v).length) gap('stored', at, 'kept on the request for a later handler');
  writes++;
  if (name === null) {
    ev(p.property, scope, frame);
    const old = o.el;
    o.el = join(old, v);
    return;
  }
  if (!o.f) o.f = new Map();
  put(o.f, name, v);
}

// ---------- text ----------

/** Text made of pieces: known strings (typeof string) and values. */
function build(pieces, at) {
  const fixed = pieces.map((p) => (typeof p === 'string' ? p : p.str ?? '')).join(' ');
  const ish = SQLISH.test(fixed);
  const tag = HTML.test(fixed);
  const has = fixed.trim() !== '';
  const list = [];
  for (const p of pieces) {
    if (typeof p === 'string') continue;
    for (const t of taints(p.t, p.el ? p.el.t : [])) {
      let n = t;
      if (has && (!n.sql || (ish && !n.sql.ish))) n = step({ ...n, sql: { file: at.file, line: at.line, ish } }, at, 'built into text');
      if (tag && !n.html && !n.esc) n = { ...n, html: { file: at.file, line: at.line } };
      list.push(n);
    }
  }
  const str = pieces.every((p) => typeof p === 'string' || p.str !== null) ? pieces.map((p) => (typeof p === 'string' ? p : p.str)).join('') : null;
  return val({ t: taints(list), str: str === null ? null : str.slice(0, 4000) });
}

// ---------- sinks ----------

function report(cwe, t, spot, sinkAt, what) {
  if (t.hops === 0 && !INSIDE) return; // inside one function: Semgrep's rules
  if (t.guard) return gap('checked', sinkAt, `${t.src.text} is checked by the code before it is used`);
  const key = `${cwe}|${t.src.file}:${t.src.line}:${t.src.text}|${spot.file}:${spot.line}|${sinkAt.file}:${sinkAt.line}`;
  if (findings.has(key)) return;
  if (findings.size >= LIMITS.findings) throw new TooLong('too many findings');
  findings.set(key, {
    cwe, file: spot.file, line: spot.line, source: { file: t.src.file, line: t.src.line, text: clip(t.src.text) },
    sink: { file: sinkAt.file, line: sinkAt.line, text: clip(what) },
    path: [...t.steps.map((s) => ({ ...s, what: clip(s.what) })), { file: sinkAt.file, line: sinkAt.line, what: clip(what) }],
  });
}

function sinkSql(v, at, name, receiver) {
  let text = v;
  if (v.f) text = [v, v.f.get('text'), v.f.get('sql')].filter(Boolean).reduce((a, b) => join(a, out(v, b)), null); // query({ text })
  for (const t of text.t) {
    if (!t.sql) continue; // the whole statement is the caller's: no text was built from strings
    if (SQL_SHARED.has(name) && !t.sql.ish && !DB_NAME.test(receiver)) {
      gap('maybe-not-sql', at, `${receiver}.${name}`);
      continue;
    }
    report('CWE-89', t, t.sql, at, `${receiver}.${name}`);
  }
}

function sinkHtml(v, at, frame, what) {
  for (const t of v.t) {
    if (t.esc && !t.html) continue;
    report('CWE-79', t, t.html || at, at, what);
  }
}

// ---------- calls ----------

function evalCall(node, scope, frame) {
  const at = place(frame, node);
  const c = node.callee;
  const args = () => node.arguments.flatMap((a) => (a.type === 'SpreadElement' ? [element(ev(a.argument, scope, frame))] : [ev(a, scope, frame)]));

  if (c.type === 'Import' || (c.type === 'Identifier' && c.name === 'require' && !lookup(scope, 'require'))) {
    const a = node.arguments[0];
    if (a && a.type === 'StringLiteral') return imported(frame.mod.file, a.value, at);
    gap('dynamic-import', at, 'a file name made when the program runs');
    return clean();
  }
  if (c.type === 'Super') {
    const base = frame.base;
    const given = args();
    if (base) construct(base, given, at, frame.self);
    return clean();
  }

  let self = null;
  let name = '';
  let receiver = '';
  let target;
  if (c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression') {
    self = c.object.type === 'Super' ? frame.self : ev(c.object, scope, frame);
    name = !c.computed && c.property.type === 'Identifier' ? c.property.name : c.property.type === 'StringLiteral' ? c.property.value : c.property.type === 'PrivateName' ? `#${c.property.id.name}` : '';
    receiver = textOf(frame, c.object);
    target = name ? (self.f && self.f.has(name) ? self.f.get(name) : clean()) : c.computed ? (ev(c.property, scope, frame), anyField(self)) : clean();
    if (self.unread) target = member(self, name);
  } else {
    target = ev(c, scope, frame);
    name = c.type === 'Identifier' ? c.name : '';
  }
  const given = args();

  if (target.fns.length) {
    let r = null;
    for (const fn of target.fns) r = join(r, call(fn, given, self && self.f ? self : null, at));
    if (ESCAPER.test(name)) r = escaped(r); // the repo's own escape function: it must change the text
    return r || clean();
  }

  if (name && self) {
    if (self.req && REQ_CALL.has(name)) return member(val({ req: true }), name === 'param' ? 'params' : 'headers', at);
    if (self.res && ['send', 'write', 'end'].includes(name)) {
      if (given[0]) sinkHtml(given[0], at, frame, `${receiver}.${name}`);
      return self;
    }
    if (self.res && name === 'render') {
      if (given.some((g) => deep(g).length)) gap('template', at, 'a page template');
      return clean();
    }
    if ((SQL_SURE.has(name) || SQL_SHARED.has(name)) && given.length && !self.req && !self.res && !/child_process/.test(self.ext) && !/^(?:cp|proc)$/.test(receiver) && !self.map) {
      sinkSql(given[0], at, name, receiver);
      for (const g of given.slice(1)) callbacks(g, at);
      return clean();
    }
    const r = builtin(self, name, given, node, at, scope, frame);
    if (r) return r;
  } else if (name) {
    if (TO_NUMBER.has(name)) return clean();
    if (name === 'String') return build(given.slice(0, 1), at);
    if (ESCAPER.test(name)) return target.unread ? unread(target, given, at) : escapeAll(given[0]);
  }
  if (name && ESCAPER.test(name)) return target.unread ? unread(target, given, at) : escapeAll(given[0]);

  if (target.unread || (self && self.unread)) return unread(target.unread ? target : self, given, at);
  for (const g of given) callbacks(g, at);
  if (self && self.t.length) return val({ t: self.t }); // an unknown method keeps what it was called on
  if (given.some((g) => deep(g).length) && !QUIET.has(name)) {
    const ext = target.ext || (self && self.ext) || '';
    gap(ext ? 'library' : 'unknown-call', at, ext || (receiver ? `${receiver}.${name}` : name || 'a function it can not name'));
  }
  return clean();
}

function unread(v, given, at) {
  for (const g of given) callbacks(g, at);
  if (given.some((g) => deep(g).length)) gap('unread-file', at, v.unread.spec);
  return clean();
}

const escapeAll = (v) => (v ? val({ t: v.t.map((t) => ({ ...t, esc: true })) }) : clean());
const escaped = (v) => (v ? val({ ...v, t: v.t.map((t) => (t.touched ? { ...t, esc: true, html: null } : t)) }) : clean());

/** A function handed to code autosp doesn't read is still looked at, called with unknown values. */
function callbacks(v, at) {
  for (const fn of v.fns) call(fn, fn.node.params.map((_, i) => rootArg(fn.node.params, i)), null, null);
}

function builtin(self, name, given, node, at, scope, frame) {
  const object = node.callee.object;
  const base = object.type === 'Identifier' && !lookup(scope, object.name) ? object.name : '';
  const [a, b] = given;
  if (base === 'Object') {
    if (['assign'].includes(name)) {
      if (a && !a.f) a.f = new Map();
      for (const g of given.slice(1)) { if (g.f) for (const [k, v] of g.f) put(a.f, k, out(g, v)); if (g.t.length) { a.t = taints(a.t, g.t); } }
      writes++;
      return a || clean();
    }
    if (['values', 'entries'].includes(name)) return val({ el: name === 'values' ? anyField(a || clean()) : val({ el: anyField(a || clean()) }) });
    if (name === 'keys') return val({ el: a && a.t.length ? val({ t: a.t }) : null });
    if (['freeze', 'seal', 'create', 'fromEntries'].includes(name)) return a || clean();
    return clean();
  }
  if (base === 'JSON') return name === 'stringify' ? val({ t: taints(deep(a || clean())) }) : val({ t: (a || clean()).t });
  if (base === 'Number' || base === 'Math' || base === 'Date') return clean();
  if (base === 'Array' && name === 'from') return val({ el: b && b.fns.length ? applyEach(b, element(a), at) : element(a || clean()) });
  if (base === 'Array') return name === 'of' ? val({ el: given.reduce((x, y) => join(x, y), null) }) : clean();
  if (base === 'Promise') {
    if (['all', 'allSettled', 'any', 'race'].includes(name)) return a || clean();
    return a || clean();
  }
  if (base === 'console') return clean();
  if (name === 'then' || name === 'catch' || name === 'finally') {
    if (!a) return self;
    const r = name === 'then' ? applyEach(a, self, at) : (applyEach(a, clean(), at), self);
    if (b) applyEach(b, clean(), at);
    return r;
  }
  if (name === 'bind') return self;
  if (name === 'call' || name === 'apply') {
    if (!self.fns.length) return null;
    const rest = name === 'call' ? given.slice(1) : [element(b || clean())];
    return self.fns.map((fn) => call(fn, name === 'call' ? rest : fn.node.params.map(() => rest[0]), a && a.f ? a : null, at)).reduce((x, y) => join(x, y), null);
  }
  if (REPLACE.has(name)) {
    const r = val({ t: self.t.map((t) => ({ ...t, touched: true })) });
    return b ? join(r, b.fns.length ? applyEach(b, val({ t: self.t }), at) : val({ t: b.t })) : r;
  }
  if (name === 'concat' && !self.el && (self.str !== null || self.t.length)) return build([self, ...given], at);
  if (name === 'split') return val({ el: val({ t: self.t }) });
  if (name === 'join' && (self.el || self.t.length)) return self.el && (self.el.str !== null || a) ? build([element(self), a && a.str !== null ? a.str : ','], at) : val({ t: element(self).t });
  if (name === 'push' || name === 'unshift' || name === 'add') {
    for (const g of given) self.el = join(self.el, g);
    writes++;
    return clean();
  }
  if (name === 'set' && given.length === 2) {
    self.el = join(self.el, b);
    self.map = true;
    writes++;
    return self;
  }
  if (name === 'get' && self.map) return element(self);
  if (name === 'pop' || name === 'shift' || name === 'find' || name === 'findLast') {
    if (a) applyEach(a, element(self), at);
    return element(self);
  }
  if (name === 'filter') return a ? (applyEach(a, element(self), at), self) : self;
  if (name === 'map' || name === 'flatMap') return a ? val({ el: applyEach(a, element(self), at) }) : clean();
  if (name === 'forEach' || name === 'some' || name === 'every') return a ? (applyEach(a, element(self), at), clean()) : clean();
  if (name === 'reduce' || name === 'reduceRight') {
    if (!a) return clean();
    let r = b || element(self);
    for (let i = 0; i < 2; i++) r = join(r, a.fns.map((fn) => call(fn, [r, element(self)], null, at)).reduce((x, y) => join(x, y), null));
    return r;
  }
  if (['includes', 'has', 'test', 'indexOf', 'startsWith', 'endsWith', 'hasOwnProperty', 'charCodeAt', 'codePointAt', 'localeCompare', 'toFixed'].includes(name)) return clean();
  if (KEEP.has(name)) return self.t.length || self.el || self.f ? val({ ...self, str: null }) : clean();
  return null;
}

function applyEach(f, v, at) {
  let r = null;
  for (const fn of f.fns) r = join(r, call(fn, [v || clean()], null, at));
  if (!f.fns.length && v && v.t.length && f.ext) gap('library', at, f.ext);
  return r || clean();
}

function construct(cls, given, at, into) {
  const self = into || val({ f: new Map(), inst: true });
  if (!self.f) self.f = new Map();
  const frame = { mod: cls.mod, ret: null, self, guards: new Set(), fn: { name: cls.name }, base: cls.base };
  if (cls.base && !cls.ctor) construct(cls.base, given, at, self);
  if (cls.base && cls.ctor) for (const [k, v] of methodsOf(cls.base, self)) self.f.set(k, v);
  for (const [k, v] of methodsOf(cls, self)) self.f.set(k, v);
  for (const p of cls.props) {
    const k = keyName(p);
    if (k !== null) self.f.set(k, p.value ? ev(p.value, newScope(cls.scope, true), frame) : clean());
  }
  if (cls.ctor) {
    const fn = { node: cls.ctor, scope: cls.scope, mod: cls.mod, name: cls.name, id: `c${cls.id}`, self };
    if (!stack.includes(fn.node) && stack.length < LIMITS.depth) {
      const scope = newScope(cls.scope, true);
      stack.push(fn.node);
      try {
        const what = `into ${clip(cls.name)}`;
        cls.ctor.params.forEach((p, i) => bind(p.type === 'RestElement' ? p.argument : p, given[i] ? (at ? hop(given[i], at, what) : given[i]) : rootArg(cls.ctor.params, i), scope, frame, true));
        block(cls.ctor.body.body, scope, frame);
      } finally {
        stack.pop();
      }
    }
  }
  writes++;
  return self;
}
const methodsOf = (cls, self) => cls.methods.map(([k, node]) => {
  if (!nodeIds.has(node)) nodeIds.set(node, ++ids);
  return [k, val({ fns: [{ node, scope: cls.scope, mod: cls.mod, name: k, id: `m${nodeIds.get(node)}`, self }] })];
});

function makeClass(node, scope, frame) {
  const base = node.superClass ? ev(node.superClass, scope, frame) : null;
  const cls = { id: ++ids, name: node.id ? node.id.name : 'class', scope, mod: frame.mod, methods: [], props: [], ctor: null, base: base && base.cls };
  const v = val({ f: new Map(), cls });
  for (const m of node.body.body) {
    if (m.type === 'ClassMethod' || m.type === 'ClassPrivateMethod') {
      if (m.kind === 'constructor') { cls.ctor = m; continue; }
      const k = keyName(m);
      if (k === null || m.kind === 'set') continue;
      if (m.static) v.f.set(k, val({ fns: [makeFn(m, scope, frame, k, v)] }));
      else cls.methods.push([k, m]);
    } else if (m.type === 'ClassProperty' || m.type === 'ClassPrivateProperty') {
      const k = keyName(m);
      if (m.static) { if (k !== null) v.f.set(k, m.value ? ev(m.value, scope, frame) : clean()); } else cls.props.push(m);
    }
  }
  queue.push({ cls });
  return v;
}

// ---------- expressions ----------

function guardsIn(test, frame, into) {
  if (!test || typeof test !== 'object') return;
  if (Array.isArray(test)) return test.forEach((x) => guardsIn(x, frame, into));
  if (typeof test.type !== 'string') return;
  if (/Function/.test(test.type)) return;
  if (test.type === 'CallExpression') {
    const n = test.callee.type === 'MemberExpression' ? test.callee.property.name : test.callee.name;
    if (GUARD.has(n) || /^(?:is|validate|check|assert)[A-Z]?/.test(n || '')) {
      for (const a of test.arguments) into.push(textOf(frame, a));
      if (test.callee.type === 'MemberExpression') into.push(textOf(frame, test.callee.object));
    }
  }
  if (test.type === 'UnaryExpression' && test.operator === 'typeof') into.push(textOf(frame, test.argument));
  if (test.type === 'BinaryExpression' && /^[!=]==?$/.test(test.operator)) {
    for (const [x, y] of [[test.left, test.right], [test.right, test.left]]) if (y.type === 'StringLiteral' && y.value !== '') into.push(textOf(frame, x));
  }
  for (const k of Object.keys(test)) if (k !== 'loc') guardsIn(test[k], frame, into);
}
function guarded(test, frame, run) {
  const names = [];
  guardsIn(test, frame, names);
  const added = names.filter((n) => n && !frame.guards.has(n));
  added.forEach((n) => frame.guards.add(n));
  try {
    return run();
  } finally {
    added.forEach((n) => frame.guards.delete(n));
  }
}
const checked = (v, node, frame) => (v.t.length && frame.guards.size && frame.guards.has(textOf(frame, node)) ? val({ ...v, t: v.t.map((t) => ({ ...t, guard: true })) }) : v);

function ev(node, scope, frame) {
  if (!node) return clean();
  if (++steps > LIMITS.root) throw new Limit();
  if ((steps & 1023) === 0 && Date.now() > deadline) throw new TooLong('time');
  switch (node.type) {
    case 'Identifier': {
      const at = lookup(scope, node.name);
      if (!at) return REQ_NAME.test(node.name) ? val({ req: true }) : clean();
      const v = checked(at.v, node, frame);
      return at.inner && v.t.length ? hop(v, place(frame, node), 'used in an inner function', 1) : v;
    }
    case 'ThisExpression':
      return frame.self;
    case 'StringLiteral':
      return known(node.value);
    case 'TemplateLiteral': {
      const pieces = [];
      node.quasis.forEach((q, i) => {
        pieces.push(q.value.cooked ?? q.value.raw);
        if (node.expressions[i]) pieces.push(ev(node.expressions[i], scope, frame));
      });
      return build(pieces, place(frame, node));
    }
    case 'TaggedTemplateExpression': {
      // sql`... ${id}`: a tag binds its values unless it is the repo's own function
      const tag = ev(node.tag, scope, frame);
      const values = node.quasi.expressions.map((e) => ev(e, scope, frame));
      if (tag.fns.length) return tag.fns.map((fn) => call(fn, [clean(), ...values], null, place(frame, node))).reduce((a, b) => join(a, b), null);
      if (values.some((v) => v.t.length)) gap('library', place(frame, node), `${textOf(frame, node.tag)} template tag`);
      return clean();
    }
    case 'BinaryExpression': {
      const a = ev(node.left, scope, frame);
      const b = ev(node.right, scope, frame);
      return node.operator === '+' ? build([a, b], place(frame, node)) : clean();
    }
    case 'LogicalExpression': {
      const a = ev(node.left, scope, frame);
      const b = node.operator === '&&' ? guarded(node.left, frame, () => ev(node.right, scope, frame)) : ev(node.right, scope, frame);
      return node.operator === '&&' ? b : join(a, b);
    }
    case 'ConditionalExpression': {
      ev(node.test, scope, frame);
      return join(guarded(node.test, frame, () => ev(node.consequent, scope, frame)), guarded(node.test, frame, () => ev(node.alternate, scope, frame)));
    }
    case 'UnaryExpression':
    case 'UpdateExpression':
      ev(node.argument, scope, frame);
      return clean();
    case 'AssignmentExpression': {
      let v = ev(node.right, scope, frame);
      const called = node.left.type === 'Identifier' ? node.left.name : node.left.property && node.left.property.name;
      if (called && called !== 'exports') for (const fn of v.fns) if (fn.name === 'function') fn.name = called;
      if (node.operator === '+=') v = build([ev(node.left, scope, frame), v], place(frame, node));
      else if (/^(?:\|\||&&|\?\?)=$/.test(node.operator)) v = join(ev(node.left, scope, frame), v);
      else if (node.operator !== '=') v = clean();
      bind(node.left, v, scope, frame, false);
      return v;
    }
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const o = node.object.type === 'Super' ? frame.self : ev(node.object, scope, frame);
      let v;
      if (node.computed && !/^(?:String|Numeric)Literal$/.test(node.property.type)) {
        ev(node.property, scope, frame); // rows[key]: what it holds, not the key
        v = anyField(o);
      } else {
        const name = node.computed ? String(node.property.value) : node.property.type === 'PrivateName' ? `#${node.property.id.name}` : node.property.name;
        v = member(o, name, place(frame, node), name);
      }
      return checked(v, node, frame);
    }
    case 'CallExpression':
    case 'OptionalCallExpression':
      return evalCall(node, scope, frame);
    case 'NewExpression': {
      const c = ev(node.callee, scope, frame);
      const given = node.arguments.map((a) => ev(a.type === 'SpreadElement' ? a.argument : a, scope, frame));
      if (c.cls) return construct(c.cls, given, place(frame, node));
      for (const g of given) callbacks(g, place(frame, node));
      const name = node.callee.name;
      if (name === 'Map' || name === 'WeakMap') return val({ map: true, f: null, el: given[0] ? element(element(given[0])) : null });
      if (name === 'Set' || name === 'Array') return given[0] || clean();
      if (name === 'String' || name === 'URLSearchParams' || name === 'URL') return val({ t: given.flatMap((g) => g.t) });
      if (name === 'Promise') return clean();
      if (c.fns.length) {
        const self = val({ f: new Map() });
        for (const fn of c.fns) call(fn, given, self, place(frame, node));
        return self;
      }
      if (c.unread) return unread(c, given, place(frame, node));
      return val({ ext: c.ext ? `${c.ext}()` : '' });
    }
    case 'AwaitExpression':
    case 'YieldExpression':
    case 'SpreadElement':
      return ev(node.argument, scope, frame);
    case 'ParenthesizedExpression':
    case 'ChainExpression':
    case 'TypeCastExpression':
      return ev(node.expression, scope, frame);
    case 'SequenceExpression':
      return node.expressions.map((e) => ev(e, scope, frame)).pop();
    case 'ArrayExpression':
      return val({ el: node.elements.map((e) => (e ? (e.type === 'SpreadElement' ? element(ev(e.argument, scope, frame)) : ev(e, scope, frame)) : null)).reduce((a, b) => join(a, b), null) });
    case 'ObjectExpression': {
      const v = val({ f: new Map() });
      for (const p of node.properties) {
        if (p.type === 'SpreadElement') {
          const s = ev(p.argument, scope, frame);
          if (s.f) for (const [k, x] of s.f) v.f.set(k, out(s, x));
          if (s.t.length) v.t = taints(v.t, s.t);
          continue;
        }
        const k = keyName(p);
        const x = p.type === 'ObjectMethod' ? val({ fns: [makeFn(p, scope, frame, k || 'method', v)] }) : ev(p.value, scope, frame);
        if (k === null) { ev(p.key, scope, frame); v.el = join(v.el, x); } else v.f.set(k, x);
        for (const fn of x.fns) if (fn.name === 'function' && k) fn.name = k;
      }
      return v;
    }
    case 'FunctionExpression':
    case 'ArrowFunctionExpression':
      return val({ fns: [makeFn(node, scope, frame)] });
    case 'ClassExpression':
      return makeClass(node, scope, frame);
    case 'JSXElement':
    case 'JSXFragment':
      for (const c of node.children) ev(c, scope, frame);
      return clean(); // JSX escapes what it is given (Part 5 reads browser code)
    case 'JSXExpressionContainer':
      return node.expression.type === 'JSXEmptyExpression' ? clean() : ev(node.expression, scope, frame);
    default:
      return clean();
  }
}

// ---------- statements ----------

function block(body, scope, frame) {
  for (const s of body) {
    const d = s.type === 'ExportNamedDeclaration' || s.type === 'ExportDefaultDeclaration' ? s.declaration : s;
    if (d && d.type === 'FunctionDeclaration') {
      const v = val({ fns: [makeFn(d, scope, frame)] });
      if (d.id) scope.vars.set(d.id.name, v);
      d.autospValue = v;
    }
  }
  for (const s of body) if (run(s, scope, frame) === 'exit') return 'exit';
  return 'next';
}

function exported(frame, name, v) {
  frame.mod.esm = true;
  frame.mod.exports.f.set(name, v);
}

function run(s, scope, frame) {
  if (!s) return 'next';
  if (++steps > LIMITS.root) throw new Limit();
  switch (s.type) {
    case 'ExpressionStatement':
      ev(s.expression, scope, frame);
      return 'next';
    case 'VariableDeclaration': {
      let home = scope;
      if (s.kind === 'var') while (!home.fn) home = home.parent;
      for (const d of s.declarations) {
        const v = d.init ? ev(d.init, scope, frame) : clean();
        if (d.id.type === 'Identifier') for (const fn of v.fns) if (fn.name === 'function') fn.name = d.id.name;
        if (d.init || s.kind !== 'var') bind(d.id, v, home, frame, true);
      }
      return 'next';
    }
    case 'FunctionDeclaration':
      return 'next';
    case 'ClassDeclaration':
      scope.vars.set(s.id ? s.id.name : 'default', makeClass(s, scope, frame));
      return 'next';
    case 'ReturnStatement':
      if (s.argument) {
        const v = ev(s.argument, scope, frame);
        if (deep(v).length) frame.retAt = place(frame, s);
        frame.ret = join(frame.ret, v);
      }
      return 'exit';
    case 'ThrowStatement':
      ev(s.argument, scope, frame);
      return 'exit';
    case 'BreakStatement':
    case 'ContinueStatement':
      return 'exit';
    case 'BlockStatement':
    case 'StaticBlock':
      return block(s.body, newScope(scope), frame);
    case 'IfStatement': {
      ev(s.test, scope, frame);
      let left;
      const r = branches([
        () => (left = guarded(s.test, frame, () => run(s.consequent, newScope(scope), frame))),
        () => (s.alternate ? run(s.alternate, newScope(scope), frame) : 'next'),
      ]);
      if (left === 'exit') { // if (!allowed.includes(x)) throw: x was checked from here on
        const names = [];
        guardsIn(s.test, frame, names);
        for (const n of names) if (n) frame.guards.add(n);
      }
      return r;
    }
    case 'ForStatement':
    case 'WhileStatement':
    case 'DoWhileStatement':
    case 'ForOfStatement':
    case 'ForInStatement': {
      const inner = newScope(scope);
      if (s.type === 'ForStatement') s.init && (s.init.type === 'VariableDeclaration' ? run(s.init, inner, frame) : ev(s.init, inner, frame));
      const over = s.right ? ev(s.right, scope, frame) : null;
      const once = () => {
        if (s.test) ev(s.test, inner, frame);
        if (over) {
          const v = s.type === 'ForInStatement' ? val({ t: over.t }) : element(over);
          bind(s.left.type === 'VariableDeclaration' ? s.left.declarations[0].id : s.left, v, inner, frame, s.left.type === 'VariableDeclaration');
        }
        run(s.body, newScope(inner), frame);
        if (s.update) ev(s.update, inner, frame);
        return 'next';
      };
      for (let i = 0; i < 2; i++) branches([once, () => 'next']);
      return 'next';
    }
    case 'SwitchStatement': {
      ev(s.discriminant, scope, frame);
      const inner = newScope(scope);
      branches([...s.cases.map((c) => () => (block(c.consequent, inner, frame), 'next')), () => 'next']);
      return 'next';
    }
    case 'TryStatement': {
      const r = branches([
        () => run(s.block, scope, frame),
        () => {
          if (!s.handler) return 'exit';
          const inner = newScope(scope);
          if (s.handler.param) bind(s.handler.param, clean(), inner, frame, true);
          return run(s.handler.body, inner, frame);
        },
      ]);
      const last = s.finalizer ? run(s.finalizer, scope, frame) : 'next';
      return r === 'exit' || last === 'exit' ? 'exit' : 'next';
    }
    case 'LabeledStatement':
      run(s.body, scope, frame);
      return 'next';
    case 'ImportDeclaration': {
      frame.mod.esm = true;
      const v = imported(frame.mod.file, s.source.value, place(frame, s));
      for (const x of s.specifiers) {
        const name = x.type === 'ImportNamespaceSpecifier' ? null : x.type === 'ImportDefaultSpecifier' ? 'default' : x.imported.name || x.imported.value;
        scope.vars.set(x.local.name, name === null ? v : named(v, name));
        late(scope, x.local.name, v, name);
      }
      return 'next';
    }
    case 'ExportDefaultDeclaration': {
      const d = s.declaration;
      const v = d.type === 'FunctionDeclaration' ? d.autospValue : d.type === 'ClassDeclaration' ? makeClass(d, scope, frame) : ev(d, scope, frame);
      if (d.type === 'ClassDeclaration' && d.id) scope.vars.set(d.id.name, v);
      exported(frame, 'default', v);
      return 'next';
    }
    case 'ExportNamedDeclaration': {
      frame.mod.esm = true;
      if (s.declaration) {
        const d = s.declaration;
        run(d, scope, frame);
        const names = d.type === 'VariableDeclaration' ? d.declarations.map((x) => x.id.name).filter(Boolean) : d.id ? [d.id.name] : [];
        for (const n of names) exported(frame, n, (lookup(scope, n) || { v: clean() }).v);
      }
      const from = s.source ? imported(frame.mod.file, s.source.value, place(frame, s)) : null;
      for (const x of s.specifiers) {
        const to = x.exported.name || x.exported.value;
        if (x.type === 'ExportNamespaceSpecifier') exported(frame, to, from);
        else if (from) exported(frame, to, named(from, x.local.name || x.local.value));
        else exported(frame, to, (lookup(scope, x.local.name) || { v: clean() }).v);
      }
      return 'next';
    }
    case 'ExportAllDeclaration': {
      const from = imported(frame.mod.file, s.source.value, place(frame, s));
      if (from.f) for (const [k, v] of from.f) if (k !== 'default') exported(frame, k, v);
      return 'next';
    }
    default:
      return 'next';
  }
}

/** Two files that import each other: a name missing now is looked up again when all are read. */
const pending = [];
function late(scope, local, v, name) {
  if (name !== null && v.f && !v.ext) pending.push(() => {
    if (v.f.has(name)) scope.vars.set(local, v.f.get(name));
  });
}

// ---------- the run ----------

function root(item) {
  steps = 0;
  log = null;
  stack.length = 0;
  try {
    if (item.cls) {
      const self = construct(item.cls, item.cls.ctor ? item.cls.ctor.params.map((_, i) => rootArg(item.cls.ctor.params, i)) : [], null);
      for (const [k] of item.cls.methods) for (const fn of self.f.get(k)?.fns || []) call(fn, fn.node.params.map((_, i) => rootArg(fn.node.params, i)), self, null);
      return;
    }
    call(item, item.node.params.map((_, i) => rootArg(item.node.params, i)), null, null);
  } catch (e) {
    if (e instanceof RangeError || e instanceof Limit) {
      const n = item.cls ? item.cls.scope && { file: item.cls.mod.file, line: 1 } : { file: item.mod.file, line: item.node.loc.start.line };
      return gap('limit', n, `${item.name || item.cls.name} is too large to follow`);
    }
    throw e;
  }
}

let stopped = '';
const started = Date.now();
try {
  const list = JSON.parse(fs.readFileSync(LIST, 'utf8'));
  for (const f of list) files.add(f);
  for (const f of list) {
    steps = 0;
    load(f);
  }
  for (const again of pending) again();
  for (let i = 0; i < queue.length; i++) root(queue[i]);
} catch (e) {
  if (e instanceof TooLong) stopped = e.message;
  else throw e;
}
const done = {
  autosp: 'flow/1', files: files.size, functions: queue.length, stopped, errors, more_gaps: Boolean(gaps.full),
  seconds: Math.round((Date.now() - started) / 100) / 10, findings: [...findings.values()], gaps: [...gaps.values()],
};
fs.writeSync(1, JSON.stringify(done)); // stdout is a pipe: write it all before the exit
