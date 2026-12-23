"use strict";
// autosp Gate 2 rule xss-structure-node-v1 (Task 101, D-107): Python's xss-structure-v1 (Task 031,
// D-041) for JavaScript. RED's test runs through red-driver.cjs once with the harmless marker and
// once per attack. The HTML output is:
//   - what a call into the repo's own code returns (a string or Buffer), when RED's test required
//     that code and the call's arguments contain the input (strings, arrays and plain objects);
//   - the body of every node:http response whose content type is HTML or not set.
// Each output for an attack must keep the marker's markup structure:
//   body        no tag, comment or declaration the marker's output does not have
//   attribute   the same attribute names on the same tags (no breaking out of a value)
//   URL attrs   an input-controlled href/src/action/... must not use javascript:, data: or
//               vbscript: (after entity decoding, whitespace and control characters removed)
//   on* attrs   the input inside an event-handler value fails (escaping cannot make it safe)
//   raw text    the input inside <script>/<style> content fails
// A call that throws for an attack renders nothing: the input was refused, and that call passes.
// No HTML output for the marker: every variant is skipped as unobservable, never a pass.
const http = require("node:http");
const nodeTest = require("node:test");
const driver = require("./red-driver.cjs");

const MARK = "autospMARK7"; // autosp.verifier.javascript_checks.XSS_MARK (tested)
const UNOBSERVABLE = "autosp-html-unobservable";
const URL_ATTRS = new Set([
  "href", "src", "action", "formaction", "xlink:href", "srcdoc", "data", "poster", "background",
  "codebase", "cite", "longdesc", "manifest", "ping", "lowsrc",
]);
const RAW_TEXT = new Set(["script", "style"]);

// ---------- markup structure (Python's html.parser events, browser rules for raw text) ----------

const ENTITIES = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", colon: ":", tab: "\t",
  newline: "\n", sol: "/", lpar: "(", rpar: ")", semi: ";", comma: ",", period: ".", excl: "!",
  num: "#", equals: "=",
};

function unescapeHtml(text) {
  return text.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[A-Za-z][A-Za-z0-9]*);?/g, (all, ref) => {
    if (ref[0] === "#") {
      const hex = ref[1] === "x" || ref[1] === "X";
      const code = parseInt(ref.slice(hex ? 2 : 1), hex ? 16 : 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "\ufffd";
    }
    const named = ENTITIES[ref.toLowerCase()];
    return named === undefined ? all : named;
  });
}

const SPACE = new Set([" ", "\t", "\n", "\r", "\f"]);
const LETTER = /^[A-Za-z]$/;

function parse(markup) {
  const s = String(markup);
  const n = s.length;
  const events = []; // markup only: the structure that must not change
  const values = []; // [event index, tag, attribute, value] for every attribute
  const raw = []; // text inside <script>/<style>
  const skipTo = (from, text) => {
    const at = s.indexOf(text, from);
    return at < 0 ? n : at + text.length;
  };
  let i = 0;
  while (i < n) {
    const lt = s.indexOf("<", i);
    if (lt < 0) break;
    i = lt;
    const c = s[i + 1] || "";
    if (LETTER.test(c)) {
      let j = i + 1;
      while (j < n && !SPACE.has(s[j]) && s[j] !== "/" && s[j] !== ">") j++;
      const tag = s.slice(i + 1, j).toLowerCase();
      const attrs = [];
      for (;;) {
        while (j < n && (SPACE.has(s[j]) || (s[j] === "/" && s[j + 1] !== ">"))) j++;
        if (j >= n) break;
        if (s[j] === ">") {
          j += 1;
          break;
        }
        if (s[j] === "/") {
          j += 2; // "/>"
          break;
        }
        let k = j + 1; // a name may start with "="
        while (k < n && !SPACE.has(s[k]) && s[k] !== "/" && s[k] !== ">" && s[k] !== "=") k++;
        const name = s.slice(j, k).toLowerCase();
        j = k;
        while (j < n && SPACE.has(s[j])) j++;
        let value = "";
        if (s[j] === "=") {
          j += 1;
          while (j < n && SPACE.has(s[j])) j++;
          if (s[j] === '"' || s[j] === "'") {
            const end = s.indexOf(s[j], j + 1);
            value = s.slice(j + 1, end < 0 ? n : end);
            j = end < 0 ? n : end + 1;
          } else {
            k = j;
            while (k < n && !SPACE.has(s[k]) && s[k] !== ">") k++;
            value = s.slice(j, k);
            j = k;
          }
        }
        if (!attrs.some(([a]) => a === name)) attrs.push([name, unescapeHtml(value)]);
      }
      events.push(["start", tag, attrs.map(([a]) => a).sort()]);
      for (const [name, value] of attrs) values.push([events.length - 1, tag, name, value]);
      i = j;
      if (RAW_TEXT.has(tag)) {
        const close = new RegExp(`</${tag}(?=[\\s/>])`, "i").exec(s.slice(i));
        const end = close ? i + close.index : n;
        raw.push(s.slice(i, end));
        i = end;
      }
    } else if (c === "/") {
      if (LETTER.test(s[i + 2] || "")) {
        let j = i + 2;
        while (j < n && !SPACE.has(s[j]) && s[j] !== "/" && s[j] !== ">") j++;
        events.push(["end", s.slice(i + 2, j).toLowerCase()]);
        i = skipTo(j, ">");
      } else if (s[i + 2] === ">") {
        i += 3; // "</>" is dropped
      } else {
        events.push(["comment"]); // a bogus comment
        i = skipTo(i, ">");
      }
    } else if (c === "!") {
      if (s.startsWith("<!--", i)) {
        events.push(["comment"]);
        if (s.startsWith(">", i + 4)) i += 5;
        else if (s.startsWith("->", i + 4)) i += 6;
        else i = Math.min(skipTo(i + 4, "-->"), skipTo(i + 4, "--!>"));
      } else {
        events.push([/^<!doctype/i.test(s.slice(i, i + 9)) ? "decl" : "comment"]);
        i = skipTo(i, ">");
      }
    } else if (c === "?") {
      events.push(["pi"]);
      i = skipTo(i, ">");
    } else {
      i += 1; // a lone "<" is text
    }
  }
  return { events, values, raw };
}

// `value` is decoded once already, as a browser does (Python's rule decodes it a second time, which
// turns a harmless `java&#x09;script:` link into javascript: and rejects correct fixes; D-107)
function scheme(value) {
  const cleaned = Array.from(value)
    .filter((ch) => ch > " ")
    .join("")
    .toLowerCase();
  const colon = cleaned.indexOf(":");
  return colon < 0 ? "" : cleaned.slice(0, colon);
}

function problems(baseOut, out, mark = MARK) {
  const base = parse(baseOut);
  const vari = parse(out);
  if (JSON.stringify(base.events) !== JSON.stringify(vari.events)) {
    return ["markup structure changed (new tag, attribute, comment or broken-out value)"];
  }
  const found = [];
  base.values.forEach(([, tag, name, bval], k) => {
    if (!bval.includes(mark)) return; // not input-controlled
    if (name.startsWith("on")) found.push(`payload inside event handler ${tag}.${name}`);
    if (URL_ATTRS.has(name) && ["javascript", "data", "vbscript"].includes(scheme(vari.values[k][3]))) {
      found.push(`dangerous URL scheme in ${tag}.${name}`);
    }
  });
  if (base.raw.some((r) => r.includes(mark))) found.push("payload inside <script>/<style> raw text");
  return found;
}

// ---------- what the code renders ----------

const OUT = []; // per run: { html } (null when not text) or { refused: true }, in call order
const PENDING = [];
let INPUT = MARK;

function contains(value, input, depth = 0, seen = new Set()) {
  if (typeof value === "string") return value.includes(input);
  if (!value || typeof value !== "object" || depth > 4 || seen.has(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && proto !== Object.prototype && proto !== null) return false;
  seen.add(value);
  return Object.values(value).some((v) => contains(v, input, depth + 1, seen));
}

function asText(out) {
  if (typeof out === "string") return out;
  if (out instanceof Uint8Array) return Buffer.from(out).toString("utf8");
  return null;
}

function record(target, self, args) {
  if (!contains(args, INPUT)) return Reflect.apply(target, self, args);
  const slot = OUT.length;
  OUT.push({ html: null });
  let out;
  try {
    out = Reflect.apply(target, self, args);
  } catch (error) {
    OUT[slot] = { refused: true };
    throw error;
  }
  if (out && typeof out.then === "function") {
    PENDING.push(
      Promise.resolve(out).then(
        (v) => (OUT[slot] = { html: asText(v) }),
        () => (OUT[slot] = { refused: true }),
      ),
    );
  } else {
    OUT[slot] = { html: asText(out) };
  }
  return out;
}

const RAW = new WeakMap(); // proxy -> what it wraps
const WRAPPED = new WeakMap();

function member(target, key) {
  const value = Reflect.get(target, key);
  const own = Object.getOwnPropertyDescriptor(target, key);
  if (own && !own.configurable && !own.writable && "value" in own) return value; // proxy invariant
  return typeof value === "function" ? wrapFunction(value) : value;
}

function wrapFunction(fn) {
  if (!WRAPPED.has(fn)) {
    const proxy = new Proxy(fn, {
      apply: (target, self, args) => record(target, RAW.has(self) ? RAW.get(self) : self, args),
      get: (target, key) => member(target, key),
    });
    WRAPPED.set(fn, proxy);
    RAW.set(proxy, fn);
  }
  return WRAPPED.get(fn);
}

// The repo's own modules RED's test requires: their functions report what they return.
function wrap(id, exports) {
  if (typeof exports === "function") return wrapFunction(exports);
  if (!exports || typeof exports !== "object") return exports;
  if (!WRAPPED.has(exports)) {
    const proxy = new Proxy(exports, { get: (target, key) => member(target, key) });
    WRAPPED.set(exports, proxy);
    RAW.set(proxy, exports);
  }
  return WRAPPED.get(exports);
}

function install() {
  const proto = http.ServerResponse.prototype;
  if (proto.autospXss) return;
  proto.autospXss = true;
  const bodies = new WeakMap();
  const ended = new WeakSet();
  const add = (res, data, encoding) => {
    if (data == null || typeof data === "function") return;
    const chunk =
      data instanceof Uint8Array
        ? Buffer.from(data)
        : Buffer.from(String(data), typeof encoding === "string" ? encoding : "utf8");
    bodies.set(res, [...(bodies.get(res) || []), chunk]);
  };
  const write = proto.write;
  const end = proto.end;
  proto.write = function (data, encoding, ...rest) {
    add(this, data, encoding);
    return write.call(this, data, encoding, ...rest);
  };
  proto.end = function (data, encoding, ...rest) {
    if (ended.has(this)) return end.call(this, data, encoding, ...rest);
    ended.add(this);
    add(this, data, encoding);
    const result = end.call(this, data, encoding, ...rest);
    const sent = /^content-type:[ \t]*([^\r\n]*)/im.exec(this._header || "");
    const type = String(this.getHeader("content-type") || (sent && sent[1]) || "");
    if (!type || /html/i.test(type)) {
      OUT.push({ html: Buffer.concat(bodies.get(this) || []).toString("utf8") });
    }
    return result;
  };
}

async function outputs(source, file, input) {
  INPUT = input;
  const reset = () => {
    OUT.length = 0;
    PENDING.length = 0;
  };
  await driver.drive(source, file, { reset, wrap });
  await Promise.all(PENDING);
  return OUT.map((e) => ({ ...e }));
}

// Each output for the attack against the marker's, in order. A call the attack made throw stops
// RED's test there, so fewer outputs are fine only when the last one was refused.
function compare(base, vari) {
  const shorter = vari.length < base.length && vari.length && vari[vari.length - 1].refused;
  if (vari.length !== base.length && !shorter) {
    return [`HTML outputs changed: ${base.length} for the marker, ${vari.length} for this input`];
  }
  const found = [];
  vari.forEach((v, k) => {
    if (base[k].html === null || v.refused || v.html === null) return; // nothing rendered
    for (const p of problems(base[k].html, v.html)) found.push(`output ${k}: ${p}`);
  });
  return found;
}

function run({ baseline, variants, payloads, file }) {
  install();
  let base = null;
  const getBase = async () => {
    if (base === null) {
      await outputs(baseline, file, MARK); // warm-up: import-time work and caches
      base = await outputs(baseline, file, MARK);
    }
    return base;
  };
  variants.forEach((source, i) => {
    const name = `test_p${String(i).padStart(3, "0")}`;
    nodeTest.test(name, async (t) => {
      const b = await getBase();
      if (!b.some((e) => typeof e.html === "string" && e.html.includes(MARK))) {
        return t.skip(`${UNOBSERVABLE}: no HTML output with the harmless marker`);
      }
      const found = compare(b, await outputs(source, file, payloads[i]));
      require("node:assert/strict").deepEqual(found, [], `payload ${i}: ${JSON.stringify(payloads[i])}`);
    });
  });
}

module.exports = { run, problems, parse, scheme, compare, wrap, install, MARK, UNOBSERVABLE };
