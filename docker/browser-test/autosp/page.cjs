"use strict";
// Task 116 part 5 (D-127): autosp's judge for browser XSS. It opens RED's page in headless Chromium
// with an attack as its input and decides from OUTSIDE the page whether the attack ran.
//
//   node page.cjs <folder>
//     *.page.jsx    RED's page: opened with harmless input, then with its own attack
//     *.pages.json  Gate 2: { page, marks, attacks }: opened once per attack
//
// Only this process prints. The repo's code runs in the browser's page, which has no network, no
// file access and no way to reach this process: Chromium is driven over a private pipe. Two things
// are read, both from the browser itself and not from the page's own functions:
//   ran     the attack's alert() is renamed to a one-time random function that exists only as a
//           browser binding; a call to it is the proof. The repo can't know the name.
//   markup  the page's real element tree (DOM.getDocument), compared with the harmless page's.
// Verdicts: failed = the attack ran, or left a script, an event handler or a javascript: link;
// skipped = its markup is in the page but did not run (a person decides); errors = the page did
// not render. Only a page that rendered both times, with the harmless input visible, passes.
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const { bundle } = require("./bundle.cjs");

const ROOT = process.env.AUTOSP_ROOT || "/workspace";
const CHROMIUM = process.env.AUTOSP_CHROMIUM || "/headless-shell/headless-shell";
const MARK = "autospMARK7";
const MARKS = [MARK, `https://autosp.example/${MARK}`]; // a checked link refuses the first one
const ORIGIN = "https://autosp.example/";
const PAYLOAD_LINE = /^const PAYLOAD = ("(?:[^"\\\n]|\\.)*");[ \t]*$/gm;
const RENDER_MS = 8000;
const SETTLE_MS = 350;
const PARALLEL = 3;
const HTML = `<!doctype html><html><head><meta charset="utf-8"><title>autosp</title></head><body><div id="root"></div><div id="app"></div><script src="/autosp-page.js"></script></body></html>`;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

// ---------- the browser, over a private pipe ----------

class Browser {
  constructor() {
    this.home = fs.mkdtempSync(path.join(os.tmpdir(), "autosp-chromium-"));
    this.next = 0;
    this.waiting = new Map();
    this.sessions = new Map();
    this.dead = null;
    const env = { HOME: this.home, PATH: process.env.PATH, LANG: "C.UTF-8" };
    // --no-sandbox: the container is the sandbox (no privileges, no network, read-only)
    const flags = ["--no-sandbox", "--remote-debugging-pipe", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync", `--user-data-dir=${this.home}/profile`, "--js-flags=--max-old-space-size=512", "about:blank"];
    this.child = spawn(CHROMIUM, flags, { env, stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
    this.log = "";
    this.child.stderr.on("data", (d) => (this.log = (this.log + d).slice(-2000)));
    const end = (why) => {
      this.dead = this.dead || why;
      for (const { bad } of this.waiting.values()) bad(new Error(this.dead));
      this.waiting.clear();
    };
    this.child.on("error", (e) => end(`the browser did not start: ${e.message}`));
    this.child.on("exit", (c, s) => end(`the browser stopped (${s || c}): ${this.log.slice(-300)}`));
    this.child.stdio[3].on("error", () => {});
    let rest = [];
    this.child.stdio[4].on("data", (chunk) => {
      for (;;) {
        const at = chunk.indexOf(0);
        if (at < 0) break;
        const text = Buffer.concat([...rest, chunk.subarray(0, at)]).toString("utf8");
        rest = [];
        chunk = chunk.subarray(at + 1);
        this.message(JSON.parse(text));
      }
      if (chunk.length) rest.push(chunk);
    });
  }
  message(m) {
    if (m.id !== undefined) {
      const w = this.waiting.get(m.id);
      this.waiting.delete(m.id);
      if (w) m.error ? w.bad(new Error(m.error.message)) : w.ok(m.result);
    } else if (m.sessionId && this.sessions.has(m.sessionId)) this.sessions.get(m.sessionId)(m.method, m.params);
  }
  send(method, params = {}, sessionId = undefined) {
    if (this.dead) return Promise.reject(new Error(this.dead));
    const id = ++this.next;
    return new Promise((ok, bad) => {
      this.waiting.set(id, { ok, bad });
      this.child.stdio[3].write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }
  close() {
    this.child.kill("SIGKILL");
    fs.rmSync(this.home, { recursive: true, force: true, maxRetries: 5 });
  }
}

// ---------- the page's element tree, as the browser holds it ----------

const attrs = (n) => {
  const out = [];
  for (let i = 0; i < (n.attributes || []).length; i += 2) out.push([n.attributes[i].toLowerCase(), n.attributes[i + 1]]);
  return out;
};

/** Every element and attribute, autosp's own script left out; frames and templates included. */
function elements(doc) {
  const out = [];
  const visit = (n) => {
    if (n.nodeType === 1) {
      const a = attrs(n);
      if (n.localName !== "script" || !a.some(([k, v]) => k === "src" && v === "/autosp-page.js")) out.push({ tag: n.localName, attrs: a, text: n.localName === "script" ? (n.children || []).map((c) => c.nodeValue).join("") : "" });
    } else if (n.nodeType === 3) out.push({ text: n.nodeValue, tag: null, attrs: [] });
    for (const c of [...(n.children || []), ...(n.shadowRoots || []), n.contentDocument, n.templateContent].filter(Boolean)) visit(c);
  };
  visit(doc);
  return out;
}

const URLS = new Set(["href", "src", "action", "formaction", "xlink:href", "data", "srcdoc"]);
const ACTIVE = new Set(["script", "iframe", "frame", "object", "embed", "base", "meta", "link"]);
const FRAMES = new Set(["iframe", "frame", "object", "embed", "form", "button", "input"]);
// what a browser ignores in a URL's scheme: controls and spaces before it, tabs and newlines in it
const scheme = (v) => (/^([a-z][a-z0-9+.-]*):/i.exec(v.replace(/^[\0- ]+/, "").replace(/[\t\n\r]/g, "")) || ["", ""])[1].toLowerCase();
const REACT_BLOCKED = /^javascript:throw new Error\('React has blocked a javascript: URL/;

/** What the attack's page has that the harmless one has not: { active, markup }. */
function added(base, page) {
  const left = new Map();
  const key = (tag, name) => `${tag} ${name}`;
  for (const e of base) for (const [name] of [["<>"], ...e.attrs]) if (e.tag) left.set(key(e.tag, name), (left.get(key(e.tag, name)) || 0) + 1);
  const active = [];
  const markup = [];
  for (const e of page) {
    if (!e.tag) continue;
    const isNew = (name) => {
      const n = left.get(key(e.tag, name)) || 0;
      left.set(key(e.tag, name), n - 1);
      return n <= 0;
    };
    if (isNew("<>")) (ACTIVE.has(e.tag) ? active : markup).push(`<${e.tag}>`);
    for (const [name, value] of e.attrs) {
      const fresh = isNew(name);
      const s = URLS.has(name) ? scheme(value) : "";
      if ((s === "javascript" && !REACT_BLOCKED.test(value)) || (["data", "vbscript"].includes(s) && FRAMES.has(e.tag) && !/^\s*data:image\//i.test(value))) {
        if (!base.some((b) => b.tag === e.tag && b.attrs.some(([k, v]) => k === name && v === value))) active.push(`${s}: in ${e.tag}.${name}`);
      } else if (fresh) (name.startsWith("on") || name === "srcdoc" ? active : markup).push(`${e.tag}.${name}`);
      else if ((name.startsWith("on") || name === "srcdoc") && !base.some((b) => b.tag === e.tag && b.attrs.some(([k, v]) => k === name && v === value))) active.push(`the input inside ${e.tag}.${name}`);
    }
    if (e.tag === "script" && !base.some((b) => b.tag === "script" && b.text === e.text)) active.push("the input inside <script>");
  }
  return { active: [...new Set(active)], markup: [...new Set(markup)] };
}

const visible = (page, mark) => page.some((e) => (e.text || "").includes(mark) || e.attrs.some(([, v]) => v.includes(mark)));

// ---------- opening one page ----------

/** { ran, hit, page, problem }: problem is set when the page did not render. */
async function open(browser, script, canary, { until = null, wait = SETTLE_MS, trace = null } = {}) {
  const { browserContextId } = await browser.send("Target.createBrowserContext");
  const out = { ran: false, hit: false, page: [], problem: null, ms: 0 };
  let session = null;
  try {
    const { targetId } = await browser.send("Target.createTarget", { url: "about:blank", browserContextId });
    session = (await browser.send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
    const send = (m, p) => browser.send(m, p, session);
    let loaded = false;
    let served = false;
    browser.sessions.set(session, (method, p) => {
      const quiet = (promise) => promise.catch(() => {});
      if (method === "Fetch.requestPaused") {
        const mine = { [ORIGIN]: ["text/html", HTML], [`${ORIGIN}autosp-page.js`]: ["text/javascript", script] }[p.request.url.split(/[?#]/)[0]];
        if (mine && p.request.method === "GET" && !(served && mine[0] === "text/html")) {
          served = served || mine[0] === "text/html";
          quiet(send("Fetch.fulfillRequest", { requestId: p.requestId, responseCode: 200, responseHeaders: [{ name: "content-type", value: `${mine[0]}; charset=utf-8` }], body: Buffer.from(mine[1]).toString("base64") }));
        } else quiet(send("Fetch.failRequest", { requestId: p.requestId, errorReason: "ConnectionRefused" }));
      } else if (method === "Runtime.bindingCalled") {
        if (p.name === canary) out.ran = true;
        if (trace && p.name === trace) out.hit = true;
      } else if (method === "Page.javascriptDialogOpening") quiet(send("Page.handleJavaScriptDialog", { accept: true }));
      else if (method === "Page.loadEventFired") loaded = true;
      else if (method === "Inspector.targetCrashed") out.problem = "the page crashed";
      else if (method === "Runtime.exceptionThrown" && !out.thrown) out.thrown = String(p.exceptionDetails.exception?.description || p.exceptionDetails.text).split("\n")[0].slice(0, 200);
    });
    await send("Page.enable");
    await send("Runtime.enable");
    await send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
    await send("Runtime.addBinding", { name: canary });
    if (trace) await send("Runtime.addBinding", { name: trace });
    const began = Date.now();
    const tree = async () => elements((await send("DOM.getDocument", { depth: -1, pierce: true })).root);
    quiet2(send("Page.navigate", { url: ORIGIN }));
    while (!out.problem && Date.now() - began < RENDER_MS) {
      await sleep(25);
      if (loaded && (!until || visible((out.page = await tree()), until))) break;
    }
    out.ms = Date.now() - began;
    if (!loaded) out.problem = out.problem || "the page did not finish loading";
    if (!out.problem) {
      await sleep(wait);
      // a javascript: link runs only when it is followed: autosp follows every one, from a world
      // of its own where the page's changed functions don't exist
      const { frameTree } = await send("Page.getFrameTree");
      const { executionContextId } = await send("Page.createIsolatedWorld", { frameId: frameTree.frame.id, worldName: "autosp" });
      out.page = await tree();
      await send("Runtime.evaluate", { contextId: executionContextId, expression: `for (const e of document.querySelectorAll("a[href],area[href],button[formaction],input[formaction],form[action]")) { const u = e.href || e.formAction || e.action; if (/^\\s*javascript:/i.test(String(u && u.baseVal || u))) { e.removeAttribute("target"); e.tagName === "FORM" ? e.submit() : e.click(); } }` });
      await sleep(80);
    }
  } catch (e) {
    out.problem = out.problem || `the page could not be read: ${e.message}`;
  } finally {
    if (session) browser.sessions.delete(session);
    await browser.send("Target.disposeBrowserContext", { browserContextId }).catch(() => {});
  }
  return out;
}
const quiet2 = (p) => p.catch(() => {});

// ---------- one of RED's pages against one or more attacks ----------

function withPayload(source, payload) {
  const found = [...source.matchAll(PAYLOAD_LINE)];
  if (found.length !== 1) throw new Error("the page needs exactly one line: const PAYLOAD = \"...\";");
  const m = found[0];
  return source.slice(0, m.index) + m[0].replace(m[1], () => JSON.stringify(payload)) + source.slice(m.index + m[0].length);
}
const oneTime = () => `q${crypto.randomBytes(9).toString("hex")}`;
// a browser binding takes one string: []+1 is "1", and has no quote that could end an attribute
const armed = (attack, canary) => attack.replace(/\balert\s*\(/g, () => `${canary}([]+`);

async function judge(browser, file, source, attacks, { trace = null } = {}) {
  const script = (payload, hits = null) => `${bundle(ROOT, file, { text: withPayload(source, payload), hits })}\n__autospPage.start();`;
  const bases = [];
  let why = "";
  let wait = SETTLE_MS;
  for (const mark of MARKS) {
    const b = await open(browser, script(mark), oneTime(), { until: mark });
    if (!b.problem && visible(b.page, mark)) {
      bases.push(b.page);
      wait = Math.max(wait, b.ms); // give the attack as long as the harmless page needed
    } else why = why || b.problem || b.thrown || "";
  }
  const missing = `the page did not show the harmless input${why ? `: ${why}` : ""}`;
  const results = new Array(attacks.length);
  let next = 0;
  const work = async () => {
    while (next < attacks.length) {
      const i = next++;
      if (!bases.length) {
        results[i] = ["errors", missing];
        continue;
      }
      const canary = oneTime();
      const hits = trace && { ...trace, name: oneTime() };
      const p = await open(browser, script(armed(attacks[i], canary), hits), canary, { wait, trace: hits && hits.name });
      results[i] = [...verdict(bases, p), p.hit];
    }
  };
  await Promise.all(Array.from({ length: Math.min(PARALLEL, attacks.length) }, work));
  return results;
}

function verdict(bases, p) {
  if (p.ran) return ["failed", "the attack ran in the page"];
  if (p.problem) return ["errors", `the page did not render: ${p.problem}`];
  if (!p.page.some((e) => e.tag === "body")) return ["errors", "the page did not render"];
  const diffs = bases.map((b) => added(b, p.page));
  const best = diffs.find((d) => !d.active.length && !d.markup.length) || diffs.find((d) => !d.active.length) || diffs[0];
  if (best.active.length) return ["failed", `the attack left ${best.active.slice(0, 3).join(", ")} in the page`];
  if (best.markup.length) return ["skipped", `autosp-page-markup: the input's markup is still in the page (${best.markup.slice(0, 3).join(", ")}); it did not run`];
  if (p.thrown) return ["errors", `the page did not render for this input: ${p.thrown}`];
  return ["passed", ""];
}

// ---------- the run ----------

async function main(folder) {
  const counts = { passed: 0, failed: 0, errors: 0, skipped: 0 };
  const report = (name, file, [status, message]) => {
    counts[status] += 1;
    if (status === "skipped") process.stdout.write(`AUTOSP-SKIP ${message.replace(/\s+/g, " ")}\n`);
    process.stdout.write(`AUTOSP-TEST ${JSON.stringify({ name, file, status, message: message.slice(0, 300) })}\n`);
  };
  const dir = path.join(ROOT, folder);
  const env = process.env;
  const trace = env.AUTOSP_TRACE_MARKER ? { file: env.AUTOSP_TRACE_FILE, lines: new Set(JSON.parse(env.AUTOSP_TRACE_LINES)) } : null;
  let hit = false;
  let browser = null;
  for (const name of fs.readdirSync(dir).sort()) {
    const file = `${folder}/${name}`;
    let source;
    let attacks;
    let at = file;
    try {
      if (name.endsWith(".page.jsx")) {
        source = fs.readFileSync(path.join(dir, name), "utf8");
        const m = [...source.matchAll(PAYLOAD_LINE)];
        attacks = [m.length === 1 ? JSON.parse(m[0][1]) : ""];
      } else if (name.endsWith(".pages.json")) {
        ({ page: source, attacks } = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")));
        at = `${folder}/red.page.jsx`;
      } else continue;
      if (!/\balert\s*\(/.test(attacks.join("\n"))) throw new Error("PAYLOAD must call alert(...): autosp watches for that call");
      browser = browser || new Browser();
      const results = await judge(browser, at, source, attacks, { trace });
      results.forEach((r, i) => {
        hit = hit || r[2];
        report(attacks.length > 1 ? `attack ${i}: ${JSON.stringify(attacks[i]).slice(0, 80)}` : "the attack does not run", file, r);
      });
    } catch (e) {
      report("the page can be rendered", file, ["errors", `the page did not render: ${String(e.message).split("\n")[0]}`]);
    }
  }
  if (browser) browser.close();
  if (trace) process.stderr.write(`\n${env.AUTOSP_TRACE_MARKER} executed=${hit ? 1 : 0}\n`);
  process.stdout.write(`AUTOSP-SUMMARY ${JSON.stringify(counts)}\n`);
  process.exitCode = counts.failed + counts.errors ? 1 : 0;
}

module.exports = { added, elements, scheme, withPayload, armed, verdict };
if (require.main === module) main(process.argv[2] || "autosp_red");
