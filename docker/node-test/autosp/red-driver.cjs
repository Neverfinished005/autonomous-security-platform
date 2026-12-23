"use strict";
// autosp's driver for RED's tests (Task 101; split out of sqli-oracle.cjs, Task 100 D-104). Every
// Node Gate 2 rule runs RED's test through it: RED's source is compiled as RED's own file, with a
// stand-in node:test (its tests are just called, hooks in order) and an assert that never fails,
// so only what the rule captures decides. RED's own failures are ignored here.
const Module = require("node:module");
const path = require("node:path");
const nodeTest = require("node:test");

// ---------- RED's test, with nothing that can fail ----------

function inertAssert() {
  const calls = (fn) => {
    if (typeof fn !== "function") return undefined;
    try {
      const out = fn();
      if (out && typeof out.then === "function") return out.then(() => undefined, () => undefined);
    } catch {
      // assert.throws: the call still runs; its outcome is ignored
    }
    return undefined;
  };
  const awaits = async (fn) => {
    try {
      await (typeof fn === "function" ? fn() : fn);
    } catch {
      // assert.rejects
    }
  };
  const special = { throws: calls, doesNotThrow: calls, rejects: awaits, doesNotReject: awaits };
  const target = function () {};
  const proxy = new Proxy(target, {
    apply: () => undefined,
    get: (_, key) => {
      if (key === "strict" || key === "default") return proxy;
      if (key === "AssertionError") return require("node:assert").AssertionError;
      return special[key] || (() => undefined);
    },
  });
  return proxy;
}

function fakeTest() {
  const tests = [];
  const hooks = { before: [], after: [], beforeEach: [], afterEach: [] };
  const ctx = () => {
    const t = {
      name: "autosp",
      signal: new AbortController().signal,
      skip() {},
      todo() {},
      diagnostic() {},
      plan() {},
      runOnly() {},
      mock: nodeTest.mock,
      assert: inertAssert(),
      before: (fn) => hooks.before.push(fn),
      after: (fn) => hooks.after.push(fn),
      beforeEach: (fn) => hooks.beforeEach.push(fn),
      afterEach: (fn) => hooks.afterEach.push(fn),
      test: (...args) => define(...args),
    };
    return t;
  };
  const define = (...args) => {
    const fn = args.find((a) => typeof a === "function");
    const opts = args.find((a) => a && typeof a === "object") || {};
    if (fn && !opts.skip && !opts.todo) tests.push(fn);
    return Promise.resolve();
  };
  const suite = (...args) => {
    const fn = args.find((a) => typeof a === "function");
    if (fn) fn(ctx());
    return Promise.resolve();
  };
  const api = Object.assign(define, {
    test: define, it: define, describe: suite, suite,
    before: (fn) => hooks.before.push(fn), after: (fn) => hooks.after.push(fn),
    beforeEach: (fn) => hooks.beforeEach.push(fn), afterEach: (fn) => hooks.afterEach.push(fn),
    mock: nodeTest.mock,
  });
  api.default = api;
  api.it.skip = api.test.skip = () => Promise.resolve();
  api.it.todo = api.test.todo = () => Promise.resolve();
  api.it.only = api.test.only = define;
  api.describe.skip = () => Promise.resolve();
  return { api, tests, hooks, ctx };
}

const quiet = async (fn, ...args) => {
  try {
    await fn(...args);
  } catch {
    // RED's own failures don't decide anything here
  }
};

// Runs RED's test once with `source` (RED's file, its PAYLOAD replaced). `reset` runs first (a rule
// clears its log); `wrap(id, exports)` may replace what a require() of the repo's own code returns.
async function drive(source, file, { reset = () => {}, wrap = (id, exports) => exports } = {}) {
  const { api, tests, hooks, ctx } = fakeTest();
  const assert = inertAssert();
  const mod = new Module(file, module);
  mod.filename = file;
  mod.paths = Module._nodeModulePaths(path.dirname(file));
  const realRequire = mod.require.bind(mod);
  mod.require = (id) => {
    if (id === "node:test" || id === "test") return api;
    if (/^(node:)?assert(\/strict)?$/.test(id)) return assert;
    const exports = realRequire(id);
    return id.startsWith(".") || id.startsWith("/") ? wrap(id, exports) : exports;
  };
  reset();
  await quiet(async () => mod._compile(source, file));
  for (const fn of hooks.before) await quiet(fn, ctx());
  for (const fn of tests) {
    for (const hook of hooks.beforeEach) await quiet(hook, ctx());
    await quiet(fn, ctx());
    for (const hook of hooks.afterEach) await quiet(hook, ctx());
  }
  for (const fn of hooks.after) await quiet(fn, ctx());
  await new Promise((ok) => setTimeout(ok, 50)); // callbacks and promise rejections land
}

module.exports = { drive, inertAssert, fakeTest, quiet };
