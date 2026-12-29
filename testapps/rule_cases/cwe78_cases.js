"use strict";
// Cases for src/autosp/verifier/rules/javascript/cwe78.yml (Task 101): `// ruleid:` marks the next
// line as a required hit, `// ok:` as a line that must stay quiet.
const cp = require("node:child_process");
const { exec, execSync, execFile, execFileSync, spawn, spawnSync, fork } = cp;
const express = require("express");
const app = express();

function shellInline(path) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`wc -w ${path}`);
}

function shellVariable(path) {
  const cmd = "wc -w " + path;
  // ruleid: autosp.cwe78.js-command-built-from-input
  exec(cmd, () => {});
}

function memberInline(dir) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  cp.exec("ls " + dir, () => {});
}

const memberVariable = async (name) => {
  const line = `grep ${name} /etc/hosts`;
  // ruleid: autosp.cwe78.js-command-built-from-input
  return cp.execSync(line);
};

function programInline(tool) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execFileSync(tool, ["--version"]);
}

function programVariable(tool) {
  const bin = tool;
  // ruleid: autosp.cwe78.js-command-built-from-input
  spawn(bin, []);
}

function forked(modulePath) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  fork(modulePath);
}

function shDashCInline(path) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return spawnSync("sh", ["-c", "wc -w " + path]);
}

function shDashCVariable(path) {
  const script = `wc -w ${path}`;
  // ruleid: autosp.cwe78.js-command-built-from-input
  return cp.execFileSync("/bin/bash", ["-c", script]);
}

function shellTrueInline(path) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execFileSync("wc", ["-w", path], { shell: true });
}

function shellTrueVariable(path) {
  const args = ["-w", path];
  // ruleid: autosp.cwe78.js-command-built-from-input
  return spawnSync("wc", args, { encoding: "utf8", shell: true });
}

app.get("/count", (req, res) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  res.send(execSync("wc -w " + req.query.file));
});

function shellQuote(s) {
  return `'${String(s).replace(/'/g, `'"'"'`)}'`;
}

function argv(path) {
  // ok: autosp.cwe78.js-command-built-from-input
  return execFileSync("wc", ["-w", "--", path]);
}

function argvSpawn(path) {
  // ok: autosp.cwe78.js-command-built-from-input
  return spawnSync("wc", ["-w", "--", path], { encoding: "utf8" });
}

function quoted(path) {
  // ok: autosp.cwe78.js-command-built-from-input
  return execSync(`wc -w -- ${shellQuote(path)}`);
}

function numeric(n) {
  // ok: autosp.cwe78.js-command-built-from-input
  return execSync("head -n " + Number(n) + " /etc/hosts");
}

function regexExec(text) {
  const re = /a(b)/;
  // ok: autosp.cwe78.js-command-built-from-input
  return re.exec(text) || /c/.exec(text);
}

function constant() {
  // ok: autosp.cwe78.js-command-built-from-input
  return execSync("ls");
}

module.exports = {
  shellInline, shellVariable, memberInline, memberVariable, programInline, programVariable,
  forked, shDashCInline, shDashCVariable, shellTrueInline, shellTrueVariable, argv, argvSpawn,
  quoted, numeric, regexExec, constant,
};

// Parameters taken apart where they are declared (D-208)
const apart78x1 = ({ dir, name }) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x2 = ({ dir, ...name }) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x3 = ({ name = 'main' }) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x4 = ({ name } = {}) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x5 = ({ where: { name } }) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x6 = ([name]) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
const apart78x7 = (...name) => {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
};
function apart78fn({ dir: name }) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return execSync(`git fetch ${name}`);
}
const apart78ok = ({ dir, name }) => {
  const fixed = 'x';
  // ok: autosp.cwe78.js-command-built-from-input
  return execFileSync('git', ['fetch', fixed, '--', name]);
};

// A command put together here and started elsewhere (D-209)
function buildDumpCommand(options) {
  const { user, database } = options;
  let command = 'mysqldump';
  if (user) command += ` -u${user}`;
  command += ` ${database}`;
  // ruleid: autosp.cwe78.js-command-text-from-input
  return command;
}
function listCommand({ dir }) {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return `ls -l "${dir}"`;
}
function removeCmd(file) {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return 'rm -f ' + file;
}
function copyCommand(from, to) {
  const cmd = `cp ${from} ${to}`;
  // ruleid: autosp.cwe78.js-command-text-from-input
  return cmd;
}
function pingCommand(host, count = 1) {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return `ping -c ${count} ${host}`;
}
function tailCommand(opts) {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return 'tail -n 5 ' + opts.file;
}
function tarCommand(...paths) {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return `tar cf - ${paths.join(' ')}`;
}
const killCommand = (pid) => {
  // ruleid: autosp.cwe78.js-command-text-from-input
  return `kill ${pid}`;
};
function quotedCommand(dir) {
  // ok: autosp.cwe78.js-command-text-from-input
  return `ls -l -- ${shellQuote(dir)}`;
}
function argvCommand(dir) {
  // ok: autosp.cwe78.js-command-text-from-input
  return ['ls', '-l', '--', dir];
}
function describe(name) {
  // ok: autosp.cwe78.js-command-text-from-input
  return `hello ${name}`;
}
function shellLibrary(shell, file) {
  // ruleid: autosp.cwe78.js-command-built-from-input
  return shell.exec(`ffmpeg -i "${file}" out.wav`);
}
