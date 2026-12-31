'use strict';
const fs = require('fs');
const path = require('path');
const { fileURLToPath } = require('url');
const { isPromise } = require('util').types;
const { K } = require('./probe');
const { openSync, writeSync, closeSync, mkdirSync, unlinkSync } = fs;

const SHAPE = /\|file([2-9]?)(\.\w+)?$/;
const FOLDER = '.files';
const LIVE = 32;
const RUNS = /^(js|cjs|mjs|jsx|ts|cts|mts|tsx|node|map|wasm|exe|md|lock|png|jpe?g)$/i;
const MOST = 6;

function keep(out, id) {
  const dir = path.join(out, FOLDER) + path.sep;
  const live = [];
  let made = false;
  K.files = dir;
  K.feed = (bytes, ext) => {
    let h = 2166136261;
    for (const b of bytes) h = Math.imul(h ^ b, 16777619) >>> 0;
    const file = `${dir}${id}-${h}${ext}`;
    const at = live.indexOf(file);
    if (at >= 0) { live.push(...live.splice(at, 1)); return file; }
    if (!made) { mkdirSync(dir, { recursive: true }); made = true; }
    const fd = openSync(file, 'w');
    try { if (bytes.length) writeSync(fd, bytes); } finally { closeSync(fd); }
    live.push(file);
    if (live.length > LIVE) { const old = live.shift(); try { unlinkSync(old); } catch (e) {} }
    return file;
  };
}

function ours(p) {
  if (!K.files || typeof p !== 'string') return false;
  try { return path.resolve(p.startsWith('file:') ? fileURLToPath(p) : p).startsWith(K.files); } catch (e) { return false; }
}

function kinds(sources, names) {
  const seen = new Map();
  const add = (ext) => { if (!RUNS.test(ext)) seen.set(ext, (seen.get(ext) || 0) + 1); };
  for (const s of sources) {
    for (const m of s.matchAll(/['"`]\.([a-z][a-z0-9]{0,6})['"`]/gi)) add(m[1]);
    for (const m of s.matchAll(/\\\.([a-z][a-z0-9]{1,6})(?=\$|\||\))/gi)) add(m[1]);
  }
  for (const n of names) if (/^\.[a-z][a-z0-9]{0,6}$/i.test(path.extname(n))) add(path.extname(n).slice(1));
  return [...seen].sort((a, b) => b[1] - a[1]).slice(0, MOST).map(([ext]) => `.${ext}`);
}

function given(f, first, n, callback) {
  if (n < 2) return f(first);
  let answer;
  const heard = new Promise((ok, no) => { answer = (e, v) => (e instanceof Error ? no(e) : ok(v === undefined ? e : v)); });
  heard.catch(() => {});
  const told = callback(n - 1);
  const out = f(first, ...Array.from({ length: n - 2 }, () => ({})), (...a) => { told(...a); answer(...a); });
  if (out !== undefined && (isPromise(out) || !out || typeof out.then !== 'function')) return out;
  K.heard = heard;
  return heard;
}

function script(ext) {
  return {
    head: ["import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';", "import { tmpdir } from 'node:os';", "import { dirname, join } from 'node:path';"],
    lines: [`const file = join(mkdtempSync(join(tmpdir(), 'fz-')), 'input${ext}');`, 'writeFileSync(file, bytes);', "process.on('exit', () => rmSync(dirname(file), { recursive: true, force: true }));"],
  };
}

const MADE = /const bytes = Buffer\.from\('([0-9a-f]*)', 'hex'\);|const file = join\(mkdtempSync\(.*'input(\.\w+)?'\);\n *writeFileSync\(file, bytes\);\n.*rmSync\(dirname\(file\).*/g;
function ready(body, make) {
  let hex = '', n = 0;
  return body.replace(MADE, (m, bytes, ext) => {
    if (bytes !== undefined) { hex = bytes; return m; }
    return `const file = ${JSON.stringify(make(`.check-${n++}${ext || ''}`, Buffer.from(hex, 'hex')))};`;
  });
}

module.exports = { SHAPE, FOLDER, keep, ours, kinds, given, script, ready };
