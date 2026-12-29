'use strict';
const fs = require('fs');
const path = require('path');
const Module = require('module');
const { pathToFileURL } = require('url');

function pickExport(x) {
  if (typeof x === 'string') return x;
  if (!x || typeof x !== 'object') return null;
  if (Array.isArray(x)) return x.map(pickExport).find(Boolean) || null;
  if ('.' in x) return pickExport(x['.']);
  return ['node', 'require', 'import', 'module', 'default'].map((k) => pickExport(x[k])).find(Boolean) || null;
}

function real(p) {
  try { return fs.realpathSync(p); } catch (e) {
    const up = path.dirname(p);
    return up === p ? p : path.join(real(up), path.basename(p));
  }
}

function locate(spec) {
  const full = real(path.resolve(spec));
  if (!fs.statSync(full).isDirectory()) return { dir: path.dirname(full), entry: full, name: path.basename(full).replace(/\.[cm]?js$/, ''), pkg: {} };
  let pkg = {};
  try { pkg = JSON.parse(fs.readFileSync(path.join(full, 'package.json'), 'utf8')); } catch (e) {}
  const name = pkg.name || path.basename(full);
  const tries = [pickExport(pkg.exports), typeof pkg.main === 'string' ? pkg.main : null, 'index.js', 'index.cjs', 'index.mjs', typeof pkg.module === 'string' ? pkg.module : null];
  for (const t of tries) {
    const p = t && fileAt(full, t);
    if (p) return { dir: full, entry: p, name, pkg };
  }
  const [cmd] = commands(full, pkg);
  if (cmd) return { dir: full, entry: cmd.file, name, pkg, command: true };
  const [sub] = subpaths(full, pkg).open;
  if (sub) return { dir: full, entry: sub.file, name, pkg, spec: name + sub.at };
  throw new Error(`no entry point found in ${full}; pass the file itself`);
}

function fileAt(dir, t) {
  for (const f of [t, `${t}.js`, `${t}.cjs`, path.join(t, 'index.js')]) {
    const p = path.join(dir, f);
    if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
  }
  return null;
}

function commands(dir, pkg) {
  const bin = typeof pkg.bin === 'string' ? { [String(pkg.name || path.basename(dir)).split('/').pop()]: pkg.bin } : pkg.bin && typeof pkg.bin === 'object' ? pkg.bin : {};
  const out = [];
  for (const [name, t] of Object.entries(bin)) {
    const file = typeof t === 'string' ? fileAt(dir, t) : null;
    if (file && !out.some((c) => c.file === file) && /\.[cm]?js$|^[^.]+$/.test(path.basename(file))) out.push({ name, file, at: path.relative(dir, file).replace(/\\/g, '/') });
  }
  return out;
}

const PATCHES = /(^|\/)(register|polyfills?|shims?|auto|setup|install|globals?|hooks?|preload|loader|cli|bin|jest|vitest|mocha|test|tests)(?=[/.-]|$)/i;
const MAX_SUBS = 40;

function starred(dir, key, t) {
  const [head, tail] = t.split('*');
  const [before, after] = key.split('*');
  const base = path.join(dir, head.slice(0, head.lastIndexOf('/') + 1));
  const out = [];
  const go = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list) {
      if (e.name === 'node_modules' || e.name[0] === '.') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 4) go(p, depth + 1); continue; }
      const rel = `./${path.relative(dir, p).replace(/\\/g, '/')}`;
      if (rel.startsWith(head) && rel.endsWith(tail) && rel.length > head.length + tail.length) out.push([before + rel.slice(head.length, rel.length - tail.length) + after, rel]);
    }
  };
  go(base, 0);
  return out;
}

function subpaths(dir, pkg) {
  const map = pkg.exports;
  const open = [], shut = [];
  if (!map || typeof map !== 'object' || Array.isArray(map) || !Object.keys(map).some((k) => k[0] === '.')) return { open, shut };
  const all = [];
  const closed = Object.keys(map).filter((k) => map[k] === null).map((k) => k.split('*')[0]);
  for (const k of Object.keys(map).sort((a, b) => a.includes('*') - b.includes('*'))) {
    const t = k === '.' ? null : pickExport(map[k]);
    if (!t || t.split('*').length > 2 || k.split('*').length !== t.split('*').length) continue;
    if (k.includes('*')) all.push(...starred(dir, k, t).filter(([x]) => !(x in map) && !closed.some((c) => c.length >= k.indexOf('*') && x.startsWith(c)))); else all.push([k, t]);
  }
  const files = new Set();
  for (const [k, t] of all) {
    const file = /\.[cm]?js$/.test(t) ? fileAt(dir, t) : null;
    if (!file || files.has(file)) continue;
    files.add(file);
    if (PATCHES.test(k)) shut.push({ at: k.slice(1), why: 'its name says it acts when loaded' });
    else if (open.length >= MAX_SUBS) shut.push({ at: k.slice(1), why: `only the first ${MAX_SUBS} are opened` });
    else open.push({ at: k.slice(1), file });
  }
  return { open, shut };
}

function unread(dir, seen) {
  const out = [];
  const go = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 8 && !/^(node_modules|\..*|tests?|__tests__|specs?|examples?|docs?|bench(marks?)?|coverage|fixtures|fuzz-out)$/i.test(e.name)) go(p, depth + 1); }
      else if (/\.[cm]?js$/.test(e.name) && !/\.(min|test|spec|config)\.[cm]?js$/.test(e.name) && !seen.has(p)) out.push(path.relative(dir, p).replace(/\\/g, '/'));
    }
  };
  go(dir, 0);
  return out;
}

function load(entry) {
  try { return require(entry); }
  catch (e) {
    if (e && (e.code === 'ERR_REQUIRE_ESM' || e.code === 'ERR_REQUIRE_ASYNC_MODULE' || /import statement|Unexpected token 'export'/.test(e.message))) return import(pathToFileURL(entry).href);
    throw e;
  }
}

async function harness(file) {
  const ns = await load(file);
  return ns && typeof ns.run !== 'function' && ns.default ? ns.default : ns;
}

const byPath = (r) => /^(\.{1,2}([\\/]|$)|[\\/]|[A-Za-z]:)/.test(r);
let opened = false;

function openDirs() {
  if (opened) return;
  opened = true;
  const resolve = Module._resolveFilename;
  Module._resolveFilename = function (request, parent, ...rest) {
    try { return resolve.call(this, request, parent, ...rest); }
    catch (e) {
      if (!e || e.code !== 'MODULE_NOT_FOUND' || typeof request !== 'string' || !byPath(request)) throw e;
      const dir = path.resolve(parent && parent.filename ? path.dirname(parent.filename) : process.cwd(), request);
      if (!fs.existsSync(path.join(dir, 'package.json'))) throw e;
      try { return locate(dir).entry; } catch (x) { throw e; }
    }
  };
}

function missingName(e) {
  const m = /Cannot find (?:module|package) '([^']+)'/.exec(String(e && e.message));
  if (!m) return null;
  const name = m[1].replace(/[\\/]+$/, '');
  if (!byPath(name)) return { name, installed: false };
  const at = /node_modules[\\/]((?:@[^\\/]+[\\/])?[^\\/]+)$/.exec(name);
  return { name, path: true, pkg: at ? at[1].replace(/\\/g, '/') : null, installed: fs.existsSync(name) };
}

module.exports = { locate, commands, subpaths, unread, load, harness, openDirs, missingName, real, pickExport };
