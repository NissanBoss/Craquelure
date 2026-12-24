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
  const tries = [pickExport(pkg.exports), typeof pkg.main === 'string' ? pkg.main : null, 'index.js', 'index.cjs', 'index.mjs', typeof pkg.module === 'string' ? pkg.module : null, typeof pkg.bin === 'string' ? pkg.bin : pkg.bin && typeof pkg.bin === 'object' ? Object.values(pkg.bin).find((x) => typeof x === 'string') : null, pkg.exports && typeof pkg.exports === 'object' ? Object.values(pkg.exports).map(pickExport).find((x) => /\.[cm]?js$/.test(x || '')) : null];
  for (const t of tries) {
    if (!t) continue;
    for (const f of [t, `${t}.js`, `${t}.cjs`, path.join(t, 'index.js')]) {
      const p = path.join(full, f);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return { dir: full, entry: p, name: pkg.name || path.basename(full), pkg };
    }
  }
  throw new Error(`no entry point found in ${full}; pass the file itself`);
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

module.exports = { locate, load, harness, openDirs, missingName, real, pickExport };
