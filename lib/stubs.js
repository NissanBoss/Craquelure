'use strict';
const Module = require('module');
const { K } = require('./probe');
const { parse, walk, available } = require('./instrument');
const { CANARY } = require('./payloads');

const DRIVERS = new Set(['mysql', 'mysql2', 'mysql2/promise', 'pg', 'pg-promise', 'sqlite3', 'better-sqlite3', 'mssql', 'tedious', 'oracledb', 'mariadb', 'postgres']);
const QUERY = /^(query|execute|raw|run|get|all|each|exec|prepare|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)$/;

const SAME = {
  'safe-buffer': () => require('buffer'), 'buffer/': () => require('buffer'), 'readable-stream': () => require('stream'),
  'graceful-fs': () => require('fs'), 'fs-extra': () => Object.assign({}, require('fs').promises, require('fs')),
  inherits: () => require('util').inherits, 'object-assign': () => Object.assign, isarray: () => Array.isArray, 'string_decoder/': () => require('string_decoder'),
  'cross-spawn': () => { const cp = require('child_process'); return Object.assign((...a) => cp.spawn(...a), { spawn: (...a) => cp.spawn(...a), sync: (...a) => cp.spawnSync(...a) }); },
  'es6-promise': () => ({ Promise, polyfill() {} }), 'any-promise': () => Promise, 'pinkie-promise': () => Promise,
  debug: () => Object.assign(() => Object.assign(() => {}, { enabled: false, extend: () => () => {} }), { enable() {}, disable() {}, enabled: () => false }),
  once: () => (f) => { let done = false, v; return (...a) => { if (!done) { done = true; v = f(...a); } return v; }; },
  uuid: () => ({ v4: () => require('crypto').randomUUID() }), 'string-to-stream': () => (s) => require('stream').Readable.from([s]),
  pify: () => (f) => require('util').promisify(f), mkdirp: () => Object.assign((p, cb) => { if (typeof cb === 'function') setImmediate(cb); return Promise.resolve(); }, { sync() {} }),
};

function sqlInjected(q) {
  let i = 0;
  while (i < q.length) {
    const ch = q[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      for (i++; i < q.length; i++) {
        if (q[i] === '\\' && ch === "'") { i++; continue; }
        if (q[i] === ch) { if (q[i + 1] === ch) { i++; continue; } break; }
      }
      i++;
      continue;
    }
    if (q.startsWith('/*', i)) { const e = q.indexOf('*/', i); i = e < 0 ? q.length : e + 2; continue; }
    if (q.startsWith('--', i)) { const e = q.indexOf('\n', i); i = e < 0 ? q.length : e + 1; continue; }
    if (q.startsWith(CANARY, i)) return true;
    i++;
  }
  return false;
}

function touch() {
  if (!K.active || K.stubbed) return;
  K.stubbed = true;
  if (K.mark) Atomics.store(K.mark, 2, 1);
}

const PRIMITIVE = { toString: () => '', valueOf: () => 0, toJSON: () => null };

let chain = 0;
const LISTEN = /\.(on|once|off|addListener|prependListener|removeListener|pipe|subscribe|then|catch|finally)$/;

function stub(name, hit, depth = 0) {
  const kept = new Map();
  const driver = DRIVERS.has(name.split('.')[0]);
  const asked = (args) => {
    touch();
    const q = args[0] && typeof args[0] === 'object' ? args[0].sql || args[0].text : args[0];
    if (driver && QUERY.test(name.split('.').pop()) && typeof q === 'string') K.reach('sql', name, q);
    if (driver && QUERY.test(name.split('.').pop()) && typeof q === 'string' && !K.verbatim(q) && sqlInjected(q.toLowerCase())) hit('sql', name, `${name} would run: ${q.slice(0, 300)}`);
    const cb = args[args.length - 1];
    if (typeof cb === 'function' && depth > 0 && chain < 4 && !LISTEN.test(name)) {
      const at = chain + 1;
      setImmediate(() => {
        chain = at;
        try { cb(null, driver ? [] : again()); } catch (e) {} finally { chain = 0; }
      });
    }
    return again();
  };
  const again = () => depth > 4 ? null : stub(`${name}()`, hit, depth + 1);
  const target = function () {};
  return new Proxy(target, {
    get(t, k) {
      if (k === '__esModule') return false;
      if (k === 'prototype') return t.prototype;
      if (k === Symbol.toPrimitive) return () => '';
      if (k === Symbol.iterator) return function* () {};
      if (typeof k === 'symbol' || k === 'then' || k === 'length') return k === 'length' ? 0 : undefined;
      if (k in PRIMITIVE) return PRIMITIVE[k];
      if (k === 'default' && depth === 0) return kept.get('default') || (kept.set('default', stub(name, hit, 0)), kept.get('default'));
      touch();
      if (!kept.has(k)) kept.set(k, depth > 4 ? undefined : stub(`${name}.${k}`, hit, depth + 1));
      return kept.get(k);
    },
    set(t, k, v) { kept.set(k, v); return true; },
    apply(t, self, args) { return asked(args); },
    construct(t, args) { const r = asked(args); return r === null ? {} : r; },
  });
}

const bare = (r) => /^(@[\w.~-]+\/)?[\w.~-]+(\/.*)?$/.test(r) && !/^[A-Za-z]:/.test(r);
const made = new Map();
const missing = new Set();

function standIn(request, hit) {
  if (!made.has(request)) {
    const same = SAME[request];
    if (!DRIVERS.has(request)) missing.add(request);
    made.set(request, same ? same() : stub(request, hit));
  }
  return made.get(request);
}

function imported(src, request) {
  const names = new Set();
  if (!available()) return names;
  let ast;
  try { ast = parse(src, 'module'); } catch (e) { return names; }
  walk(ast, (n) => {
    if ((n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration') && n.source && n.source.value === request) {
      for (const s of n.specifiers) { const x = s.type === 'ImportSpecifier' ? s.imported : s.type === 'ExportSpecifier' ? s.local : null; if (x && x.name && x.name !== 'default') names.add(x.name); }
    }
  }, null, null);
  return names;
}

function needed(request, pkg) {
  const name = request.split('/').slice(0, request.startsWith('@') ? 2 : 1).join('/');
  const meta = (pkg.peerDependenciesMeta || {})[name];
  if ((pkg.optionalDependencies || {})[name] || (meta && meta.optional)) return false;
  const listed = { ...pkg.dependencies, ...pkg.peerDependencies };
  return !Object.keys(listed).length || name in listed;
}

function install(inside, hit, pkg = {}) {
  const load = Module._load;
  Module._load = function (request, parent, ...r) {
    const ours = parent && parent.filename && inside(parent.filename);
    if (ours && DRIVERS.has(request)) return standIn(request, hit);
    try { return load.call(this, request, parent, ...r); }
    catch (e) {
      if (!ours || !e || e.code !== 'MODULE_NOT_FOUND' || !bare(request) || !needed(request, pkg) || !String(e.message).includes(`'${request}'`)) throw e;
      return standIn(request, hit);
    }
  };
  if (typeof Module.registerHooks !== 'function') return;
  const fs = require('fs');
  const { fileURLToPath } = require('url');
  globalThis.__fzstub = (r) => standIn(r, hit);
  Module.registerHooks({
    resolve(request, context, next) {
      const from = context.parentURL && context.parentURL.startsWith('file:') ? fileURLToPath(context.parentURL) : null;
      const esm = from && inside(from) && (context.conditions || []).includes('import');
      const fake = () => {
        const names = imported(fs.readFileSync(from, 'utf8'), request);
        return { url: `fzstub:${encodeURIComponent(request)}?${[...names].join(',')}`, format: 'module', shortCircuit: true };
      };
      if (esm && DRIVERS.has(request)) return fake();
      try { return next(request, context); }
      catch (e) {
        if (!esm || !bare(request) || !needed(request, pkg) || (e.code !== 'ERR_MODULE_NOT_FOUND' && e.code !== 'MODULE_NOT_FOUND')) throw e;
        return fake();
      }
    },
    load(url, context, next) {
      if (!url.startsWith('fzstub:')) return next(url, context);
      const [name, names] = url.slice(7).split('?');
      const list = names ? names.split(',') : [];
      const source = `const m = globalThis.__fzstub(${JSON.stringify(decodeURIComponent(name))});\nexport default m;\n` + list.map((n) => `const ${n}_ = m.${n};\nexport { ${n}_ as ${n} };\n`).join('');
      return { format: 'module', source, shortCircuit: true };
    },
  });
}

module.exports = { install, missing, sqlInjected, DRIVERS };
