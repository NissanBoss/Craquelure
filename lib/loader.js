'use strict';
const Module = require('module');
const { fileURLToPath } = require('url');
const { instrument, Table, available } = require('./instrument');
const { K, MAX_EDGES } = require('./probe');

const obfuscated = (src) => { const m = src.match(/\b_0x[0-9a-f]{4,8}\b/g); return !!m && m.length > 100 && m.length * 200 > src.length; };

function install(accept, maxEdges = MAX_EDGES) {
  const table = new Table();
  const skipped = [];
  const loaded = [];
  const done = new Map();
  if (!available()) return { table, skipped, loaded, on: false };
  K.sites = table.sites;
  K.cases = table.cases;

  const transform = (src, file, sourceType) => {
    if (typeof src !== 'string' || !accept(file)) return src;
    if (obfuscated(src)) { table.blind = true; skipped.push(`${file}: obfuscated, and such code breaks when it is changed`); return src; }
    const had = K.again && done.get(file);
    if (had && had.src === src) return had.out;
    try {
      const out = instrument(src, file, table, { sourceType, maxEdges });
      loaded.push(file);
      done.set(file, { src, out });
      return out;
    } catch (e) {
      skipped.push(`${file}: ${e.message}`);
      return src;
    }
  };

  const compile = Module.prototype._compile;
  Module.prototype._compile = function (content, filename, format) {
    const src = format === 'module' ? content : transform(content, filename, format === 'commonjs' ? 'script' : undefined);
    return compile.call(this, src, filename, format);
  };

  if (typeof Module.registerHooks === 'function') {
    Module.registerHooks({
      load(url, context, next) {
        const r = next(url, context);
        if (r.format !== 'module' || !r.source || !url.startsWith('file:')) return r;
        const src = typeof r.source === 'string' ? r.source : Buffer.from(r.source).toString('utf8');
        return { ...r, source: transform(src, fileURLToPath(url), 'module') };
      },
    });
  }
  return { table, skipped, loaded, on: true };
}

module.exports = { install };
