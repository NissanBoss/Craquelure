'use strict';
const Module = require('module');
const { fileURLToPath } = require('url');
const { instrument, Table, available } = require('./instrument');
const { K, MAX_EDGES } = require('./probe');

function install(accept, maxEdges = MAX_EDGES) {
  const table = new Table();
  const skipped = [];
  const loaded = [];
  if (!available()) return { table, skipped, loaded, on: false };
  K.sites = table.sites;
  K.cases = table.cases;

  const transform = (src, file, sourceType) => {
    if (typeof src !== 'string' || !accept(file)) return src;
    try {
      const out = instrument(src, file, table, { sourceType, maxEdges });
      loaded.push(file);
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
