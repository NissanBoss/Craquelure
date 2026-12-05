'use strict';
const path = require('path');
const { fileURLToPath } = require('url');

function toPath(u) {
  if (typeof u !== 'string') return '';
  if (u.startsWith('file:')) { try { return fileURLToPath(u); } catch (e) { return ''; } }
  return u;
}

function makeFilter(target, fuzzerDir) {
  const own = [path.join(fuzzerDir, 'lib') + path.sep, path.join(fuzzerDir, 'fuzz.js')];
  const want = target.coverage;
  const match = (p) => {
    if (!want) return true;
    if (typeof want === 'function') return !!want(p);
    if (want instanceof RegExp) return want.test(p);
    if (Array.isArray(want)) return want.some((w) => p.includes(w));
    return p.includes(String(want));
  };
  return (u) => {
    if (!u || u.startsWith('node:') || u.startsWith('internal/')) return false;
    const p = toPath(u);
    if (!p || !path.isAbsolute(p)) return false;
    if (own.some((o) => p.startsWith(o))) return false;
    return match(p);
  };
}

module.exports = { makeFilter, toPath };
