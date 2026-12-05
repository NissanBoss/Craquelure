'use strict';
const { difference, digest, safely } = require('./alike');

const SETTLES = /normali[sz]|sanit|clean|purif|canonic|slug|trim|strip|tidy|simplif|dedent|collapse|squash|xss|prettif|beautif|minif/i;
const NOT = /escape|encode|decode|quote|wrap|indent/i;
const text = (b) => Buffer.from(b).toString('utf8');
const bytesOf = (s) => new Uint8Array(Buffer.from(s));

function reorder(v, depth) {
  if (!v || typeof v !== 'object' || depth > 50) return v;
  if (Array.isArray(v)) return v.map((x) => reorder(x, depth + 1));
  const o = {};
  for (const k of Object.keys(v).reverse()) Object.defineProperty(o, k, { value: reorder(v[k], depth + 1), enumerable: true, writable: true, configurable: true });
  return o;
}

const LAWS = {
  twice: {
    fits: (name, shape) => (!shape || shape === 'str') && SETTLES.test(name.split('.').pop()) && !NOT.test(name.split('.').pop()),
    probe: (bytes, out) => typeof out === 'string' && out.length < 1e5 && out !== text(bytes) ? { bytes: bytesOf(out) } : null,
    holds: (out, again) => !again.err && again.out === out,
    say: (out, again) => `f(f(x)) is not f(x): f(x) = ${JSON.stringify(out).slice(0, 120)}, then ${again.err ? `throws ${String(again.err.message).slice(0, 80)}` : JSON.stringify(again.out).slice(0, 120)}`,
  },
  order: {
    fits: (name, shape) => shape === 'json' || shape === 'args',
    probe: (bytes) => {
      const v = safely(() => JSON.parse(text(bytes)));
      if (!v || typeof v !== 'object') return null;
      const plain = JSON.stringify(v), s = JSON.stringify(reorder(v, 0));
      if (s === plain) return null;
      return { base: plain === text(bytes) ? null : bytesOf(plain), bytes: bytesOf(s) };
    },
    holds: (out, again) => !again.err && !difference(out, again.out, 0, true),
    say: (out, again) => `the same keys in another order give another answer: ${(safely(() => JSON.stringify(out)) || digest(out)).slice(0, 120)} against ${again.err ? `throws ${String(again.err.message).slice(0, 80)}` : (safely(() => JSON.stringify(again.out)) || digest(again.out)).slice(0, 120)}`,
  },
};

function lawsFor(mode) {
  const [name, shape] = mode.split('|');
  if (/^new |\(/.test(name) || shape === 'seq' || shape === 'http') return [];
  return Object.keys(LAWS).filter((k) => LAWS[k].fits(name.replace(/^.*#/, ''), shape));
}

function trusted(holds, fails) { return holds >= 3 && fails * 10 <= holds; }

function agree(a, b) { return a.err || b.err ? !!(a.err && b.err) : !difference(a.out, b.out, 0, true); }

function stem(name) {
  const [fn, shape] = name.split('|');
  if (/^new |\(/.test(fn) || shape === 'seq' || shape === 'http') return null;
  const method = /#(\w+)$/.exec(fn);
  const parts = (method ? method[1] : fn).split('.').filter((p) => !/^(sync|async|promises?|default)$/i.test(p));
  if (!parts.length) return null;
  parts[parts.length - 1] = parts[parts.length - 1].replace(/(?<=.)(Sync|Async|Promise)$/, '');
  return `${shape || 'str'}|${method ? parts.pop() : parts.join('.')}`;
}

function twins(name, names) {
  const s = stem(name);
  if (!s) return [];
  const method = name.includes('#');
  return names.filter((n) => n !== name && stem(n) === s && !(method && n.includes('#')));
}

module.exports = { LAWS, lawsFor, trusted, agree, twins, reorder };
