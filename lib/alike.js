'use strict';

function safely(f) { try { return f(); } catch (e) { return null; } }

const mistake = (e) => `${e.name}: ${String(e.message).replace(/\d+/g, '#')}`;

function digest(v, signless) {
  const above = new Set();
  let left = 20000;
  let deep = 0;
  const go = (x) => {
    if (left-- <= 0 || deep > 200) return '…';
    deep++;
    try { return inner(x); } catch (e) { return 'unreadable'; } finally { deep--; }
  };
  const inner = (x) => {
    if (typeof x === 'string') return x.length > 1e6 ? `string of ${x.length}` : JSON.stringify(x);
    if (typeof x === 'number') return Object.is(x, -0) && !signless ? '-0' : String(x);
    if (typeof x === 'bigint') return `${x}n`;
    if (typeof x === 'function') return 'fn';
    if (x === null || typeof x !== 'object') return String(x);
    if (above.has(x)) return 'cycle';
    above.add(x);
    try { return open(x); } finally { above.delete(x); }
  };
  const open = (x) => {
    if (ArrayBuffer.isView(x)) return `${x.constructor.name}:${Buffer.from(x.buffer, x.byteOffset, Math.min(x.byteLength, 65536)).toString('hex')}`;
    if (x instanceof ArrayBuffer) return `ArrayBuffer:${Buffer.from(x, 0, Math.min(x.byteLength, 65536)).toString('hex')}`;
    if (x instanceof Date) return `Date:${+x}`;
    if (x instanceof RegExp) return `RegExp:${x}`;
    if (x instanceof Error) return `Error:${mistake(x)}`;
    if (x instanceof Map) return `Map{${[...x].map(([k, y]) => `${go(k)}:${go(y)}`)}}`;
    if (x instanceof Set) return `Set{${[...x].map(go)}}`;
    if (Array.isArray(x)) return `[${x.slice(0, 5000).map(go)}]`;
    return `{${Object.keys(x).map((k) => `${k}:${go(safely(() => x[k]))}`)}}`;
  };
  return go(v);
}

const octets = (x) => x instanceof Uint8Array || x instanceof Uint8ClampedArray;
const sameNumber = (big, n) => typeof n === 'number' && Number.isInteger(n) && BigInt(n) === big;

function tagged(x) {
  if (!x || typeof x !== 'object' || Array.isArray(x) || ArrayBuffer.isView(x) || Object.keys(x).length > 3) return null;
  const tag = safely(() => x.tag);
  if (typeof tag !== 'number' && typeof tag !== 'bigint') return null;
  if (safely(() => 'contents' in x)) return { tag, inner: safely(() => x.contents) };
  if (safely(() => 'value' in x)) return { tag, inner: safely(() => x.value) };
  return null;
}

const KINDS = ['Date', 'RegExp', 'Error', 'Map', 'Set'];

function difference(a, b, depth, loose) {
  if (Object.is(a, b) || depth > 8) return null;
  const own = (x) => {
    if (loose) {
      if (typeof x === 'bigint') return Number.isSafeInteger(Number(x)) ? Number(x) : x;
      if (x instanceof Map) return Object.fromEntries([...x].map(([k, v]) => [String(k), v]));
      if (x instanceof Set) return [...x];
      if (x instanceof ArrayBuffer) return new Uint8Array(x);
    }
    return x && typeof x === 'object' && typeof safely(() => x.toJSON) === 'function' && !(x instanceof Date) && !ArrayBuffer.isView(x) ? safely(() => x.toJSON()) : x;
  };
  a = own(a);
  b = own(b);
  if (Object.is(a, b)) return null;
  if (loose) {
    const ta = tagged(a), tb = tagged(b);
    if (ta && tb) return String(ta.tag) !== String(tb.tag) ? 'another tag' : difference(ta.inner, tb.inner, depth + 1, loose);
    if (ta || tb) return null;
    if (typeof a === 'bigint' && sameNumber(a, b)) return null;
    if (typeof b === 'bigint' && sameNumber(b, a)) return null;
  }
  const kind = (x) => x === null ? 'null' : Array.isArray(x) ? 'array' : ArrayBuffer.isView(x) ? 'bytes' : KINDS.find((k) => x instanceof globalThis[k]) || typeof x;
  const ka = kind(a), kb = kind(b);
  if (ka !== kb) return `${ka} against ${kb}`;
  if (ka === 'bytes' && loose && octets(a) && octets(b)) return Buffer.from(a.buffer, a.byteOffset, a.byteLength).equals(Buffer.from(b.buffer, b.byteOffset, b.byteLength)) ? null : 'other bytes';
  if (ka === 'Date') return Object.is(+a, +b) ? null : 'another date';
  if (ka === 'RegExp') return String(a) === String(b) ? null : 'another pattern';
  if (ka === 'Error') return loose || mistake(a) === mistake(b) ? null : 'another error';
  if (ka === 'Map' || ka === 'Set') return difference([...a], [...b], depth + 1, loose);
  if (ka === 'bytes') return digest(a) === digest(b) ? null : 'other bytes';
  if (ka === 'array') {
    if (a.length !== b.length) return 'another length';
    for (let i = 0; i < Math.min(a.length, 200); i++) { const d = difference(a[i], b[i], depth + 1, loose); if (d) return d; }
    return null;
  }
  if (ka !== 'object') return ka === 'function' ? null : `another ${ka}`;
  const x = Object.keys(a), y = Object.keys(b);
  const only = x.find((k) => !y.includes(k)) || y.find((k) => !x.includes(k));
  if (only !== undefined) return 'other keys';
  for (const k of x.slice(0, 200)) { const d = difference(safely(() => a[k]), safely(() => b[k]), depth + 1, loose); if (d) return d; }
  return null;
}

module.exports = { digest, difference, safely };
