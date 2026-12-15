'use strict';
const { uintBytes, leb128, floatBytes } = require('./mutate');

function find(hay, needle, max) {
  const out = [];
  if (!needle.length || needle.length > hay.length) return out;
  for (let p = hay.indexOf(needle); p >= 0 && out.length < max; p = hay.indexOf(needle, p + 1)) out.push(p);
  return out;
}

function encodings(v, like) {
  const out = [];
  if (typeof v === 'string') {
    out.push(Buffer.from(v, 'utf8'));
    if (v.length) out.push(Buffer.from(v, 'utf16le'));
    if (v !== v.toUpperCase()) out.push(Buffer.from(v.toUpperCase()));
    else out.push(Buffer.from(v.toLowerCase()));
    return out;
  }
  const n = Number(v);
  out.push(Buffer.from(String(v)));
  if (Number.isInteger(n)) {
    for (const w of [1, 2, 4, 8]) {
      for (const be of [false, true]) {
        if (w === 1 && be) continue;
        const ok = Math.abs(n) < 2 ** (8 * w) && Math.abs(like === undefined ? n : Number(like)) < 2 ** (8 * w);
        out.push(ok ? Buffer.from(uintBytes(n, w, be)) : null);
      }
    }
    out.push(n >= 0 && n < 2 ** 53 ? Buffer.from(leb128(n)) : null);
    out.push(n >= 0 ? Buffer.from(n.toString(16)) : null);
    out.push(n > 0 && n < 0x110000 ? Buffer.from(String.fromCodePoint(n)) : null);
  }
  out.push(Number.isFinite(n) ? Buffer.from(floatBytes(n, 8, true)) : null);
  return out;
}

function replacements(bytes, pairs, limit = 160) {
  const hay = Buffer.from(bytes);
  const out = [];
  const seen = new Set();
  const put = (p, len, w) => {
    const b = Buffer.concat([hay.subarray(0, p), w, hay.subarray(p + len)]);
    const k = b.toString('latin1');
    if (seen.has(k) || b.equals(hay)) return;
    seen.add(k);
    out.push(new Uint8Array(b));
  };
  const whole = (v) => typeof v === 'number' && Number.isInteger(v);
  const next = pairs.flatMap(([x, y]) => whole(x) && whole(y) ? [[x, y + 1], [x, y - 1], [y, x + 1], [y, x - 1]] : []);
  for (const [x, y] of pairs.concat(next)) {
    for (const [from, to] of [[x, y], [y, x]]) {
      if (out.length >= limit) return out;
      const a = encodings(from, to), b = encodings(to, from);
      for (let i = 0; i < a.length; i++) {
        if (!a[i] || !b[i]) continue;
        for (const p of find(hay, a[i], 2)) put(p, a[i].length, b[i]);
      }
      if (from === '' || Number.isNaN(from)) put(hay.length, 0, b[0]);
    }
  }
  return out;
}

const concat = (a, u, n, z) => {
  const out = new Uint8Array(a.length + u.length * n + z.length);
  out.set(a, 0);
  for (let i = 0, p = a.length; i < n; i++, p += u.length) out.set(u, p);
  out.set(z, out.length - z.length);
  return out;
};

function series(pump, max) {
  const out = [];
  for (let n = 16; out.length < 16; n *= 2) {
    const len = pump.head.length + pump.unit.length * n + pump.tail.length;
    if (len > max) break;
    out.push({ n, bytes: concat(pump.head, pump.unit, n, pump.tail) });
  }
  return out;
}

function pickPump(bytes, r, token) {
  const n = bytes.length;
  let unit, p = n ? r.int(n + 1) : 0, q = p;
  if (token && r.chance(0.3)) unit = Uint8Array.from(token);
  else {
    if (!n) return null;
    p = r.int(n);
    q = Math.min(n, p + 1 + r.int(r.chance(0.7) ? 4 : 24));
    unit = bytes.slice(p, q);
  }
  if (!unit.length) return null;
  const tail = r.chance(0.5) ? bytes.slice(q) : r.chance(0.5) ? new Uint8Array(0) : Uint8Array.of(r.pick([0, 33, 10, 255]));
  return { head: bytes.slice(0, q), unit, tail };
}

function least(tried) {
  return tried[0].filter((x) => tried.every((runs) => runs.some((y) => y.len === x.len)))
    .map((x) => tried.map((runs) => runs.find((y) => y.len === x.len)).reduce((a, b) => b.ms < a.ms ? b : a));
}

function growth(runs) {
  if (runs.length < 4) return null;
  const last = runs.slice(-4);
  const slope = (f) => {
    const s = [];
    for (let i = 1; i < last.length; i++) {
      const a = f(last[i - 1]), b = f(last[i]);
      if (!(a > 0 && b > 0)) return 0;
      s.push(Math.log(b / a) / Math.log(last[i].len / last[i - 1].len));
    }
    return Math.min(...s.slice(-2));
  };
  const end = last[last.length - 1];
  const work = slope((x) => x.total);
  const time = slope((x) => x.ms);
  if (work >= 1.7 && end.total > 2e6) return { exponent: work, by: 'work', end };
  if (time >= 1.6 && last[last.length - 3].ms > 1.5 && end.ms > 40) return { exponent: time, by: 'time', end };
  return null;
}

const readUint = (a, p, w, be) => {
  let v = 0;
  for (let i = 0; i < w; i++) v += a[be ? p + w - 1 - i : p + i] * 2 ** (8 * i);
  return v;
};

const KINDS = [[4, true, true], [4, true, false], [4, false, true], [4, false, false], [2, true, true], [2, true, false], [2, false, true], [2, false, false]];

function containers(a, limit = 4096) {
  const n = Math.min(a.length, limit);
  const found = [];
  for (const [w, be, whole] of KINDS) {
    const ends = new Map();
    for (let p = 0; p + w <= n; p++) {
      const v = readUint(a, p, w, be);
      const e = whole ? p + v : p + w + v;
      if (v >= 2 && e <= a.length && e - p > w + 1) ends.set(p, e);
    }
    const chained = (q, end) => {
      for (let hops = 0; q < end && hops < 64; hops++) { const e = ends.get(q); if (e === undefined || e > end) return false; q = e; }
      return q === end;
    };
    for (const [p, e] of ends) {
      for (let t = 0; t <= 8; t++) {
        const c = p + w + t;
        const first = ends.get(c);
        if (first !== undefined && first <= e && chained(c, e)) { found.push({ p, e, w, be, whole, t }); break; }
      }
    }
  }
  return found;
}

function nest(a, box, all, max) {
  const { p, e, w, be, whole, t } = box;
  const head = w + t;
  const room = 2 ** (8 * w) - 1;
  const outer = all.filter((x) => x.w === w && x.be === be && x.whole === whole && x.p < p && x.e >= e);
  const grow = (k) => k * head;
  let k = Math.floor((max - a.length) / head);
  const used = Math.max(e - p, ...outer.map((x) => x.e - x.p));
  k = Math.min(k, Math.floor((room - used) / head), 20000);
  if (k < 64) return null;
  const inner = a.subarray(p + head, e);
  const out = new Uint8Array(a.length + grow(k));
  out.set(a.subarray(0, p), 0);
  const total = grow(k + 1) + inner.length;
  for (let i = 0; i <= k; i++) {
    const at = p + i * head;
    const span = total - i * head;
    out.set(uintBytes(whole ? span : span - w, w, be), at);
    out.set(a.subarray(p + w, p + head), at + w);
  }
  out.set(inner, p + grow(k + 1));
  out.set(a.subarray(e), p + total);
  for (const x of outer) {
    const v = readUint(a, x.p, w, be) + grow(k);
    out.set(uintBytes(v, w, be), x.p);
  }
  return { bytes: out, depth: k + 1, at: p };
}

module.exports = { replacements, series, pickPump, growth, least, concat, containers, nest };
