'use strict';

const { Shapes } = require('./shape');
const INT8 = [-128, -1, 0, 1, 16, 32, 64, 100, 127, 128, 255];
const INT16 = [-32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767, 65535];
const INT32 = [-2147483648, -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647, 4294967295];
const FLOATS = [NaN, Infinity, -Infinity, -0, 0.5, -1, 2 ** 31, 2 ** 32, 2 ** 53, 2 ** 53 + 2, -(2 ** 53), 1e308, 5e-324];
const BIG = [0x7f, 0x80, 0x3fff, 0x4000, 2 ** 31 - 1, 2 ** 32 - 1, 2 ** 32, 2 ** 35, 2 ** 53 - 1];

function uintBytes(v, w, be) {
  const span = 2 ** (8 * w);
  v = ((Math.trunc(v) % span) + span) % span;
  const out = new Array(w);
  for (let i = 0; i < w; i++) {
    const b = Math.floor(v / 2 ** (8 * i)) % 256;
    out[be ? w - 1 - i : i] = b;
  }
  return out;
}

function readUint(a, p, w, be) {
  let v = 0;
  for (let i = 0; i < w; i++) v += (a[be ? p + w - 1 - i : p + i] || 0) * 2 ** (8 * i);
  return v;
}

function floatBytes(v, w, be) {
  const dv = new DataView(new ArrayBuffer(w));
  if (w === 8) dv.setFloat64(0, v, !be); else dv.setFloat32(0, v, !be);
  return Array.from(new Uint8Array(dv.buffer));
}

function leb128(v) {
  const out = [];
  do {
    let b = v % 128;
    v = Math.floor(v / 128);
    if (v > 0) b |= 0x80;
    out.push(b);
  } while (v > 0);
  return out;
}

const at = (a, r) => r.int(a.length + 1);
const blockLen = (r, room) => 1 + r.int(Math.max(1, Math.min(room, r.chance(0.8) ? 8 : 256)));

function put(a, r, bytes) {
  if (!a.length) { a.push(...bytes); return true; }
  a.splice(r.int(a.length), bytes.length, ...bytes);
  return true;
}

function splat(a, p, bytes) {
  for (let i = 0; i < bytes.length; i += 8192) a.splice(p + i, 0, ...bytes.slice(i, i + 8192));
}

const OPS = [
  ['bitflip', (a, c) => { if (!a.length) return false; a[c.r.int(a.length)] ^= 1 << c.r.int(8); return true; }],
  ['byte', (a, c) => { if (!a.length) return false; a[c.r.int(a.length)] = c.r.int(256); return true; }],
  ['int8', (a, c) => { if (!a.length) return false; a[c.r.int(a.length)] = c.r.pick(INT8) & 255; return true; }],
  ['int16', (a, c) => put(a, c.r, uintBytes(c.r.pick(INT16), 2, c.r.chance(0.5)))],
  ['int32', (a, c) => put(a, c.r, uintBytes(c.r.pick(INT32), 4, c.r.chance(0.5)))],
  ['float', (a, c) => put(a, c.r, floatBytes(c.r.pick(FLOATS), c.r.chance(0.8) ? 8 : 4, c.r.chance(0.5)))],
  ['arith', (a, c) => {
    if (!a.length) return false;
    const d = (1 + c.r.int(35)) * (c.r.chance(0.5) ? 1 : -1);
    const w = c.r.pick([1, 1, 2, 4]);
    const be = c.r.chance(0.5);
    const p = c.r.int(a.length);
    if (p + w > a.length) { a[p] = (a[p] + d) & 255; return true; }
    a.splice(p, w, ...uintBytes(readUint(a, p, w, be) + d, w, be));
    return true;
  }],
  ['erase', (a, c) => { if (!a.length) return false; const p = c.r.int(a.length); a.splice(p, blockLen(c.r, a.length - p)); return true; }],
  ['insert', (a, c) => { const n = 1 + c.r.int(8); const b = []; for (let i = 0; i < n; i++) b.push(c.r.int(256)); a.splice(at(a, c.r), 0, ...b); return true; }],
  ['clone', (a, c) => {
    if (!a.length) return false;
    const p = c.r.int(a.length);
    splat(a, at(a, c.r), a.slice(p, p + blockLen(c.r, a.length - p)));
    return true;
  }],
  ['copy', (a, c) => {
    if (a.length < 2) return false;
    const s = c.r.int(a.length), d = c.r.int(a.length);
    const blk = a.slice(s, s + blockLen(c.r, a.length - Math.max(s, d)));
    for (let i = 0; i < blk.length && d + i < a.length; i++) a[d + i] = blk[i];
    return true;
  }],
  ['dict', (a, c) => { const t = c.m.token(); if (!t) return false; splat(a, at(a, c.r), list(t)); return true; }],
  ['dict-put', (a, c) => { const t = c.m.token(); if (!t) return false; return put(a, c.r, list(t)); }],
  ['splice', (a, c) => {
    const o = c.corpus && c.corpus.other(c.mode, c.self);
    if (!o || !o.bytes.length) return false;
    const p = at(a, c.r);
    a.length = p;
    splat(a, p, list(o.bytes.subarray(c.r.int(o.bytes.length))));
    return true;
  }],
  ['graft', (a, c) => {
    const o = c.corpus && c.corpus.other(c.mode, c.self);
    if (!o || !o.bytes.length) return false;
    const s = c.r.int(o.bytes.length);
    splat(a, at(a, c.r), list(o.bytes.subarray(s, s + blockLen(c.r, o.bytes.length - s))));
    return true;
  }],
  ['repeat', (a, c) => {
    if (!a.length) return false;
    const p = c.r.int(a.length);
    const blk = a.slice(p, p + 1 + c.r.int(Math.min(16, a.length - p)));
    const k = 2 + c.r.int(c.r.chance(0.8) ? 16 : 256);
    const rep = [];
    for (let i = 0; i < k && rep.length < 4096; i++) rep.push(...blk);
    splat(a, p, rep);
    return true;
  }],
  ['run', (a, c) => {
    const n = 1 + c.r.int(c.r.chance(0.8) ? 32 : 512);
    const v = c.r.pick([0, 0xff, 0x80, 0x7f, a.length ? a[c.r.int(a.length)] : 0, c.r.int(256)]);
    splat(a, at(a, c.r), new Array(n).fill(v));
    return true;
  }],
  ['swap', (a, c) => {
    if (a.length < 4) return false;
    const n = 1 + c.r.int(Math.min(16, a.length >> 1));
    const x = c.r.int(a.length - n + 1), y = c.r.int(a.length - n + 1);
    const bx = a.slice(x, x + n), by = a.slice(y, y + n);
    for (let i = 0; i < n; i++) a[y + i] = bx[i];
    for (let i = 0; i < n; i++) a[x + i] = by[i];
    return true;
  }],
  ['truncate', (a, c) => { if (a.length < 2) return false; a.length = c.r.int(a.length); return true; }],
  ['length', (a, c) => {
    if (a.length < 2) return false;
    const w = c.r.pick([1, 1, 2, 4]);
    const p = c.r.int(a.length);
    const rest = Math.max(0, a.length - p - w);
    const v = c.r.pick([rest, rest + 1, rest - 1, rest * 2, rest + 256, 0, 2 ** (8 * w) - 1, 2 ** (8 * w - 1), 2 ** (8 * w - 1) - 1]);
    a.splice(p, w, ...uintBytes(v, w, c.r.chance(0.3)));
    return true;
  }],
  ['resize', (a, c) => {
    const f = prefix(a, c.r);
    if (!f) return false;
    const t = c.r.chance(0.4) ? c.m.token() : null;
    const room = 2 ** (8 * f.w) - 1 - f.v;
    const add = t ? list(t) : new Array(1 + c.r.int(c.r.chance(0.7) ? 8 : 300)).fill(c.r.chance(0.5) ? 0 : c.r.int(256));
    if (c.r.chance(0.25) || add.length > room) { a.splice(f.p, f.w + f.v, ...uintBytes(0, f.w, f.be)); return true; }
    if (t && c.r.chance(0.5)) {
      a.splice(f.p, f.w + f.v, ...uintBytes(add.length, f.w, f.be), ...add);
      return true;
    }
    splat(a, f.p + f.w + c.r.int(f.v + 1), add);
    a.splice(f.p, f.w, ...uintBytes(f.v + add.length, f.w, f.be));
    return true;
  }],
  ['varint', (a, c) => {
    const b = leb128(c.r.pick(BIG));
    if (c.r.chance(0.5)) { a.splice(at(a, c.r), 0, ...b); return true; }
    return put(a, c.r, b);
  }],
  ['word', (a, c) => {
    const w = spanAt(a, c.r, isWord);
    if (!w) return false;
    const t = c.m.token();
    if (!t) return false;
    a.splice(w[0], w[1] - w[0], ...t);
    return true;
  }],
  ['number', (a, c) => {
    const w = spanAt(a, c.r, (x) => (x >= 48 && x <= 57) || x === 45 || x === 46);
    if (!w) return false;
    a.splice(w[0], w[1] - w[0], ...Buffer.from(c.r.pick(NUMBERS)));
    return true;
  }],
  ['line', (a, c) => {
    const cuts = [0];
    for (let i = 0; i < a.length; i++) if (a[i] === 10) cuts.push(i + 1);
    if (cuts.length < 2) return false;
    const i = c.r.int(cuts.length);
    const from = cuts[i], to = i + 1 < cuts.length ? cuts[i + 1] : a.length;
    const ln = a.slice(from, to);
    if (c.r.chance(0.3)) a.splice(from, to - from);
    else splat(a, c.r.pick(cuts), ln);
    return true;
  }],
  ['span', (a, c) => {
    const b = balanced(a, c.r);
    if (!b) return false;
    const inner = a.slice(b[0], b[1]);
    if (c.r.chance(0.3)) a.splice(b[0], inner.length);
    else if (c.r.chance(0.5)) splat(a, b[0] + 1, inner);
    else splat(a, at(a, c.r), inner);
    return true;
  }],
  ['field', (a, c) => {
    const kind = /\|(multi|args|json)$/.exec(c.mode || '');
    const w = !kind ? null : kind[1] === 'multi' ? between(a, c.r) : quoted(a, c.r);
    const t = w && c.m.token();
    if (!t) return false;
    a.splice(w[0], w[1] - w[0], ...(kind[1] === 'multi' ? t : Buffer.from(JSON.stringify(Buffer.from(t).toString()))));
    return true;
  }],
  ['shape', (a, c) => SHAPES.mutate(a, c)],
  ['layer', (a, c) => {
    const w = spanAt(a, c.r, isCoded);
    if (!w || w[1] - w[0] < 8) return false;
    const s = Buffer.from(a.slice(w[0], w[1])).toString('latin1');
    const code = /^([0-9a-f]{2})+$/i.test(s) ? 'hex' : /[-_]/.test(s) ? 'base64url' : 'base64';
    const was = Buffer.from(s, code);
    if (!was.every((x) => x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127))) return false;
    const inner = list(was);
    for (let n = 1 + c.r.int(3); n > 0; n--) OPS[c.r.int(OPS.length - 1)][1](inner, c);
    const t = Buffer.from(inner).toString(code);
    a.splice(w[0], w[1] - w[0], ...Buffer.from(/=$/.test(s) || code === 'hex' ? t : t.replace(/=+$/, (x) => s.length % 4 ? '' : x)));
    return true;
  }],
];

const SHAPES = new Shapes();
const NUMBERS = ['0', '-0', '-1', '1', '1e999', '-1e999', '1e-999', 'NaN', 'Infinity', '9007199254740993', '4294967296', '2147483648', '-2147483649', '99999999999999999999', '0x7fffffff', '010', '1.', '.5', '1e1', '65536'];
const isWord = (x) => (x >= 48 && x <= 57) || (x >= 65 && x <= 90) || (x >= 97 && x <= 122) || x === 95 || x === 36 || x >= 128;

const isCoded = (x) => isWord(x) && x < 128 && x !== 36 || x === 43 || x === 47 || x === 61 || x === 45;

function spanAt(a, r, test) {
  for (let i = 0; i < 6 && a.length; i++) {
    let p = r.int(a.length);
    if (!test(a[p])) continue;
    let q = p + 1;
    while (p > 0 && test(a[p - 1])) p--;
    while (q < a.length && test(a[q])) q++;
    return [p, q];
  }
  return null;
}

function prefix(a, r) {
  for (let i = 0; i < 12 && a.length; i++) {
    const w = r.pick([1, 1, 2, 2, 4]), be = r.chance(0.5), p = r.int(a.length);
    if (p + w > a.length) continue;
    const v = readUint(a, p, w, be);
    if (v <= a.length - p - w && (v > 0 || r.chance(0.2))) return { p, w, v, be };
  }
  return null;
}

function between(a, r) {
  const cuts = [-1];
  for (let i = 0; i < a.length; i++) if (a[i] === 0) cuts.push(i);
  cuts.push(a.length);
  const i = r.int(cuts.length - 1);
  return [cuts[i] + 1, cuts[i + 1]];
}

function quoted(a, r) {
  const all = [];
  for (let i = 0; i < a.length && all.length < 200; i++) {
    if (a[i] !== 34) continue;
    let q = i + 1;
    while (q < a.length && a[q] !== 34) q += a[q] === 92 ? 2 : 1;
    if (q >= a.length) break;
    if (a[q + 1] !== 58) all.push([i, q + 1]);
    i = q;
  }
  return all.length ? r.pick(all) : null;
}

const PAIR = { 40: 41, 91: 93, 123: 125, 60: 62, 34: 34, 39: 39 };
function balanced(a, r) {
  for (let i = 0; i < 12 && a.length; i++) {
    const p = r.int(a.length), close = PAIR[a[p]];
    if (close === undefined) continue;
    let depth = 1;
    for (let q = p + 1; q < a.length; q++) {
      if (a[q] === close) { if (--depth === 0) return [p, q + 1]; }
      else if (a[q] === a[p]) depth++;
    }
  }
  return null;
}

function list(b) {
  const a = new Array(b.length);
  for (let i = 0; i < b.length; i++) a[i] = b[i];
  return a;
}

function bytes(a) {
  const b = new Uint8Array(a.length);
  for (let i = 0; i < b.length; i++) b[i] = a[i];
  return b;
}

function unchanged(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < b.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

class Mutator {
  constructor(rng, tokens, maxLen) {
    this.r = rng;
    this.user = tokens.user || [];
    this.auto = tokens.auto || [];
    this.examples = tokens.examples || [];
    this.maxLen = maxLen;
    this.learned = new Set();
    this.seen = [];
    this.uses = new Float64Array(OPS.length);
    this.wins = new Float64Array(OPS.length);
    this.cum = null;
    this.calls = 0;
    this.led = false;
  }

  reweigh() {
    const k = OPS.length;
    const raw = OPS.map((_, i) => (this.wins[i] + 1) / (this.uses[i] + 64));
    const sum = raw.reduce((x, y) => x + y, 0);
    let acc = 0;
    this.cum = raw.map((x) => (acc += 0.3 / k + 0.7 * x / sum));
  }

  op() {
    if (!this.cum || (!this.led && ++this.calls % 1000 === 0)) this.reweigh();
    const x = this.r() * this.cum[this.cum.length - 1];
    let i = 0;
    while (i < this.cum.length - 1 && this.cum[i] < x) i++;
    return i;
  }

  token() {
    if (this.seen.length && this.r.chance(0.35)) return this.seen[this.r.int(this.seen.length)];
    const useUser = this.user.length && (!this.auto.length || this.r.chance(0.6));
    const pool = useUser ? this.user : this.auto;
    return pool.length ? pool[this.r.int(pool.length)] : null;
  }

  learn(bytes) {
    const k = bytes.toString('latin1');
    if (this.learned.has(k) || this.learned.size > 3000) return;
    this.learned.add(k);
    this.seen.push(new Uint8Array(bytes));
  }

  mutate(entry, corpus) {
    const a = list(entry.bytes);
    const c = { r: this.r, m: this, corpus, mode: entry.mode, self: entry };
    const n = 1 + this.r.int(this.r.chance(0.75) ? 4 : 16);
    const ops = [];
    for (let k = 0; k < n; k++) {
      const i = this.op();
      if (OPS[i][1](a, c)) { ops.push(i); this.uses[i]++; }
    }
    if (a.length > this.maxLen) a.length = this.maxLen;
    if (!ops.length || unchanged(a, entry.bytes)) {
      if (a.length && a.length >= this.maxLen) a[this.r.int(a.length)] ^= 1 << this.r.int(8);
      else a.splice(at(a, this.r), 0, this.r.int(256));
      ops.push(0);
    }
    return { bytes: bytes(a), mode: entry.mode, ops };
  }

  reward(ops) { for (const i of new Set(ops)) this.wins[i]++; }

  report() {
    return OPS.map(([name], i) => ({ name, uses: this.uses[i], wins: this.wins[i] }))
      .sort((x, y) => y.wins - x.wins);
  }
}

module.exports = { Mutator, OPS, uintBytes, floatBytes, leb128 };
