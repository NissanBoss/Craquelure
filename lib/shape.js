'use strict';
const OPEN = { 40: 41, 91: 93, 123: 125, 34: 34, 39: 39 };
const MAX_LEARN = 4096;
const PER_KIND = 400;

const text = (x) => x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127) || x >= 0xc2;
const name = (x) => (x >= 48 && x <= 57) || (x >= 65 && x <= 90) || (x >= 97 && x <= 122) || x === 95 || x === 45 || x === 46 || x === 58;
const blank = (x) => x === 32 || x === 9;

const REACH = 4096;

function close(a, p, limit) {
  const o = a[p], c = OPEN[o];
  limit = Math.min(limit, p + REACH);
  if (c === undefined) return o === 60 ? element(a, p, limit) : -1;
  if (o === c) {
    for (let q = p + 1; q < limit; q++) {
      if (a[q] === 92) { q++; continue; }
      if (a[q] === c) return q + 1;
      if (a[q] === 10) return -1;
    }
    return -1;
  }
  let depth = 1, quote = 0;
  for (let q = p + 1; q < limit; q++) {
    const x = a[q];
    if (quote) {
      if (x === 92) q++;
      else if (x === quote || x === 10) quote = 0;
      continue;
    }
    if (x === 34 || x === 39) quote = x;
    else if (x === o) depth++;
    else if (x === c && --depth === 0) return q + 1;
  }
  return -1;
}

function element(a, p, limit) {
  let q = p + 1;
  while (q < limit && name(a[q])) q++;
  if (q === p + 1) return -1;
  const tag = a.slice(p + 1, q);
  let end = q;
  while (end < limit && a[end] !== 62) end++;
  if (end >= limit) return -1;
  if (a[end - 1] === 47) return end + 1;
  let depth = 1;
  for (let i = end + 1; i < limit - tag.length - 2; i++) {
    if (a[i] !== 60) continue;
    const shut = a[i + 1] === 47;
    const at = i + (shut ? 2 : 1);
    let same = true;
    for (let k = 0; k < tag.length && same; k++) same = a[at + k] === tag[k];
    if (!same || name(a[at + tag.length])) continue;
    if (shut && --depth === 0) { const g = a.indexOf(62, at); return g < 0 ? -1 : g + 1; }
    if (!shut) depth++;
  }
  return -1;
}

function head(a, from, to) {
  let p = from;
  while (p < to && blank(a[p])) p++;
  const start = p;
  if (p < to && !name(a[p])) p++;
  while (p < to && name(a[p]) && a[p] !== 58) p++;
  return `l${start - from}|${String.fromCharCode(...a.slice(start, Math.min(p, start + 24)))}`;
}

function value(a, p, limit) {
  let q = p;
  while (q < limit && blank(a[q])) q++;
  const from = q;
  if (OPEN[a[q]] !== undefined || a[q] === 60) { const e = close(a, q, limit); return e > 0 ? [from, e] : null; }
  while (q < limit && a[q] !== 10 && a[q] !== 13 && a[q] !== 44 && a[q] !== 59 && a[q] !== 38 && a[q] !== 125 && a[q] !== 93) q++;
  return q > from ? [from, q] : null;
}

function* pieces(a) {
  const n = Math.min(a.length, MAX_LEARN);
  let line = 0;
  for (let p = 0; p <= n; p++) {
    const x = a[p];
    if (p === n || x === 10) {
      if (p > line) yield [head(a, line, p), line, p];
      line = p + 1;
      if (p === n) break;
      continue;
    }
    if (OPEN[x] !== undefined || x === 60) {
      const e = close(a, p, Math.min(n, p + 513));
      if (e > p + 1 && e - p <= 512) yield [`b${x}`, p, e];
    }
    if (x === 61 || (x === 58 && (a[p + 1] === 32 || a[p - 1] === 34))) {
      const v = value(a, p + 1, n);
      if (v) yield ['v', v[0], v[1]];
    }
  }
}

function looksText(a) {
  let bad = 0;
  const n = Math.min(a.length, 256);
  for (let i = 0; i < n; i++) if (!text(a[i])) bad++;
  return n > 0 && bad * 20 <= n;
}

class Shapes {
  constructor() {
    this.kinds = new Map();
    this.known = new Set();
    this.n = 0;
  }

  sync(entries, r) {
    for (; this.n < entries.length; this.n++) this.learn(entries[this.n].bytes, r);
  }

  learn(a, r) {
    if (looksText(a)) {
      for (const [kind, from, to] of pieces(a)) {
        const piece = a.slice(from, to);
        const key = `${kind}\0${String.fromCharCode(...piece)}`;
        if (this.known.has(key)) continue;
        this.known.add(key);
        for (const k of kind[0] === 'l' ? [kind, 'l'] : [kind]) {
          let list = this.kinds.get(k);
          if (!list) this.kinds.set(k, list = []);
          if (list.length < PER_KIND) list.push(piece);
          else list[r.int(PER_KIND)] = piece;
        }
      }
    }
  }

  around(a, p) {
    if (OPEN[a[p]] !== undefined || a[p] === 60) {
      const e = close(a, p, a.length);
      if (e > p + 1) return [`b${a[p]}`, p, e];
    }
    let line = p;
    while (line > 0 && a[line - 1] !== 10) line--;
    for (let q = p - 1, tried = 0; q >= line && tried < 16; q--) {
      if (a[q] === 61 || (a[q] === 58 && (a[q + 1] === 32 || a[q - 1] === 34))) {
        tried++;
        const v = value(a, q + 1, a.length);
        if (v && v[0] <= p && p < v[1]) return ['v', v[0], v[1]];
      }
    }
    let end = p;
    while (end < a.length && a[end] !== 10) end++;
    return end > line ? [head(a, line, end), line, end] : null;
  }

  mutate(a, c) {
    let done = false;
    for (let n = 1 + c.r.int(4); n > 0; n--) done = this.once(a, c) || done;
    return done;
  }

  once(a, c) {
    const s = c.corpus && (c.corpus.shapes || (c.corpus.shapes = new Shapes()));
    if (!s || !a.length || !looksText(a)) return false;
    if (!s.seen) { s.seen = true; for (const x of c.m.examples) s.learn(x, c.r); }
    s.sync(c.corpus.entries, c.r);
    for (let i = 0; i < 4; i++) {
      const at = s.around(a, c.r.int(a.length));
      if (!at) continue;
      const [kind, from, to] = at;
      const line = kind[0] === 'l';
      const many = line || kind === 'b123' || kind === 'b91' || kind === 'b60';
      const enough = (x) => x && x.length > 1 ? x : null;
      const roll = c.r();
      let pool = enough(s.kinds.get(kind));
      if (line && (!pool || roll > 0.8)) pool = enough(s.kinds.get('l'));
      if (roll < 0.05) { a.splice(from, to - from); return true; }
      const add = (piece) => {
        const x = Array.from(piece);
        if (line) x.push(10);
        else if (kind !== 'b60') x.unshift(44);
        a.splice(line ? Math.min(a.length, to + 1) : to, 0, ...x);
      };
      if (roll < 0.15 || !pool) {
        if (!many) continue;
        add(a.slice(from, to));
      } else if (many && (roll < 0.3 || roll > 0.8)) {
        add(pool[c.r.int(pool.length)]);
      } else {
        a.splice(from, to - from, ...pool[c.r.int(pool.length)]);
      }
      return true;
    }
    return false;
  }
}

module.exports = { Shapes, pieces, close };
