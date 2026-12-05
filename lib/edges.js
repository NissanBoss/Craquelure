'use strict';
const fs = require('fs');
const { counts, bits, gap, done, touched, MAX_CMPS } = require('./probe');

function bucket(n) { return n < 4 ? n : Math.min(30, 33 - Math.clz32(n)); }

function fnv(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}

function lineAt(lines, pos) {
  let lo = 0, hi = lines.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (lines[mid] <= pos) lo = mid; else hi = mid - 1; }
  return lo + 1;
}

function lineStarts(src) {
  const l = [0];
  for (let k = 0; k < src.length; k++) if (src.charCodeAt(k) === 10) l.push(k + 1);
  return l;
}

class Edges {
  constructor(table) {
    this.table = table;
    this.mask = new Int32Array(counts.length);
    this.peak = new Float64Array(counts.length);
    this.bits = new Uint8Array(MAX_CMPS);
    this.gap = new Uint8Array(MAX_CMPS);
    this.lines = new Map();
  }

  fileOf(i, by = 'first') {
    const f = this.table.files;
    let lo = 0, hi = f.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (f[mid][by] <= i) lo = mid; else hi = mid - 1; }
    return f[lo];
  }

  key(i) {
    const f = this.fileOf(i);
    if (!f.sid) f.sid = fnv(f.file);
    return `${f.sid}:${i - f.first}`;
  }

  cmpKey(id) {
    const f = this.fileOf(id, 'firstCmp');
    if (!f.sid) f.sid = fnv(f.file);
    return `${f.sid}=${id - f.firstCmp}`;
  }

  aim(ids, dist) { this.aimIds = Int32Array.from(ids); this.aimDist = Uint8Array.from(dist); }

  reset() {
    counts.fill(0, 0, this.table.edges);
    for (const id of touched) { bits[id] = 0; gap[id] = 0; }
    touched.length = 0;
  }

  forget() { this.mask.fill(0); this.peak.fill(0); this.bits.fill(0); this.gap.fill(0); done.fill(0); this.reset(); }

  closer(o, fresh, all) {
    for (const id of touched) {
      const x = bits[id], y = gap[id];
      bits[id] = 0;
      gap[id] = 0;
      if (all) all.push(`${this.cmpKey(id)}:b${x}`, `${this.cmpKey(id)}:g${y}`);
      if (o.peek) continue;
      if (x > this.bits[id]) { this.bits[id] = x; (fresh || (fresh = [])).push(`${this.cmpKey(id)}:b${x}`); }
      if (y > this.gap[id]) { this.gap[id] = y; (fresh || (fresh = [])).push(`${this.cmpKey(id)}:g${y}`); }
      if (this.bits[id] >= 32 && this.gap[id] >= 126) done[id] = 1;
    }
    touched.length = 0;
    return fresh;
  }

  take(o = {}) {
    const n = this.table.edges;
    let fresh = null, total = 0, hot = -1, hotN = 0, near = -1;
    const ids = this.aimIds;
    if (ids) for (let k = 0; k < ids.length; k++) if (counts[ids[k]] && (near < 0 || this.aimDist[k] < near)) near = this.aimDist[k];
    const all = o.collect ? [] : null;
    const peaks = o.perf ? [] : null;
    for (let i = 0; i < n; i++) {
      const c = counts[i];
      if (c === 0) continue;
      counts[i] = 0;
      total += c;
      if (c > hotN) { hotN = c; hot = i; }
      const b = bucket(c), bit = 1 << b;
      if (!o.peek && !(this.mask[i] & bit)) { this.mask[i] |= bit; (fresh || (fresh = [])).push(`${this.key(i)}:${b}`); }
      if (all) all.push(`${this.key(i)}:${b}`);
      if (peaks && c >= 64 && c > this.peak[i] * 1.5) { this.peak[i] = c; peaks.push([this.key(i), c]); }
    }
    if (touched.length) fresh = this.closer(o, fresh, all);
    return { fresh, total, all, peaks, hot, hotN, near };
  }

  where(i) {
    if (i < 0) return '';
    const f = this.fileOf(i);
    let l = this.lines.get(f.file);
    if (!l) {
      try { l = lineStarts(fs.readFileSync(f.file, 'utf8')); } catch (e) { l = [0]; }
      this.lines.set(f.file, l);
    }
    return `${f.file.split(/[\\/]/).pop()}:${lineAt(l, f.starts[i - f.first])}`;
  }
}

module.exports = { Edges, bucket, lineAt, lineStarts };
