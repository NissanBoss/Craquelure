'use strict';
const fs = require('fs');
const inspector = require('inspector');
const { fileURLToPath } = require('url');

function bucket(n) { return n < 4 ? n : Math.min(30, 2 + Math.floor(Math.log2(n))); }

function fnv(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}

const byStart = (x, y) => x.s - y.s || y.e - x.e;
const repByStart = (x, y) => x.startOffset - y.startOffset || y.endOffset - x.endOffset;

class Coverage {
  constructor() {
    this.session = new inspector.Session();
    this.session.connect();
    this.post('Profiler.enable');
    this.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
    this.accept = () => false;
    this.scripts = new Map();
  }

  post(method, params) {
    let out, err, answered = false;
    this.session.post(method, params || {}, (e, r) => { err = e; out = r; answered = true; });
    if (!answered) throw new Error(`inspector answered ${method} asynchronously`);
    if (err) throw err;
    return out;
  }

  script(url) {
    let s = this.scripts.get(url);
    if (!s) {
      s = { url, sid: fnv(url), known: [], index: new Map(), dirty: false, lines: null };
      this.scripts.set(url, s);
    }
    return s;
  }

  take(visit) {
    const { result } = this.post('Profiler.takePreciseCoverage');
    for (const sc of result) {
      if (!this.accept(sc.url)) continue;
      const s = this.script(sc.url);
      const rep = [];
      for (const fn of sc.functions) {
        for (const r of fn.ranges) {
          rep.push(r);
          const k = r.startOffset * 67108864 + r.endOffset;
          if (!s.index.has(k)) {
            const b = { s: r.startOffset, e: r.endOffset, key: `${s.sid}:${r.startOffset}:${r.endOffset}`, mask: 0, peak: 0 };
            s.index.set(k, b);
            s.known.push(b);
            s.dirty = true;
          }
        }
      }
      if (s.dirty) { s.known.sort(byStart); s.dirty = false; }
      rep.sort(repByStart);
      const stack = [];
      let j = 0;
      for (const b of s.known) {
        while (j < rep.length && rep[j].startOffset <= b.s) {
          const r = rep[j++];
          while (stack.length && stack[stack.length - 1].endOffset < r.endOffset) stack.pop();
          stack.push(r);
        }
        while (stack.length && stack[stack.length - 1].endOffset < b.e) stack.pop();
        const c = stack.length ? stack[stack.length - 1].count : 0;
        if (c > 0) visit(b, bucket(c), c, s);
      }
    }
  }

  reset() { this.take(() => {}); }

  forget() {
    for (const s of this.scripts.values()) for (const b of s.known) { b.mask = 0; b.peak = 0; }
  }

  where(b, s) {
    if (!s.lines) {
      s.lines = [0];
      try {
        const file = s.url.startsWith('file:') ? fileURLToPath(s.url) : s.url;
        const src = fs.readFileSync(file, 'utf8');
        for (let i = 0; i < src.length; i++) if (src.charCodeAt(i) === 10) s.lines.push(i + 1);
      } catch (e) {}
    }
    let lo = 0, hi = s.lines.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (s.lines[mid] <= b.s) lo = mid; else hi = mid - 1; }
    const name = s.url.split(/[\\/]/).pop();
    return s.lines.length > 1 ? `${name}:${lo + 1}` : `${name}@${b.s}`;
  }
}

module.exports = { Coverage, bucket };
