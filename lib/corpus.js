'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function hashOf(bytes, mode) {
  return crypto.createHash('sha1').update(String(mode)).update('\0').update(bytes).digest('hex').slice(0, 16);
}

const safeMode = (m) => String(m).replace(/[^\w.-]/g, '_');

const AIM = [8, 4, 2.5, 1.6, 1.25, 1.1];

class Corpus {
  constructor(dir, rng) {
    this.dir = dir;
    this.r = rng;
    this.entries = [];
    this.hashes = new Set();
    this.byMode = new Map();
    this.cum = null;
    this.picks = 0;
    this.clock = 0;
  }

  add(bytes, mode, meta = {}) {
    const hash = hashOf(bytes, mode);
    if (this.hashes.has(hash)) return null;
    this.hashes.add(hash);
    const e = { bytes, mode, hash, feat: meta.feat || 0, ms: meta.ms || 0, picks: 0, born: this.clock, finds: 0, perf: !!meta.perf, near: meta.near === undefined ? -1 : meta.near, i: this.entries.length };
    this.keep(e);
    this.cum = null;
    if (meta.save !== false) this.note(bytes, mode, hash);
    return e;
  }

  note(bytes, mode, hash = hashOf(bytes, mode)) {
    if (!this.dir) return;
    const d = path.join(this.dir, safeMode(mode));
    fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(d, hash), bytes);
  }

  keep(e) {
    this.entries.push(e);
    if (!this.byMode.has(e.mode)) this.byMode.set(e.mode, []);
    this.byMode.get(e.mode).push(e);
  }

  weight(e) {
    let w = 1 + Math.log2(1 + e.feat);
    const n = e.bytes.length;
    w *= n <= 64 ? 1.5 : n <= 1024 ? 1 : 0.5;
    w *= e.ms < 1 ? 1.2 : e.ms < 20 ? 1 : 0.4;
    w /= Math.sqrt(1 + e.picks / 256);
    if (this.clock - e.born < 5000) w *= 3;
    w *= 1 + Math.min(4, e.finds * 0.5);
    if (e.perf) w *= 1.5;
    if (e.near >= 0) w *= AIM[e.near] || 1;
    return w;
  }

  pick() {
    if (!this.cum || ++this.picks % 512 === 0) {
      let acc = 0;
      this.cum = this.entries.map((e) => (acc += this.weight(e)));
    }
    const x = this.r() * this.cum[this.cum.length - 1];
    let lo = 0, hi = this.cum.length - 1;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (this.cum[mid] < x) lo = mid + 1; else hi = mid; }
    return this.entries[lo];
  }

  other(mode, self) {
    const list = this.byMode.get(mode);
    if (!list || list.length < 2) return null;
    for (let i = 0; i < 3; i++) { const o = list[this.r.int(list.length)]; if (o !== self) return o; }
    return null;
  }
}

function loadDir(dir, modes, loose = modes.slice(0, 1)) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      const mode = modes.find((m) => safeMode(m) === name);
      if (!mode) continue;
      for (const f of fs.readdirSync(p)) {
        const fp = path.join(p, f);
        if (fs.statSync(fp).isFile()) out.push({ bytes: new Uint8Array(fs.readFileSync(fp)), mode });
      }
    } else if (st.isFile()) {
      const bytes = new Uint8Array(fs.readFileSync(p));
      for (const mode of loose) out.push({ bytes, mode });
    }
  }
  return out;
}

module.exports = { Corpus, loadDir, hashOf, safeMode };
