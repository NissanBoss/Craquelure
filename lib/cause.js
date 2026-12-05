'use strict';

function neighbors(bytes) {
  const n = bytes.length, out = [];
  const spread = (from, k) => Array.from({ length: k }, (_, j) => Math.floor(from + (j * (n - 2 * from)) / k));
  const at = n <= 48 ? [...Array(n).keys()] : [...new Set([...Array(16).keys(), ...spread(16, 24), ...Array.from({ length: 16 }, (_, j) => n - 16 + j)])];
  for (const i of at) {
    const v = bytes[i];
    const cut = new Uint8Array(n - 1);
    cut.set(bytes.subarray(0, i));
    cut.set(bytes.subarray(i + 1), i);
    out.push({ bytes: cut, at: i });
    for (const x of new Set([v ^ 1, (v + 1) & 255, (v - 1) & 255, v ^ 0x80, 0, 0x20, 0x30, 0x61, 0xff])) {
      if (x === v) continue;
      const b = bytes.slice();
      b[i] = x;
      out.push({ bytes: b, at: i });
    }
  }
  for (const len of new Set([n >> 2, n >> 1, n - 2])) if (len > 0 && len < n) out.push({ bytes: bytes.slice(0, len), at: -1 });
  return out;
}

function rank(first, runs, about, onStack) {
  const fails = [first, ...runs.filter((r) => r.kind === 'fail').map((r) => r.hit)];
  const passes = runs.filter((r) => r.kind === 'pass').map((r) => r.hit);
  if (!passes.length) return [];
  const F = fails.length;
  const f = new Map(), p = new Map();
  for (const run of fails) for (const e of run) f.set(e, (f.get(e) || 0) + 1);
  for (const run of passes) for (const e of run) if (f.has(e)) p.set(e, (p.get(e) || 0) + 1);
  const ochiai = (e) => (f.get(e) || 0) / Math.sqrt(F * ((f.get(e) || 0) + (p.get(e) || 0)));

  const byte = new Map();
  for (const r of runs) if (r.at >= 0) (byte.get(r.at) || byte.set(r.at, []).get(r.at)).push(r);
  const chosen = new Map();
  for (const [at, list] of [...byte].sort((x, y) => x[0] - y[0])) {
    if (list.length < 2 || list.some((r) => r.kind === 'fail')) continue;
    const seen = new Set();
    for (const r of list) for (const e of r.hit) seen.add(e);
    for (const e of first) if (!seen.has(e) && !chosen.has(e)) chosen.set(e, at);
  }

  const near = (a) => onStack.some(([file, line]) => file === a.file && line >= a.line && line <= a.line + 2);
  const pick = (edges, floor) => {
    const best = new Map();
    for (const e of edges) {
      const score = ochiai(e);
      if (score < floor) continue;
      const a = about(e);
      if (!a || near(a)) continue;
      const old = best.get(a.where);
      if (!old || score > old.score) best.set(a.where, { ...a, score, byte: chosen.get(e) });
    }
    return [...best.values()].sort((x, y) => (x.byte ?? 0) - (y.byte ?? 0) || y.score - x.score || x.order - y.order);
  };
  let list = pick(chosen.keys(), 0);
  if (!list.length) {
    list = pick([...f.keys()].filter((e) => f.get(e) >= F * 0.9), 0.6);
    if (list.length) list = list.filter((x) => x.score >= list[0].score - 0.05);
  }
  return list.slice(0, 3).map(({ where, code, byte }) => (byte === undefined ? { where, code } : { where, code, byte }));
}

module.exports = { neighbors, rank };
