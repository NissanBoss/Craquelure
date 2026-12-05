'use strict';
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');
const { performance } = require('perf_hooks');
const { pumps } = require('./regexgen');
const { makeRng } = require('./rng');

const MAX = 1 << 15;

function test(re, head, unit, tail) {
  const runs = [];
  for (let n = 32; n * unit.length <= MAX; n *= 2) {
    const s = head + unit.repeat(n) + tail;
    re.lastIndex = 0;
    const t0 = performance.now();
    re.exec(s);
    const ms = performance.now() - t0;
    runs.push({ len: s.length, ms });
    if (ms > 150) break;
  }
  const last = runs.slice(-3);
  if (last.length < 3 || last[2].ms < 40) return null;
  const slope = (a, b) => Math.log(b.ms / a.ms) / Math.log(b.len / a.len);
  const exponent = Math.min(slope(last[0], last[1]), slope(last[1], last[2]));
  return exponent > 1.6 ? { exponent, len: last[2].len, ms: last[2].ms } : null;
}

if (!isMainThread) {
  const beat = new Int32Array(workerData.beat);
  const r = makeRng(1);
  for (let i = workerData.from; i < workerData.list.length; i++) {
    const { source, flags } = workerData.list[i];
    let re, worst = null;
    try { re = new RegExp(source, flags.replace(/[gy]/g, '')); } catch (e) { continue; }
    const tries = pumps(source, r);
    for (let k = 0; k < tries.length && !worst; k++) {
      for (const tail of ['', '\0', '!', '\n\n', ' ']) {
        Atomics.store(beat, 0, i);
        Atomics.add(beat, 1, 1);
        parentPort.postMessage({ at: i, head: tries[k][0], unit: tries[k][1], tail });
        const g = test(re, tries[k][0], tries[k][1], tail);
        if (g) { worst = { ...g, head: tries[k][0], unit: tries[k][1], tail }; break; }
      }
    }
    if (worst) parentPort.postMessage({ found: i, ...worst });
  }
  parentPort.postMessage({ done: true });
}

function once(list, from, onFound) {
  return new Promise((resolve, reject) => {
    const beat = new Int32Array(new SharedArrayBuffer(8));
    const w = new Worker(__filename, { workerData: { list, from, beat: beat.buffer } });
    let last = null, seen = -1, since = Date.now();
    const timer = setInterval(async () => {
      const now = Atomics.load(beat, 1);
      if (now !== seen) { seen = now; since = Date.now(); return; }
      if (Date.now() - since < 3000) return;
      clearInterval(timer);
      const at = Atomics.load(beat, 0);
      await w.terminate();
      onFound({ found: at, exponent: Infinity, len: 0, ms: 3000, head: '', unit: '', tail: '', ...(last && last.at === at ? { head: last.head, unit: last.unit, tail: last.tail } : {}) });
      resolve(at + 1);
    }, 100);
    w.on('message', (m) => {
      if (m.found !== undefined) onFound(m);
      else if (m.done) { clearInterval(timer); w.terminate(); resolve(list.length); }
      else last = m;
    });
    w.on('error', (e) => { clearInterval(timer); reject(e); });
  });
}

async function time(list, onFound) {
  for (let i = 0; i < list.length;) i = await once(list, i, onFound);
}

module.exports = { time };
