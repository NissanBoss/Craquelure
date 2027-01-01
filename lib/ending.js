'use strict';
const { createHook } = require('async_hooks');
const { performance } = require('perf_hooks');
const { K, begin, within } = require('./probe');
const { setImmediate } = globalThis;

const PASSIVE = /^(PROMISE|TickObject|Microtask|Immediate|ZLIB|SCRIPT)$/;
const QUIET_MS = 100;
const MOST_MS = 600;
const tick = () => new Promise((ok) => setImmediate(ok));
const landing = async (most, ms, awake = () => {}) => { for (const t0 = performance.now(); K.flying > most && performance.now() - t0 < ms; awake()) await tick(); };
const thenable = (x) => !!x && typeof x === 'object' && typeof x.then === 'function';

async function watch(run, bytes, limit, awake) {
  const alive = new Set();
  const hook = createHook({ init(id, type) { if (!PASSIVE.test(type)) alive.add(id); }, destroy(id) { alive.delete(id); } });
  let out, gave, refused = null, ended = null;
  begin(limit, bytes);
  K.fell = false;
  hook.enable();
  try {
    try { out = within(() => run(bytes.slice())); } catch (e) { return { how: 'threw' }; }
    const { calls, back } = K;
    if (out && out === K.heard) out = undefined;
    const promised = thenable(out);
    if (promised) out.then((v) => { gave = v; ended = 'settled'; }, (e) => { refused = { e }; ended = 'settled'; });
    else if (!back || out !== undefined) return { how: 'returned' };
    const t0 = performance.now();
    for (let quiet = t0; ;) {
      await tick();
      const now = performance.now();
      if (K.fell) return { how: 'fell', promised, back };
      if (promised ? ended : calls.length) return { how: ended || 'called', promised, calls, gave, refused, back };
      if (alive.size || K.flying > 0) quiet = now;
      if (now - quiet > QUIET_MS) return { how: 'open', promised, back };
      if (now - t0 > MOST_MS) return { how: 'busy' };
      awake();
    }
  } finally {
    hook.disable();
    K.active = false;
    K.hits = [];
  }
}

async function never(run, bytes, others, limit, awake) {
  let r = await watch(run, bytes, limit, awake);
  if (r.how === 'busy') r = await watch(run, bytes, limit, awake);
  if (r.how !== 'open') return { late: true, good: 0 };
  let good = 0;
  for (const b of others) {
    const x = await watch(run, b, limit, awake);
    if (!r.promised && x.back !== r.back) continue;
    if (x.how === 'called' && (x.calls.length !== 1 || x.calls[0] === false)) return { good: 0 };
    if ((x.how === 'settled' || x.how === 'called') && ++good === 3) break;
  }
  return { promised: r.promised, good };
}

module.exports = { watch, never, thenable, tick, landing };
