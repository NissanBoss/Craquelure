'use strict';
const { performance } = require('perf_hooks');
const { AsyncLocalStorage } = require('async_hooks');
const v8 = require('v8');

const MAX_EDGES = 1 << 18;
const MAX_PAIRS = 400;

const counts = new Uint32Array(MAX_EDGES);
const runs = new AsyncLocalStorage();

const K = {
  log: false,
  active: false,
  armed: false,
  lateHit: false,
  pairs: [],
  seen: new Set(),
  hits: [],
  strays: [],
  served: null,
  again: false,
  run: { input: null, given: null },
  warn: Infinity,
  cap: Infinity,
  asked: 0,
  step: 0,
  sites: [],
  cases: [],
  unsafe: 0,
  fill: 0xa5,
  t0: 0,
  deadline: Infinity,
  quick: false,
  learn: false,
  loops: new Set(),
  greedy: new Set(),
  big: null,
  faked: false,
  starts: false,
  stubbed: false,
  mark: null,
  temps: [],
  ivs: [],
  calls: [],
  files: null,
  feed: null,
  heard: null,
  met: 0,
  deaf: false,
  unheard: new WeakSet(),
  flying: 0,
  held: new Map(),
  promised: new Set(),
  opens: 0,
  back: false,
  fault: null,
  stop: null,
  fell: false,
  sinks: null,
  got: [],
  input: null,
  guess: false,
  spins: 0,
  full: 0,
  heapAt: 0,
  h0: 0,
  ca: undefined,
  cb: undefined,
  onCode: null,
  onRegExp: null,
  built: new Map(),
  rx: null,
  rxo: undefined,
  onLoad: null,

  eq(a, b, id) { if (K.log) rec(a, b); if (id !== undefined && a !== b) close(a, b, id); return a === b; },
  ne(a, b, id) { if (K.log) rec(a, b); if (id !== undefined && a !== b) close(a, b, id); return a !== b; },
  leq(a, b, id) { if (K.log) rec(a, b); if (id !== undefined && a !== b) close(a, b, id); return a == b; },
  lne(a, b, id) { if (K.log) rec(a, b); if (id !== undefined && a !== b) close(a, b, id); return a != b; },
  lt(a, b) { if (K.log) rec(a, b); K.ca = a; K.cb = b; return a < b; },
  gt(a, b) { if (K.log) rec(a, b); K.ca = a; K.cb = b; return a > b; },
  le(a, b) { if (K.log) rec(a, b); K.ca = a; K.cb = b; return a <= b; },
  ge(a, b) { if (K.log) rec(a, b); K.ca = a; K.cb = b; return a >= b; },
  sw(v, id, at) {
    if (K.log) for (const c of K.cases[id]) rec(v, c);
    if (at !== undefined) for (const c of K.cases[id]) if (v !== c) close(v, c, at);
    return v;
  },
  stuck(loop) {
    if (!K.active) return;
    if (K.spun && !K.spun.ids.has(loop) && K.spun.ids.size < 12) { K.spun.ids.add(loop); K.spun.stacks.push(trace(200)); }
    if ((++K.spins & 63) !== 0) return;
    const now = performance.now();
    if (K.full && now - K.heapAt > 2) {
      K.heapAt = now;
      const used = v8.getHeapStatistics().used_heap_size;
      if (!K.h0) K.h0 = used;
      if ((used > K.full && used - K.h0 > K.full / 2) || K.hits.some((h) => h.heap)) {
        if (!K.hits.some((h) => h.heap)) K.hits.unshift({ cat: 'memory', sink: 'a loop', heap: used - K.h0, stack: trace(), n: typeof K.cb === 'number' ? K.cb : undefined });
        K.spun = null;
        throw new Error('stopped by the fuzzer: the heap is nearly full');
      }
    }
    if (K.spun) {
      if (now - K.spun.t < (K.quick ? 3 : 20) && K.spun.ids.size < 12) return;
      K.hits.unshift({ cat: 'hang', stack: shared(K.spun.stacks), bound: [K.ca, K.cb] });
      K.spun = null;
      throw new Error('stopped by the fuzzer: this loop does not end');
    }
    if (now < K.deadline && !(K.quick && now > K.t0 + 3 && K.loops.has(loop))) return;
    if (K.learn || K.stubbed) K.loops.add(loop);
    if (!K.hits.some((h) => h.cat === 'hang')) { K.spun = { t: now, ids: new Set([loop]), stacks: [trace(200)] }; return; }
    throw new Error('stopped by the fuzzer: this loop does not end');
  },
  size(n, width, site) { if (K.active && typeof n === 'number' && n * width > 4096) grab(n, width, site); return n; },
  reach(kind, sink, text) {
    if (typeof text !== 'string') return;
    if (owner() === K.run && K.got.length < 8) K.got.push(`${kind}|${sink}`);
    if (K.sinks && text.length < 20000 && K.sinks.length < 64) K.sinks.push({ kind, sink, text });
  },
  code(s, site) { if (K.active && K.onCode) K.onCode(s, site); return s; },
  re(s, site) {
    if (K.built && typeof s === 'string' && s.length < 5000 && K.built.size < 400) {
      const by = K.active ? K.run : null;
      if (!K.built.has(s)) K.built.set(s, by);
      else if (K.built.get(s) !== by) K.built.set(s, null);
    }
    if (K.active && K.onRegExp) K.onRegExp(s, site);
    return s;
  },
  load(s, site) { if (K.active && K.onLoad) K.onLoad(s, site); return s; },
  rs(o) { if (K.rx) K.rxo = o; return o; },
  rr(v) {
    if (!K.rx) return v;
    const o = K.rxo;
    K.rxo = undefined;
    const [re, s] = v instanceof RegExp ? [v, o] : [o, v];
    if (K.active && re instanceof RegExp && typeof s === 'string' && s.length && s.length < 20000 && K.rx.length < 64 && !K.rx.some((x) => x[0] === re.source && x[2] === s)) K.rx.push([re.source, re.flags, s]);
    return v;
  },
};

function rec(a, b) {
  const ta = typeof a;
  if (ta !== typeof b || (ta !== 'string' && ta !== 'number' && ta !== 'bigint')) return;
  if (a === b || K.pairs.length >= MAX_PAIRS) return;
  if (ta === 'string' && (a.length > 64 || b.length > 64)) return;
  const k = `${ta}${a}\0${b}`;
  if (K.seen.has(k)) return;
  K.seen.add(k);
  K.pairs.push([a, b]);
}

const MAX_CMPS = 1 << 16;
const bits = new Uint8Array(MAX_CMPS);
const gap = new Uint8Array(MAX_CMPS);
const done = new Uint8Array(MAX_CMPS);
const touched = [];

function ones(x) {
  x -= (x >>> 1) & 0x55555555;
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function close(a, b, id) {
  if (!K.active || done[id]) return;
  let x = 0, y = 0;
  const t = typeof a;
  if (t === 'number') {
    if (typeof b !== 'number') return;
    const d = Math.abs(a - b);
    if (!(d < Infinity)) return;
    y = d < 1 ? 127 : Math.max(1, 126 - Math.floor(Math.log2(d)));
    if (Number.isInteger(a) && Number.isInteger(b) && Math.abs(a) < 4294967296 && Math.abs(b) < 4294967296) x = 33 - ones((a ^ b) >>> 0);
  } else if (t === 'string') {
    if (typeof b !== 'string') return;
    const n = Math.min(a.length, b.length, 120);
    while (x < n && a.charCodeAt(x) === b.charCodeAt(x)) x++;
    x += 1;
    y = a.length === b.length ? 2 : 1;
  } else return;
  if (x <= bits[id] && y <= gap[id]) return;
  if (!bits[id] && !gap[id]) touched.push(id);
  if (x > bits[id]) bits[id] = x;
  if (y > gap[id]) gap[id] = y;
}

function grab(n, width, site) {
  const bytes = n * width;
  if (K.quick && bytes > 1 << 24 && K.greedy.has(site)) throw new RangeError('Array buffer allocation failed (stopped by the fuzzer)');
  K.asked += bytes;
  if (K.learn && bytes > K.warn / 4) K.big = { cat: 'memory', sink: K.sites[site].what, bytes, n, stack: trace() };
  if (K.asked <= K.warn) return;
  if (!K.hits.some((h) => h.cat === 'memory')) K.hits.push({ cat: 'memory', sink: K.sites[site].what, bytes, n, total: K.asked, stack: trace() });
  if (K.learn) K.greedy.add(site);
  if (K.asked > K.cap) throw new RangeError('Array buffer allocation failed (stopped by the fuzzer)');
}

function trace(n = 40) {
  const was = Error.stackTraceLimit;
  Error.stackTraceLimit = n;
  const e = new Error('here');
  Error.stackTraceLimit = was;
  return String(e.stack);
}

function shared(stacks) {
  const lists = stacks.map((s) => s.split('\n').slice(1).reverse());
  const at = (x) => x.replace(/:\d+\)?$/, '');
  let n = 0;
  while (lists.every((l) => n < l.length && at(l[n]) === at(lists[0][n]))) n++;
  const fn = (x) => x && x.replace(/:\d+:\d+\)?$/, '');
  const edge = lists.map((l) => l[n]);
  const line = (x) => Number((/:(\d+):\d+\)?$/.exec(x) || [])[1]);
  let take = n;
  if (edge.every((x) => x && fn(x) === fn(edge[0]))) { lists[0][n] = edge.reduce((a, b) => line(b) < line(a) ? b : a); take++; }
  const top = (take ? lists[0].slice(0, take) : lists[0]).slice().reverse();
  return ['Error: here', ...top.slice(0, 40)].join('\n');
}

function begin(limit, input) {
  K.run = { input, given: null };
  K.asked = 0;
  K.unsafe = 0;
  if (K.hits.length) K.hits = [];
  if (K.got.length) K.got = [];
  K.spins = 0;
  K.spun = null;
  K.heapAt = K.h0 = 0;
  K.ca = K.cb = undefined;
  K.step = 0;
  K.big = null;
  if (K.stubbed) { K.stubbed = false; if (K.mark) Atomics.store(K.mark, 2, 0); }
  if (K.temps.length) K.temps = [];
  if (K.ivs.length) K.ivs = [];
  if (K.calls.length) K.calls = [];
  K.back = false;
  K.heard = null;
  K.deaf = false;
  K.t0 = performance.now();
  K.deadline = K.t0 + limit;
  K.active = true;
}

const within = (f) => runs.run(K.run, f);
const owner = () => runs.getStore() || K.run;
const adrift = () => K.starts && !runs.getStore();

const wrapped = [];
const shown = new WeakMap();
const OWNERS = new Map([[String.prototype, 'String.prototype'], [Array.prototype, 'Array.prototype'], [Map.prototype, 'Map.prototype'], [Set.prototype, 'Set.prototype']]);

function lookalike(orig, f) {
  if (typeof f !== 'function' || f === orig) return f;
  shown.set(f, shown.get(orig) || orig);
  Object.defineProperty(f, 'name', { value: orig.name, configurable: true });
  Object.defineProperty(f, 'length', { value: orig.length, configurable: true });
  return f;
}

function patch(obj, name, make) {
  const orig = obj[name];
  const impl = make(orig);
  wrapped.push([obj, name, Object.getOwnPropertyDescriptor(obj, name)]);
  Object.defineProperty(obj, name, { value: lookalike(orig, { [name](...a) { return impl.apply(this, a); } }[name]), writable: true, configurable: true, enumerable: false });
}

function leftover() {
  const out = wrapped.map(([o, n]) => `${OWNERS.get(o) || 'a built-in'}.${n}`);
  if (wrapped.length) stopLog();
  if (K.log) { K.log = false; out.push('the comparison log'); }
  K.active = false;
  return out;
}

function quietly(f) {
  if (!K.log) return;
  K.log = false;
  try { f(); } finally { K.log = true; }
}

function startLog() {
  K.pairs = [];
  K.seen = new Set();
  for (const name of ['startsWith', 'endsWith', 'includes', 'indexOf', 'lastIndexOf', 'split']) {
    patch(String.prototype, name, (orig) => function (x, ...r) {
      if (typeof x === 'string' && x) quietly(() => { const s = String(this); rec(name === 'endsWith' ? s.slice(-x.length) : s.slice(0, x.length), x); });
      return orig.call(this, x, ...r);
    });
  }
  const keyed = (name) => (orig) => function (k) {
    if (typeof k === 'string' && this.size < 64) quietly(() => { for (const x of this.keys()) rec(k, x); });
    return orig.call(this, k);
  };
  patch(Map.prototype, 'get', keyed('get'));
  patch(Map.prototype, 'has', keyed('has'));
  patch(Set.prototype, 'has', keyed('has'));
  for (const name of ['includes', 'indexOf']) {
    patch(Array.prototype, name, (orig) => function (k, ...r) {
      if ((typeof k === 'string' || typeof k === 'number') && this && this.length < 64) quietly(() => { for (let i = 0; i < this.length; i++) rec(k, this[i]); });
      return orig.call(this, k, ...r);
    });
  }
  K.log = true;
}

function stopLog() {
  K.log = false;
  while (wrapped.length) { const [o, n, d] = wrapped.pop(); Object.defineProperty(o, n, d); }
  const p = K.pairs;
  K.pairs = [];
  K.seen = new Set();
  return p;
}

function install() {
  Object.defineProperty(globalThis, '__fzc', { value: counts, configurable: true });
  Object.defineProperty(globalThis, '__fzk', { value: K, configurable: true });
  const text = Function.prototype.toString;
  const told = new Proxy(text, { apply: (t, self, a) => Reflect.apply(t, shown.get(self) || self, a) });
  shown.set(told, text);
  Object.defineProperty(Function.prototype, 'toString', { value: told, writable: true, configurable: true, enumerable: false });
}

module.exports = { K, counts, bits, gap, done, touched, install, begin, within, owner, adrift, startLog, stopLog, leftover, lookalike, trace, MAX_EDGES, MAX_CMPS };
