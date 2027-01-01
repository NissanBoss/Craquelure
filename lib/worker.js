'use strict';
const { parentPort, workerData, threadId } = require('worker_threads');
const path = require('path');
const fs = require('fs');
const { openSync, writeSync } = fs;
const v8 = require('v8');
const inspector = require('inspector');
const { performance } = require('perf_hooks');
const probe = require('./probe');
const loader = require('./loader');
const detect = require('./detect');
const stubs = require('./stubs');
const packages = require('./packages');
const deeper = require('./deeper');
const { follow, KINDS } = require('./follow');
const { parse: parseSource, walk: walkSource } = require('./instrument');
const { Coverage } = require('./coverage');
const { Edges } = require('./edges');
const { makeFilter, toPath } = require('./filter');
const oracle = require('./oracles');
const { minimize } = require('./minimize');
const changed = require('./changed');
const { Corpus } = require('./corpus');
const { Mutator } = require('./mutate');
const { makeRng } = require('./rng');
const { digest, difference } = require('./alike');
const { LAWS } = require('./laws');
const heard = require('./heard');
const nearby = require('./cause');
const guards = require('./guards');
const ending = require('./ending');
const faults = require('./faults');
const cancel = require('./cancel');
const reach = require('./reach');
const files = require('./files');
const replies = require('./replies');

const { K } = probe;
const { isPromise } = require('util').types;
const { setImmediate, setTimeout } = globalThis;
const opt = workerData;
const beat = new Int32Array(opt.beat);
const cur = new Uint8Array(opt.cur);

if (!opt.verbose) {
  for (const k of ['log', 'warn', 'error', 'info', 'debug', 'trace']) console[k] = () => {};
  for (const out of [process.stdout, process.stderr]) out.write = (...a) => { const done = a.find((x) => typeof x === 'function'); if (done) setImmediate(done); return true; };
}

if (opt.auto) files.keep(opt.out, threadId);
probe.install();
let target = null;
let accept = () => false;
detect.install(() => (target && target.root) || undefined);
K.armed = K.guess = !!opt.auto;
K.warn = opt.memWarnMb * 1048576;
K.cap = opt.memCapMb * 1048576;
K.full = (opt.heapMb || 0) * 629146;
K.mark = beat;

const early = new Set(opt.early);
const cover = opt.cover ? makeFilter({ coverage: opt.cover }, path.dirname(__dirname)) : () => false;
accept = opt.auto ? makeFilter(require('./auto').filterOf(opt.auto, opt.used), path.dirname(__dirname)) : (f) => early.has(f) || cover(f);
if (opt.auto && opt.stubs) stubs.install(accept, detect.hit, require('./auto').locate(opt.auto).pkg);
const NONE = { on: false, table: { edges: 0, files: [], sites: [], tokens: new Set() }, skipped: [], loaded: [] };
const inst = opt.cov && opt.instrument ? loader.install((f) => accept(f)) : NONE;
const v8cov = opt.cov && !inst.on ? new Coverage() : null;
const edges = inst.on ? new Edges(inst.table) : null;

let old = null;
const oldDirs = [];
const underOld = (f) => { const p = toPath(f); return oldDirs.some((d) => p === d || p.startsWith(d + path.sep)); };
let diffs = null;
let war = false;

let seen = 0, taken = 0;
const late = [];
const MISUSE = /(^|\.)(\w*(cb|callback|iteratee)|done|next|fn|handler|resolve|reject)\w*(\.(apply|call|bind))? is not a function|^((string|number|boolean|object) \S.*|object|symbol|bigint|undefined|#<\w+>) is not a function/is;
function escaped(e) {
  if (e && (e.code === 'FZ_QUIT' || /^stopped by the fuzzer: this loop/.test(e.message) || (target && target.programs && target.programs() && /^process ended \(stopped by the fuzzer\)$/.test(e.message)))) return;
  K.falling = K.fell = true;
  setImmediate(() => { K.falling = false; });
  if (opt.auto && (MISUSE.test(oracle.errorParts(e).msg) || ((K.faked || stubs.missing.size) && (oracle.classify(e) === 'internal' || (e && e.code === 'ERR_INVALID_ARG_TYPE'))))) return;
  if (e && e.code === 'ENOENT' && typeof e.path === 'string' && K.promised.has(path.resolve(e.path))) return;
  if (K.unheard.has(e) || (K.deaf && oracle.classify(e) === 'throw')) return;
  late.push(e);
}
process.on('uncaughtException', escaped);
process.on('unhandledRejection', (e, p) => { if (isPromise(p)) escaped(e); });

const PLAIN = new Set(['ok', 'throw', 'internal', 'known']);
const SINKS = new Set(['exec', 'cmd', 'code', 'arg', 'path', 'ssrf', 'sql', 'crlf', 'regexp', 'tmp', 'pollution', 'gadget', 'ok', 'throw', 'internal', 'known']);
const trusted = (res, stubbed, mode) => (stubbed && !SINKS.has(res.cat)) || (!PLAIN.has(res.cat) && target.counts && target.counts(mode) && !target.counts(mode).has(res.cat)) ? { cat: 'known' } : res;

let snap = oracle.snapshot();
const grafted = new WeakSet();
const cheap = new Map();
const sigs = new Map();
const asked = new Map();
const STACK = 30;
let asyncSinks = false;
let elsewhere = false;
Error.stackTraceLimit = STACK;

function details(res, e) {
  const p = oracle.errorParts(e);
  res.msg = `${p.name}: ${p.msg}`.slice(0, 2000);
  res.stack = p.stack.split('\n').slice(0, 40).join('\n');
}

function looksPolluted() {
  const [{ desc: object }, { desc: array }] = snap.protos;
  for (const k in {}) if (!object.has(k)) return true;
  for (const k in []) if (!object.has(k) && !array.has(k)) return true;
  return false;
}

function pollution(told) {
  const changed = oracle.diff(snap);
  if (!changed.length) return null;
  oracle.restore(snap, changed, told);
  const protos = changed.filter((c) => c.where !== 'globalThis' && (c.kind !== 'added' || c.where.endsWith('.prototype')));
  const cat = protos.length ? 'pollution' : changed.some((c) => c.where !== 'globalThis') ? 'static' : 'global';
  return {
    cat,
    sig: `${cat}: ${[...new Set((protos.length ? protos : changed).map((c) => c.where))].sort().join(', ')}`,
    msg: changed.map((c) => `${c.kind} ${c.where}[${JSON.stringify(String(c.key))}]`).join(', '),
  };
}

const LATE = Symbol('late');
const patient = new Set();
let idle = 0, unanswered = 0;
const reading = () => K.flying > 0 || process.getActiveResourcesInfo().some((x) => x.startsWith('FSReq'));
const left = () => process.getActiveResourcesInfo().filter((x) => x !== 'Immediate');

async function answer(p, mode) {
  if (patient.has(mode)) return settle(p, LATE);
  let open = true;
  const got = Promise.resolve(p).then((v) => { open = false; return v; }, (e) => { open = false; throw e; });
  got.catch(() => {});
  for (let i = 0; i < 4 && open; i++) await tick();
  if (!open) return got;
  const now = left();
  if (now.length > idle || K.flying > 0 || now.some((x) => /Req|Timeout/.test(x))) return settle(got, LATE);
  idle = now.length;
  unanswered++;
  return LATE;
}

function settle(p, late) {
  let t;
  const over = new Promise((ok) => { t = setTimeout(() => { unanswered++; ok(late); }, 100); });
  return Promise.race([p, over]).finally(() => clearTimeout(t));
}

const fresh = () => `fz${require('crypto').randomBytes(8).toString('hex')}`;
let SECRET = fresh();
const env = process.env;
env.FZSECRET = SECRET;
process.env = new Proxy(env, {
  get(t, k) { if (k === 'FZSECRET' && K.active) K.envRead = probe.trace(); return Reflect.get(t, k); },
  set(t, k, v) { t[k] = v; return true; },
});
const NAMES = ['env', 'Env', 'ENV', 'SECRET', 'ecret'];
const names = (bytes) => { const b = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength); return NAMES.some((w) => b.includes(w)) && !b.includes(SECRET); };
function told(out, err) {
  const said = err ? oracle.errorParts(err).msg : safely(() => digest(out));
  return typeof said === 'string' && (said.includes(SECRET) || said.includes(Buffer.from(SECRET).toString('hex')));
}
const expands = new Map();
async function meant(bytes, mode) {
  if (/process|global|constructor|this/.test(Buffer.from(bytes).toString('latin1'))) return false;
  if (!expands.has(mode)) {
    expands.set(mode, false);
    let yes = false;
    for (const s of ['${FZSECRET}', '$FZSECRET', '%FZSECRET%']) {
      const r = await once(new Uint8Array(Buffer.from(s)), mode);
      if (!r.hits.length && told(r.out, r.err)) { yes = true; break; }
    }
    expands.set(mode, yes);
  }
  return expands.get(mode);
}

function whence(n, bytes) {
  if (!Number.isInteger(n) || n < 65536) return null;
  const b = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ways = [['uint32 big-endian', 4, (i) => b.readUInt32BE(i)], ['uint32 little-endian', 4, (i) => b.readUInt32LE(i)]];
  if (n <= 0xffffff) ways.push(['uint24 big-endian', 3, (i) => b.readUIntBE(i, 3)], ['uint24 little-endian', 3, (i) => b.readUIntLE(i, 3)]);
  if (n > 0xffffffff) ways.push(['uint64 big-endian', 8, (i) => Number(b.readBigUInt64BE(i))], ['uint64 little-endian', 8, (i) => Number(b.readBigUInt64LE(i))]);
  for (const [name, width, read] of ways) {
    const at = [];
    for (let i = 0; i + width <= b.length && at.length < 3; i++) if (read(i) === n) at.push(i);
    if (at.length) return `a ${name} the input sets at byte ${at.join(' or ')}`;
  }
  const text = b.indexOf(String(n));
  return text >= 0 ? `a number the input spells out at byte ${text}` : null;
}

function counted(bound, bytes) {
  const n = Math.max(...bound.filter((x) => typeof x === 'number'));
  if (!Number.isInteger(n) || n < 65536) return null;
  const from = whence(n, bytes);
  return from ? `a loop that counts to ${n}, ${from}` : `a loop that counts to ${n}`;
}

let checking = false;
async function leaks(bytes, mode) {
  checking = true;
  try {
    if (await meant(bytes, mode)) return false;
    SECRET = fresh();
    env.FZSECRET = SECRET;
    const r = await once(bytes.slice(), mode);
    return told(r.out, r.err);
  } finally { checking = false; }
}

async function once(bytes, mode, limit = opt.softMs) {
  let err = null, broken = false, promised = false, open = false, verdict = null, out;
  if (bytes.length <= cur.length) { cur.set(bytes); Atomics.store(beat, 3, bytes.length); } else Atomics.store(beat, 3, -1);
  probe.begin(limit, bytes);
  K.envRead = null;
  current = mode;
  const t0 = performance.now();
  try {
    out = asyncSinks || elsewhere ? probe.within(() => target.run(bytes, mode)) : target.run(bytes, mode);
    if (out && typeof out === 'object' && typeof out.then === 'function') {
      promised = true;
      out = await answer(out, mode);
      if (out === LATE) { open = true; out = undefined; }
    }
  } catch (e) { err = e === undefined || e === null ? new Error('threw ' + e) : e; }
  const ms = performance.now() - t0;
  const hits = K.hits, stubbed = K.stubbed;
  if (!err && target.verdict && !hits.length) {
    K.hits = [];
    verdict = safely(() => target.verdict(out, bytes, mode));
    K.hits = hits;
  }
  K.active = false;
  const spun = hits.find((h) => h.cat === 'hang' && h.bound);
  if (spun) spun.msg = counted(spun.bound, bytes);
  const big = hits.find((h) => h.cat === 'memory' && h.n);
  if (big) big.from = whence(big.n, bytes) || whence(big.bytes, bytes);
  const read = K.envRead;
  if (!hits.length && !checking && names(bytes) && told(out, err) && await leaks(bytes, mode)) hits.push({ cat: 'env', sink: 'process.env', msg: 'the result carries the value of FZSECRET, an environment variable the input named', stack: read || '' });
  if (!err && target.check) {
    try { target.check(out, bytes, mode); } catch (e) { err = e; broken = true; }
  }
  return { out, err, broken, ms, all: performance.now() - t0, hits, unsafe: K.unsafe, promised, open, stubbed, verdict };
}

function judge(r, mode) {
  if (r.hits.length) {
    const h = r.hits[0];
    const mb = (x) => (x / 1048576).toFixed(0);
    const msg = h.cat === 'hang' ? h.msg || 'a loop that does not end'
      : h.heap ? `a loop grows the heap by ${mb(h.heap)} MB${h.from ? ` while it counts to ${h.n}, ${h.from}` : ''}`
      : h.cat === 'memory' && h.bytes < 1048576 && h.total ? `allocations add up to ${mb(h.total)} MB, the last of them a ${h.sink} of ${h.bytes} bytes`
      : h.cat === 'memory' ? `${h.sink} asked for ${mb(h.bytes)} MB${h.from ? `, sized by ${h.from}` : ''}` : h.msg;
    return { cat: h.cat, sig: hitSig(h, mode), msg, stack: h.stack };
  }
  if (r.verdict) return { cat: r.verdict.cat, sig: `${r.verdict.cat} (${mode.split('|')[0]})`, msg: r.verdict.msg };
  if (!r.err) return { cat: 'ok' };
  let known = false;
  try { known = !!(target.known && target.known(r.err)); } catch (e) {}
  if (known) return { cat: 'known' };
  const cat = r.broken ? 'invariant' : oracle.classify(r.err, inst.on);
  return { cat, err: r.err };
}

function sign(res, bytes) {
  if (res.sig || !res.err) return res;
  res.sig = oracle.signature(res.err, accept, { bare: res.cat === 'invariant', recursion: res.cat === 'stack' });
  const key = bytes && /\((?:reading|setting) '(.+)'\)$/s.exec(oracle.errorParts(res.err).msg.split('\n')[0]);
  if (key && fromInput(key[1], bytes, res.err)) {
    res.sig = res.sig.replace(/\((reading|setting) '.*?'\)/s, '($1 a key from the input)');
  }
  details(res, res.err);
  return res;
}

function fromInput(key, bytes, err) {
  const b = Buffer.from(bytes);
  if (![b.toString('latin1'), b.toString('utf8')].some((s) => s.includes(key))) return false;
  if (!/^[\w$]+$/.test(key)) return true;
  const top = oracle.parseFrames(oracle.errorParts(err).stack).find((f) => accept(f.file));
  const line = top ? source(toPath(top.file)).split('\n')[top.line - 1] || '' : '';
  return !new RegExp(`\\.${key.replace(/\$/g, '\\$')}(?![\\w$])`).test(line);
}

const PROTO = Buffer.from('proto');

async function inspect(item, r) {
  const n = unanswered;
  const x = r.open ? null : await examine(item, r);
  return unanswered === n ? x : null;
}

async function examine(item, r) {
  const odd = await alternates(item, r);
  if (odd) return odd;
  return await inherits(item, r) || (r.err || r.ms > 50 ? null : await askMore(item, r)) || compare(item, r);
}

async function inherits(item, r) {
  if (r.err || !r.out || typeof r.out !== 'object') return null;
  if (Buffer.from(item.bytes).includes(PROTO)) {
    const g = safely(() => detect.graftedProto(r.out, grafted));
    if (g) {
      const again = await once(item.bytes.slice(), item.mode);
      const g2 = again.err ? null : safely(() => detect.graftedProto(again.out, grafted));
      if (g2 && g.proto !== g2.proto) return { cat: 'proto', sig: `proto (${item.mode.split('|')[0]})`, msg: `${g.where} inherits from an object built from the input: ${Object.keys(g.proto).slice(0, 5).join(', ')}` };
      grafted.add(g.proto);
    }
  }
  if (r.unsafe) {
    const a = digest(r.out);
    K.fill = 0x5a;
    const again = await once(item.bytes.slice(), item.mode);
    const b = again.err ? null : digest(again.out);
    K.fill = 0xa5;
    if (b !== null && a !== b) {
      const third = await once(item.bytes.slice(), item.mode);
      if (!third.err && digest(third.out) === a) return { cat: 'uninit', sig: `uninit (${item.mode})`, msg: 'the result contains memory from Buffer.allocUnsafe that was never written' };
    }
  }
  return null;
}

async function alternates(item, r) {
  if (r.hits.length || r.broken || r.ms > 20) return null;
  const say = (x) => x.err ? `throws ${oracle.cheapKey(x.err)}` : digest(x.out);
  const seen = [say(r)];
  for (let i = 0; i < 4; i++) {
    const again = await once(item.bytes.slice(), item.mode);
    if (again.hits.length || again.broken) return null;
    seen.push(say(again));
    if (i === 0 && seen[1] === seen[0]) return null;
  }
  if (seen[0] !== seen[2] || seen[1] !== seen[3] || seen[0] !== seen[4]) return null;
  return { cat: 'state', sig: `state (${item.mode})`, msg: `the same input gives in turn: ${seen[0].slice(0, 120)} and ${seen[1].slice(0, 120)}` };
}

async function apart(f) {
  probe.begin(opt.softMs, new Uint8Array(0));
  try { return await settle(Promise.resolve(probe.within(f))); } catch (e) { return null; } finally { K.active = false; K.hits = []; }
}

const deep = { once, digest, tick, together, apart };

async function askMore(item, r) {
  const open = (cat) => !sigs.has(`${cat} (${item.mode.split('|')[0]})`) || item.detail;
  const big = deeper.bomb(item, r);
  if (big) return big;
  if (target.secret && target.secret(item.mode) && open('random')) { const x = await deeper.guessable(deep, item); if (x) return x; }
  if (r.ms > 20) return null;
  const life = target.life && target.life(item.mode);
  if (life && (open('shared') || open('stale'))) { const x = await deeper.between(deep, item, life); if (x) return x; }
  for (const name of ['alias', 'leftover', 'race', 'mutates']) {
    if (!open(name)) continue;
    const x = await deeper[name](deep, item, r);
    if (x) return x;
  }
  return null;
}

async function together(list, mode) {
  probe.begin(opt.softMs, list[0]);
  const all = await Promise.all(list.map(async (b) => {
    try { return digest(await settle(Promise.resolve(probe.within(() => target.run(b, mode))))); } catch (e) { return `throws ${oracle.cheapKey(e)}`; }
  }));
  K.active = false;
  K.hits = [];
  return all;
}

async function rivals(item, r) {
  if (!war || r.hits.length || r.broken || r.open || r.ms > 50) return null;
  const list = [];
  for (const c of target.rivals(item.mode)) {
    probe.begin(opt.softMs, item.bytes);
    let out, err = null;
    try { out = await settle(Promise.resolve(c.run(item.bytes.slice())), LATE); } catch (e) { err = e; }
    K.active = false;
    if (out === LATE) { K.hits = []; return null; }
    list.push({ name: c.name, at: c.at, self: c.self, mode: c.mode, out, err, hit: K.hits.length ? K.hits[0].cat : null });
    K.hits = [];
  }
  if (looksPolluted()) pollution();
  return list.length ? list : null;
}

function clash(mode, r, list) {
  const all = [{ name: list.some((x) => x.self) ? mode.split('|')[0] : target.auto.name, out: r.out, err: r.err, hit: null }, ...list];
  const agree = (a, b) => a.hit || b.hit ? a.hit === b.hit : a.err || b.err ? !!(a.err && b.err) : !difference(a.out, b.out, 0, true);
  const groups = [];
  for (const a of all) { const g = groups.find((x) => agree(x[0], a)); if (g) g.push(a); else groups.push([a]); }
  const split = all.map((a) => a.hit || (a.err ? 'throw' : 'ok')).join(',') + '/' + all.map((a) => groups.findIndex((g) => g.includes(a))).join('');
  if (groups.length < 2) return { split };
  const how = (x, y) => x.hit ? `${x.name} ends in ${x.hit}` : y.hit ? `${y.name} ends in ${y.hit}` : x.err ? `only ${y.name} accepts it` : y.err ? `only ${x.name} accepts it` : difference(x.out, y.out, 0, true);
  let kind;
  if (all.length === 2) kind = how(all[0], all[1]);
  else if (groups.length === 2 && Math.min(groups[0].length, groups[1].length) === 1) {
    const [odd, rest] = groups[0].length === 1 ? groups : [groups[1], groups[0]];
    const x = odd[0], y = rest[0];
    kind = x.hit ? `${x.name} ends in ${x.hit}` : y.hit ? `${x.name} alone does not end in ${y.hit}` : x.err ? `only ${x.name} rejects it` : y.err ? `only ${x.name} accepts it` : `${x.name} alone: ${difference(x.out, y.out, 0, true)}`;
  } else kind = `${groups.map((g) => g.map((a) => a.name).join(' + ')).join(' / ')}: ${how(groups[0][0], groups[1][0])}`;
  const say = (a) => `${a.name} ${a.hit ? `ends in ${a.hit}` : a.err ? `throws ${oracle.cheapKey(a.err)}` : (safely(() => JSON.stringify(a.out)) || digest(a.out)).slice(0, 120)}`;
  return { split, found: { cat: 'diff', sig: `diff (${mode}): ${kind}`, msg: all.map(say).join('; '), also: list.map((a) => ({ at: a.at, mode: a.mode })) } };
}

const splits = new Set();
function splitFeature(f, mode, c, peek) {
  const key = `vs>${mode}>${c.split}`;
  if (f.all) f.all.push(key);
  if (peek || splits.has(key)) return;
  splits.add(key);
  (f.fresh || (f.fresh = [])).push(key);
}

async function before(item, r) {
  if (r.hits.length || r.broken || r.ms > 50 || oracle.diff(snap).length) return null;
  const run = old.target ? (b) => old.run(b, item.mode) : (() => { const c = target.other(item.mode); return c && ((b) => c.run(b)); })();
  if (!run) return null;
  probe.begin(opt.softMs, item.bytes);
  let out, err = null;
  try { out = await settle(Promise.resolve(run(item.bytes.slice()))); } catch (e) { err = e; }
  K.active = false;
  const hit = K.hits.length ? K.hits[0].cat : null;
  K.hits = [];
  forgo();
  if (err && safely(() => target.known && target.known(err))) return null;
  const p = oracle.diff(snap);
  if (p.length) oracle.restore(snap, p);
  let kind;
  if (hit) kind = r.err ? null : `only the old one ends in ${hit}`;
  else if (r.err && err) kind = null;
  else if (r.err) kind = 'only the old one accepts it';
  else if (err) kind = 'only the new one accepts it';
  else kind = difference(r.out, out, 0);
  if (!kind) return null;
  const say = (x, e) => e ? `throws ${oracle.cheapKey(e)}` : (safely(() => JSON.stringify(x)) || digest(x)).slice(0, 160);
  return { cat: 'changed', sig: `changed (${item.mode}): ${kind}`, msg: `now ${say(r.out, r.err)}, before ${hit ? hit : say(out, err)}` };
}

function safely(f) { try { return f(); } catch (e) { return null; } }

async function compare(item, r) {
  if (r.err) return null;
  if (target.encode) { const t = await roundtrip(item, r); if (t) return t; }
  if (target.laws) { const t = await law(item, r); if (t) return t; }
  if (!r.out || typeof r.out !== 'object') return null;
  if (target.reference) {
    let other;
    try { other = await target.reference(item.bytes.slice(), item.mode); } catch (e) { return null; }
    const a = digest(r.out), b = digest(other);
    if (a !== b) return { cat: 'diff', sig: `diff (${item.mode})`, msg: `the reference disagrees: ${a.slice(0, 200)} against ${b.slice(0, 200)}` };
  }
  if (target.split && item.bytes.length > 1 && (!target.splits || target.splits(item.mode)) && (!replies.SHAPE.test(item.mode) || plain(r.out, []))) {
    const whole = digest(r.out);
    const n = item.bytes.length;
    for (const at of new Set([1, n >> 1, n - 1, (item.bytes[0] * 7919) % (n - 1) + 1])) {
      let parts;
      try { parts = await settle(Promise.resolve(target.split([item.bytes.slice(0, at), item.bytes.slice(at)], item.mode)), LATE); } catch (e) { parts = e; }
      const b = parts === LATE ? 'no answer' : parts instanceof Error ? `throws ${oracle.cheapKey(parts)}` : digest(parts);
      if (b !== whole) return { cat: 'chunk', sig: `chunk (${item.mode})`, msg: `cut at ${at} of ${n}: ${b.slice(0, 160)} instead of ${whole.slice(0, 160)}` };
    }
  }
  return null;
}

async function bypass(item, r) {
  if (!target.guards || r.err || r.hits.length || r.broken) return null;
  const list = target.guards(item.mode);
  if (!list.length) return null;
  const text = Buffer.from(item.bytes).toString('utf8');
  for (const g of list) {
    const msg = guards.check(g, text, r.out);
    if (!msg) continue;
    const other = guards.elsewhereAs(g, text, r.out);
    if (other === false) continue;
    if (other !== null) {
      const again = await once(new Uint8Array(Buffer.from(other)), item.mode);
      if (again.err || again.hits.length || !guards.check(g, other, again.out, 'evil.example')) continue;
    }
    return { cat: 'guard', sig: `guard (${item.mode}): ${g.cls}`, msg };
  }
  return null;
}

async function law(item, r) {
  if (r.err || r.hits.length || r.broken) return null;
  for (const name of target.laws(item.mode)) {
    const p = safely(() => LAWS[name].probe(item.bytes, r.out));
    if (!p) continue;
    const first = p.base ? await once(p.base, item.mode) : r;
    if (first.err || first.hits.length || first.broken) continue;
    const again = await once(p.bytes, item.mode);
    if (again.hits.length || again.broken || LAWS[name].holds(first.out, again)) continue;
    return { cat: 'law', sig: `law (${item.mode}): ${name}`, msg: LAWS[name].say(first.out, again), also: [{ mode: item.mode, then: Buffer.from(p.bytes).toString('hex') }] };
  }
  return null;
}

async function roundtrip(item, r) {
  if (r.err || r.hits.length || r.broken) return null;
  let bytes, back, err = null;
  probe.begin(opt.softMs, item.bytes);
  try { bytes = await settle(Promise.resolve(target.encode(r.out, item.mode))); } catch (e) { err = e; }
  if (bytes && !err) { try { back = await settle(Promise.resolve(target.run(bytes, item.mode))); } catch (e) { err = e; } }
  K.active = false;
  const hit = K.hits.length ? K.hits[0].cat : null;
  K.hits = [];
  if (hit) return { cat: 'roundtrip', sig: `roundtrip (${item.mode}): ${hit}`, msg: `its own output ends in ${hit}` };
  if (!bytes) return err && !opt.auto ? { cat: 'roundtrip', sig: `roundtrip (${item.mode}): ${oracle.cheapKey(err)}`, msg: `what it decoded does not encode: ${oracle.errorParts(err).msg}` } : null;
  if (err) return { cat: 'roundtrip', sig: `roundtrip (${item.mode}): ${oracle.cheapKey(err)}`, msg: `its own output does not decode: ${oracle.errorParts(err).msg}` };
  const a = digest(r.out, !!opt.auto), b = digest(back, !!opt.auto);
  if (a !== b) return { cat: 'roundtrip', sig: `roundtrip (${item.mode})`, msg: `decode(encode(x)) differs from x: ${a.slice(0, 200)} against ${b.slice(0, 200)}` };
  return null;
}

function tick() { return new Promise((r) => setImmediate(r)); }

async function drain(ms = 15) {
  const t0 = performance.now();
  for (;;) {
    await tick();
    const spent = performance.now() - t0;
    if (!(reading() ? spent < 200 : process.getActiveResourcesInfo().includes('Timeout') && spent < ms)) return;
  }
}

function unexplained() {
  const open = late.map((e) => 'async ' + oracle.signature(e, accept));
  if (K.lateHit) open.push(...K.hits.map((h) => hitSig(h)));
  open.push(...K.strays.map((h) => hitSig(h)));
  let isNew = false;
  for (const sig of open) {
    const n = asked.get(sig) || 0;
    asked.set(sig, n + 1);
    if (!sigs.has(sig) && n < 12) isNew = true;
  }
  late.length = 0;
  K.strays = [];
  K.lateHit = false;
  return isNew;
}

function hitSig(h, mode) {
  if (h.cat === 'hang') return `hang @ ${oracle.hangPlace(h.stack, accept) || `(${mode})`}`;
  const at = oracle.place(h.stack, accept, 1);
  return `${h.cat}: ${h.sink}${at ? ' @ ' + at : ` (${mode})`}`;
}

const arrived = new Set();
let current = '';
function feedback(m) {
  const f = covered(m);
  for (const g of K.got) {
    const key = `${current}>${g}`;
    if (f.all) f.all.push(key);
    if (m.peek || arrived.has(key)) continue;
    arrived.add(key);
    (f.fresh || (f.fresh = [])).push(key);
  }
  K.got = [];
  return f;
}

function covered(m) {
  if (edges) return edges.take(m);
  if (!v8cov) return { fresh: null, total: 0, hot: -1, hotN: 0 };
  const out = { fresh: null, total: 0, all: m.collect ? [] : null, peaks: opt.perf ? [] : null, hot: null, hotN: 0 };
  v8cov.take((b, bk, c, s) => {
    const bit = 1 << bk;
    out.total += c;
    if (!(b.mask & bit)) { b.mask |= bit; (out.fresh || (out.fresh = [])).push(b.key + ':' + bk); }
    if (out.all) out.all.push(b.key + ':' + bk);
    if (out.peaks && c >= 64 && c > b.peak * 1.5) { b.peak = c; out.peaks.push([b.key, c]); }
    if (c > out.hotN) { out.hotN = c; out.hot = [b, s]; }
  });
  return out;
}

function forgo() { if (edges) edges.reset(); else covered({}); K.got = []; }

function hottest(f) {
  if (edges) return edges.where(f.hot);
  return v8cov && f.hot ? v8cov.where(f.hot[0], f.hot[1]) : '';
}

const plain = (x, had) => x === null || typeof x !== 'object' ? typeof x !== 'function' && !had.some((h) => h === x)
  : ArrayBuffer.isView(x) || ((Array.isArray(x) || [Object.prototype, null].includes(Object.getPrototypeOf(x))) && Object.keys(x).length < 1000 && Object.values(x).every((v) => plain(v, had)));

async function kept(had, ms = 60) {
  const mine = () => [...K.held.keys()].filter((h) => !had.has(h));
  for (const t0 = performance.now(); mine().length;) {
    const spent = performance.now() - t0;
    if (spent > (reading() ? 200 : ms)) return reading() || process.getActiveResourcesInfo().includes('Timeout') ? [] : mine();
    await tick();
  }
  return [];
}

function strays(m, r, had) {
  if (K.held.size <= had.size || r.stubbed || /\|(life|seq)$/.test(m.mode) || (stuck.get(m.mode) || 0) >= 6) return false;
  const held = [...K.held.keys()].filter((h) => !had.has(h));
  return held.length > 0 && (!!r.err || plain(r.out, held)) && held[0];
}

const leftAt = (h, mode) => `handle @ ${asker(K.held.get(h).stack, mode)}`;
async function unclosed(m) {
  const name = m.mode.split('|')[0];
  const left = async (b, ms) => {
    const had = new Set(K.held.keys());
    K.opens = 0;
    const r = await once(b.slice(), m.mode);
    if (r.hits.length || r.open || r.stubbed) return null;
    return { r, opens: K.opens, held: await kept(had, ms) };
  };
  const all = [];
  let x;
  try {
    for (let i = 0; i < 3; i++) {
      x = await left(m.bytes);
      if (!x || !x.held.length || (!x.r.err && (/#|^new /.test(name) || !plain(x.r.out, x.held)))) return null;
      all.push(...x.held);
    }
    const { stack } = K.held.get(x.held[0]), sig = leftAt(x.held[0], m.mode);
    let good = 0;
    for (const b of others(m)) { const y = await left(b, 15); if (y && y.opens && !y.held.length && ++good === 3) break; if (y) all.push(...y.held); }
    if (!good && (!x.r.err || /#|^new /.test(name))) return null;
    const how = x.r.err ? `fails with "${oracle.errorParts(x.r.err).msg.split('\n')[0].slice(0, 100)}"` : 'returns';
    return { cat: 'handle', sig, msg: `the file it opened is still open when it ${how}${good ? `; ${good} other inputs do close it` : ''}`, stack };
  } finally { all.forEach(detect.release); }
}

function others(m) {
  const near = [m.bytes.slice(0, m.bytes.length >> 1), m.bytes.slice(0, 1), new Uint8Array(0)];
  const known = opt.auto ? opt.kin || target.autoSeeds : safely(() => target.seeds && target.seeds()) || [];
  return [...known.filter((x) => (x.mode || m.mode) === m.mode).map((x) => new Uint8Array(x.bytes || x)), ...near].filter((b) => !Buffer.from(b).equals(Buffer.from(m.bytes))).slice(0, 10);
}

const NOTHING = new Set();
const stuck = new Map();
const vain = new Map();
async function unended(m) {
  const sig = `never (${m.mode.split('|')[0]})`;
  const n = vain.get(m.mode) || 0;
  if (n > 12 || (m.inspect === true && sigs.has(sig)) || /\|(told|seq|life)$/.test(m.mode)) return null;
  const x = await ending.never((b) => target.run(b, m.mode), m.bytes, others(m), opt.softMs, () => Atomics.add(beat, 1, 1));
  if (x.late) patient.add(m.mode);
  if (x.good < 2) { vain.set(m.mode, n + 1); return null; }
  const what = m.mode.endsWith('|http') ? 'the request is never answered' : x.promised ? 'the promise it gives never settles' : 'it returns and never calls back';
  return { cat: 'never', sig, msg: `${what}, and nothing is left running that could do it; ${x.good} other inputs do end` };
}

const landed = () => ending.landing(0, 1500, () => Atomics.add(beat, 1, 1));
async function full(m) {
  if (m.wait) { await landed(); await drain(0); }
  late.length = 0;
  Error.stackTraceLimit = STACK;
  const h0 = v8.getHeapStatistics().used_heap_size;
  const a0 = process.memoryUsage().arrayBuffers;
  K.quick = !!m.quick;
  K.learn = true;
  const wasFaked = K.faked;
  K.faked = false;
  const had = new Set(K.held.keys());
  const r = await once(m.bytes.slice(), m.mode, m.limit);
  K.quick = K.learn = false;
  await tick();
  if (m.wait) { await landed(); await drain(); }
  K.lateHit = false;
  const { temps, ivs, calls, back, faked } = K;
  K.faked = faked || wasFaked;
  const grew = (v8.getHeapStatistics().used_heap_size - h0) + (process.memoryUsage().arrayBuffers - a0);
  const f = feedback({ collect: m.collect || !!m.want, perf: opt.perf });

  if (opt.auto && r.err && r.err.code === 'ERR_INVALID_ARG_TYPE' && /of type function/.test(r.err.message)) late.length = 0;
  let res = pollution(true);
  if (!res && late.length && !r.hits.some((h) => SINKS.has(h.cat))) { res = { cat: 'async', err: late[0] }; sign(res); res.sig = 'async ' + res.sig; }
  if (!res) res = sign(judge(r, m.mode), m.bytes);
  if (['ok', 'throw', 'internal'].includes(res.cat) && strays(m, r, had) !== false) {
    const x = await unclosed(m);
    if (x) res = x; else stuck.set(m.mode, (stuck.get(m.mode) || 0) + 1);
    forgo();
  }
  if (res.cat === 'ok' && calls.length > 1 && calls.includes(true) && !faked) res = { cat: 'twice', sig: `twice (${m.mode.split('|')[0]})`, msg: `the callback runs ${calls.length} times, ${calls.filter(Boolean).length} of them with an error` };
  if (res.cat === 'ok' && !faked && !r.stubbed && (r.open || (back && !calls.length && !r.promised && r.out === undefined))) { const x = await unended(m); if (x) res = x; forgo(); }
  if (res.cat === 'ok' && temps.length) {
    await once(m.bytes.slice(), m.mode);
    if (m.wait) await drain();
    const again = temps.find((p) => K.temps.includes(p));
    if (again) res = { cat: 'tmp', sig: `tmp (${m.mode.split('|')[0]})`, msg: `writes to a name anyone can guess: ${path.basename(again)} in the temporary folder` };
  }
  if (res.cat === 'ok' && ivs.length) { const x = await deeper.fixedIv(deep, m, ivs); if (x) res = x; }
  if (res.cat === 'ok') { const x = await bypass(m, r); if (x) res = x; }
  if (res.cat === 'ok' && m.inspect !== false) { const x = await inspect(m, r); if (x) res = x; forgo(); }
  if (res.cat === 'ok' || res.cat === 'throw') {
    const at = f.hotN ? `, hottest at ${hottest(f)}, ${f.hotN} times` : '';
    if (grew > K.warn && K.big) {
      res = { cat: 'memory', sig: hitSig(K.big, m.mode), msg: `${(grew / 1048576).toFixed(0)} MB allocated from ${m.bytes.length} bytes of input`, stack: K.big.stack };
    } else if (grew > K.warn) {
      res = { cat: 'memory', sig: `memory (${m.mode})`, msg: `${(grew / 1048576).toFixed(0)} MB allocated from ${m.bytes.length} bytes of input${at}` };
    } else if (r.ms > opt.slowMs) {
      res = { cat: 'slow', sig: `slow (${m.mode})`, msg: `${r.ms.toFixed(0)} ms for ${m.bytes.length} bytes of input${at}` };
    }
  }
  res = trusted(res, r.stubbed, m.mode);
  if (old && f.near === 0 && (res.cat === 'ok' || res.cat === 'throw')) { const d = await before(m, r); if (d) res = d; }
  if (war && (res.cat === 'ok' || res.cat === 'throw') && !oracle.diff(snap).length) {
    const list = await rivals(m, r);
    forgo();
    const c = list && clash(m.mode, r, list);
    if (c && c.found) res = c.found;
  }
  const stray = oracle.diff(snap);
  if (stray.length) oracle.restore(snap, stray);
  const out = { id: m.id, cat: res.cat, sig: res.sig, msg: res.msg, stack: res.stack, ms: r.ms, total: f.total, also: res.also, first: res.first };
  if (f.near >= 0) out.near = f.near;
  if (f.fresh) out.fresh = f.fresh;
  if (m.collect) out.all = f.all;
  if (f.peaks && f.peaks.length) out.peaks = f.peaks;
  if (m.want) { const have = new Set(f.all); out.has = m.want.every((x) => have.has(x)); }
  return out;
}

async function culprits(items) {
  const all = [...items.keys()];
  if (!asyncSinks) return all;
  const out = [];
  const until = performance.now() + 3000;
  for (let from = 0; from < all.length && out.length < 48 && performance.now() < until; from += 16) {
    const group = all.slice(from, from + 16);
    K.quick = true;
    for (const i of group) {
      running(i, items[i]);
      await once(items[i].bytes.slice(), items[i].mode);
      unjot();
    }
    K.quick = false;
    await drain();
    const p = oracle.diff(snap);
    if (p.length) oracle.restore(snap, p);
    if (unexplained() || p.length) out.push(...group);
  }
  return out;
}

const pool = new Corpus(null, null);
let mut = null;
function produce(m) {
  if (!m.make) return m.items;
  const { make } = m;
  if (make.words) mut = Object.assign(new Mutator(null, make.words, make.maxLen), { led: true });
  for (const e of make.entries) pool.keep(e);
  for (const x of make.learned) mut.seen.push(x);
  mut.r = pool.r = makeRng(make.seed);
  mut.cum = make.cum;
  mut.maxLen = make.maxLen;
  mut.uses.fill(0);
  Atomics.add(beat, 1, 1);
  return m.items.map((x, i) => {
    if ((i & 63) === 63) Atomics.add(beat, 1, 1);
    return typeof x === 'number' ? mut.mutate(pool.entries[x], pool) : x;
  });
}

const journal = opt.journal ? openSync(opt.journal, 'w') : null;
const OFF = Buffer.alloc(1);

function jot(it) {
  if (journal === null) return;
  const mode = Buffer.from(String(it.mode || ''));
  const head = Buffer.alloc(8);
  head[0] = 1;
  head.writeUInt16LE(mode.length, 2);
  head.writeUInt32LE(it.bytes.length, 4);
  writeSync(journal, Buffer.concat([head, mode, Buffer.from(it.bytes)]), 0, undefined, 0);
}

function unjot() { if (journal !== null) writeSync(journal, OFF, 0, 1, 0); }

function running(i, it) {
  jot(it);
  Atomics.store(beat, 3, -1);
  Atomics.store(beat, 0, i);
  Atomics.add(beat, 1, 1);
}

let compared = 0;
async function batch(m) {
  const tell = (i, it, ans) => {
    ans.i = i;
    if (it.ops) { ans.bytes = it.bytes; ans.ops = it.ops; }
    parentPort.postMessage({ id: m.id, part: ans });
  };
  Atomics.store(beat, 3, -1);
  Atomics.store(beat, 0, 0);
  const items = produce(m);
  const cats = Object.create(null);
  const spent = Object.create(null);
  const t0 = performance.now();
  late.length = 0;
  let dirty = false, unrun = 0;
  const hints = [], words = [];
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (target.counts && target.counts(it.mode) && tired()) { unrun++; continue; }
    running(i, it);
    Error.stackTraceLimit = 0;
    K.quick = true;
    const had = K.held.size ? new Set(K.held.keys()) : NOTHING;
    const r = await once(it.bytes.slice(), it.mode);
    if (K.flying > 0 && !r.open) await ending.landing(0, 100);
    unjot();
    K.quick = false;
    Error.stackTraceLimit = STACK;
    let res = trusted(judge(r, it.mode), r.stubbed, it.mode);
    const polluted = looksPolluted();
    const suspect = polluted || (r.ms > opt.slowMs && !r.stubbed);
    const vs = war && !polluted && (res.cat === 'ok' || res.cat === 'throw') ? await rivals(it, r) : null;
    const f = feedback({ perf: opt.perf });
    const c = vs && clash(it.mode, r, vs);
    if (c) splitFeature(f, it.mode, c, false);

    let dig = !!(c && c.found && !sigs.has(c.found.sig));
    if (!dig && res.cat === 'ok' && !polluted) {
      const t = await bypass(it, r);
      dig = !!(t && !sigs.has(t.sig));
    }
    if (!dig && res.cat === 'ok' && !polluted && target.writes && target.writes(it.mode)) {
      const t = await roundtrip(it, r);
      forgo();
      dig = !!(t && !sigs.has(t.sig));
    }
    if (!dig && res.cat === 'ok' && !polluted && target.laws && target.laws(it.mode).length) {
      const t = await law(it, r);
      forgo();
      dig = !!(t && !sigs.has(t.sig));
    }
    const told = r.err && hints.length < 64 ? heard.from(r.err, it.bytes) : null;
    if (told) { for (const b of told.inputs) hints.push({ mode: it.mode, bytes: b }); words.push(...told.words); }
    if (!dig && old && f.near === 0 && !polluted && (res.cat === 'ok' || res.cat === 'throw') && (++compared < 2000 || (compared & 7) === 0)) {
      const d = await before(it, r);
      if (d && !sigs.has(d.sig)) dig = true;
    }
    if (!dig && !polluted && ['ok', 'throw', 'internal'].includes(res.cat)) {
      const h = strays(it, r, had);
      dig = h !== false && !sigs.has(leftAt(h, it.mode)) && (await kept(had, 10)).length > 0;
    }
    if (!dig) {
      if (res.err) {
        const k = res.cat + oracle.cheapKey(res.err);
        const n = (cheap.get(k) || 0) + 1;
        cheap.set(k, n);
        dig = res.cat === 'throw' ? n === 1 && cheap.size < 300 : (n & (n - 1)) === 0 || f.fresh !== null;
      } else if (res.cat === 'ok') {
        dig = f.fresh !== null || (typeof r.out === 'string' && r.out.length > 4e6) ||
          (r.out !== null && typeof r.out === 'object' && Buffer.from(it.bytes.buffer, it.bytes.byteOffset, it.bytes.length).includes(PROTO) && safely(() => detect.graftedProto(r.out, grafted)) !== null);
      } else if (res.cat !== 'known') dig = !sigs.has(res.sig);
      if (r.open && res.cat === 'ok' && !sigs.has(`never (${it.mode.split('|')[0]})`) && (vain.get(it.mode) || 0) <= 12) dig = true;
    }

    let ans = null;
    if ((suspect || dig) && (polluted || performance.now() < t0 + 1500)) {
      if (asyncSinks) await drain(); else await tick();
      const p = oracle.diff(snap);
      if (p.length) oracle.restore(snap, p);
      if (unexplained() || (p.length && !polluted)) dirty = true;
      Atomics.add(beat, 1, 1);
      ans = await full({ bytes: it.bytes, mode: it.mode, inspect: true, wait: asyncSinks });
      if (f.fresh) ans.fresh = f.fresh.concat(ans.fresh || []);
      if (f.near >= 0 && ans.near === undefined) ans.near = f.near;
      const n = (sigs.get(ans.sig) || 0) + 1;
      if (ans.sig) sigs.set(ans.sig, n);
      res = ans;
      if (!ans.fresh && !ans.peaks && (ans.cat === 'ok' || ans.cat === 'known' || n > 1)) ans = null;
    } else if (f.fresh || (f.peaks && f.peaks.length)) {
      ans = { cat: res.cat === 'ok' || res.cat === 'throw' || res.cat === 'known' ? res.cat : 'throw', ms: r.ms, total: f.total, fresh: f.fresh || undefined, peaks: f.peaks && f.peaks.length ? f.peaks : undefined };
      if (f.near >= 0) ans.near = f.near;
    }
    cats[res.cat] = (cats[res.cat] || 0) + 1;
    const time = spent[it.mode] || (spent[it.mode] = { ms: 0, runs: 0 });
    time.ms += r.all;
    time.runs++;
    if (ans) tell(i, it, ans);
  }
  if (asyncSinks) await drain(); else await tick();
  if (K.held.size > 64) [...K.held.keys()].forEach(detect.release);
  const left = pollution();
  if (unexplained() || (left && !sigs.has(left.sig))) dirty = true;
  if (dirty) {
    for (const i of await culprits(items)) {
      running(i, items[i]);
      const ans = await full({ bytes: items[i].bytes, mode: items[i].mode, wait: asyncSinks, quick: true });
      unjot();
      const n = (sigs.get(ans.sig) || 0) + 1;
      if (ans.sig) sigs.set(ans.sig, n);
      if (ans.fresh || (n === 1 && !['ok', 'throw', 'internal', 'known'].includes(ans.cat))) tell(i, items[i], ans);
    }
  }
  return { id: m.id, batch: true, cats, spent, n: items.length - unrun, uses: m.make ? Array.from(mut.uses) : null, hints: hints.length ? hints : undefined, words: words.length ? words : undefined };
}

let gc = null;
function settled() {
  if (!gc) { v8.setFlagsFromString('--expose-gc'); gc = require('vm').runInNewContext('gc'); }
  gc();
  gc();
  return process.memoryUsage().arrayBuffers + v8.getHeapStatistics().used_heap_size;
}

let brim = (opt.heapMb || Infinity) * 576716;
const used = () => v8.getHeapStatistics().used_heap_size;
function tired() {
  if (used() < brim) return false;
  settled();
  return used() > brim;
}

async function leak(m) {
  if (target.counts && target.counts(m.mode)) return { id: m.id, marks: null };
  const marks = [];
  const had = new Set(K.held.keys());
  const was = K.faked;
  K.faked = false;
  Error.stackTraceLimit = 0;
  const until = performance.now() + 4000;
  const open = process.getActiveResourcesInfo().length;
  let sum = 0;
  for (const list of m.lists) {
    sum = 0;
    for (const b of list) {
      Atomics.add(beat, 1, 1);
      K.quick = true;
      await once(b.slice(), m.mode);
      K.quick = false;
      sum += b.length;
      if (performance.now() > until) break;
    }
    forgo();
    if (K.hits.length) K.hits = [];
    await landed();
    await drain();
    await tick();
    for (const h of K.held.keys()) if (!had.has(h)) detect.release(h);
    const p = oracle.diff(snap);
    if (p.length) oracle.restore(snap, p);
    late.length = 0;
    if (K.faked || K.stubbed || K.flying > 0 || performance.now() > until || process.getActiveResourcesInfo().length > open + 20) { K.faked = K.faked || was; Error.stackTraceLimit = STACK; return { id: m.id, marks: null }; }
    marks.push(settled());
  }
  K.faked = was;
  Error.stackTraceLimit = STACK;
  return { id: m.id, marks, bytes: sum };
}

async function trim(m) {
  const want = new Set(m.want);
  let tries = 0;
  const until = performance.now() + 150;
  Error.stackTraceLimit = 0;
  const min = await minimize(m.bytes, async (b) => {
    if (performance.now() > until) return false;
    tries++;
    Atomics.add(beat, 1, 1);
    K.quick = true;
    const r = await once(b.slice(), m.mode);
    K.quick = false;
    const vs = war && !looksPolluted() ? await rivals(m, r) : null;
    const f = feedback({ collect: true, peek: true });
    if (vs) splitFeature(f, m.mode, clash(m.mode, r, vs), true);
    if (looksPolluted()) pollution();
    if (!['ok', 'throw', 'internal', 'known'].includes(judge(r, m.mode).cat)) return false;
    let left = want.size;
    for (const x of f.all) if (want.has(x)) left--;
    return left <= 0;
  }, m.budget, { zero: false });
  Error.stackTraceLimit = STACK;
  await tick();
  pollution();
  late.length = 0;
  K.lateHit = false;
  return { id: m.id, min, tries };
}

const waited = new Map();
const texts = new Map();
function source(file) {
  if (!texts.has(file)) texts.set(file, safely(() => fs.readFileSync(file, 'utf8')) || '');
  return texts.get(file);
}

function about(i) {
  const f = edges.fileOf(i);
  const src = source(f.file);
  let pos = f.starts[i - f.first];
  while (pos < src.length && /[\s{]/.test(src[pos])) pos++;
  const line = src.slice(0, pos).split('\n').length;
  const end = src.indexOf('\n', pos);
  const file = path.basename(f.file);
  return { where: `${file}:${line}`, file, line, code: src.slice(pos, end < 0 ? undefined : end).trim().slice(0, 120), order: i };
}

const begun = new Set();
let ours = null;
function reached(m) {
  if (!edges) return { id: m.id };
  const been = new Set(m.been);
  const until = performance.now() + 3000;
  const root = opt.auto ? require('./auto').locate(opt.auto).dir : path.dirname(path.resolve(opt.target));
  const list = [];
  let blocks = 0, ran = 0, called = 0, functions = 0, unread = 0;
  const copies = new Map();
  for (const f of inst.table.files) {
    if (!f.count || underOld(f.file) || (ours && !ours(f.file))) continue;
    const at = `${toPath(f.file)} ${f.count}`;
    if (copies.has(at)) copies.get(at).push(f.first); else copies.set(at, [f.first]);
  }
  for (const firsts of copies.values()) {
    const f = edges.fileOf(firsts[0]);
    const on = (i) => firsts.some((n) => begun.has(n + i) || edges.mask[n + i] !== 0 || been.has(edges.key(n + i)));
    blocks += f.count;
    for (let i = 0; i < f.count; i++) if (on(i)) ran++;
    const x = performance.now() < until ? safely(() => reach.shut(source(toPath(f.file)), f.starts, on)) : null;
    if (!x) { unread++; continue; }
    called += x.called;
    functions += x.functions;
    const file = path.relative(root, toPath(f.file)).replace(/\\/g, '/').replace(/^(\.\.\/)+(.*node_modules\/)?/, '');
    for (const s of x.list) list.push({ where: `${file}:${s.line}`, kind: s.kind, text: s.text, blocks: s.blocks });
    Atomics.add(beat, 1, 1);
  }
  list.sort((a, b) => b.blocks - a.blocks);
  return { id: m.id, reach: { blocks, ran, functions, called, unread, shut: list.length, list: list.slice(0, 200) } };
}

async function cause(m) {
  if (!edges) return { id: m.id, cause: null };
  const t0 = performance.now();
  Error.stackTraceLimit = STACK;
  const run = async (bytes) => {
    edges.reset();
    const r = await once(bytes, m.mode);
    K.active = false;
    const hit = [];
    for (let i = 0; i < inst.table.edges; i++) if (probe.counts[i]) hit.push(i);
    edges.reset();
    const p = oracle.diff(snap);
    if (p.length) oracle.restore(snap, p);
    const res = sign(trusted(judge(r, m.mode), r.stubbed), bytes);
    return { r, same: res.cat === m.cat && res.sig === m.sig, fine: !r.hits.length && ['ok', 'throw', 'known'].includes(res.cat), hit };
  };
  const first = await run(m.bytes.slice());
  if (!first.same) { forgo(); return { id: m.id, cause: null }; }
  const stack = String((first.r.hits[0] && first.r.hits[0].stack) || (first.r.err && first.r.err.stack) || '');
  const onStack = oracle.parseFrames(stack).map((x) => [path.basename(toPath(x.file)), x.line]);
  const runs = [];
  const tryOut = async (list, limit) => {
    for (const { bytes, at, cut } of list) {
      if (performance.now() - t0 > limit) break;
      const x = await run(bytes);
      runs.push({ at, cut, hit: x.hit, kind: x.same ? 'fail' : x.fine ? 'pass' : 'other' });
    }
  };
  await tryOut(nearby.neighbors(m.bytes), 3000);
  const ranked = nearby.rank(first.hit, runs, about, onStack);
  await tryOut(nearby.others(m.bytes, runs), 4000);
  const parts = nearby.parts(m.bytes, runs);
  const rng = makeRng(1);
  let together = parts.some((p) => p.how === 'free');
  for (let i = 0; i < 8 && together; i++) together = (await run(nearby.filled(m.bytes, parts, rng))).same;
  forgo();
  late.length = 0;
  return { id: m.id, cause: ranked, needs: runs.length ? { list: parts, together } : null };
}

async function compares(m) {
  Error.stackTraceLimit = 0;
  probe.startLog();
  K.quick = true;
  K.sinks = [];
  K.rx = [];
  let pairs, rx;
  try { await once(m.bytes.slice(), m.mode); } finally { K.active = K.quick = false; pairs = probe.stopLog(); rx = K.rx; K.rx = null; }
  const n = waited.get(m.mode) || 0;
  if (asyncSinks && n < 20) { waited.set(m.mode, n + 1); await drain(); }
  const reached = K.sinks;
  K.sinks = null;
  Error.stackTraceLimit = STACK;
  forgo();
  late.length = 0;
  const ask = opt.auto && ['args', 'json'].includes(m.mode.split('|')[1]) ? await missingKeys(m) : null;
  return { id: m.id, pairs, rx, reached: [...new Set(reached.map((f) => `${f.kind}|${f.sink}`))], inputs: ask && ask.inputs, asked: ask && ask.asked };
}

async function missingKeys(m) {
  K.reads = [];
  K.quick = true;
  try { await once(m.bytes.slice(), m.mode); } finally { K.active = K.quick = false; }
  const reads = K.reads;
  K.reads = null;
  forgo();
  late.length = 0;
  if (looksPolluted()) pollution();
  let root;
  try { root = JSON.parse(Buffer.from(m.bytes).toString('utf8')); } catch (e) { return null; }
  const inputs = [], seen = new Set(), paths = new Map();
  const filled = (where, set) => {
    const copy = JSON.parse(JSON.stringify(root));
    if (Array.isArray(copy) && where.length) while (copy.length <= where[0]) copy.push({});
    let o = copy;
    for (const p of where) o = o == null ? o : o[p];
    if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
    set(o);
    return new Uint8Array(Buffer.from(JSON.stringify(copy)));
  };
  const asked = [];
  for (const [where, k] of reads) {
    const at = JSON.stringify(where);
    const id = JSON.stringify([at, k]);
    if (seen.has(id)) continue;
    seen.add(id);
    asked.push([at, k]);
    paths.set(at, where);
    for (const v of [true, 1, 'x', {}]) {
      if (inputs.length > 48) break;
      const b = filled(where, (o) => { o[k] = v; });
      if (!b) break;
      inputs.push(b);
    }
  }
  for (const [at, where] of paths) {
    const all = new Set([...((m.known && m.known[at]) || []), ...asked.filter((x) => x[0] === at).map((x) => x[1])]);
    if (all.size < 2) continue;
    const b = filled(where, (o) => { for (const k of all) if (!(k in o)) o[k] = true; });
    if (b) inputs.push(b);
  }
  return { inputs, asked };
}

async function followed(m) {
  Error.stackTraceLimit = 0;
  K.quick = true;
  let waits = asyncSinks;
  const run = async (bytes) => {
    K.sinks = [];
    await once(bytes.slice(), m.mode, Math.min(opt.softMs, 100));
    await tick();
    const soon = K.sinks.length;
    if (waits) await drain();
    if (soon && soon === K.sinks.length) waits = false;
    return K.sinks;
  };
  const names = [...inst.table.tokens].filter((t) => typeof t === 'string' && /^[A-Za-z_$][\w$]*$/.test(t)).slice(0, 200);
  try {
    const f = await follow(m.bytes, run, Date.now() + 700, names);
    return { id: m.id, inputs: f.inputs, sinks: f.sinks };
  } finally {
    K.sinks = null;
    K.active = K.quick = K.lateHit = false;
    K.hits = [];
    Error.stackTraceLimit = STACK;
    forgo();
    late.length = 0;
  }
}

let prof = null;
function profile() {
  if (!prof) { prof = new inspector.Session(); prof.connect(); prof.post('Profiler.enable'); prof.post('Profiler.setSamplingInterval', { interval: 500 }); }
  prof.post('Profiler.start');
  return () => {
    let p = null;
    prof.post('Profiler.stop', (e, r) => { p = r && r.profile; });
    if (!p) return '';
    const self = new Map();
    const parent = new Map();
    for (const n of p.nodes) for (const c of n.children || []) parent.set(c, n.id);
    const byId = new Map(p.nodes.map((n) => [n.id, n]));
    for (const id of p.samples || []) self.set(id, (self.get(id) || 0) + 1);
    const name = (n) => {
      const f = n.callFrame;
      const ours = (x) => x && accept(toPath(x.callFrame.url));
      if (ours(n)) {
        const t = (n.positionTicks || []).slice().sort((x, y) => y.ticks - x.ticks)[0];
        return `${path.basename(toPath(f.url))}:${t ? t.line : f.lineNumber + 1}${f.functionName ? ` ${f.functionName}` : ''}`;
      }
      for (let x = byId.get(parent.get(n.id)); x; x = byId.get(parent.get(x.id))) {
        if (ours(x)) return `${/^RegExp: /.test(f.functionName) ? f.functionName.slice(0, 100) : f.functionName || 'builtin'} < ${path.basename(toPath(x.callFrame.url))} ${x.callFrame.functionName}`;
      }
      return '';
    };
    const spots = new Map();
    for (const [id, c] of self) { const k = name(byId.get(id)); if (k) spots.set(k, (spots.get(k) || 0) + c); }
    const top = [...spots].sort((x, y) => y[1] - x[1])[0];
    return top ? top[0] : '';
  };
}

async function measure(m) {
  const out = [];
  Error.stackTraceLimit = 0;
  for (let i = 0; i < m.inputs.length; i++) {
    const bytes = m.inputs[i];
    Atomics.store(beat, 0, i);
    Atomics.add(beat, 1, 1);
    forgo();
    const stop = m.profile ? profile() : null;
    const r = await once(bytes, m.mode, m.limit);
    if (r.hits.length && r.hits[0].cat === 'hang') { forgo(); Error.stackTraceLimit = STACK; return { id: m.id, at: i, ms: r.ms, ...judge(r, m.mode) }; }
    const spot = stop && stop();
    const f = feedback({ peek: true });
    out.push({ len: bytes.length, ms: r.ms, total: f.total, hot: spot || hottest(f), stack: !!(r.err && oracle.classify(r.err) === 'stack') });
    const p = oracle.diff(snap);
    if (p.length) oracle.restore(snap, p);
    if (r.stubbed) { out.length = 0; break; }
    if (r.ms > m.stop) break;
  }
  Error.stackTraceLimit = STACK;
  late.length = 0;
  return { id: m.id, runs: out };
}

const VALUES = [`;${detect.CANARY};`, `/../${detect.CANARY}`, `${detect.CANARY}()`, `--${detect.CANARY}`];

const held = new Set();
function lend(names, ask) {
  for (const name of names) {
    held.add(name);
    Object.defineProperty(Object.prototype, name, {
      get() { return K.active ? ask(name) : undefined; },
      set(v) { Object.defineProperty(this, name, { value: v, writable: true, enumerable: true, configurable: true }); },
      enumerable: false,
      configurable: true,
    });
  }
  return () => {
    for (const name of names) {
      delete Object.prototype[name];
      held.delete(name);
    }
  };
}

async function gadgets(m) {
  const found = [];
  const until = performance.now() + 4000;
  Error.stackTraceLimit = 0;
  const run = async (it) => {
    Atomics.add(beat, 1, 1);
    K.quick = true;
    const r = await once(it.bytes.slice(), it.mode);
    K.quick = false;
    const p = oracle.diff(snap).filter((c) => !(c.where === 'Object.prototype' && held.has(c.key)));
    if (p.length) oracle.restore(snap, p);
    return r;
  };
  const sinkHit = (r) => r.hits.find((h) => !['hang', 'memory'].includes(h.cat));
  const set = (name, value) => {
    held.add(name);
    Object.defineProperty(Object.prototype, name, { value, writable: true, enumerable: true, configurable: true });
  };
  const unset = (name) => {
    delete Object.prototype[name];
    held.delete(name);
  };

  const read = new Set();
  let give = lend(m.names, (name) => { read.add(name); return undefined; });
  try { for (const it of m.items) if (performance.now() < until) await run(it); } finally { give(); }
  const names = m.names.filter((n) => read.has(n)).slice(0, 48);

  const reached = new Map();
  for (let i = 0; i < names.length && performance.now() < until; i += 8) {
    const marks = new Map(names.slice(i, i + 8).map((n, j) => [n, `fzgadget${i + j}x`]));
    give = lend([...marks.keys()], (name) => marks.get(name));
    try {
      for (const it of m.items) {
        if (performance.now() > until) break;
        K.sinks = [];
        await run(it);
        for (const s of K.sinks) for (const [n, mark] of marks) if (!reached.has(n) && s.text.includes(mark)) reached.set(n, { kind: s.kind, sink: s.sink, it });
      }
    } finally {
      give();
      K.sinks = null;
    }
  }

  for (const [name, { kind, it }] of reached) {
    for (const value of [...new Set([...(KINDS[kind] || []), ...VALUES])].slice(0, 10)) {
      if (performance.now() > until + 2000) break;
      set(name, value);
      let r;
      try { r = await run(it); } finally { unset(name); }
      const h = sinkHit(r);
      if (h) { found.push({ name, value, mode: it.mode, bytes: it.bytes, sink: h.sink, msg: h.msg }); break; }
    }
  }

  for (const name of names) {
    if (reached.has(name) || found.some((f) => f.name === name)) continue;
    for (const value of VALUES) {
      if (performance.now() > until) break;
      set(name, value);
      let hit = null;
      try {
        for (const it of m.items) {
          const h = sinkHit(await run(it));
          if (h) { hit = { name, value, mode: it.mode, bytes: it.bytes, sink: h.sink, msg: h.msg }; break; }
        }
      } finally { unset(name); }
      if (hit) { found.push(hit); break; }
    }
  }
  Error.stackTraceLimit = STACK;
  await drain();
  pollution();
  forgo();
  late.length = 0;
  K.lateHit = false;
  return { id: m.id, found, read: names.length, reached: reached.size };
}

const literal = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function rewrites(text, key, name, value) {
  const out = new Set();
  const swap = (m, put) => text.slice(0, m.index) + put + text.slice(m.index + m[0].length);
  for (const m of text.matchAll(new RegExp(`${literal(JSON.stringify(key))}\\s*:\\s*("(?:[^"\\\\]|\\\\.)*"|[-\\w.]+)`, 'g'))) out.add(swap(m, `${JSON.stringify(name)}:${JSON.stringify(value)}`));
  for (const m of text.matchAll(new RegExp(`([[.])${literal(key)}(\\]?)=([^&\\n]*)`, 'g'))) {
    out.add(swap(m, `${m[1]}${name}${m[2]}=${encodeURIComponent(value)}`));
    out.add(swap(m, `${m[1]}${name}${m[2]}=${value}`));
  }
  const pair = `{${JSON.stringify(name)}:${JSON.stringify(value)}}`;
  for (const t of [`{"__proto__":${pair}}`, `{"constructor":{"prototype":${pair}}}`]) {
    if (/^\s*\{/.test(text)) out.add(t);
    if (/^\s*\[/.test(text)) { out.add(`[{},${t}]`); out.add(`[${t}]`); }
  }
  return [...out].slice(0, 10);
}

async function chain(m) {
  Error.stackTraceLimit = 0;
  const { name, value } = m.gadget;
  let out = null;
  for (const t of rewrites(Buffer.from(m.pollute.bytes).toString('latin1'), m.pollute.key, name, value)) {
    const bytes = new Uint8Array(Buffer.from(t, 'latin1'));
    Atomics.add(beat, 1, 1);
    await once(bytes.slice(), m.pollute.mode);
    const d = Object.getOwnPropertyDescriptor(Object.prototype, name);
    if (d && d.value === value) {
      const r = await once(new Uint8Array(m.gadget.bytes), m.gadget.mode);
      const h = r.hits.find((x) => !['hang', 'memory'].includes(x.cat));
      if (h) out = { hex: Buffer.from(bytes).toString('hex'), sink: h.sink };
    }
    const p = oracle.diff(snap);
    if (p.length) oracle.restore(snap, p);
    if (out) break;
  }
  Error.stackTraceLimit = STACK;
  await drain();
  pollution();
  forgo();
  late.length = 0;
  K.lateHit = false;
  return { id: m.id, ...out };
}

async function strike(it, at, slow = false, stop = null) {
  await drain();
  late.length = 0;
  const wasFaked = K.faked;
  K.faked = false;
  K.fault = { at, slow, calls: [], told: null };
  const had = new Set(K.held.keys());
  K.stop = stop;
  const start = (b) => { const out = target.run(b, it.mode); if (stop && stop.after) stop.by.abort(); return out; };
  const r = await ending.watch(start, it.bytes, opt.softMs, () => Atomics.add(beat, 1, 1));
  for (const t0 = performance.now(); slow && !faults.idle() && performance.now() - t0 < 200;) await tick();
  await drain();
  const back = K.calls.length, { calls, told } = K.fault;
  K.fault = K.stop = null;
  const held = await kept(had);
  const left = held.length > 0 && (r.how === 'settled' ? !!r.refused || plain(r.gave, held) : r.how === 'called' && plain(told.slice(1), held));
  held.forEach(detect.release);
  K.faked = K.faked || wasFaked;
  K.hits = [];
  pollution();
  return { ...r, calls, back, told, left, errors: late.splice(0), stubbed: K.stubbed };
}

const over = (r) => ['settled', 'called'].includes(r.how) && !r.errors.length && r.back <= 1 && !r.stubbed && !faults.holds(r.gave);
const answered = (r) => over(r) && r.calls.length > 0;
const between = (base, r) => (faults.said(base) === faults.said(r) ? '' : `: ${faults.said(r).slice(0, 80)} against ${faults.said(base).slice(0, 80)}`);

async function delayed(it, only, until) {
  const found = [];
  const base = await strike(it, -1, true);
  if (!answered(base) || (!only && !base.calls.some((c) => c.among))) return found;
  for (const at of [-1, 'all']) {
    const r = await strike(it, at, true);
    if (!answered(r) || r.calls.length !== base.calls.length || faults.said(r) !== faults.said(base)) return found;
  }
  const places = only ? [base.calls.findIndex((c) => c.name === only.name && c.nth === only.nth)] : faults.worth(base.calls, 20).filter((i) => base.calls[i].among).slice(0, 6);
  for (const at of places) {
    if (at < 0 || performance.now() > until) break;
    const way = async () => {
      const r = await strike(it, at, true);
      const how = r.how === 'busy' || r.how === 'fell' || r.stubbed ? null : faults.outcome(r) || faults.moved(base, r);
      return { r, how };
    };
    const first = await way();
    if (!first.how) continue;
    const again = await way();
    if (again.how !== first.how || (first.r.told && faults.said(first.r) !== faults.said(again.r))) continue;
    found.push({ at, call: base.calls[at], how: first.how, r: first.r, more: ['other', 'order'].includes(first.how) ? between(base, first.r) : '' });
  }
  return found;
}

const within = (stack) => oracle.parseFrames(stack).some((f) => accept(f.file));
const byPackage = (stack) => { const by = oracle.parseFrames(stack)[2]; return !!by && accept(by.file); };
const unstoppable = new Set();

async function stopped(it, when) {
  const stop = cancel.begin(when);
  stop.after = when === 'after';
  const r = await strike(it, -1, false, stop);
  return { r, stop };
}

async function outlived(it, first) {
  let { stop } = first;
  for (let n = 1; n <= 3; n++) {
    if (cancel.waiting(stop, byPackage).length < n) return false;
    if (n === 3) return true;
    const more = cancel.begin('kept', stop);
    const r = await strike(it, -1, false, more);
    if (!over(r) || r.refused) return false;
    stop = more;
  }
  return false;
}

async function cancelled(it, only, until) {
  const found = [];
  if (unstoppable.has(it.mode)) return found;
  const usual = await stopped(it, 'kept');
  const { r: base, stop: { spot, heard: asked } } = usual;
  if (!spot) { unstoppable.add(it.mode); return found; }
  if (!over(base) || base.refused) return found;
  if ((!only || only.when === 'kept') && plain(base.gave, []) && await outlived(it, usual)) found.push({ how: 'listens', when: 'kept', spot, stack: asked.find((x) => byPackage(x.stack)).stack });
  for (const when of ['before', 'after']) {
    if ((only && only.when !== when) || performance.now() > until) continue;
    const way = async () => {
      const { r, stop } = await stopped(it, when);
      const how = r.how === 'busy' || r.stubbed ? null : faults.outcome(r)
        || (when === 'before' && over(r) && !r.refused && faults.said(r) === faults.said(base) && stop.heard.some((x) => within(x.stack)) ? 'ignored' : null);
      return { r, how, stop };
    };
    const first = await way();
    if (!first.how || (await way()).how !== first.how) continue;
    const [heard] = first.stop.heard;
    found.push({ how: first.how, when, spot, stack: heard ? heard.stack : '', r: first.r });
  }
  return found;
}

const asker = (stack, mode) => (oracle.parseFrames(stack).some((f) => accept(f.file)) ? oracle.place(stack, accept, 1) : mode.split('|')[0]);

async function struck(m) {
  if (!asyncSinks && !cancel.state.any) return { id: m.id, found: [], none: true };
  const found = [];
  const until = performance.now() + 4000;
  let runs = 0, tried = 0;
  for (const it of m.items) {
    if (performance.now() > until) break;
    tried++;
    runs++;
    const { only } = m;
    if (cancel.state.any && (!only || only.stop)) {
      for (const x of await cancelled(it, only, until)) {
        const e = x.r && x.r.errors.length ? oracle.errorParts(x.r.errors[0]) : null;
        found.push({
          how: x.how, when: x.when, spot: x.spot, stop: true, mode: it.mode, bytes: it.bytes, stack: x.stack, sig: `cancel ${it.mode.split('|')[0]} (${x.when}): ${cancel.HOW[x.how]}`,
          msg: `${cancel.WHEN[x.when]}, ${cancel.HOW[x.how]}${e ? ` as ${e.name}: ${e.msg.split('\n')[0].slice(0, 200)}` : ''}`,
        });
      }
      runs += 4;
    }
    if (only && only.stop) continue;
    if (!asyncSinks) continue;
    const base = only && only.slow ? null : await strike(it, -1);
    if (base && !answered(base)) continue;
    if (!only || only.slow) {
      for (const x of await delayed(it, only, until)) {
        const { name, nth, stack } = x.call;
        found.push({
          name, nth, how: x.how, slow: true, mode: it.mode, bytes: it.bytes, sig: `timing ${name} @ ${asker(stack, it.mode)}: ${faults.HOW[x.how]}`,
          msg: `when the answer of ${name} comes after the others, ${faults.HOW[x.how]}${x.more}`, stack,
        });
      }
      runs += 3;
    }
    if (!base) continue;
    const places = only ? [base.calls.findIndex((c) => c.name === only.name && c.nth === only.nth)] : faults.worth(base.calls, 6);
    for (const at of places) {
      if (at < 0 || performance.now() > until) break;
      runs++;
      const r = await strike(it, at);
      const { name, nth, stack } = base.calls[at];
      const how = faults.outcome(r) || (answered(r) && faults.unheard(base, r, at, it.mode.split('|')[0]) ? 'silent' : r.left && !base.left ? 'left' : null);
      if (!how || !r.calls[at] || r.calls[at].name !== name) continue;
      const e = r.errors.length ? oracle.errorParts(r.errors[0]) : null;
      found.push({
        name, nth, how, mode: it.mode, bytes: it.bytes, sig: `fault ${name} @ ${asker(stack, it.mode)}: ${faults.HOW[how]}`,
        msg: `when ${name} fails with "${faults.about(name).message}", ${faults.HOW[how]}${e ? ` as ${e.name}: ${e.msg.split('\n')[0].slice(0, 200)}` : ''}`,
        stack,
      });
    }
  }
  forgo();
  K.lateHit = false;
  K.strays = [];
  return { id: m.id, found, runs, tried };
}

const VITAL = /^(get|set|value|writable|enumerable|configurable|then|toString|valueOf|toJSON|constructor|prototype|length|name|message|stack|code|cause|id|type|bytes|mode|call|apply|bind|keys|has|add|size|next|done|return|default|on|once|emit|__esModule|__proto__)$/;
const BUILT = new Set([Object, Function, Array, String, Number, Boolean, Promise, Error, RegExp, Map, Set, Date, Symbol, Buffer, Uint8Array, ArrayBuffer, require('events').EventEmitter]
  .flatMap((c) => [...Object.getOwnPropertyNames(c), ...Object.getOwnPropertyNames(c.prototype)]));
const SINKY = /child_process|\beval\s*\(|\bFunction\s*\(|['"](?:node:)?(?:vm|fs|fs\/promises|net|tls|https?|dns)['"]|\bfetch\s*\(|\bRegExp\s*\(|\brequire\s*\(\s*[^'"`\s)]|\.query\s*\(/;
const usable = (n) => typeof n === 'string' && /^[A-Za-z_$][\w$]{1,30}$/.test(n) && !VITAL.test(n) && !BUILT.has(n);

function optionNames(sources) {
  const names = new Map();
  const add = (n, w) => { if (usable(n)) names.set(n, (names.get(n) || 0) + w); };
  for (const s of sources) {
    for (const m of s.matchAll(/\b(?:\w*[oO]pt(?:ion)?s?|\w*[cC]onfig|settings|params|args)\.([A-Za-z_$][\w$]{1,30})\b(?!\s*\()/g)) add(m[1], 50);
    for (const m of s.matchAll(/\{([^{}=]{2,300}(?:=[^{}]{1,200})?)\}\s*=\s*\w*(?:[oO]pt|[cC]onfig|settings|params)/g)) {
      for (const p of m[1].split(',')) { const n = /^\s*([A-Za-z_$][\w$]+)/.exec(p); if (n) add(n[1], 50); }
    }
    const ast = safely(() => parseSource(s));
    if (!ast) continue;
    walkSource(ast, (n, parent, key) => {
      if (n.type === 'MemberExpression' && !(parent && parent.type === 'CallExpression' && key === 'callee')) add(n.computed ? n.property.value : n.property.name, 1);
      else if (n.type === 'Property' && parent && parent.type === 'ObjectPattern' && !n.computed) add(n.key.name || n.key.value, 3);
    }, null, null);
  }
  return [...names].sort((x, y) => y[1] - x[1]).slice(0, 400).map((x) => x[0]);
}

async function main() {
  try {
    const own = accept;
    ours = opt.auto ? own : null;
    if (opt.changed) {
      accept = (f) => own(f) || underOld(f);
      if (opt.auto) { const a = require('./auto').locate(opt.auto); oldDirs.push(changed.oldRoot(opt.changed, a.name) || path.resolve(opt.changed)); }
    }
    if (opt.auto && opt.against) {
      const theirs = opt.against.map((d) => makeFilter(require('./auto').filterOf(d), path.dirname(__dirname)));
      accept = (f) => own(f) || theirs.some((g) => g(f));
    }
    if (!opt.auto) packages.openDirs();
    target = opt.auto ? require('./auto').build(opt.auto, inst.table, opt.autoModes, opt.against || opt.changed, opt.used, opt.time, opt.only) : await packages.harness(opt.target);
    if (!opt.auto) { const mine = makeFilter(target, path.dirname(__dirname)); accept = opt.changed ? (f) => mine(f) || underOld(f) : mine; }
    if (target.sourceMaps && process.setSourceMapsEnabled) process.setSourceMapsEnabled(true);
    if (target.setup) await target.setup();
    if (opt.changed && edges) await aim();
    await ending.landing(0, 2000);
    await drain();
    late.length = 0;
    K.lateHit = false;
    K.hits = [];
    war = !!(target.rivals && (opt.against || (target.modes || []).some((x) => target.rivals(x).length)));
    snap = oracle.snapshot();
    K.armed = true;
    brim = Math.max(brim, 1.5 * used());
  } catch (e) {
    parentPort.postMessage({ fatal: String((e && e.stack) || e) });
    return;
  }
  if (v8cov) { v8cov.accept = accept; v8cov.reset(); }
  if (edges) {
    for (let i = 0; i < inst.table.edges; i++) if (probe.counts[i]) begun.add(i);
    edges.reset();
  }

  parentPort.on('message', async (m) => {
    let res;
    try {
      if (m.type === 'baseline') {
        snap = oracle.snapshot();
        if (edges) edges.forget(); else if (v8cov) v8cov.forget();
        cheap.clear();
        sigs.clear();
        asked.clear();
        res = { id: m.id, cat: 'ok' };
      } else if (m.type === 'batch') res = await batch(m);
      else if (m.type === 'compares') res = await compares(m);
      else if (m.type === 'cause') res = await cause(m);
      else if (m.type === 'follow') res = await followed(m);
      else if (m.type === 'measure') res = await measure(m);
      else if (m.type === 'trim') res = await trim(m);
      else if (m.type === 'leak') res = await leak(m);
      else if (m.type === 'gadgets') res = await gadgets(m);
      else if (m.type === 'chain') res = await chain(m);
      else if (m.type === 'faults') res = await struck(m);
      else if (m.type === 'reach') res = reached(m);
      else {
        Atomics.add(beat, 1, 1);
        if (m.bytes) jot(m);
        res = await full({ ...m, wait: asyncSinks });
        unjot();
      }
    } catch (e) {
      K.active = false;
      res = { id: m.id, cat: 'crash', sig: 'harness: ' + oracle.normalize(String(e && e.message)), msg: String(e && e.stack) };
      if (m.type === 'batch') res = { id: m.id, batch: true, cats: {}, n: 0, broken: res.msg };
    }
    unjot();
    const left = probe.leftover();
    if (left.length) parentPort.postMessage({ leftover: left });
    if (inst.loaded.length > seen) {
      const words = [...inst.table.tokens].slice(taken).filter((t) => typeof t === 'string');
      parentPort.postMessage({ more: { files: inst.loaded.slice(seen), words, edges: inst.table.edges } });
      seen = inst.loaded.length;
      taken = inst.table.tokens.size;
    }
    if (target.programs && target.programs() && tired()) res.tired = true;
    parentPort.postMessage(res);
  });

  seen = inst.loaded.length;
  taken = inst.table.tokens.size;
  idle = left().length;
  const files = (inst.on ? inst.loaded : Object.keys(require.cache).filter(accept)).filter((f) => !underOld(f));
  const tokens = [], regexes = [];
  for (const t of inst.table.tokens) if (t instanceof RegExp) regexes.push([t.source, t.flags]); else tokens.push(t);
  for (const [source, by] of K.built) if (by === null && !regexes.some(([s]) => s === source)) regexes.push([source, '']);
  K.built = null;
  asyncSinks = files.some((f) => /child_process|['"](?:node:)?(?:fs|net|https?|dns|dgram|zlib)['"]|\b(?:pbkdf2|scrypt|hkdf|randomFill|generateKeyPair)\b/.test(safely(() => fs.readFileSync(f, 'utf8')) || ''));
  if (target.programs && target.programs()) asyncSinks = true;
  elsewhere = !!(target.systems && target.systems());
  const sources = files.slice(0, 200).map((f) => safely(() => fs.readFileSync(f, 'utf8').slice(0, 2e6)) || '');
  parentPort.postMessage({ ready: true, files, edges: inst.table.edges, instrumented: inst.on, skipped: inst.skipped, tokens, regexes, payloads: detect.payloads(sources).concat(target.needs ? target.needs().flatMap((g) => detect.PAYLOADS[g]) : []).concat(target.words ? target.words() : []), stubs: [...stubs.missing], unprobed: target.unprobed || 0, shut: target.shut || [], unread: target.unread || [], options: opt.auto && sources.some((s) => SINKY.test(s)) ? optionNames(sources) : [], seeds: target.autoSeeds || null, aims: target.aims || null, modes: target.modes || null, kept: target.kept ? target.kept() : null, changed: diffs });
}

async function aim() {
  const starts = new Map();
  for (const x of inst.table.files) if (!underOld(x.file)) starts.set(x.file, x.starts);
  diffs = opt.changedMap || changed.map(opt.changed, starts);
  if (!opt.changedMap) diffs.unwatched = changed.unwatched(diffs, new Set(starts.keys()));
  const ids = [], dist = [];
  const first = new Map(inst.table.files.map((x) => [x.file, x.first]));
  for (const [file, local] of Object.entries(diffs.files)) {
    if (!first.has(file)) continue;
    for (const i of local.blocks) { ids.push(first.get(file) + i); dist.push(0); }
    for (const [i, d] of local.watch) { ids.push(first.get(file) + i); dist.push(d); }
  }
  edges.aim(ids, dist);
  for (const b of diffs.blocks) if (first.has(b.file)) b.key = edges.key(first.get(b.file) + b.edge);
  for (const r of diffs.roots) if (!oldDirs.includes(r.old)) oldDirs.push(r.old);
  if (opt.auto) old = target.other ? {} : null;
  else if (diffs.roots.length) old = await changed.loadOld(opt.target, diffs.roots);
}

main();
