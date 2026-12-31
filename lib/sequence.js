'use strict';
const EventEmitter = require('events');
const stream = require('stream');
const { K } = require('./probe');
const { takesRequest } = require('./web');

const STEPS = 24;
const NEWLINE = '\x1c';
const timers = [setTimeout(() => {}, 0), setImmediate(() => {})];
clearTimeout(timers[0]);
clearImmediate(timers[1]);
const CORE = new Set([...timers.map((x) => x.constructor), Object, Function, Array, Map, Set, WeakMap, Promise, Error, EventEmitter, Uint8Array, Object.getPrototypeOf(Uint8Array), Buffer, stream.Stream, stream.Readable, stream.Writable, stream.Duplex, stream.Transform, stream.PassThrough].map((x) => x.prototype));
const SKIP = /^(constructor|inspect|toString|toJSON|valueOf|toLocaleString|hasOwnProperty|isPrototypeOf|propertyIsEnumerable|_.*|super_)$/;
const RESET = /^(reset|clear|clearAll|removeAll|empty|restart|reinit|reset[A-Z]\w*)$/;

const builtin = (p) => {
  if (CORE.has(p)) return true;
  const c = Object.getOwnPropertyDescriptor(p, 'constructor');
  return !!c && typeof c.value === 'function' && /\[native code\]\s*\}$/.test(Function.prototype.toString.call(c.value));
};

function methods(o) {
  const out = [];
  for (let p = o; p && !builtin(p); p = Object.getPrototypeOf(p)) {
    for (const k of Object.getOwnPropertyNames(p)) {
      if (SKIP.test(k) || out.includes(k)) continue;
      const d = Object.getOwnPropertyDescriptor(p, k);
      if (d && typeof d.value === 'function' && !/^class\b/.test(Function.prototype.toString.call(d.value))) out.push(k);
    }
  }
  if (o instanceof stream.Writable) for (const k of ['write', 'end', 'destroy']) if (!out.includes(k)) out.push(k);
  if (o instanceof EventEmitter && out.length) out.push('on');
  return out.slice(0, 40);
}

function argument(t) {
  if (t[0] === '%') return { kind: 'bytes', v: Buffer.from(t.slice(1).replaceAll(NEWLINE, '\n')) };
  if (t === '@') return { kind: 'self' };
  const back = /^\$(\d{1,2})$/.exec(t);
  if (back) return { kind: 'back', v: Number(back[1]) };
  const cb = /^&(\w{0,30})$/.exec(t);
  if (cb) return { kind: 'cb', v: cb[1] };
  if (/^(?:[[{"]|-?\d|true$|false$|null$)/.test(t)) { try { return { kind: 'json', v: JSON.parse(t) }; } catch (e) {} }
  return { kind: 'text', v: t.replaceAll(NEWLINE, '\n') };
}

function parse(bytes) {
  const out = [];
  for (const line of Buffer.from(bytes).toString('utf8').split('\n')) {
    const m = /^([A-Za-z$][\w$]{0,40})(?: ([^]*))?$/.exec(line);
    if (m && out.length < STEPS) out.push({ name: m[1], args: m[2] === undefined ? [] : m[2].split('\t').slice(0, 5).map(argument) });
  }
  return out;
}

function strings(v, n) {
  if (typeof v === 'string') K.run.given.push(v);
  else if (Buffer.isBuffer(v)) K.run.given.push(v.toString());
  else if (v && typeof v === 'object' && n < 8 && K.run.given.length < 100) for (const x of Object.values(v)) strings(x, n + 1);
}

const thenable = (x) => x !== null && (typeof x === 'object' || typeof x === 'function') && typeof x.then === 'function';

function play(o, steps, callback) {
  const returned = [], waiting = [];
  K.run.given = [];
  for (const s of steps) for (const a of s.args) strings(a.v, 0);
  let err = null;
  for (const s of steps) {
    const f = o[s.name];
    if (typeof f !== 'function' || SKIP.test(s.name) || takesRequest(f)) { returned.push(undefined); continue; }
    const args = s.args.map((a) => {
      if (a.kind === 'self') return o;
      if (a.kind === 'back') return returned[a.v];
      if (a.kind !== 'cb') return a.v !== null && typeof a.v === 'object' && a.kind === 'json' ? structuredClone(a.v) : a.v;
      let left = 1;
      return () => { if (left-- > 0 && a.v && typeof o[a.v] === 'function' && !SKIP.test(a.v)) return o[a.v](); };
    });
    if (args.length && args.length === f.length - 1) args.push(callback());
    err = null;
    let r;
    try { r = f.apply(o, args); } catch (e) { err = e; if (e instanceof RangeError) throw e; }
    if (thenable(r) && r !== o) { r = Promise.resolve(r); r.catch(() => {}); waiting.push(returned.length); }
    returned.push(r === o ? 'this' : r);
  }
  if (err) throw err;
  const done = (x) => Object.defineProperty(x, 'object', { value: o, enumerable: false });
  if (!waiting.length) return done(returned);
  return Promise.allSettled(waiting.map((i) => returned[i])).then((all) => {
    all.forEach((x, k) => { returned[waiting[k]] = x.status === 'fulfilled' ? (x.value === o ? 'this' : x.value) : `rejects ${x.reason && x.reason.name}`; });
    return done(returned);
  });
}

function marked(steps, word) {
  const deep = (v, n) => typeof v === 'string' ? v + word : !v || typeof v !== 'object' || n > 20 ? v : Array.isArray(v) ? v.map((x) => deep(x, n + 1)) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deep(x, n + 1)]));
  return steps.map((s) => ({ name: s.name, args: s.args.map((a) => a.kind === 'text' || (a.kind === 'json' && a.v && typeof a.v === 'object') ? { ...a, v: deep(a.v, 0) } : a.kind === 'bytes' ? { ...a, v: Buffer.concat([a.v, Buffer.from(word)]) } : a) }));
}

const COUNT = /^(length|size|count|byteLength|remaining|pending|available)$/;
function counts(o, before, steps) {
  if (steps.some((s) => s.args.some((a) => a.kind === 'json' && /-|\./.test(JSON.stringify(a.v))))) return null;
  for (const k of Object.keys(before)) {
    let v;
    try { v = o[k]; } catch (e) { continue; }
    if (typeof v === 'number' && (v < 0 || Number.isNaN(v))) return `${k} is ${v}`;
  }
  return null;
}

function countsOf(o) {
  const out = {};
  for (let p = o; p && !builtin(p); p = Object.getPrototypeOf(p)) {
    for (const k of Object.getOwnPropertyNames(p)) {
      if (!COUNT.test(k) || k in out) continue;
      let v;
      try { v = o[k]; } catch (e) { continue; }
      if (Number.isInteger(v) && v >= 0) out[k] = v;
    }
  }
  return out;
}

const line = (name, ...args) => [name, args.map((x) => x.replaceAll('\n', NEWLINE).replaceAll('\t', ' ')).join('\t')].filter((x) => x !== '').join(' ');

const token = (v) => {
  if (typeof v !== 'string') return JSON.stringify(v === undefined ? null : v);
  return /^(?:[[{"%@$&]|-?\d|true$|false$|null$)/.test(v) || /[\t\n]/.test(v) ? JSON.stringify(v) : v;
};

function typedSeeds(names, told) {
  const known = names.filter((k) => told.has(k));
  if (!known.length) return [];
  const all = names.filter((k) => k !== 'on');
  const call = (k, i = 0) => { const lists = told.get(k) || [[]]; const a = lists[Math.min(i, lists.length - 1)] || []; return [k, a.map(token).join('\t')].filter((x) => x !== '').join(' '); };
  const out = [all.map((k) => call(k)).join('\n'), [...all].reverse().map((k) => call(k)).join('\n')];
  for (const k of known) {
    for (let i = 1; i < Math.min(4, told.get(k).length); i++) out.push(all.map((x) => call(x, x === k ? i : 0)).join('\n'));
    out.push([call(k), call(k, 1), ...all.filter((x) => x !== k).map((x) => call(x)), call(k)].join('\n'));
  }
  return out.slice(0, 48);
}

function seeds(o, names, samples, told = new Map()) {
  const out = typedSeeds(names, told);
  const arity = (k) => Math.min(3, typeof o[k] === 'function' ? o[k].length : 0);
  const feed = names.filter((k) => /push|write|feed|pars|decod|update|add|set|load|append|enqueue|insert|register|use|process|exec/i.test(k));
  const rest = names.filter((k) => !feed.includes(k) && k !== 'on');
  const words = ['a', 'b', 'c'];
  const plain = (k, x = words) => line(k, ...x.slice(0, arity(k)));
  out.push(names.map((k) => plain(k)).join('\n'), [...names].reverse().map((k) => plain(k)).join('\n'));
  out.push(names.map((k) => line(k)).join('\n'));
  out.push([...feed, ...rest].map((k) => plain(k, ['a', '{"b":"c"}', '1'])).join('\n'));
  for (const s of samples) for (const k of feed.slice(0, 2)) out.push([line(k, s), ...rest.map((x) => plain(x))].join('\n'));
  for (const k of feed.slice(0, 6)) out.push([plain(k), plain(k, ['a', 'x', 'y']), plain(k, ['b', 'x', 'y']), ...rest.map((x) => plain(x))].join('\n'));
  if (names.includes('on')) for (const k of rest.slice(0, 4)) out.push([line('on', 'data', `&${k}`), ...feed.slice(0, 2).map((x) => plain(x)), ...rest.map((x) => plain(x))].join('\n'));
  return [...new Set(out)].map((s) => new Uint8Array(Buffer.from(s)));
}

function folded(s) {
  if (typeof s !== 'string' || s.length < 200) return JSON.stringify(s);
  let best = null;
  for (let w = 1; w <= 8; w++) {
    for (let i = 0; i + 2 * w <= s.length;) {
      const unit = s.slice(i, i + w);
      let j = i + w;
      while (j + w <= s.length && s.startsWith(unit, j)) j += w;
      const n = (j - i) / w;
      if (n >= 32 && (!best || j - i > best.end - best.at)) best = { at: i, end: j, unit, n };
      i = n > 1 ? j : i + 1;
    }
  }
  if (!best) return JSON.stringify(s);
  const before = s.slice(0, best.at), after = s.slice(best.end);
  return [before && JSON.stringify(before), `${JSON.stringify(best.unit)}.repeat(${best.n})`, after && folded(after)].filter(Boolean).join(' + ');
}

function source(bytes) {
  const arg = (a) => a.kind === 'self' ? 'o' : a.kind === 'back' ? `r[${a.v}]` : a.kind === 'bytes' ? `Buffer.from('${a.v.toString('hex')}', 'hex')` : a.kind === 'cb' ? (a.v ? `once(() => o.${a.v} && o.${a.v}())` : '() => {}') : folded(a.v);
  return [
    'const r = [];',
    'const once = (f) => { let left = 1; return () => { if (left-- > 0) return f(); }; };',
    'const call = async (name, ...args) => {',
    "  if (typeof o[name] !== 'function') { r.push(undefined); return; }",
    '  if (args.length && args.length === o[name].length - 1) args.push(() => {});',
    '  let x, e = null;',
    '  try { x = o[name](...args); r.push(x); } catch (y) { e = y; r.push(undefined); }',
    '  console.log(name, e ? `throws ${e.message}` : await Promise.resolve(x).catch((y) => `rejects ${y.message}`));',
    '};',
    ...parse(bytes).map((s) => `call(${[JSON.stringify(s.name), ...s.args.map(arg)].join(', ')});`),
  ].join('\n') + '\n';
}

module.exports = { methods, parse, play, marked, counts, countsOf, seeds, source, RESET };
