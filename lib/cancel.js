'use strict';
const { getEventListeners } = require('events');
const { K, trace } = require('./probe');
const { parse, walk } = require('./instrument');

const SIGNAL = /^(signal|abortSignal)$/;
const OPTIONS = /^(opts?|options?|config|init|settings)$/i;
const HOW = {
  escapes: 'the error escapes the caller', never: 'the call never ends', twice: 'the callback runs twice',
  ignored: 'it answers as if nobody had cancelled', listens: 'a listener stays on the signal',
};
const WHEN = {
  before: 'when the signal it gets was already aborted', after: 'when it is cancelled right after it starts',
  kept: 'when it ends and nobody has cancelled',
};
const spots = new WeakMap();
const state = { any: false, mentioned: false };
const learn = (sources) => { state.mentioned = sources.some((s) => /\b(signal|abortSignal)\b/.test(s)); };

function read(fn) {
  const src = Function.prototype.toString.call(fn);
  if (src.includes('[native code]')) return null;
  for (const text of [`(${src})`, `({${src}})`, `({async ${src}})`]) {
    try {
      const [{ expression }] = parse(text).body;
      return expression.type === 'ObjectExpression' ? expression.properties[0].value : expression;
    } catch (e) {}
  }
  return null;
}

const named = (pattern) => {
  const p = pattern.properties.find((x) => x.key && SIGNAL.test(x.key.name || x.key.value));
  return p ? p.key.name || p.key.value : null;
};
const behind = (n) => (n && n.type === 'LogicalExpression' ? behind(n.left) : n && n.type === 'Identifier' ? n.name : null);

function takenFrom(body, name) {
  let key = null;
  walk(body, (n) => {
    if (n.type === 'MemberExpression' && !n.computed && n.object.name === name && SIGNAL.test(n.property.name)) key = key || n.property.name;
    const [into, from] = n.type === 'VariableDeclarator' ? [n.id, n.init] : n.type === 'AssignmentExpression' ? [n.left, n.right] : [];
    if (into && into.type === 'ObjectPattern' && behind(from) === name) key = key || named(into);
  }, null, null);
  return key;
}

function look(fn) {
  const f = read(fn);
  if (!f || !f.params) return null;
  const params = f.params.map((p) => (p.type === 'AssignmentPattern' ? p.left : p));
  let guess = null;
  for (const [at, p] of params.entries()) {
    if (p.type === 'Identifier' && SIGNAL.test(p.name)) return { at, key: null };
    const key = p.type === 'ObjectPattern' ? named(p) : p.type === 'Identifier' ? takenFrom(f.body, p.name) : null;
    if (key) return { at, key };
    if (p.type === 'Identifier' && OPTIONS.test(p.name)) guess = guess || { at, key: 'signal' };
  }
  return guess;
}

function spotOf(fn) {
  if (!state.mentioned) return null;
  if (!spots.has(fn)) spots.set(fn, look(fn));
  return spots.get(fn);
}

function placed(args, { at, key }, signal) {
  const a = args.slice();
  while (a.length < at) a.push(undefined);
  const shift = typeof a[at] === 'function';
  if (shift) a.splice(at, 0, undefined);
  if (key && a[at] !== undefined && a[at] !== null && typeof a[at] !== 'object') return null;
  a[at] = key ? { ...a[at], [key]: signal } : signal;
  return { a, shift };
}

function real(args, { at, key }) {
  const o = args[at];
  const given = key && o && typeof o === 'object' ? o[key] : key ? null : o;
  if (!given || typeof given === 'function' || given instanceof AbortSignal) return args;
  const a = args.slice();
  a[at] = key ? { ...o, [key]: undefined } : undefined;
  return a;
}

function stoppable(call, fn) {
  const spot = spotOf(fn);
  if (!spot) return call;
  state.any = true;
  return new Proxy(call, {
    apply(f, self, args) {
      const put = K.stop && !K.stop.spot ? placed(args, spot, K.stop.signal) : null;
      if (!put) return Reflect.apply(f, self, real(args, spot));
      K.stop.spot = { ...spot, shift: put.shift };
      return Reflect.apply(f, self, put.a);
    },
  });
}

function begin(when, same) {
  const by = same ? same.by : new AbortController();
  const { signal } = by;
  const stop = { by, signal, spot: null, heard: same ? same.heard : [], ours: null };
  if (!same) {
    const { addEventListener } = signal;
    Object.defineProperty(signal, 'addEventListener', { configurable: true, value(type, f, ...o) { if (type === 'abort') stop.heard.push({ f, stack: trace(20) }); return addEventListener.call(this, type, f, ...o); } });
  }
  if (when === 'before') by.abort();
  return stop;
}

const waiting = (stop, own) => {
  const on = getEventListeners(stop.signal, 'abort');
  return stop.heard.filter((x) => own(x.stack) && on.includes(x.f));
};

function arms({ how, when, spot: { at, key, shift } }) {
  return [
    "import { getEventListeners } from 'node:events';",
    'const stop = new AbortController();', 'const { signal } = stop;',
    'const heeds = (f) => (...a) => {',
    ...(shift ? [`  a.splice(${at}, 0, {});`] : []),
    key ? `  a[${at}] = { ...a[${at}], ${key === 'signal' ? key : `${key}: signal`} };` : `  a[${at}] = signal;`,
    ...(when === 'before' ? ['  stop.abort();'] : []),
    ...(when === 'after' ? ['  const out = f(...a);', '  stop.abort();', '  return out;'] : ['  return f(...a);']),
    '};',
    ...(how === 'listens' ? ["process.on('exit', () => { if (getEventListeners(signal, 'abort').length) console.log('it leaves a listener on the signal'); });"] : []),
    "process.on('uncaughtException', (e) => { console.log('it escapes the caller:', e && e.message); process.exit(1); });", '',
  ].filter((l) => how === 'listens' || !/node:events/.test(l)).join('\n');
}

const handed = (body) => body.replace(/\bpick\(("(?:[^"\\]|\\.)*")\)/g, 'heeds(pick($1))');

module.exports = { HOW, WHEN, state, learn, stoppable, begin, waiting, arms, handed, look };
