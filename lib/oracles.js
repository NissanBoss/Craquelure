'use strict';
const path = require('path');

const WATCHED = [
  ['Object.prototype', Object.prototype], ['Array.prototype', Array.prototype],
  ['Function.prototype', Function.prototype], ['String.prototype', String.prototype],
  ['Number.prototype', Number.prototype], ['Boolean.prototype', Boolean.prototype],
  ['Symbol.prototype', Symbol.prototype], ['RegExp.prototype', RegExp.prototype],
  ['Promise.prototype', Promise.prototype], ['Map.prototype', Map.prototype],
  ['Set.prototype', Set.prototype], ['Error.prototype', Error.prototype],
  ['Date.prototype', Date.prototype], ['TypedArray.prototype', Object.getPrototypeOf(Uint8Array.prototype)],
  ['Uint8Array.prototype', Uint8Array.prototype], ['ArrayBuffer.prototype', ArrayBuffer.prototype],
  ['DataView.prototype', DataView.prototype], ['Object', Object], ['Array', Array],
  ['JSON', JSON], ['Math', Math], ['Reflect', Reflect],
];

const DISPATCHER = /^Symbol\(undici\.globalDispatcher/;

function describe(obj) {
  const m = new Map();
  for (const k of Reflect.ownKeys(obj)) m.set(k, Object.getOwnPropertyDescriptor(obj, k));
  return m;
}

function sameDesc(a, b) {
  return Object.is(a.value, b.value) && a.get === b.get && a.set === b.set &&
    a.writable === b.writable && a.enumerable === b.enumerable && a.configurable === b.configurable;
}

function snapshot() {
  return {
    protos: WATCHED.map(([name, obj]) => ({ name, obj, desc: describe(obj) })),
    globals: new Set(Reflect.ownKeys(globalThis)),
  };
}

function diff(snap) {
  const out = [];
  for (const { name, obj, desc } of snap.protos) {
    const keys = Reflect.ownKeys(obj);
    for (const k of keys) {
      const was = desc.get(k);
      if (!was) out.push({ where: name, key: k, kind: 'added' });
      else if (!sameDesc(was, Object.getOwnPropertyDescriptor(obj, k))) out.push({ where: name, key: k, kind: 'changed' });
    }
    if (keys.length - out.filter((c) => c.where === name && c.kind === 'added').length !== desc.size) {
      for (const k of desc.keys()) if (!Object.prototype.hasOwnProperty.call(obj, k)) out.push({ where: name, key: k, kind: 'removed' });
    }
  }
  for (const k of Reflect.ownKeys(globalThis)) if (!snap.globals.has(k) && !DISPATCHER.test(String(k))) out.push({ where: 'globalThis', key: k, kind: 'added' });
  return out;
}

function restore(snap, changes, settle) {
  for (const c of changes) {
    if (c.where === 'globalThis') { if (!Reflect.deleteProperty(globalThis, c.key) && settle) snap.globals.add(c.key); continue; }
    const { obj, desc } = snap.protos.find((x) => x.name === c.where);
    const back = c.kind === 'added' ? Reflect.deleteProperty(obj, c.key) : Reflect.defineProperty(obj, c.key, desc.get(c.key));
    if (back || !settle) continue;
    const stuck = Object.getOwnPropertyDescriptor(obj, c.key);
    if (stuck) desc.set(c.key, stuck); else desc.delete(c.key);
  }
}

function errorParts(e) {
  try {
    if (e && typeof e === 'object') {
      const name = (e.constructor && e.constructor.name) || e.name || 'Object';
      return { name, msg: String(e.message !== undefined ? e.message : e), stack: String(e.stack || '') };
    }
    return { name: typeof e, msg: String(e), stack: '' };
  } catch (x) {
    return { name: 'Unprintable', msg: '', stack: '' };
  }
}

const ALLOC = /invalid (typed )?array length|array buffer allocation failed|invalid string length|invalid count value|invalid array buffer length|allocation failed|out of memory/i;

const INTERNAL = /^Cannot (read|set|destructure|convert|access|mix|assign)|is not (a function|iterable|a constructor|defined|an object)|^Reduce of empty|^Invalid (time value|regular expression)|^Assignment to constant|^Object prototype may only be/;

function classify(e, guarded) {
  const { name, msg } = errorParts(e);
  if (/stopped by the fuzzer/.test(msg)) return 'throw';
  if (name === 'RangeError' || e instanceof RangeError) {
    if (/call stack/i.test(msg)) return 'stack';
    const n = /typed array length: (-?\d+)/i.exec(msg);
    if (n && (guarded || !(Number(n[1]) >= 1 << 26))) return 'throw';
    if (ALLOC.test(msg)) return 'alloc';
  }
  if ((name === 'TypeError' || name === 'ReferenceError') && INTERNAL.test(msg)) return 'internal';
  return 'throw';
}

const NAMED = /^\s*at (.*?) \(((?:file:\/\/\/?)?(?:[A-Za-z]:)?[^:]+):(\d+):\d+\)\s*$/;
const BARE = /^\s*at (?:async )?((?:file:\/\/\/?)?(?:[A-Za-z]:)?[^:]+):(\d+):\d+\s*$/;

function parseFrames(stack) {
  const out = [];
  for (const line of stack.split('\n').slice(1)) {
    const m = NAMED.exec(line) || BARE.exec(line);
    if (m) out.push({ fn: (m[3] ? m[1] : '').replace(/^(async |new )+/, '').replace(/ \[as .*\]$/, '').split('.').pop(), file: m[3] ? m[2] : m[1], line: Number(m[3] || m[2]) });
  }
  return out;
}

function place(stack, accept, depth) {
  const all = parseFrames(stack);
  const ours = all.filter((f) => accept(f.file));
  const list = ours.length ? ours : all;
  if (!list.length) return '';
  const parts = [`${path.basename(list[0].file)}:${list[0].line}`];
  const seen = new Set();
  for (const f of list) {
    const fn = f.fn && f.fn !== '<anonymous>' ? f.fn : null;
    if (!fn || seen.has(fn)) continue;
    seen.add(fn);
    parts.push(fn);
    if (parts.length > depth) break;
  }
  return parts.join(' < ');
}

function cycle(stack, accept) {
  const ours = parseFrames(stack).filter((f) => accept(f.file));
  if (!ours.length) return '';
  const n = new Map();
  for (const f of ours) { const k = f.fn || `line ${f.line}`; n.set(k, (n.get(k) || 0) + 1); }
  const again = [...n].filter(([, c]) => c > 1).map(([k]) => k);
  const fns = (again.length ? again : [...n.keys()]).sort().slice(0, 4);
  const first = ours.find((f) => (f.fn || `line ${f.line}`) === fns[0]);
  return `${path.basename(first.file)} ${fns.join(' < ')}`;
}

function normalize(msg) {
  return msg.split(/[\n\r\u2028\u2029]/)[0]
    .replace(/^(Cannot create property .{1,60}? on (?:string|number|boolean|symbol|bigint)) [^]*$/, '$1')
    .replace(/^Protocol "[^"]*"/, 'Protocol')
    .replace(/^(The (?:argument|property) '[^']+') [^]*$/, '$1')
    .replace(/(\bReceived (?:type \w+ \()?)['"`][^]*$/, '$1…')
    .replace(/^(E[A-Z\d]+: [^,'"]+, \w+) ['"][^]*$/, '$1')
    .replace(/0x[0-9a-f]+/gi, '#')
    .replace(/-?\d+(\.\d+)?(e[+-]?\d+)?/gi, '#')
    .replace(/(["'`])(.{24}).*?\1/g, '$1$2…$1')
    .slice(0, 120);
}

function cheapKey(e) {
  const { name, msg } = errorParts(e);
  return `${name}: ${normalize(msg).replace(/["'`:(].*$/, '').slice(0, 40)}`;
}

const BAD_JSON = /is not valid JSON|(?:in|after) JSON at position|^Unexpected end of JSON input/;

function signature(e, accept, o = {}) {
  const { name, msg: said, stack } = errorParts(e);
  const msg = name === 'SyntaxError' && BAD_JSON.test(said) ? 'the text is not valid JSON' : said;
  if (o.bare) return `${name}: ${normalize(msg)}`;
  const at = o.recursion ? cycle(stack, accept) : place(stack, accept, 3);
  return `${name}: ${normalize(msg)}${at ? ' @ ' + at : ''}`;
}

function hangPlace(stack, accept) {
  const ours = parseFrames(stack).filter((f) => accept(f.file)).slice(0, 3);
  return [...new Set(ours.map((f) => `${path.basename(f.file)}:${f.line}`))].join(' < ');
}

module.exports = { snapshot, diff, restore, classify, signature, cheapKey, place, hangPlace, parseFrames, errorParts, normalize };
