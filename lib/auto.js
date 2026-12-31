'use strict';
const fs = require('fs');
const path = require('path');
const net = require('net');
const { isPromise } = require('util').types;
const { K, counts, begin } = require('./probe');
const { CANARY } = require('./payloads');
const semantic = require('./semantic');
const web = require('./web');
const sequence = require('./sequence');
const checks = require('./checks');
const { makeRng } = require('./rng');
const laws = require('./laws');
const guards = require('./guards');
const { safely, digest } = require('./alike');
const { locate, load, subpaths, unread } = require('./packages');
const typed = require('./types');
const asks = require('./asks');
const oracle = require('./oracles');
const regexgen = require('./regexgen');
const uses = require('./uses');
const host = require('./host');
const programs = require('./programs');
const files = require('./files');
const replies = require('./replies');
const cancel = require('./cancel');
const grown = require('./grown');
const { tick, landing } = require('./ending');

const PREPARE = /merge|extend|assign|defaults|set|get|unset|clone|deep|path|render|template|format|compile|query|convert|exec|run|spawn|apply|patch|omit|pick|zip|flat|expand|mixin|copy|update|insert|resolve|interpol/i;
const FEED = ['push', 'write', 'feed', 'parse', 'decode', 'parseComplete', 'update', 'read', 'load', 'process', 'add', 'set', 'render', 'lex', 'tokenize'];
const END = ['end', 'finish', 'flush', 'final', 'close', 'done'];
const SKIP = /^(_|super_$)|^(inspect|toString|on|once|off|emit|addListener|removeListener)$/;
const CLEANER = /sanit|clean|purif|escape|xss|filter/i;
const MAX_MODES = 24;
const MAX_SIDE = 12;
const MAX_GROWN = 8;
const MAX_LIVES = 8;
const MAX_RX = 20;
const SETUP_MS = 24000;

function filterOf(spec, sites) {
  const { dir } = locate(spec);
  const roots = (sites ? uses.closure(dir) : [path.resolve(dir)]).map((d) => d + path.sep);
  return { coverage: (f) => roots.some((root) => f.startsWith(root) && !f.slice(root.length).includes(`node_modules${path.sep}.`)) };
}

function paramsOf(src) {
  const open = /^[^(=]*\(/.exec(src);
  if (!open) return [];
  let depth = 0;
  const all = [''];
  for (let i = open[0].length; i < src.length; i++) {
    const c = src[i];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (!depth) break; depth--; }
    if (c === ',' && !depth) all.push(''); else all[all.length - 1] += c;
  }
  return all.length > 1 || all[0].trim() ? all.map((p) => (/^\s*([\w$]+)/.exec(p) || ['', ''])[1]) : [];
}
const declared = (src) => paramsOf(src).length;
const CALLS = /(cb|callback|done|next|fn|func|function|iterat\w*|visitor|handler|listener|predicate|each)$/i;

const variadic = (f) => {
  if (f.length > 1) return true;
  let src = '';
  try { src = Function.prototype.toString.call(f); } catch (e) { return false; }
  return /\barguments\b|\.\.\./.test(src) || declared(src) > 1;
};
const named = (fn) => paramsOf(safely(() => Function.prototype.toString.call(fn)) || '');
function noting(call, names) {
  const last = names.length - 1;
  if (last < 1 || !CALLS.test(names[last])) return call;
  return new Proxy(call, { apply(f, self, a) { K.deaf = typeof a[last] !== 'function'; return Reflect.apply(f, self, a); } });
}
const bound = (x) => noting(cancel.stoppable(x.self ? Function.prototype.bind.call(x.fn, x.self) : x.fn, x.fn), named(x.fn));
const isClass = (f) => /^class\b/.test(Function.prototype.toString.call(f)) || (f.prototype && Object.getOwnPropertyNames(f.prototype).length > 1);

function collect(mod, limit = 80) {
  const out = [], seen = new Set();
  gather([[mod, '', 0], ...((mod && EXTRA.get(mod)) || []).map(([k, v]) => [v, k, 1])], out, seen, limit);
  gather(((mod && SIDE.get(mod)) || []).map(([k, v]) => [v, k, 1]), out, seen, out.length + limit);
  return out;
}

function gather(queue, out, seen, limit) {
  for (let i = 0; i < queue.length && out.length <= limit; i++) {
    const [o, name, depth, self] = queue[i];
    if (!o || (typeof o !== 'object' && typeof o !== 'function') || seen.has(o)) continue;
    seen.add(o);
    if (typeof o === 'function') {
      if (isClass(o)) out.push({ name: name || 'default', cls: o });
      out.push({ name: name || 'default', fn: o, self });
    }
    if (depth > 2) continue;
    let keys = [];
    try { keys = Object.getOwnPropertyNames(o); if (typeof o === 'object') keys = [...new Set([...keys, ...sequence.methods(o)])]; } catch (e) { continue; }
    for (const k of keys) {
      if (SKIP.test(k) || (typeof o === 'function' && ['length', 'name', 'prototype', 'arguments', 'caller'].includes(k))) continue;
      const d = Object.getOwnPropertyDescriptor(o, k);
      let v;
      try { v = !d ? o[k] : d.get ? d.get.call(o) : d.value; } catch (e) { continue; }
      if (typeof v === 'function') queue.push([v, name ? `${name}.${k}` : k, depth + 1, o]);
      else if (v && typeof v === 'object' && depth < 2) queue.push([v, name ? `${name}.${k}` : k, depth + 1]);
    }
  }
}

const EXTRA = new WeakMap();
const SIDE = new WeakMap();
const holds = (x) => !!x && (typeof x === 'object' || typeof x === 'function');
const sideKey = (at) => at.replace(/[^\w/-]/g, '_');
const aside = (name) => /^(new )?\//.test(name);

async function opened(at) {
  let mod = null, early = null;
  try { mod = await load(at.entry); } catch (e) { if (!programs.listOf(at).some((c) => c.file === at.entry) && !at.spec) throw e; early = e; }
  const { open, shut } = subpaths(at.dir, at.pkg);
  const found = [];
  const failed = shut.map((s) => `${at.name}${s.at} (${s.why})`);
  for (const s of open) {
    if (s.file === at.entry || found.some(([k]) => k === sideKey(s.at))) continue;
    try { found.push([sideKey(s.at), await load(s.file)]); } catch (e) { failed.push(`${at.name}${s.at} (${String(e && e.message).split('\n')[0].slice(0, 80)})`); }
  }
  if (early && at.spec) failed.push(`${at.spec} (${String(early.message).split('\n')[0].slice(0, 80)})`);
  if (early && at.spec && !found.length) throw early;
  const root = holds(mod) ? mod : {};
  if (found.length) SIDE.set(root, found.filter(([, v]) => holds(v)));
  return { mod: found.length ? root : mod, failed };
}

function leakedGlobals(mod, before) {
  if (!mod || (typeof mod !== 'object' && typeof mod !== 'function')) return;
  const found = [];
  for (const k of Object.getOwnPropertyNames(globalThis)) {
    if (before.has(k) || SKIP.test(k)) continue;
    let v;
    try { v = globalThis[k]; } catch (e) { continue; }
    if (v && v !== mod && (typeof v === 'object' || typeof v === 'function')) found.push([k, v]);
  }
  if (found.length) EXTRA.set(mod, found.slice(0, 8));
}

const text = (b) => Buffer.from(b).toString('utf8');
function callback(at = 0) {
  const calls = K.calls = [];
  K.back = at + 1;
  return (e, ...more) => {
    if (K.fault && !K.fault.told) K.fault.told = [e, ...more];
    more.forEach(quiet);
    if (calls.length < 20) calls.push(e instanceof Error || (e === null || e === undefined ? null : false));
  };
}
const UNASKED = new Set(['then', 'constructor', 'toJSON', 'length', 'prototype', '__proto__', 'valueOf', 'toString', 'hasOwnProperty', 'inspect', 'asymmetricMatch', 'nodeType', '$typeof', 'call', 'apply', 'bind']);
function noteRead(t, k, path) {
  if (K.reads && typeof k === 'string' && !Array.isArray(t) && !UNASKED.has(k) && !Object.prototype.hasOwnProperty.call(t, k) && K.reads.length < 100) K.reads.push([path, k]);
}
function watched(v, path) {
  if (!K.reads || !v || typeof v !== 'object') return v;
  return new Proxy(v, {
    get(t, k, r) { noteRead(t, k, path); return watched(Reflect.get(t, k, r), path.concat(k)); },
    has(t, k) { noteRead(t, k, path); return Reflect.has(t, k); },
    getOwnPropertyDescriptor(t, k) { noteRead(t, k, path); return Reflect.getOwnPropertyDescriptor(t, k); },
  });
}

function taking(call, fn) {
  const names = isClass(fn) ? [] : named(fn);
  const takes = names.slice(1, -1).some((p) => CALLS.test(p)) ? 1 : Math.min(9, Math.max(fn.length, names.length));
  return { made: true, call: noting(call, names), takes };
}

const onFile = (name, call, fn) => given({ name: `${name}|file`, file: true, ...taking(call, fn) }, 1, '');
const onReply = (name, call, fn) => ['', '.raw'].map((raw) => given({ name: `${name}|reply${raw}`, remote: true, raw, seeds: raw ? replies.RAW : undefined, ...taking(call, fn) }, 1, raw));

function given(c, n, ext) {
  const shape = c.remote ? replies.SHAPE : files.SHAPE;
  const call = (first) => files.given(c.call, first, n, callback);
  const run = c.remote ? (b, cut) => replies.given(b, ext, call, cut) : (b) => call(K.feed(b, ext));
  return {
    ...c, name: c.name.replace(shape, `|${c.remote ? 'reply' : 'file'}${n > 1 ? n : ''}${ext}`),
    run: (b) => { if (c.os) K.run.os = c.os; return quiet(run(b)); },
    split: c.remote ? (parts) => quiet(run(Buffer.concat(parts), parts[0].length)) : undefined,
  };
}

function called(all, name) {
  const how = files.SHAPE.exec(name) || replies.SHAPE.exec(name);
  const c = all.get(how ? name.slice(0, how.index) + (/^\|file/.test(how[0]) ? '|file' : `|reply${how[2].replace('.tls', '')}`) : name);
  return how && c ? given(c, Number(how[1]) || 1, how[2] || '') : c;
}

const SHAPES = {
  str: (f, b) => f(text(b)),
  buf: (f, b) => f(Buffer.from(b.buffer, b.byteOffset, b.length)),
  u8: (f, b) => f(b),
  ab: (f, b) => f(new Uint8Array(b).buffer),
  json: (f, b) => f(watched(JSON.parse(text(b)), [])),
  args: (f, b) => {
    let a = JSON.parse(text(b));
    if (!Array.isArray(a)) throw new SyntaxError('not an argument list');
    if (K.reads) { while (a.length < f.length) a.push({}); a = a.map((x, i) => watched(x, [i])); }
    while (a.length < f.length - 1) a.push(undefined);
    if (a.length < f.length) a.push(callback(a.length));
    return f(...a);
  },
  multi: (f, b) => {
    const a = text(b).split('\0');
    while (a.length < Math.max(1, f.length - 1)) a.push(a[0]);
    if (!f.length && a.length < 2) a.push(a[0]);
    return f(...a.slice(0, 6), callback(Math.min(6, a.length)));
  },
};

function quiet(o) {
  if (o && typeof o.on === 'function') { try { if (!o.listenerCount || !o.listenerCount('error')) o.on('error', () => {}); } catch (e) {} }
  return o;
}

function heeded(out) {
  if (isPromise(out)) out.then(quiet, () => {});
  return quiet(out);
}

const NONE = { fns: new Map(), classes: new Map(), shapes: new Map() };
const asArgs = (args) => JSON.stringify(args).slice(1, -1);

function born(C, lists) {
  const out = [];
  for (const args of [[], ...lists]) {
    if (out.length >= 3) break;
    begin(100, new Uint8Array(0));
    try { quiet(new C(...args)); out.push(args); } catch (e) {} finally { K.active = false; K.hits = []; }
  }
  return out.length ? out : [[]];
}

function fresh(C, args) {
  const json = JSON.stringify(args);
  return args.length ? () => new C(...JSON.parse(json)) : () => new C();
}

function classCall(C, method, end, args = []) {
  const make = fresh(C, args);
  return (b) => {
    const o = quiet(make());
    const r = o[method](text(b));
    if (end && typeof o[end] === 'function') o[end]();
    return r !== undefined && r !== o ? r : o;
  };
}

function classSplit(C, method, end, args = []) {
  const make = fresh(C, args);
  return (parts) => {
    const whole = Buffer.concat(parts.map((p) => Buffer.from(p))).toString('utf8');
    const at = Math.min(whole.length, text(parts[0]).length);
    const o = quiet(make());
    for (const p of [whole.slice(0, at), whole.slice(at)]) o[method](p);
    if (end && typeof o[end] === 'function') o[end]();
    return o;
  };
}
const FED = /pars|decod|stream|token|lex|split|scan|read/i;

function middlewares(x, dir, knows) {
  if (web.takesRequest(x.fn)) return [[x.name, x.fn]];
  if (x.fn.length > 2) return [];
  const told = asks.lists(asks.forCall(x.fn, knows)).filter((a) => asArgs(a).length < 160).slice(0, 3);
  for (const [how, args] of [['()', []], ['({})', [{}]], ['(dir)', [dir]], ...told.map((a) => [`(${asArgs(a)})`, a])]) {
    let f = null;
    begin(100, new Uint8Array(0));
    try { f = heeded(Reflect.apply(x.fn, x.self, args)); } catch (e) { continue; } finally { K.active = false; K.hits = []; }
    if (web.takesRequest(f)) return [[x.name + how, f]];
    const inside = f && typeof f === 'object' ? Object.keys(f).filter((k) => /^[\w$]+$/.test(k) && web.takesRequest(safely(() => f[k]))).slice(0, 3) : [];
    if (inside.length) return inside.map((k) => [`${x.name}${how}.${k}`, f[k].bind(f)]);
  }
  return [];
}

function patterns(x) {
  if (x.fn.length > 1) return [];
  for (const [how, args] of [['()', []], ['({})', [{}]]]) {
    let re = null;
    begin(100, new Uint8Array(0));
    try { re = heeded(Reflect.apply(x.fn, x.self, args)); } catch (e) { continue; } finally { K.active = false; K.hits = []; }
    if (!(re instanceof RegExp)) continue;
    return [{
      name: `${x.name}${how}>test|re`,
      run: (b) => {
        const r = Reflect.apply(x.fn, x.self, args), s = text(b);
        if (K.rx && K.active && K.rx.length < 64) K.rx.push([r.source, r.flags, s]);
        return r.test(s);
      },
    }];
  }
  return [];
}

const MAKES = /^(create|make|build|new|open|init|start|connect|client|server|parser|factory|instance|default)|\b(create|make|new|build)[A-Z]/i;
function objects(x, known, types = NONE, classes = new Map(), calls = new Map()) {
  if (x.cls ? x.cls === Error || x.cls.prototype instanceof Error : x.fn.length > 2 || !MAKES.test(x.name.split('.').pop())) return [];
  const told = typed.argLists(x.cls ? typed.ctorOf(types, x.name) : typed.forName(types, x.name), types).filter((a) => a.length && asArgs(a).length <= 160);
  const shown = (calls.get(x.name.split('.').pop()) || []).filter((a) => a.every((v) => v !== undefined) && asArgs(a).length <= 160).slice(0, 3);
  for (const [how, args] of [['', []], ['({})', [{}]], ["('a')", ['a']], ...[...shown, ...told].map((a) => ['(' + asArgs(a) + ')', a])]) {
    const make = x.cls ? () => quiet(new x.cls(...args)) : () => heeded(Reflect.apply(x.fn, x.self, args));
    let o = null, other = null, names = [];
    begin(100, new Uint8Array(0));
    try { o = make(); other = make(); if (o && typeof o === 'object' && o !== other && !thenable(o)) names = sequence.methods(o).filter((k) => !web.takesRequest(o[k])); } catch (e) { continue; } finally { K.active = false; K.hits = []; }
    if (names.length < 2) continue;
    const proto = Object.getPrototypeOf(o);
    if (proto !== Object.prototype && known.has(proto)) return [];
    known.add(proto);
    const counts = sequence.countsOf(o);
    const declared = new Map();
    for (const m of typed.methodsOf(types, x.name)) if (names.includes(m.key) && m.params && m.params.length && !declared.has(m.key)) declared.set(m.key, typed.argLists(m.params, types, 4));
    for (const k of names) if (calls.has(k)) declared.set(k, [...calls.get(k).filter((a) => a.every((v) => v !== undefined)).slice(0, 3), ...(declared.get(k) || [])]);
    const maker = `${x.cls ? 'new ' : ''}${x.name}${x.cls ? how : how || '()'}`;
    return [{
      name: `${maker}|seq`, seq: true, names, make, counts,
      reset: names.find((k) => sequence.RESET.test(k) && o[k].length === 0),
      seeds: sequence.seeds(o, names, GENERIC.slice(0, 12).concat(GENERIC[14]), declared),
      run: (b) => sequence.play(make(), sequence.parse(b), callback),
    }, ...feeds(x, names, types, classes, make, maker)];
  }
  return [];
}
const thenable = (x) => typeof x.then === 'function';

const READS = /^(get|to)[A-Z]\w*$|^(info|result|results|summary)$/;
const RAW = /buffer|bytes|chunk/i;
const BASE = { ArrayBuffer: 'ab', ArrayBufferLike: 'ab', Buffer: 'buf', DataView: 'dv' };

function feeding(plan, C) {
  const kind = BASE[plan.as] || 'u8';
  const base = (b) => kind === 'ab' ? new Uint8Array(b).buffer : kind === 'buf' ? Buffer.from(b) : kind === 'dv' ? new DataView(new Uint8Array(b).buffer) : new Uint8Array(b);
  return (b) => {
    let v = null;
    if (typeof C === 'function') { try { v = new C(b.length); } catch (e) {} }
    if (!(v instanceof ArrayBuffer || ArrayBuffer.isView(v)) || v.byteLength !== b.length) v = base(b);
    else new Uint8Array(ArrayBuffer.isView(v) ? v.buffer : v, ArrayBuffer.isView(v) ? v.byteOffset : 0, b.length).set(b);
    for (const [k, x] of Object.entries(plan.fields)) if (v[k] === undefined) v[k] = x;
    return v;
  };
}

function feedPlan(types, maker, method, o) {
  const m = typed.methodsOf(types, maker).find((y) => y.key === method && y.params && y.params.length);
  if (m) return m.params.slice(1).every((p) => p.optional || p.rest) ? typed.bytesOf(m.params[0].type, types) : null;
  return RAW.test(method) && (!o || (typeof o[method] === 'function' && o[method].length === 1)) ? { as: 'Uint8Array', cls: null, fields: {} } : null;
}

function feeds(x, names, types, classes, make, maker) {
  const told = typed.methodsOf(types, x.name);
  const free = (o, k) => { const m = told.find((y) => y.key === k); return m ? m.params.every((p) => p.optional || p.rest) : o[k].length === 0; };
  const out = [];
  let o0 = null;
  try { o0 = make(); } catch (e) { return out; }
  for (const k of names) {
    const plan = feedPlan(types, x.name, k, o0);
    if (!plan) continue;
    const arg = feeding(plan, plan.cls && classes.get(plan.cls));
    const end = END.find((n) => names.includes(n) && free(o0, n));
    const reads = [];
    for (const n of names.filter((y) => READS.test(y) && y !== end && free(o0, y))) {
      let fine = true;
      for (const b of [new Uint8Array(0), new Uint8Array(8)]) {
        begin(100, b);
        try { const o = make(); o[k](arg(b)); if (end) o[end](); for (const r of [...reads, n]) o[r](); } catch (e) { fine = false; } finally { K.active = false; K.hits = []; }
      }
      if (fine && reads.push(n) >= 4) break;
    }
    const after = (o, r) => { if (end) o[end](); return reads.length ? reads.map((n) => o[n]()) : r !== undefined && r !== o ? r : o; };
    out.push({
      name: `${maker}#${[k, end, ...reads].filter(Boolean).join('>')}|feed`,
      run: (b) => { const o = make(); const r = o[k](arg(b)); return thenable(Object(r)) ? Promise.resolve(r).then((v) => after(o, v)) : after(o, r); },
    });
    const pos = Object.keys(plan.fields).filter((f) => POS.test(f));
    if (!pos.length) continue;
    out.push({
      name: `${maker}#${[k, end, ...reads].filter(Boolean).join('>')}|chunks`,
      run: (b) => {
        const o = make();
        const at = cuts(b.length);
        let r, i = 0;
        const next = () => {
          for (; i < 3; i++) {
            if (at[i] === at[i + 1]) continue;
            const v = arg(b.subarray(at[i], at[i + 1]));
            for (const f of pos) v[f] = at[i];
            r = o[k](v);
            if (thenable(Object(r))) { i++; return Promise.resolve(r).then(next); }
          }
          return after(o, r);
        };
        return next();
      },
    });
  }
  return out;
}
const POS = /start|offset|pos(ition)?$/i;
const cuts = (n) => [0, Math.floor(n / 3), Math.floor((2 * n) / 3), n];

const ownMethods = (C) => { try { return sequence.methods(C.prototype).filter((k) => k !== 'on').map((k) => [k, C.prototype[k]]); } catch (e) { return []; } };
const bytesOf = (v) => new Uint8Array(Buffer.from(JSON.stringify(v)));

function live(C, b) {
  const a = JSON.parse(text(b));
  if (!Array.isArray(a) || !Array.isArray(a[0])) throw new SyntaxError('not a list of calls');
  const o = quiet(new C(...a[0]));
  const out = [];
  for (const s of a.slice(1, 12)) {
    if (!Array.isArray(s) || typeof s[0] !== 'string' || SKIP.test(s[0]) || s[0] === 'constructor' || typeof o[s[0]] !== 'function' || web.takesRequest(o[s[0]])) continue;
    const args = s.slice(1);
    const { length } = o[s[0]];
    while (args.length < length - 1) args.push(undefined);
    if (args.length < length) args.push(callback());
    const r = o[s[0]](...args);
    if (r && typeof r.then === 'function') r.then(() => {}, () => {});
    out.push(r === o ? 'this' : r);
  }
  if (!out.some((r) => r && typeof r.then === 'function')) return out.length ? out : o;
  return Promise.all(out);
}

function lives(x, known) {
  if (x.cls === Error || x.cls.prototype instanceof Error) return [];
  const methods = ownMethods(x.cls);
  const told = asks.forClass(x.cls, methods, known);
  if (!told.ctor.length && ![...told.methods.values()].some((a) => a.length)) return [];
  const ctors = [[], ...asks.lists(told.ctor)].reverse().slice(0, 4);
  const calls = methods.filter(([, f]) => !web.takesRequest(f)).map(([k]) => [k, [[], ...asks.lists(told.methods.get(k) || [])].reverse().slice(0, 3)]);
  const seeds = [];
  for (const c of ctors) seeds.push([c, ...calls.map(([k, l]) => [k, ...l[0]])]);
  for (const [k, l] of calls) for (const c of ctors.slice(0, 2)) for (const a of l) seeds.push([c, [k, ...a]]);
  if (!calls.length) seeds.push(...ctors.map((c) => [c]));
  const unique = new Map(seeds.map((s) => [JSON.stringify(s), s]));
  return [{ name: `new ${x.name}|life`, life: true, seeds: [...unique.values()].slice(0, 64).map(bytesOf), run: (b) => live(x.cls, b) }];
}

const SERVES = /createServer|\.listen\s*\(|http\d?\.Server/;
async function sites(mod, known, loaded) {
  const out = [];
  const took = (name, list) => {
    for (const s of list) {
      if (out.length >= 4 || typeof s.emit !== 'function' || !s.listenerCount('request')) continue;
      out.push({ name: `${name}>listen|http`, web: true, run: (b) => web.call((req, res) => { s.emit('request', req, res); }, b) });
      return true;
    }
    return false;
  };
  if (took('', loaded)) return out;
  for (const [k, v] of Object.entries({ default: mod, ...(mod && typeof mod === 'object' ? mod : {}) })) if (v instanceof net.Server && took(`${k}#listen()`, [v])) return out;
  const until = performance.now() + 3000;
  const attempt = async (name, start) => {
    if (out.length >= 3 || performance.now() > until) return false;
    K.served = [];
    begin(100, new Uint8Array(0));
    try { const r = start(); if (r && typeof r.then === 'function') r.then(() => {}, () => {}); await new Promise((ok) => setTimeout(ok, 10)); } catch (e) {} finally { K.active = false; K.hits = []; }
    return took(name, K.served);
  };
  const ways = (a) => [[], [{}], ...asks.lists(a)].filter((x) => asArgs(x).length < 160).slice(0, 5);
  for (const x of collect(mod)) {
    if (x.cls) {
      const methods = ownMethods(x.cls).filter(([, f]) => f.length <= 2 && !web.takesRequest(f)).slice(0, 12);
      const told = asks.forClass(x.cls, methods, known);
      let found = false;
      for (const a of ways(told.ctor)) {
        const as = asArgs(a);
        for (const [k] of methods) {
          if (found) break;
          const args = asks.lists(told.methods.get(k) || [])[0] || [];
          found = await attempt(`new ${x.name}(${as})#${k}(${asArgs(args)})`, () => quiet(new x.cls(...a))[k](...args, () => {}));
        }
        if (found) break;
      }
    } else if (x.fn && !isClass(x.fn) && x.fn.length <= 3 && !web.takesRequest(x.fn)) {
      for (const a of ways(asks.forCall(x.fn, known))) if (await attempt(`${x.name}(${asArgs(a)})`, () => Reflect.apply(x.fn, x.self, a))) break;
    }
  }
  return out;
}

const bare = (name) => name.replace(/@[a-z0-9]+(?=\|)/, '');
const NAMED = /['"](linux|darwin|win32|freebsd|openbsd|sunos|aix)['"]/g;
function systems(files) {
  const named = new Set();
  let asked = false;
  for (const f of files) {
    const src = safely(() => fs.readFileSync(f, 'utf8')) || '';
    if (!/\bplatform\b/.test(src)) continue;
    asked = true;
    for (const m of src.matchAll(NAMED)) named.add(m[1]);
  }
  if (!asked || !named.size) return [];
  if (named.has('win32') || named.has('darwin')) named.add('linux');
  named.delete(process.platform);
  return [...named].slice(0, 3);
}

async function elsewhere(os, at, files, mod, types, knows, calls, again) {
  const kept = new Map();
  const mine = new Set(files);
  for (const k of Object.keys(require.cache)) if (mine.has(k)) { kept.set(k, require.cache[k]); delete require.cache[k]; }
  begin(1000, new Uint8Array(0));
  K.run.os = os;
  let there = mod;
  let found = null;
  try { if (again) found = await again(); else if (kept.size) there = (await opened(at)).mod; } catch (e) { there = null; } finally { K.active = false; K.hits = []; }
  for (const [k, m] of kept) require.cache[k] = m;
  if (!there && !found) return [];
  return (found || candidates(there, at.dir, types, knows, calls)).filter((c) => !c.web && !c.seq).map((c) => {
    const { run } = c;
    return { ...c, os, name: c.name.replace('|', `@${os}|`), run: (b) => { K.run.os = os; return run(b); } };
  });
}

const lookOf = (fn) => {
  const src = safely(() => Function.prototype.toString.call(fn)) || '';
  return src.length > 80 && !src.includes('[native code]') ? src.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, 's').replace(/[A-Za-z_$][\w$]*/g, 'x').replace(/\d+/g, '0').replace(/\s+/g, '') : null;
};

const NOTHING = { fns: new Map(), tables: new Map(), classes: new Map(), words: new Map() };
const OPENS = /file|path|load|open/i;
const ASKS = /^(get|post|fetch|request|load|download|query|search|find|list|send|call|read|open|connect)/i;
function onFiles(x, names) {
  const out = [onFile(`new ${x.name}`, (...a) => new x.cls(...a), x.cls)];
  const methods = [...names].filter((k) => (OPENS.test(k) || ASKS.test(k)) && !SKIP.test(k)).map((k) => [k, safely(() => x.cls.prototype[k])]).filter(([, f]) => typeof f === 'function');
  if (!methods.length) return out;
  const [args] = born(x.cls, []), make = fresh(x.cls, args);
  const on = (test, how) => { for (const [k, f] of methods.filter((m) => test.test(m[0])).slice(0, 6)) out.push(...[].concat(how(`${x.name}#${k}`, (...a) => quiet(make())[k](...a), f))); };
  on(OPENS, onFile);
  on(ASKS, onReply);
  return out;
}

function candidates(mod, dir, types = NONE, knows = NOTHING, calls = new Map()) {
  const out = [];
  const known = new Set();
  const all = collect(mod);
  for (const x of [...all.filter((y) => y.cls), ...all.filter((y) => y.fn && !isClass(y.fn))]) out.push(...objects(x, known, types, new Map(all.filter((y) => y.cls).map((y) => [y.name.split('.').pop(), y.cls])), calls));
  for (const x of all) {
    if (x.cls) {
      out.push(...lives(x, knows));
      const proto = x.cls.prototype;
      const names = new Set();
      for (let p = proto; p && p !== Object.prototype; p = Object.getPrototypeOf(p)) for (const k of Object.getOwnPropertyNames(p)) names.add(k);
      const end = END.find((k) => names.has(k));
      for (const args of born(x.cls, typed.argLists(typed.ctorOf(types, x.name), types).filter((a) => asArgs(a).length <= 160))) {
        const as = args.length ? `(${asArgs(args)})` : '';
        for (const m of FEED) if (names.has(m)) out.push({ name: `${x.name}${as}#${m}`, run: classCall(x.cls, m, end, args), split: end && /^(write|feed)$/.test(m) && FED.test(x.name) ? classSplit(x.cls, m, end, args) : null, js: (a) => `const o = new (pick(${JSON.stringify(x.name)}))(${asArgs(args)});\nconst r = o.${m}(${a}.toString('utf8'));\n${end ? `o.${end}();\n` : ''}console.log('result:', r === undefined ? o : r);\n` });
      }
      for (const [shape, how] of [['str', (b) => quiet(new x.cls(text(b)))], ['buf', (b) => quiet(new x.cls(Buffer.from(b)))]]) {
        out.push({ name: `new ${x.name}|${shape}`, run: how, js: (a) => `console.log('result:', new (pick(${JSON.stringify(x.name)}))(${shape === 'str' ? `${a}.toString('utf8')` : a}));\n` });
      }
      out.push(...onFiles(x, names));
      continue;
    }
    for (const [name, f] of middlewares(x, dir, knows)) out.push({ name: `${name}|http`, web: true, run: (b) => web.call(f, b) });
    out.push(...patterns(x));
    let wants = null;
    for (const shape of Object.keys(SHAPES)) {
      const params = typed.forName(types, x.name);
      if (wants === null && (shape === 'json' || shape === 'args')) { const said = asks.lists(asks.forCall(x.fn, knows)); wants = [...said, ...said.slice(0, 2).flatMap(described)]; }
      if ((shape === 'args' || shape === 'multi') && !variadic(x.fn) && !PREPARE.test(x.name) && !(shape === 'args' && params && params.length > 1)) continue;
      const call = bound(x);
      out.push({ name: `${x.name}|${shape}`, look: lookOf(x.fn), wants: shape === 'args' ? wants : shape === 'json' ? wants.map((a) => a[0]) : null, many: variadic(x.fn), cleaner: CLEANER.test(x.name), run: (b) => SHAPES[shape](call, b), js: (a) => `console.log('result:', shapes.${shape}(pick(${JSON.stringify(x.name)}), ${a}));\n` });
    }
    if (!web.takesRequest(x.fn)) out.push(onFile(x.name, bound(x), x.fn), ...onReply(x.name, bound(x), x.fn));
  }
  return out;
}

async function returned(mod, all, knows, picked) {
  const shown = collect(mod);
  const objects = new Set(all.filter((c) => c.seq).map((c) => c.name.split('(')[0]));
  const mine = shown.filter((x) => x.fn && !isClass(x.fn) && !web.takesRequest(x.fn) && !objects.has(x.name) && (!picked || picked.some((n) => n.startsWith(`${x.name}(`))));
  const more = await grown.grow(mine, {
    told: (fn) => asks.lists(asks.forCall(fn, knows)).filter((a) => asArgs(a).length < 160).slice(0, 3),
    takesBack: (fn) => /(cb|callback|done)$/i.test(named(fn).pop() || ''),
    wanted: (name) => !picked || picked.some((n) => n.startsWith(name)),
    been: new Set([mod, ...shown.flatMap((x) => [x.fn, x.cls, x.self])]),
  });
  return more.flatMap((x) => {
    const many = variadic(x.last), said = asks.lists(asks.forCall(x.last, knows));
    return ['str', 'json', ...(many ? ['args', 'multi'] : [])].map((shape) => ({
      name: `${x.name}|${shape}`, grown: true, look: lookOf(x.last), wants: shape === 'args' ? said : shape === 'json' ? said.map((a) => a[0]) : null, many, cleaner: CLEANER.test(x.name), run: (b) => grown.run(x, SHAPES[shape], b),
    }));
  });
}

const GENERIC = [
  '{"a":1,"b":[true,null,"x"],"c":{"d":-1.5e3}}', '[1,2,3]', '"str"', '12.5', 'true',
  '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e "x">]><a b="c"><d>&e;&#65;</d><![CDATA[y]]><!-- z --></a>',
  '<p class="x">a <b>b</b> <a href="http://h/">c</a><img src=x onerror=y><script>z</script></p>',
  '[s]\nk = v\n; c\n[s.t]\nq="1"\na[]=1\n', 'a = 1\n[b.c]\nd = "x"\ne = [1, 2]\nf = {g = 1.5}\n[[h]]\ni = 1979-05-27T07:32:00Z\n',
  'a: 1\nb:\n  - x\n  - {y: z}\nc: &r [1]\nd: *r\ne: |\n  t\n', 'a,b\n1,"x ""y"""\n', 'KEY=val\nB="x ${KEY}"\n',
  'a=1&b[c]=2&d[]=3&e.f=4', 'http://user:pw@host.com:8080/p/a?q=1#h', '/a/:b(\\d+)?/*', 'a.b[0].c', '1.2.3-beta.1+b', '^1.2.0 || >=2 <3',
  '# t\n\n* a\n* b\n\n[l](u "t") `c` **d** _e_\n\n> q\n\n| a | b |\n|---|---|\n| 1 | 2 |\n', 'a { b: c; } @media x { d > e:f { g: url(h) } }',
  '#EXTM3U\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="b"\n#EXT-X-STREAM-INF:BANDWIDTH=1\nb.m3u8\n#EXTINF:10,t\na.ts\n',
  'text/html; charset="utf-8"; q=0.5', 'a=b; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT; HttpOnly', '<http://a>; rel="next"; title="x"', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/1.0',
  '2020-02-30T10:20:30.123Z', '1h 30m', '10px', '#ff0000', 'rgb(1,2,3)', '192.168.0.1/24', '::1', 'a@b.com', 'hello {{name}} <%= x %> ${y} {0} %s',
  '[{},{"a":{"b":1}}]', '[{"a":1},"a.b.c",1]', '[{},["a","b"],1]', '["x",{"k":"v"}]', '["localhost",{"timeout":1}]', '[{},"__proto__.fz",1]', '[{},{"__proto__":{"fz":1}}]', `["${CANARY}",{"a":"${CANARY}"}]`, 'in.txt\0out.txt', 'localhost',
  Buffer.from('{"a":"b","c":{"d":"e"}}').toString('base64'),
];
const API = { openapi: '3.0.0', info: { title: 'a', version: '1' }, servers: [{ url: 'http://localhost/' }], paths: { '/a/{id}': { get: { operationId: 'b', summary: 'c', tags: ['t'], parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string', default: 'x', enum: ['x'], pattern: '^x' } }], responses: { 200: { description: 'd', content: { 'application/json': { schema: { $ref: '#/components/schemas/E' } } } } } } } }, components: { schemas: { E: { type: 'object', description: 'e', properties: { f: { type: 'string', default: 'g', example: 'h', enum: ['g', 'h'] } } } } } };
const DOCUMENT = /^(input|spec|schema|swagger|openapi|definition|document)$/i;
function described(args) {
  const out = [];
  args.forEach((a, i) => {
    if (!a || typeof a !== 'object') return;
    for (const k of Object.keys(a)) if (DOCUMENT.test(k)) for (const v of [API, JSON.stringify(API)]) out.push(args.map((x, j) => (j === i ? { ...a, [k]: v } : x)));
  });
  return out.slice(0, 4);
}
const BINARY = ['a26161016162830102031a', '83a16101c3cb3ff8000000000000', '08961a0774657374696e67', '64313a616934323565e', '160000000261000200000062000000', '504b0304140000000000', '89504e470d0a1a0a0000000d49484452', '1f8b0800000000000003', '78da', '30030201ff', '00000001'];

function samples(dir, names = []) {
  const out = [];
  const go = (d, depth, inside) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list) {
      if (out.length >= 40) return;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 4 && e.name !== 'node_modules' && e.name !== '.git') go(p, depth + 1, inside || /test|spec|fixture|example|sample/i.test(e.name)); continue; }
      if (inside) names.push(e.name);
      if (inside && !/\.([cm]?[jt]sx?|map|lock|png|jpe?g)$/i.test(e.name)) {
        try { if (fs.statSync(p).size <= 2048) out.push(new Uint8Array(fs.readFileSync(p))); } catch (x) {}
      }
      if (depth === 0 && /^readme/i.test(e.name)) {
        const md = fs.readFileSync(p, 'utf8');
        for (const m of md.matchAll(/```(\w*)\r?\n([\s\S]*?)```/g)) {
          if (m[2].length > 1500 || /^(js|javascript|ts|typescript|sh|bash|shell|console|diff)$/.test(m[1])) continue;
          out.push(new Uint8Array(Buffer.from(m[2])));
        }
      }
    }
  };
  go(dir, 0, false);
  return out;
}

let acorn = null;
try { acorn = require('./vendor/acorn'); } catch (e) {}

function literal(n) {
  if (!n) return undefined;
  switch (n.type) {
    case 'Literal': return n.regex || n.bigint ? undefined : n.value;
    case 'TemplateLiteral': return n.expressions.length ? undefined : n.quasis[0].value.cooked;
    case 'UnaryExpression': { const v = n.operator === '-' ? literal(n.argument) : undefined; return typeof v === 'number' ? -v : undefined; }
    case 'Identifier': return n.name === 'undefined' ? null : undefined;
    case 'ArrayExpression': return n.elements.map((e) => { const v = e && e.type !== 'SpreadElement' ? literal(e) : undefined; return v === undefined ? null : v; });
    case 'ObjectExpression': {
      const o = {};
      for (const p of n.properties) {
        if (p.type !== 'Property' || p.computed || p.kind !== 'init') continue;
        const v = literal(p.value);
        if (v !== undefined) Object.defineProperty(o, p.key.type === 'Identifier' ? p.key.name : String(p.key.value), { value: v, enumerable: true, writable: true, configurable: true });
      }
      return o;
    }
  }
  return undefined;
}

const itself = (n, name) => n && typeof n.value === 'string' && (n.value === name || /^\.\.?(\/|$)/.test(n.value));

function callsIn(src, into, pkg) {
  let ast = null;
  for (const [text, sourceType] of [[() => src, 'script'], [() => src, 'module'], [() => uses.stripped(src), 'module']]) {
    try { ast = acorn.parse(text(), { ecmaVersion: 'latest', sourceType, allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true }); break; } catch (e) {}
  }
  if (!ast) return;
  const whole = new Set();
  const walk = (n, depth) => {
    if (!n || typeof n !== 'object' || depth > 200) return;
    if (Array.isArray(n)) { for (const x of n) walk(x, depth + 1); return; }
    if (n.type === 'ImportDeclaration' && itself(n.source, pkg)) for (const x of n.specifiers) if (x.type === 'ImportDefaultSpecifier') whole.add(x.local.name);
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
      const r = n.init.type === 'MemberExpression' && !n.init.computed && n.init.property.name === 'default' ? n.init.object : n.init;
      if (r.type === 'CallExpression' && r.callee.name === 'require' && itself(r.arguments[0], pkg)) whole.add(n.id.name);
    }
    if ((n.type === 'CallExpression' || n.type === 'NewExpression') && n.arguments.length) {
      const c = n.callee;
      const name = c.type === 'Identifier' ? (whole.has(c.name) ? 'default' : c.name) : c.type === 'MemberExpression' && !c.computed ? c.property.name : null;
      const args = n.arguments.map(literal);
      if (name && args.some((a) => a !== undefined)) {
        const list = into.get(name) || [];
        if (list.length < 40) list.push(args);
        into.set(name, list);
      }
    }
    for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end') walk(n[k], depth + 1);
  };
  walk(ast, 0);
}

function testCalls(dir, pkg) {
  const into = new Map();
  if (!acorn) return into;
  let files = 0;
  const go = (d, depth, inside) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list) {
      if (files >= 60) return;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 4 && e.name !== 'node_modules' && e.name !== '.git') go(p, depth + 1, inside || /test|spec|example|__tests__/i.test(e.name)); continue; }
      const readme = depth === 0 && /^readme/i.test(e.name);
      if (!readme && !(/\.[cm]?js$/.test(e.name) && (inside || /\.(test|spec)\.[cm]?js$/.test(e.name)))) continue;
      let src;
      try { if (fs.statSync(p).size > 262144) continue; src = fs.readFileSync(p, 'utf8'); } catch (x) { continue; }
      files++;
      if (!readme) { callsIn(src, into, pkg); continue; }
      for (const m of src.matchAll(/```(?:js|jsx|javascript|cjs|mjs|ts|typescript)\r?\n([\s\S]*?)```/g)) callsIn(m[1], into, pkg);
    }
  };
  go(dir, 0, false);
  return into;
}

function told(c, types) {
  const [name, shape] = c.name.split('|');
  if (shape !== 'args' && shape !== 'json') return [];
  const params = typed.forName(types, name);
  if (!params || !params.length) return [];
  const lists = shape === 'args' ? typed.argLists(params, types) : typed.samples(params[0].type, types).map((v) => [v]);
  return lists.map((a) => JSON.stringify(shape === 'args' ? a : a[0])).filter((t) => t && t.length < 4096).map((t) => new Uint8Array(Buffer.from(t)));
}

function fromCalls(c, calls) {
  const [name, shape] = c.name.split('|');
  const method = /#(\w+)$/.exec(name);
  const last = method ? method[1] : name.replace(/^new |\(.*$/g, '').split('.').pop();
  const out = [];
  for (const args of calls.get(last) || []) {
    let s = null;
    if (shape === 'args') s = JSON.stringify(args.map((a) => (a === undefined ? null : a)));
    else if (shape === 'json') s = args[0] === undefined ? null : JSON.stringify(args[0]);
    else if (shape === 'multi') s = args.every((a) => typeof a === 'string') ? args.join('\0') : null;
    else if (shape !== 'http' && shape !== 'seq' && !c.made) s = typeof args[0] === 'string' ? args[0] : null;
    if (s) out.push(new Uint8Array(Buffer.from(s)));
  }
  return out;
}

const PAIRS = [['decode', 'encode'], ['unpack', 'pack'], ['deserialize', 'serialize'], ['parse', 'stringify'], ['loads', 'dumps'], ['load', 'dump'], ['decompress', 'compress'], ['inflate', 'deflate'], ['unmarshal', 'marshal'], ['fromBuffer', 'toBuffer']];

function writerOf(c, fns, classes) {
  const shape = c.name.split('|')[1];
  const w = pairOf(c, fns, classes);
  return w && (shape === 'str' || shape === undefined) ? (v) => { const x = w(v); if (typeof x !== 'string') throw new TypeError('not text'); return x; } : w;
}

function pairOf(c, fns, classes) {
  const [name, shape] = c.name.split('|');
  if (c.web || c.seq || !['str', 'buf', 'u8', 'ab', undefined].includes(shape)) return null;
  const method = /^(.*)#(\w+)$/.exec(name);
  const last = method ? method[2] : name.split('.').pop();
  for (const [read, write] of PAIRS) {
    const m = new RegExp(read, 'i').exec(last);
    if (!m) continue;
    const other = last.slice(0, m.index) + (/[A-Z]/.test(m[0][0]) ? write[0].toUpperCase() + write.slice(1) : write) + last.slice(m.index + read.length);
    if (method) {
      const C = classes.get(method[1]);
      if (C && typeof C.prototype[other] === 'function') return (v) => { const o = quiet(new C()); return o[other](v); };
    } else {
      const f = fns.get(name.slice(0, name.length - last.length) + other);
      if (f) return f;
    }
  }
  return null;
}

function asBytes(x) {
  if (typeof x === 'string') return new Uint8Array(Buffer.from(x));
  if (x instanceof ArrayBuffer) return new Uint8Array(x.slice(0));
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer.slice(x.byteOffset, x.byteOffset + x.byteLength));
  return null;
}

const EDGES = [
  0, 1, -1, 23, 24, -24, -25, 127, 128, 255, 256, 65535, 65536, 2 ** 31 - 1, 2 ** 31, -(2 ** 31), -(2 ** 31) - 1, 2 ** 32 - 1, 2 ** 32, 2 ** 53 - 1, -(2 ** 53 - 1),
  0.5, -0, 1.5, 3.4028234663852886e38, 1e308, 5e-324, NaN, Infinity, -Infinity, 2n ** 63n, -(2n ** 63n), 2n ** 64n - 1n, 2n ** 64n,
  true, false, null, undefined, '', 'a', 'é', '\u{1f600}', '\u0000', 'x'.repeat(23), 'x'.repeat(24), 'x'.repeat(31), 'x'.repeat(32), 'y'.repeat(255), 'y'.repeat(256),
];
function values() {
  const r = makeRng(7);
  const bytes = (n) => Buffer.from(r.bytes(n));
  const out = [...EDGES, bytes(0), bytes(3), bytes(24), bytes(256), new Date(0), new Map([[1, 'a'], ['k', [1]]]), new Set([1, 'a']),
    [], {}, [[[]]], { a: { b: { c: [] } } }, Array.from({ length: 16 }, (_, i) => i), Array.from({ length: 256 }, () => 0),
    Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, i])), { constructor: 1, toString: 'x' }];
  const any = (depth) => {
    const k = r.int(depth > 3 ? 2 : 5);
    if (k === 0) return r.pick(EDGES);
    if (k === 1) return bytes(r.int(40));
    if (k === 2) return Array.from({ length: r.int(5) }, () => any(depth + 1));
    if (k === 3) return Object.fromEntries(Array.from({ length: r.int(5) }, () => [r.pick(['a', 'id', 'type', 'x'.repeat(30), '0', '']), any(depth + 1)]));
    return new Map([[any(depth + 1), any(depth + 1)]]);
  };
  for (let i = 0; i < 120; i++) out.push(any(0));
  return out;
}

function written(write, table) {
  const seen = new Set();
  const out = [];
  for (const v of values()) {
    begin(100, new Uint8Array(0));
    let b = null;
    try { b = asBytes(write(v)); } catch (e) {} finally { K.active = false; K.hits = []; }
    counts.fill(0, 0, table.edges);
    if (!b || !b.length || b.length > 4096) continue;
    const key = Buffer.from(b).toString('latin1');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(b);
  }
  return out;
}

function reaches(c, b, seen) {
  if (!seen || !seen.length) return;
  const t = text(b);
  for (const [source, , subject] of seen) {
    if (c.rx && (c.rx.has(source) || c.rx.size >= 8)) continue;
    const json = /\|(json|args|life)$/.test(c.name);
    if ((subject.length < 3 && subject !== t) || !t.includes(json ? JSON.stringify(subject).slice(1, -1) : subject) || !regexgen.risky(source)) continue;
    (c.rx = c.rx || new Map()).set(source, { bytes: b, subject });
  }
}

const touched = new Set();
const quietRun = async (c, b, table) => {
  let err = null;
  begin(100, b);
  const t0 = performance.now();
  try { const r = heeded(c.run(b.slice())); if (r && typeof r.then === 'function') await Promise.race([r, new Promise((ok) => setTimeout(ok, 50))]); }
  catch (e) { err = e; }
  const ms = performance.now() - t0;
  await landing(4, 50);
  K.active = false;
  K.hits = [];
  let edges = 0;
  const was = touched.size;
  for (let i = 0; i < table.edges; i++) if (counts[i]) { edges++; counts[i] = 0; touched.add(i); }
  if (!table.edges) edges = err ? 0 : 2;
  else if (!edges && table.blind && !err) edges = 1;
  return { err, edges, ms, news: touched.size - was };
};

const LATE = Symbol('late');
const answer = async (run, b, table) => {
  let out, err = null;
  begin(100, b);
  try {
    out = heeded(run(b.slice()));
    if (out && typeof out.then === 'function') out = await Promise.race([out, new Promise((ok) => setTimeout(() => ok(LATE), 50))]);
  } catch (e) { err = e; }
  const hit = K.hits.length;
  K.active = false;
  K.hits = [];
  counts.fill(0, 0, table.edges);
  return out === LATE || hit ? null : { out, err };
};

async function reads(it, inputs, table) {
  let edges = 0, opened = false, heard = false, sound = false;
  for (const b of inputs) {
    K.sinks = [];
    K.fell = false;
    const r = await quietRun(it, b, table);
    for (let still = 0, t0 = performance.now(); still < 4 && performance.now() - t0 < 50; still++) {
      await tick();
      if (K.flying > 0 || process.getActiveResourcesInfo().some((x) => x.startsWith('FSReq'))) still = -1;
    }
    sound = sound || !(K.fell || (r.err && oracle.classify(r.err) === 'internal'));
    opened = opened || K.sinks.some((s) => s.kind === 'path' && /read|open/i.test(s.sink) && files.ours(s.text));
    heard = heard || K.calls.some((x) => x !== false);
    edges += r.edges;
    if (!opened || r.ms > 45) break;
  }
  K.sinks = null;
  return opened && (sound || it.takes < 2) ? { it, edges, heard } : null;
}

async function opening(c, exts, inputs, table) {
  let best = null;
  for (const ext of ['', ...exts]) {
    const back = c.takes > 1 ? await reads(given(c, c.takes, ext), inputs, table) : null;
    const x = back && back.heard ? back : await reads(given(c, 1, ext), inputs, table) || back;
    if (x && (!best || x.edges > best.edges)) best = x;
  }
  return best && best.it;
}

async function asking(c, inputs, table, tls = '') {
  let ever = false;
  for (const n of c.takes > 1 ? [c.takes, 1] : [1]) {
    let met = false, sound = false, heard = n < 2;
    for (const b of inputs.slice(0, 5)) {
      K.met = 0;
      K.fell = false;
      const r = await quietRun(given(c, n, tls + c.raw), b, table);
      for (let still = 0, t0 = performance.now(); still < 6 && performance.now() - t0 < 50; still++) {
        await tick();
        if (K.flying > 0) still = -1;
      }
      if (!K.met) break;
      met = ever = true;
      heard = heard || K.calls.some((x) => x !== false);
      sound = sound || !(K.fell || (r.err && oracle.classify(r.err) === 'internal'));
    }
    if (met && heard && sound) return { n, tls };
  }
  return ever || tls ? null : asking(c, inputs, table, '.tls');
}

const WRONG = /must be (of type|an instance|a string|a buffer)|expected (a |an )?(string|buffer|object|array|uint8array|arraybuffer)|is not a function|argument|first parameter/i;

async function asUsed(sites, calls, types, knows) {
  const out = [];
  for (const site of sites) {
    let make;
    begin(100, new Uint8Array(0));
    try {
      make = await uses.compile(site, await Promise.all(site.mods.map((m) => load(m.file))));
      if (!site.holes.length) {
        const f = await make([], () => {});
        if (web.takesRequest(f)) out.push({ name: `${site.as}|http`, web: true, site, run: (b) => web.call(f, b) });
        continue;
      }
    } catch (e) { continue; } finally { K.active = false; K.hits = []; }
    if (uses.shapes(site)[0] === 'http') {
      const how = site.holes.map((h) => h.kind);
      out.push({ name: `${site.as}|http`, web: true, site, run: (b) => web.call((req, res, next) => make(how.map((k) => (k === 'req' ? req : res)), next), b) });
      continue;
    }
    const fn = safely(() => make.callee());
    const params = typed.forName(types, site.called);
    const lists = [...(calls.get(site.called) || []), ...(typeof fn === 'function' ? asks.lists(asks.forCall(fn, knows)) : []), ...(params && params.length ? typed.argLists(params, types) : [])];
    const said = new Map([[site.called, lists.map((a) => site.holes.map((h) => (h.at < 0 ? undefined : a[h.at])))]]);
    for (const shape of uses.shapes(site)) {
      const run = (b) => {
        const list = uses.given(site, shape, b);
        return make(K.reads && (shape === 'json' || shape === 'args') ? list.map((v, i) => watched(v, shape === 'args' ? [i] : [])) : list, callback());
      };
      out.push({ name: `${site.as}|${shape}`, site, cleaner: CLEANER.test(site.called), many: site.holes.length > 1, run, called: fromCalls({ name: `${site.called}|${shape}` }, said) });
    }
  }
  return out;
}

const plain = (name) => name.split('|')[0].replace(/^new /, '').replace(/\(.*?\)/g, '');
const goesBy = (only, name) => [name, name.split('|')[0], plain(name), plain(name).split('.').pop()].includes(only);

function build(spec, table, picked, against, used, time, only) {
  const at = locate(spec);
  const types = typed.read(at.dir, at.pkg);
  let others = [];
  const names = [], found = samples(at.dir, names);
  const inputs = [...GENERIC.concat(JSON.stringify(API)).map((s) => new Uint8Array(Buffer.from(s))), ...BINARY.map((h) => new Uint8Array(Buffer.from(h, 'hex'))), ...found];
  let modes = new Map();

  const target = {
    auto: at,
    coverage: filterOf(spec, used).coverage,
    modes: [],
    autoSeeds: [],
    root: [process.cwd(), at.dir],
    async setup() {
      const before = new Set(Object.getOwnPropertyNames(globalThis));
      const starts = !used && programs.listOf(at).length > 0;
      if (starts) programs.prepare(at.dir);
      K.served = [];
      const { mod, failed } = used ? { mod: null, failed: [] } : await opened(at);
      for (const f of new Set((used || []).flatMap((x) => x.mods.map((m) => m.file)))) { try { await load(f); } catch (e) {} }
      const loaded = K.served.slice();
      leakedGlobals(mod, before);
      const sources = table.files.length ? table.files.map((x) => x.file) : [at.entry];
      const knows = asks.survey(sources);
      const texts = () => sources.slice(0, 200).map((f) => safely(() => fs.readFileSync(f, 'utf8')) || '');
      cancel.learn(texts());
      const clean = oracle.snapshot();
      const tidy = () => { const left = oracle.diff(clean); if (left.length) oracle.restore(clean, left); };
      for (const dir of [].concat(against || [])) {
        const o = locate(dir);
        others.push({ name: o.name, version: o.pkg.version, cands: new Map(candidates(await load(o.entry), at.dir, typed.read(o.dir, o.pkg)).map((c) => [c.name, c])) });
      }
      for (const o of others) if (o.name === at.name || others.some((p) => p !== o && p.name === o.name)) o.name += `@${o.version || '?'}`;
      const calls = testCalls(at.dir, at.name);
      const all = used ? await asUsed(used, calls, types, knows) : candidates(mod, at.dir, types, knows, calls);
      if (!used) all.push(...await returned(mod, all, knows, picked));
      const named = new Set(all.map((c) => c.name.split('|')[0]));
      for (const x of used ? [] : collect(mod, 600)) {
        if (!x.fn || x.cls || isClass(x.fn) || named.has(x.name) || x.fn.length > 3) continue;
        const call = bound(x);
        all.push({ name: `${x.name}|str`, late: true, look: lookOf(x.fn), run: (b) => SHAPES.str(call, b), js: (a) => `console.log('result:', shapes.str(pick(${JSON.stringify(x.name)}), ${a}));\n` });
      }
      if (!used && sources.some((f) => SERVES.test(safely(() => fs.readFileSync(f, 'utf8')) || ''))) all.unshift(...await sites(mod, knows, loaded));
      if (!used && (!picked || picked.some(host.hosted))) all.push(...await host.modes(collect(mod), knows));
      K.served = null;
      const started = starts && (!picked || picked.some(programs.isProgram)) ? await programs.modes(at, () => table.files.map((x) => x.file)) : { out: [], shut: [] };
      if (!against) for (const os of systems(sources)) all.push(...await elsewhere(os, at, sources, mod, types, knows, calls, used && (() => asUsed(used, calls, types, knows))));
      for (const c of all) {
        const fn = c.name.split('|')[0].replace(/^new |\(.*$/g, '');
        c.rules = c.web || c.seq || c.made ? [] : semantic.rulesFor(at.name, fn);
        c.secret = !c.web && !c.seq && !c.made && semantic.secret(at.name, fn);
      }
      const fns = new Map(), classes = new Map();
      for (const x of collect(mod)) { if (x.cls) classes.set(x.name, x.cls); else if (x.fn) fns.set(x.name, x.fn); }
      for (const c of all) c.write = writerOf(c, fns, classes);
      for (const c of started.out) { c.rules = []; all.push(c); }
      K.again = started.out.length > 0;
      const byName = new Map(all.map((c) => [c.name, c]));
      if (picked) {
        for (const c of all) c.called = [];
        modes = new Map(picked.map((n) => [n, called(byName, n)]).filter(([, c]) => c));
        target.modes = [...modes.keys()];
        for (const c of modes.values()) await learned(c, [], byName);
        tidy();
        return;
      }
      const wanted = (c) => !only || goesBy(c.made ? only.replace(files.SHAPE, '|file').replace(replies.SHAPE, (m, n, how) => `|reply${how.replace('.tls', '')}`) : only, c.name);
      if (only && !all.some(wanted)) throw new Error(`there is no mode ${only}; these are: ${[...new Set(all.map((c) => plain(c.name)))].slice(0, 60).join(', ')}`);
      const ranked = [];
      const wrote = new Map();
      const brief = inputs.filter((b, i) => i % 5 === 0).slice(0, 10);
      const turns = new Map();
      const order = all.filter((c) => !c.program && wanted(c)).map((c, at) => {
        const base = c.name.split('|')[0], turn = turns.get(base) || 0;
        turns.set(base, turn + 1);
        return { c, at, turn };
      }).sort((x, y) => !!x.c.grown - !!y.c.grown || x.turn - y.turn || x.at - y.at);
      const places = new Map(order.map((x) => [x.c, x.at]));
      const until = Math.max(performance.now() + 5000, time ? Math.min(SETUP_MS, time * 400) : SETUP_MS);
      let exts = null, heads = null;
      const met = new Map();
      const tries = [...found.slice(0, 3), ...[0, 5, 7, 9, 10].map((i) => inputs[i])];
      for (let { c } of order) {
        if (performance.now() > until) { target.unprobed = (target.unprobed || 0) + 1; continue; }
        if (c.file) {
          exts = exts || files.kinds(texts(), names);
          const it = await opening(c, exts, tries, table);
          if (!it) continue;
          places.set(it, places.get(c));
          byName.set(it.name, it);
          c = it;
        }
        if (c.remote) {
          const base = c.name.split('|')[0];
          if (!met.has(base)) met.set(base, await asking(c, tries, table));
          const how = met.get(base);
          if (!how) continue;
          if (c.raw) heads = heads || replies.headed(texts());
          const it = given(c.raw ? { ...c, seeds: [...replies.RAW, ...heads] } : c, how.n, how.tls + c.raw);
          places.set(it, places.get(c));
          byName.set(it.name, it);
          c = it;
        }
        c.called = c.site ? c.called || [] : [...fromCalls(c.os ? { name: bare(c.name) } : c, calls), ...told(c.os ? { name: bare(c.name) } : c, types), ...(c.wants || []).map(bytesOf)];
        if (c.write && !wrote.has(c.write)) wrote.set(c.write, written(c.write, table));
        c.wrote = c.write ? wrote.get(c.write) : null;
        let best = 0, sum = 0, fine = 0, slow = 0, news = 0;
        const good = [], asked = new Set();
        for (const b of c.seeds || c.web && web.SEEDS || [...c.called, ...(c.wrote || []), ...(c.late ? brief : inputs)]) {
          if (slow > 2) break;
          K.rx = [];
          const r = await quietRun(c, b, table);
          reaches(c, b, K.rx);
          for (const [source] of K.rx) asked.add(source);
          K.rx = null;
          if (r.ms > 45) slow++;
          if (!r.err) fine++;
          else if (r.err.code === 'ERR_INVALID_ARG_TYPE' || (r.err.name === 'TypeError' && WRONG.test(r.err.message))) continue;
          sum += r.edges;
          news += r.news;
          best = Math.max(best, r.edges);
          good.push([r.edges + (r.err ? 0 : 0.5) + K.got.length, b]);
        }
        if (c.name.endsWith('|str') || c.made) for (const source of [...asked].slice(0, 8)) for (const t of regexgen.generate(source, makeRng(1), 2)) c.called.push(new Uint8Array(Buffer.from(t)));
        if ((!good.length || !best) && c.site && !c.os && !all.some((x) => x.site === c.site && x !== c && (x.stuck || ranked.some((r) => r.c === x)))) { c.stuck = true; ranked.push({ c, best: 0, score: 0, good: (c.called.length ? c.called : brief).slice(0, 14) }); continue; }
        if (!good.length || !best || (c.grown && table.edges && !news && ranked.length >= MAX_GROWN)) continue;
        good.sort((x, y) => y[0] - x[0]);
        ranked.push({ c, best, score: best * 4 + sum / inputs.length + fine * 0.1, good: good.slice(0, 14).map((x) => x[1]) });
      }
      ranked.sort((x, y) => places.get(x.c) - places.get(y.c));
      const bestOf = new Map(ranked.map((x) => [x.c.name, x.best]));
      const sumOf = new Map(ranked.map((x) => [x.c.name, x.score]));
      for (let i = ranked.length - 1; i >= 0; i--) if (ranked[i].c.os && sumOf.get(bare(ranked[i].c.name)) === ranked[i].score) ranked.splice(i, 1);
      const covered = (x) => {
        const [base, shape] = x.c.name.split('|');
        const than = { buf: ['str'], u8: ['buf', 'str'], ab: ['u8', 'buf', 'str'], multi: ['str'] }[shape] || [];
        return than.some((s) => bestOf.get(`${base}|${s}`) >= x.best * 0.9 && !(shape === 'multi' && x.c.many));
      };
      for (let i = ranked.length - 1; i >= 0; i--) if (covered(ranked[i])) ranked.splice(i, 1);
      const open = (x) => (x.c.site && x.c.site.holes.some((h) => h.outside) ? 1 : 0);
      ranked.sort((x, y) => open(y) - open(x) || y.score - x.score);
      const perName = new Map(), looks = new Map();
      let lives = 0;
      const [main, side, more] = [ranked.filter((x) => !x.c.grown && !aside(x.c.name)), ranked.filter((x) => !x.c.grown && aside(x.c.name)), ranked.filter((x) => x.c.grown)];
      let room = MAX_MODES;
      for (const x of [...main, ...side, ...more]) {
        if (x === side[0]) room = Math.max(MAX_MODES, modes.size + MAX_SIDE);
        if (x === more[0]) room = modes.size + MAX_GROWN;
        if (modes.size >= room) continue;
        if (x.c.late || (x.c.seq && ++lives > MAX_LIVES)) continue;
        const base = x.c.name.split('|')[0];
        const n = perName.get(base) || 0;
        if (n >= 3) continue;
        if (x.c.look) {
          if (looks.has(x.c.look) && looks.get(x.c.look) !== base) continue;
          looks.set(x.c.look, base);
        }
        perName.set(base, n + 1);
        modes.set(x.c.name, x.c);
        await learned(x.c, x.good, byName);
        for (const b of x.good) target.autoSeeds.push({ mode: x.c.name, bytes: b });
        for (const b of [...x.c.called, ...(x.c.wrote || [])]) target.autoSeeds.push({ mode: x.c.name, bytes: b });
      }
      for (const c of started.out.filter(wanted)) {
        modes.set(c.name, c);
        await learned(c, [], byName);
        for (const b of c.seeds) target.autoSeeds.push({ mode: c.name, bytes: b });
      }
      const hit = new Set([...modes.values()].flatMap((c) => [...(c.rx || new Map()).keys()]));
      const fresh = (x) => x.c.rx && !modes.has(x.c.name) ? [...x.c.rx.keys()].filter((k) => !hit.has(k)) : [];
      const worst = (x) => Math.max(0, ...fresh(x).map(regexgen.stars));
      for (let extra = 0; extra < MAX_RX; extra++) {
        const x = ranked.reduce((a, b) => (worst(b) > (a ? worst(a) : 0) ? b : a), null);
        if (!x) break;
        for (const k of fresh(x)) hit.add(k);
        modes.set(x.c.name, x.c);
        await learned(x.c, x.good, byName);
        for (const b of x.good) target.autoSeeds.push({ mode: x.c.name, bytes: b });
      }
      target.aims = [...modes.values()].flatMap((c) => [...(c.rx || new Map())].map(([source, a]) => ({ mode: c.name, source, ...a })));
      tidy();
      if (!modes.size && used) throw new Error(`nothing in ${at.name} runs with the calls the project makes`);
      if (!modes.size && only) throw new Error(`${only} does not accept text, bytes or JSON; write a target for it`);
      if (!modes.size) throw new Error(`nothing exported by ${at.name} accepts text, bytes or JSON; write a target for it${failed.length + started.shut.length ? ` (not opened: ${failed.concat(started.shut).slice(0, 4).join(', ')})` : ''}`);
      target.modes = [...modes.keys()];
      if (!used) {
        target.shut = failed.concat(started.shut);
        const left = !at.pkg.name ? [] : unread(at.dir, new Set(table.files.map((x) => x.file)));
        if (table.files.length && left.length) target.unread = left;
      }
    },
    run(bytes, mode) { return heeded(modes.get(mode).run(bytes)); },
    verdict(out, bytes, mode) {
      const c = modes.get(mode);
      if (c.web) return web.judge(out, bytes);
      if (c.seq) {
        const bad = out && out.object && sequence.counts(out.object, c.counts, sequence.parse(bytes));
        return bad ? { cat: 'counter', msg: bad } : null;
      }
      if (!c.rules.length || (typeof out === 'string' && out.length > 1e5)) return null;
      const s = text(bytes);
      const again = (t) => { try { return c.run(new Uint8Array(Buffer.from(t))); } catch (e) { return undefined; } };
      for (const rule of c.rules) { const v = rule(s, out, again); if (v) return v; }
      return null;
    },
    counts(mode) { return modes.has(mode) && modes.get(mode).program === 'argv' ? programs.COUNTS : null; },
    programs() { return [...modes.values()].some((c) => c.program); },
    needs() { return [...new Set([...modes.values()].flatMap((c) => [...c.rules.flatMap((r) => r.needs || []), ...guards.needs(c.guards || [])]))]; },
    systems() { return [...modes.values()].some((c) => c.os); },
    secret(mode) { return modes.get(mode).secret; },
    words() { return [...new Set([...modes.values()].flatMap((c) => c.names || []).concat(typed.words(types)))]; },
    life(mode) { return modes.get(mode).seq ? modes.get(mode) : null; },
    splits(mode) { return !!modes.get(mode).split; },
    laws(mode) { return modes.get(mode).laws || []; },
    guards(mode) { return modes.get(mode).guards || []; },
    kept() { return [...modes].flatMap(([n, c]) => [...(c.laws || []).map((l) => `${n} ${l}`), ...(c.twins || []).map((t) => `${n} = ${t.name.split('|')[0]}`), ...(c.guards || []).map((g) => `${n} stops a ${g.cls}`)]); },
    writes(mode) { return !!modes.get(mode).write; },
    encode(out, mode) { const c = modes.get(mode); return c.write ? asBytes(c.write(out)) : null; },
    split(parts, mode) { return modes.get(mode).split(parts); },
    other(mode) { return others.length ? namesake(others[0].cands, mode) : null; },
    rivals(mode) {
      const out = [];
      others.forEach((o, at) => { const c = namesake(o.cands, mode); if (c) out.push({ name: o.name, at, mode: c.name, run: (b) => heeded(c.run(b)) }); });
      for (const t of modes.get(mode).twins || []) out.push({ name: t.name.split('|')[0], self: true, mode: t.name, run: (b) => heeded(t.run(b)) });
      return out;
    },
    check(out, bytes, mode) {
      const c = modes.get(mode);
      if (c.cleaner && !c.rules.length && typeof out === 'string' && out.length < 2e4) checks.noScript(out);
    },
    repro(hex, mode) { return reproFor(at, mode, hex, used); },
  };
  let calibrated = 0;
  function trials(c, good) {
    const shape = c.name.split('|')[1];
    const list = [...c.called, ...good, ...inputs];
    if (shape === 'json' || shape === 'args') {
      let n = 0;
      for (const v of values()) {
        const s = safely(() => JSON.stringify(shape === 'args' ? [v] : v));
        const b = s && s.length < 4096 ? new Uint8Array(Buffer.from(s)) : null;
        if (b && laws.LAWS.order.probe(b) && n++ < 40) list.push(b);
      }
    }
    const seen = new Set();
    return list.filter((b) => { const k = Buffer.from(b).toString('latin1'); if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 240);
  }
  async function learned(c, good, byName) {
    try { await learn(c, good, byName); }
    catch (e) { c.laws = []; c.twins = []; c.guards = []; }
    finally { K.active = false; K.hits = []; }
  }
  async function learn(c, good, byName) {
    c.laws = [];
    c.twins = [];
    c.guards = [];
    const named = laws.lawsFor(c.site ? `${c.site.called}|${c.name.split('|')[1]}` : c.name);
    const near = laws.twins(c.name, [...byName.keys()]).map((n) => byName.get(n)).filter((t) => !t.web && !t.seq && !(t.twins || []).includes(c)).slice(0, 4);
    if (c.os || c.life || c.program) return;
    const watch = !c.web && !c.seq && c.name.endsWith('|str') && !/^new /.test(c.name);
    if (!named.length && !near.length && !watch) return;
    const start = performance.now(), until = start + Math.min(600, 3000 - calibrated);
    let stuck = 0;
    const ask = async (run, b) => {
      const t0 = performance.now();
      const x = await answer(run, b, table);
      if (!x || performance.now() - t0 > 10 || (x.err instanceof RangeError && /call stack/.test(x.err.message))) stuck++;
      return x;
    };
    const over = () => stuck > 1 || performance.now() > until;
    if (watch) {
      c.guards = await guards.calibrate((s) => ask(c.run, new Uint8Array(Buffer.from(s))), over);
      for (const s of guards.seeds(c.guards)) target.autoSeeds.push({ mode: c.name, bytes: new Uint8Array(Buffer.from(s)) });
    }
    const list = named.length || near.length ? trials(c, good) : [];
    const broke = [];
    for (const name of named) {
      const law = laws.LAWS[name];
      let holds = 0, fails = 0;
      const bad = [], outs = new Set();
      let tries = 0;
      for (const b of list) {
        if (over() || (++tries > 24 && !holds && !fails)) break;
        const a = await ask(c.run, b);
        if (!a || a.err) continue;
        const p = safely(() => law.probe(b, a.out));
        if (!p) continue;
        const first = p.base ? await ask(c.run, p.base) : a;
        if (!first || first.err) continue;
        const again = await ask(c.run, p.bytes);
        if (!again) continue;
        if (law.holds(first.out, again)) { holds++; outs.add(digest(first.out)); }
        else { fails++; bad.push(b); }
      }
      if (outs.size >= 3 && laws.trusted(holds, fails)) { c.laws.push(name); broke.push(...bad); }
    }
    for (const t of near) {
      if (c.twins.length >= 2) break;
      let same = 0, odd = 0;
      const bad = [];
      let tries = 0;
      for (const b of list) {
        if (over() || (++tries > 24 && !same && !odd)) break;
        const a = await ask(c.run, b), x = await ask(t.run, b);
        if (!a || !x || (a.err && x.err)) continue;
        if (laws.agree(a, x)) same += a.err ? 0 : 1;
        else { odd++; bad.push(b); }
      }
      if (laws.trusted(same, odd)) { c.twins.push(t); broke.push(...bad); }
    }
    calibrated += performance.now() - start;
    for (const b of broke.slice(0, 8)) target.autoSeeds.push({ mode: c.name, bytes: b });
  }
  function namesake(cands, mode) {
    if (modes.get(mode).seq || modes.get(mode).program) return null;
    const same = called(cands, mode);
    if (same) return same;
    const [name, shape] = mode.split('|');
    const last = name.split(/[.#]/).pop();
    const like = [...cands.values()].filter((c) => c.name.endsWith(`|${shape}`) && !c.web);
    return like.find((c) => c.name.split('|')[0].split(/[.#]/).pop() === last) || (like.length === 1 ? like[0] : null);
  }
  return target;
}

const SERVED = [
  "const server = http.createServer((req, res) => middleware(req, res, (e) => { res.statusCode = e ? 500 : 404; res.end(String(e || 'next')); }));",
  "server.listen(0, '127.0.0.1', () => {",
  "  const s = net.connect(server.address().port, '127.0.0.1');",
  "  const [head, ...body] = bytes.toString('latin1').split(/\\r?\\n\\r?\\n/);",
  "  const rest = body.join('\\r\\n\\r\\n');",
  "  const length = rest && !/^content-length:/im.test(head) ? `\\r\\nContent-Length: ${rest.length}` : '';",
  "  s.write(head.replace(/\\r?\\n/g, '\\r\\n') + length + '\\r\\nConnection: close\\r\\n\\r\\n' + rest, 'latin1');",
  "  s.setTimeout(5000, () => s.destroy()).on('data', (d) => process.stdout.write(d)).on('close', () => server.close());",
  '});',
];

function siteRepro(head, at, start) {
  const how = /^(new )?([^(#]*)(?:\((.*?)\))?(?:#(\w+)\((.*)\))?$/.exec(start);
  const call = !start ? '' : how[4] && !how[1] ? `pick(${JSON.stringify(how[2])}).${how[4]}(${how[5]});` : how[1] ? `new (pick(${JSON.stringify(how[2])}))(${how[3]}).${how[4]}(${how[5]});` : `pick(${JSON.stringify(how[2])})(${how[3]});`;
  return [head[0], "import net from 'node:net';",
    'const servers = [];',
    'const { listen } = net.Server.prototype;',
    "net.Server.prototype.listen = function (...a) { servers.push(this); return listen.call(this, 0, '127.0.0.1', a.find((x) => typeof x === 'function')); };",
    `const ns = await import(${JSON.stringify(at.spec || at.name)});`, head[2], head[3],
    ...(call ? [call] : []),
    'await new Promise((ok) => setTimeout(ok, 500));',
    "const s = net.connect(servers[0].address().port, '127.0.0.1');",
    "const [first, ...body] = bytes.toString('latin1').split(/\\r?\\n\\r?\\n/);",
    "const rest = body.join('\\r\\n\\r\\n');",
    "const length = rest && !/^content-length:/im.test(first) ? `\\r\\nContent-Length: ${rest.length}` : '';",
    "s.write(first.replace(/\\r?\\n/g, '\\r\\n') + length + '\\r\\nConnection: close\\r\\n\\r\\n' + rest, 'latin1');",
    "s.setTimeout(5000, () => s.destroy()).on('data', (d) => process.stdout.write(d)).on('close', () => process.exit());",
  ].join('\n') + '\n';
}

function reproFor(at, mode, hex, sites) {
  if (!sites && programs.isProgram(mode)) return programs.script(at, mode, hex);
  const from = !sites && /^(new )?(\/[\w/-]*)(\.)?/.exec(mode);
  const side = from && subpaths(at.dir, at.pkg).open.find((s) => sideKey(s.at) === from[2]);
  if (side) return reproFor({ ...at, spec: at.name + side.at }, `${from[1] || ''}${from[3] ? '' : 'default'}${mode.slice(from[0].length)}`, hex);
  const used = uses.siteOf(sites, mode);
  const os = used && /@(\w+)\|\w+$/.exec(mode);
  if (os) return reproFor(at, bare(mode), hex, sites).replace('const require = createRequire(import.meta.url);', (m) => [m, `Object.defineProperty(process, 'platform', { value: '${os[1]}' });`, `require('os').platform = () => '${os[1]}';`].join('\n'));
  if (used) {
    const shape = mode.slice(used.as.length + 1);
    const made = uses.script(used, at.pkg.name ? at.pkg : { name: at.name }, shape, hex);
    return shape === 'http' ? ["import http from 'node:http';", "import net from 'node:net';", ...made.head, `const middleware = ${made.middleware};`, ...SERVED].join('\n') + '\n' : made;
  }
  const on = /@([a-z0-9]+)(?=\|)/.exec(mode);
  if (on) {
    return reproFor(at, bare(mode), hex).replace(/^import \* as ns from (".*?");$/m, (m, name) => ["import os from 'node:os';", "import { syncBuiltinESMExports } from 'node:module';",
      `Object.defineProperty(process, 'platform', { value: '${on[1]}' });`, `os.platform = () => '${on[1]}';`, 'syncBuiltinESMExports();', `const ns = await import(${name});`].join('\n'));
  }
  const head = [
    `// npm i ${at.name}${at.pkg.version ? '@' + at.pkg.version : ''} && node repro.mjs`,
    `import * as ns from ${JSON.stringify(at.spec || at.name)};`,
    "const pick = (p) => { const root = ns.default && (typeof ns.default === 'function' || Object.keys(ns).every((k) => k === 'default' || k === 'module.exports')) ? ns.default : ns; const first = p.split('.')[0]; const from = [root, ns, ns.default, globalThis].find((x) => x && x[first] !== undefined) || root; if (p === 'default') { for (const c of [root, ns.default, ns.default && ns.default.default]) if (typeof c === 'function') return c; return root; } let o = from, self; for (const k of p.match(/^[^.]+|\\.\\.?[^.]+/g).map((x, i) => (i ? x.slice(1) : x))) { self = o; o = o === undefined ? o : o[k] !== undefined ? o[k] : o.default && o.default[k]; } return typeof o === 'function' && self && !/^class\\b/.test(Function.prototype.toString.call(o)) ? o.bind(self) : o; };",
    `const bytes = Buffer.from('${hex}', 'hex');`,
  ];
  const made = grown.script(mode, (as) => reproFor(at, as, hex));
  if (made) return made;
  const hosted = host.script(mode, head);
  if (hosted) return typeof hosted === 'string' ? hosted : hosted.concat(SERVED).join('\n') + '\n';
  const cls = /^(new )?(.+?)(?:#(\w+))?(?:\|(\w+))?$/.exec(mode);
  const [, isNew, name, method, shape] = cls;
  const pattern = /^(.+?)(\(.*\))>test\|re$/.exec(mode);
  if (pattern) return head.concat(`console.log('result:', pick(${JSON.stringify(pattern[1])})${pattern[2]}.test(bytes.toString('utf8')));`).join('\n') + '\n';
  const site = /^(.*)>listen\|http$/.exec(mode);
  if (site) return siteRepro(head, at, site[1]);
  if (shape === 'http') {
    const make = /\((.*)\)(\.[\w$]+)?$/.exec(name);
    const f = `pick(${JSON.stringify(name.replace(/\(.*$/, ''))})`;
    head.unshift("import http from 'node:http';", "import net from 'node:net';");
    head.push(`const middleware = ${make ? `${f}(${make[1] === 'dir' ? 'process.cwd()' : make[1]})${make[2] || ''}` : f};`,
      ...SERVED);
    return head.join('\n') + '\n';
  }
  const onDisk = files.SHAPE.exec(mode), asked = replies.SHAPE.exec(mode);
  if (onDisk || asked) {
    const [, isNew, C, method] = /^(new )?(.+?)(?:#(\w+))?$/.exec(mode.slice(0, (onDisk || asked).index));
    const { head: imports, lines, url } = onDisk ? files.script(onDisk[2] || '') : replies.script(Buffer.from(hex, 'hex'), asked[2]);
    const n = Number((onDisk || asked)[1]) || 1;
    const args = [url || 'file', ...Array(Math.max(0, n - 2)).fill('{}'), ...(n > 1 ? ['() => {}'] : [])].join(', ');
    const f = `pick(${JSON.stringify(C)})`;
    head.splice(1, 0, ...imports);
    if (asked) { const [ns, pick] = head.splice(imports.length + 1, 2); lines.push(ns.replace(/^import \* as ns from (.*);$/, 'const ns = await import($1);'), pick); }
    head.push(...lines, `console.log('result:', ${isNew ? `new (${f})(${args})` : method ? `new (${f})().${method}(${args})` : `${f}(${args})`});`);
    return head.join('\n') + '\n';
  }
  const fed = /^(new )?(.+?)#(\w+)((?:>\w+)*)\|(feed|chunks)$/.exec(mode);
  if (fed) {
    const [, isNew, maker, method, rest, how2] = fed;
    const how = /^(.*?)(\(.*\))?$/.exec(maker);
    const plan = feedPlan(typed.read(at.dir, at.pkg), maker, method, null) || { as: 'Uint8Array', cls: null, fields: {} };
    const kind = BASE[plan.as] || 'u8';
    const base = { ab: 'new Uint8Array(part).buffer', buf: 'part', dv: 'new DataView(new Uint8Array(part).buffer)', u8: 'new Uint8Array(part)' }[kind];
    const [end, ...reads] = rest.split('>').slice(1);
    const ends = end && END.includes(end);
    head.push(`const o = ${isNew ? 'new ' : ''}(pick(${JSON.stringify(how[1])}))${how[2] || '()'};`, 'const wrap = (part) => {');
    if (plan.cls) head.push(`  const C = pick(${JSON.stringify(plan.cls)});`, '  let v = null;', "  if (typeof C === 'function') { try { v = new C(part.length); } catch (e) {} }", `  if (!(v instanceof ArrayBuffer || ArrayBuffer.isView(v)) || v.byteLength !== part.length) v = ${base};`, '  else new Uint8Array(ArrayBuffer.isView(v) ? v.buffer : v, ArrayBuffer.isView(v) ? v.byteOffset : 0, part.length).set(part);');
    else head.push(`  const v = ${base};`);
    for (const [k, x] of Object.entries(plan.fields)) head.push(`  if (v[${JSON.stringify(k)}] === undefined) v[${JSON.stringify(k)}] = ${JSON.stringify(x)};`);
    head.push('  return v;', '};');
    if (how2 === 'chunks') {
      const pos = Object.keys(plan.fields).filter((x) => POS.test(x));
      head.push('const at = [0, Math.floor(bytes.length / 3), Math.floor((2 * bytes.length) / 3), bytes.length];', 'let r;', 'for (let i = 0; i < 3; i++) {', '  if (at[i] === at[i + 1]) continue;', '  const v = wrap(bytes.subarray(at[i], at[i + 1]));', ...pos.map((x) => `  v[${JSON.stringify(x)}] = at[i];`), `  r = await o.${method}(v);`, '}');
    } else head.push(`const r = await o.${method}(wrap(bytes));`);
    if (ends) head.push(`o.${end}();`);
    const shown = ends ? reads : [end, ...reads].filter(Boolean);
    head.push(shown.length ? `console.log('result:', [${shown.map((n) => `o.${n}()`).join(', ')}]);` : "console.log('result:', r === undefined ? o : r);");
    return head.join('\n') + '\n';
  }
  if (shape === 'life') {
    head.push('const [given, ...calls] = JSON.parse(bytes);', `const o = new (pick(${JSON.stringify(name)}))(...given);`, "if (typeof o.on === 'function') o.on('error', (e) => console.log('error:', e.message));", 'for (const [name, ...args] of calls) {', "  if (typeof o[name] !== 'function') continue;", '  while (args.length < o[name].length - 1) args.push(undefined);', '  if (args.length < o[name].length) args.push(() => {});', "  console.log(name, await o[name](...args));", '}', "if (!calls.length) console.log('result:', o);");
    return head.join('\n') + '\n';
  }
  if (shape === 'seq') {
    const how = /^(.*?)(\(.*\))?$/.exec(name);
    head.push(`const o = ${isNew ? 'new ' : ''}(pick(${JSON.stringify(how[1])}))${how[2] || '()'};`);
    return head.join('\n') + '\n' + sequence.source(Buffer.from(hex, 'hex'));
  }
  const arg = shape === 'buf' ? 'bytes' : shape === 'u8' ? 'new Uint8Array(bytes)' : shape === 'ab' ? 'new Uint8Array(bytes).buffer' : shape === 'json' ? 'JSON.parse(bytes)' : "bytes.toString('utf8')";
  const built = /^(.*?)(\(.*\))?$/.exec(name);
  if (method) head.push(`const o = new (pick(${JSON.stringify(built[1])}))${built[2] || '()'};`, `const r = o.${method}(bytes.toString('utf8'));`, ...END.slice(0, 1).map(() => "for (const end of ['end', 'finish', 'flush', 'final', 'close', 'done']) if (typeof o[end] === 'function') { o[end](); break; }"), "console.log('result:', r === undefined ? o : r);");
  else if (isNew) head.push(`console.log('result:', new (pick(${JSON.stringify(name)}))(${arg}));`);
  else if (shape === 'args') head.push(`const f = pick(${JSON.stringify(name)});`, 'const args = JSON.parse(bytes);', 'while (args.length < f.length - 1) args.push(undefined);', 'if (args.length < f.length) args.push(() => {});', "console.log('result:', f(...args));");
  else if (shape === 'multi') head.push(`const f = pick(${JSON.stringify(name)});`, "const args = bytes.toString('utf8').split('\\0');", 'while (args.length < f.length - 1) args.push(args[0]);', 'if (!f.length && args.length < 2) args.push(args[0]);', "console.log('result:', f(...args.slice(0, 6), () => {}));");
  else head.push(`console.log('result:', pick(${JSON.stringify(name)})(${arg}));`);
  return head.join('\n') + '\n';
}

module.exports = { build, filterOf, locate, reproFor };
