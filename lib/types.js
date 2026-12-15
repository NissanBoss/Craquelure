'use strict';
const fs = require('fs');
const path = require('path');

const PRIMS = new Set(['string', 'number', 'boolean', 'bigint', 'any', 'unknown', 'object', 'void', 'undefined', 'null', 'never', 'symbol', 'Function']);
const BYTES = new Set(['Uint8Array', 'Buffer', 'ArrayBuffer', 'ArrayBufferLike', 'ArrayBufferView', 'BufferSource', 'DataView']);

function strip(src) {
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { while (i < src.length && src[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && src[i + 1] === '*') { i = src.indexOf('*/', i + 2); if (i < 0) break; i++; out += ' '; continue; }
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j;
      continue;
    }
    out += c;
  }
  return out;
}

function tokens(src) {
  const out = [];
  const re = /\s+|(=>|\.\.\.|[{}()[\]<>;,:?|&=.])|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)|(-?\d[\w.]*)|([A-Za-z_$][\w$]*)|(\S)/gy;
  let m;
  while ((m = re.exec(src))) {
    if (m[1]) out.push({ p: m[1] });
    else if (m[2]) out.push(m[2][0] === '`' ? { w: 'string' } : { s: m[2].slice(1, -1) });
    else if (m[3]) out.push({ n: m[3] });
    else if (m[4]) out.push({ w: m[4] });
    else if (m[5]) out.push({ p: m[5] });
  }
  return out;
}

class Reader {
  constructor(list) { this.t = list; this.i = 0; }
  peek(k = 0) { return this.t[this.i + k]; }
  is(p, k = 0) { const x = this.peek(k); return !!x && x.p === p; }
  word(w, k = 0) { const x = this.peek(k); return !!x && x.w === w; }
  eat(p) { if (this.is(p)) { this.i++; return true; } return false; }
  skipTo(stop) {
    let depth = 0;
    while (this.i < this.t.length) {
      const x = this.t[this.i];
      if (depth === 0 && x.p && stop.includes(x.p)) return;
      if (x.p === '(' || x.p === '{' || x.p === '[' || x.p === '<') depth++;
      else if (x.p === ')' || x.p === '}' || x.p === ']' || x.p === '>') { if (depth === 0) return; depth--; }
      this.i++;
    }
  }
  generics() { if (this.is('<')) { this.i++; this.skipTo(['>']); this.eat('>'); } }

  type() {
    this.eat('|');
    this.eat('&');
    const parts = [this.single()];
    while (this.is('|') || this.is('&')) { const and = this.is('&'); this.i++; const next = this.single(); if (and) parts[parts.length - 1] = merge(parts[parts.length - 1], next); else parts.push(next); }
    return parts.length === 1 ? parts[0] : { k: 'union', of: parts };
  }

  single() {
    let t = this.atom();
    while (this.is('[') && this.is(']', 1)) { this.i += 2; t = { k: 'array', of: t }; }
    return t;
  }

  atom() {
    const x = this.peek();
    if (!x) return { k: 'any' };
    if (x.s !== undefined) { this.i++; return { k: 'lit', v: x.s }; }
    if (x.n !== undefined) { this.i++; return { k: 'lit', v: Number(x.n) }; }
    if (x.p === '(') {
      const back = this.i;
      this.i++;
      this.skipTo([')']);
      this.eat(')');
      if (this.eat('=>')) { this.type(); return { k: 'fn' }; }
      this.i = back + 1;
      const t = this.type();
      this.eat(')');
      return t;
    }
    if (x.p === '{') { this.i++; return { k: 'obj', props: this.members('}') }; }
    if (x.p === '[') {
      this.i++;
      const of = [];
      while (this.i < this.t.length && !this.is(']')) { if (this.peek().w && this.is(':', 1)) this.i += 2; of.push(this.type()); this.eat('?'); if (!this.eat(',')) break; }
      this.eat(']');
      return { k: 'tuple', of };
    }
    if (x.w === 'new') { this.i++; return this.atom(); }
    if (x.w === 'typeof' || x.w === 'keyof' || x.w === 'readonly' || x.w === 'unique' || x.w === 'infer') { this.i++; const t = this.atom(); return x.w === 'readonly' ? t : { k: 'any' }; }
    if (x.w === 'true' || x.w === 'false') { this.i++; return { k: 'lit', v: x.w === 'true' }; }
    if (x.w) {
      let name = x.w;
      this.i++;
      while (this.is('.') && this.peek(1) && this.peek(1).w) { name += '.' + this.peek(1).w; this.i += 2; }
      let args = [];
      if (this.is('<')) {
        this.i++;
        while (this.i < this.t.length && !this.is('>')) { args.push(this.type()); if (!this.eat(',')) break; }
        if (!this.eat('>')) { this.skipTo(['>']); this.eat('>'); }
      }
      if ((name === 'Array' || name === 'ReadonlyArray' || name === 'Set') && args[0]) return { k: 'array', of: args[0] };
      if ((name === 'Record' || name === 'Map') && args[1]) return { k: 'record', of: args[1] };
      if ((name === 'Partial' || name === 'Readonly' || name === 'Required') && args[0]) return args[0];
      if (name === 'Promise' && args[0]) return args[0];
      if (PRIMS.has(name)) return { k: name };
      if (BYTES.has(name)) return { k: 'bytes', as: name };
      return { k: 'ref', name: name.split('.').pop() };
    }
    this.i++;
    return { k: 'any' };
  }

  params() {
    const out = [];
    if (!this.eat('(')) return out;
    while (this.i < this.t.length && !this.is(')')) {
      const rest = this.eat('...');
      const x = this.peek();
      if (x && (x.p === '{' || x.p === '[')) { this.i++; this.skipTo([x.p === '{' ? '}' : ']']); this.i++; }
      else if (x && x.w) this.i++;
      const optional = this.eat('?');
      const type = this.eat(':') ? this.type() : { k: 'any' };
      if (this.eat('=')) this.skipTo([',', ')']);
      out.push({ name: x && x.w ? x.w : 'arg', type, optional, rest });
      if (!this.eat(',')) break;
    }
    this.skipTo([')']);
    this.eat(')');
    return out;
  }

  members(close) {
    const props = [];
    while (this.i < this.t.length && !this.is(close)) {
      while (this.word('readonly') || this.word('static') || this.word('public') || this.word('private') || this.word('protected') || this.word('abstract') || this.word('declare') || this.word('get') && this.peek(1) && this.peek(1).w || this.word('set') && this.peek(1) && this.peek(1).w) this.i++;
      const x = this.peek();
      let key = null;
      if (x && (x.w || x.s !== undefined)) { key = x.w || x.s; this.i++; }
      else if (x && x.p === '[') { this.i++; this.skipTo([']']); this.eat(']'); }
      else if (x && (x.p === '(' || x.p === '<')) key = '()';
      const optional = this.eat('?');
      this.generics();
      if (this.is('(')) {
        const params = this.params();
        const ret = this.eat(':') ? this.type() : { k: 'any' };
        if (key) props.push({ key, method: true, params, ret, optional });
      } else if (this.eat(':')) {
        const type = this.type();
        if (key) props.push({ key, type, optional });
      }
      this.skipTo([';', ',', close]);
      if (!this.eat(';') && !this.eat(',') && !this.is(close)) this.i++;
    }
    this.eat(close);
    return props;
  }
}

function merge(a, b) {
  return { k: 'and', of: [...(a.k === 'and' ? a.of : [a]), ...(b.k === 'and' ? b.of : [b])] };
}

function declarations(src, into) {
  const r = new Reader(tokens(strip(src)));
  while (r.i < r.t.length) {
    const x = r.peek();
    if (x.w === 'function' && r.peek(1) && r.peek(1).w) {
      const name = r.peek(1).w;
      r.i += 2;
      r.generics();
      const params = r.params();
      if (!into.fns.has(name)) into.fns.set(name, params);
      if (r.eat(':') && !into.returns.has(name)) into.returns.set(name, r.type());
      continue;
    }
    if ((x.w === 'class' || x.w === 'interface') && r.peek(1) && r.peek(1).w) {
      const name = r.peek(1).w;
      const kind = x.w;
      r.i += 2;
      r.generics();
      const bases = [];
      while (r.i < r.t.length && !r.is('{')) { const y = r.peek(); if (y.w && y.w !== 'extends' && y.w !== 'implements') bases.push(y.w); r.i++; }
      r.eat('{');
      const props = r.members('}');
      if (kind === 'class') {
        const ctor = props.find((p) => p.key === 'constructor' && p.method);
        const old = into.classes.get(name);
        into.classes.set(name, { ctor: ctor ? ctor.params : old ? old.ctor : null, methods: props.filter((p) => p.method && p.key !== 'constructor'), fields: props.filter((p) => !p.method), bases });
      } else {
        const old = into.shapes.get(name);
        into.shapes.set(name, { k: 'obj', props: [...(old ? old.props : []), ...props], bases });
      }
      continue;
    }
    if (x.w === 'type' && r.peek(1) && r.peek(1).w && (r.is('=', 2) || r.is('<', 2))) {
      const name = r.peek(1).w;
      r.i += 2;
      r.generics();
      if (r.eat('=')) { const t = r.type(); if (!into.shapes.has(name)) into.shapes.set(name, t); }
      continue;
    }
    if (x.w === 'const' && r.peek(1) && r.peek(1).w && r.is(':', 2)) {
      const name = r.peek(1).w;
      r.i += 3;
      const t = r.type();
      if (t.k === 'obj') for (const p of t.props) if (p.method && !into.fns.has(`${name}.${p.key}`)) into.fns.set(`${name}.${p.key}`, p.params);
      continue;
    }
    r.i++;
  }
}

function files(dir, pkg) {
  const named = [pkg.types, pkg.typings].filter((x) => typeof x === 'string');
  const out = new Set(named.map((x) => path.join(dir, x)));
  let budget = 3e6, seen = 0;
  const walk = (d, depth) => {
    if (depth > 4 || seen > 60) return;
    let list = [];
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list) {
      if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p, depth + 1);
      else if (/\.d\.[cm]?ts$/.test(e.name)) { out.add(p); seen++; }
    }
  };
  walk(dir, 0);
  return [...out].filter((f) => {
    let size = 0;
    try { size = fs.statSync(f).size; } catch (e) { return false; }
    budget -= size;
    return budget > 0;
  });
}

function read(dir, pkg = {}) {
  const into = { fns: new Map(), classes: new Map(), shapes: new Map(), returns: new Map() };
  for (const f of files(dir, pkg)) {
    try { declarations(fs.readFileSync(f, 'utf8'), into); } catch (e) {}
  }
  for (const [name, c] of into.classes) if (!c.ctor) for (const b of c.bases) { const base = into.classes.get(b); if (base && base.ctor) { c.ctor = base.ctor; break; } }
  for (const [name, c] of into.classes) for (const b of c.bases) { const base = into.classes.get(b); if (base && base !== c) c.methods.push(...base.methods.filter((m) => !c.methods.some((x) => x.key === m.key))); }
  for (const [, s] of into.shapes) if (s.bases) for (const b of s.bases) { const base = into.shapes.get(b); if (base && base.k === 'obj' && base !== s) s.props.push(...base.props.filter((p) => !s.props.some((x) => x.key === p.key))); }
  return into;
}

function resolve(t, types, depth) {
  let n = 0;
  while (t && t.k === 'ref' && n++ < 8) {
    const next = types.shapes.get(t.name);
    if (!next) return types.classes.has(t.name) ? { k: 'any' } : t;
    t = next;
  }
  return t;
}

function bytesOf(t, types, depth = 0) {
  if (!t || depth > 6) return null;
  const fields = (props) => Object.fromEntries(props.filter((p) => !p.method && !p.optional && p.key && p.key !== '()').map((p) => [p.key, resolve(p.type, types).k === 'number' ? 0 : samples(p.type, types, 2)[0]]));
  const based = (bases, props, cls) => {
    for (const b of bases || []) {
      const x = BYTES.has(b) ? { as: b, cls: null, fields: {} } : bytesOf({ k: 'ref', name: b }, types, depth + 1);
      if (x) return { as: x.as, cls: x.cls || cls, fields: { ...x.fields, ...fields(props) } };
    }
    return null;
  };
  switch (t.k) {
    case 'bytes': return { as: t.as || 'Uint8Array', cls: null, fields: {} };
    case 'union': for (const x of t.of) { const y = bytesOf(x, types, depth + 1); if (y) return y; } return null;
    case 'and': {
      const y = t.of.map((x) => bytesOf(x, types, depth + 1)).find(Boolean);
      if (!y) return null;
      const more = t.of.map((x) => resolve(x, types)).filter((x) => x && x.k === 'obj').flatMap((x) => x.props);
      return { ...y, fields: { ...y.fields, ...fields(more) } };
    }
    case 'ref': {
      const c = types.classes.get(t.name);
      if (c) return based(c.bases, c.fields || [], t.name);
      const s = types.shapes.get(t.name);
      return s && s.k === 'obj' ? based(s.bases, s.props, null) : s ? bytesOf(s, types, depth + 1) : null;
    }
    default: return null;
  }
}

function samples(t, types, depth = 0) {
  t = resolve(t, types, depth);
  if (!t || depth > 4) return [null];
  switch (t.k) {
    case 'string': return ['a', ''];
    case 'number': return [1, 0];
    case 'bigint': return [1];
    case 'boolean': return [true, false];
    case 'lit': return [t.v];
    case 'null': return [null];
    case 'undefined': case 'void': return [null];
    case 'bytes': return [[1, 2, 3]];
    case 'fn': return [null];
    case 'array': return [samples(t.of, types, depth + 1).slice(0, 2)];
    case 'tuple': return [t.of.map((x) => samples(x, types, depth + 1)[0])];
    case 'record': return [{ a: samples(t.of, types, depth + 1)[0] }];
    case 'union': {
      const flat = t.of.flatMap((x) => samples(x, types, depth + 1));
      return [...new Map(flat.map((v) => [JSON.stringify(v), v])).values()].slice(0, 8);
    }
    case 'and': {
      const parts = t.of.map((x) => resolve(x, types, depth)).filter((x) => x && x.k === 'obj');
      return parts.length ? samples({ k: 'obj', props: parts.flatMap((x) => x.props) }, types, depth) : samples(t.of[0], types, depth + 1);
    }
    case 'obj': {
      const props = t.props.filter((p) => !p.method && p.key !== '()');
      if (!props.length) return [{}];
      const full = {}, needed = {};
      const choices = [];
      for (const p of props.slice(0, 40)) {
        const vs = samples(p.type, types, depth + 1);
        full[p.key] = vs[0];
        if (!p.optional) needed[p.key] = vs[0];
        if (vs.length > 1) choices.push([p.key, vs]);
      }
      const out = [full, needed];
      for (const [k, vs] of choices.slice(0, 6)) for (const v of vs.slice(1, 5)) out.push({ ...needed, [k]: v });
      return out;
    }
    default: return [{}];
  }
}

function argLists(params, types, cap = 8) {
  if (!params) return [];
  const fixed = params.filter((p) => !p.rest);
  const each = fixed.map((p) => samples(p.type, types));
  const base = each.map((vs) => vs[0]);
  const out = [base];
  each.forEach((vs, i) => { for (const v of vs.slice(1)) { const a = base.slice(); a[i] = v; out.push(a); } });
  const needed = fixed.findIndex((p) => p.optional);
  if (needed >= 0) out.push(base.slice(0, needed));
  const seen = new Set();
  return out.filter((a) => { const k = JSON.stringify(a); if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, cap);
}

function words(types) {
  const out = new Set();
  const visit = (t, depth) => {
    t = resolve(t, types, depth);
    if (!t || depth > 4) return;
    if (t.k === 'lit' && typeof t.v === 'string' && t.v.length > 1 && t.v.length < 40) out.add(t.v);
    if (t.k === 'union' || t.k === 'tuple' || t.k === 'and') t.of.forEach((x) => visit(x, depth + 1));
    if (t.k === 'array' || t.k === 'record') visit(t.of, depth + 1);
    if (t.k === 'obj') for (const p of t.props) { if (p.key && p.key !== '()' && p.key.length > 1 && p.key.length < 40) out.add(p.key); if (p.type) visit(p.type, depth + 1); }
  };
  const params = [...types.fns.values(), ...[...types.classes.values()].flatMap((c) => [c.ctor || [], ...c.methods.map((m) => m.params)])].flat();
  for (const p of params) visit(p.type, 0);
  return [...out].slice(0, 400);
}

function forName(types, name) {
  const last = name.replace(/^new /, '').replace(/\(.*$/, '').split('|')[0];
  return types.fns.get(last) || types.fns.get(last.split('.').pop()) || null;
}

function ctorOf(types, name) {
  const c = types.classes.get(name.split('.').pop());
  return c && c.ctor && c.ctor.length ? c.ctor : null;
}

function methodsOf(types, name) {
  const last = name.replace(/^new /, '').replace(/\(.*$/, '').split('|')[0].split('.').pop();
  const own = types.classes.get(last);
  if (own) return own.methods;
  let t = types.returns && types.returns.get(last);
  for (let n = 0; t && t.k === 'ref' && n < 8; n++) {
    if (types.classes.has(t.name)) return types.classes.get(t.name).methods;
    t = types.shapes.get(t.name);
  }
  return t && t.k === 'obj' ? t.props.filter((p) => p.method) : [];
}

module.exports = { read, samples, argLists, words, forName, ctorOf, methodsOf, bytesOf };
