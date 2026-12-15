'use strict';
const fs = require('fs');
const { parse, walk, available } = require('./instrument');

const LISTY = new Set(['map', 'forEach', 'filter', 'reduce', 'some', 'every', 'join', 'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'find', 'findIndex', 'flatMap', 'reverse']);
const TEXTY = new Set(['split', 'replace', 'replaceAll', 'trim', 'toLowerCase', 'toUpperCase', 'startsWith', 'endsWith', 'match', 'charAt', 'charCodeAt', 'substr', 'substring', 'localeCompare', 'padStart', 'padEnd']);
const EACH = new Set(['map', 'forEach', 'filter', 'some', 'every', 'find', 'findIndex', 'flatMap']);
const MERGE = /^(assign|extend|merge|defaults|defaultsDeep|clone|cloneDeep|freeze|create|resolve)$/;
const FILED = /^(exists|stat|lstat|access|readFile|readdir|open|realpath|createReadStream)(Sync)?$/;
const TEST = /^(eq|ne|leq|lne)$/;
const PLAIN = new Set(['length', 'toString', 'constructor', 'prototype', 'hasOwnProperty', '__proto__', 'then', 'catch', 'call', 'apply', 'bind']);
const CALLED = /^_?(cb|callback|done|next|fn|func|resolve|reject|on[A-Z]\w*)$/;
const FN = new Set(['FunctionExpression', 'FunctionDeclaration', 'ArrowFunctionExpression']);

const ask = () => ({ props: new Map(), of: null, list: false, map: false, fn: false, num: false, file: false, words: new Set() });
const prop = (a, k) => { if (!a.props.has(k) && a.props.size < 40) a.props.set(k, ask()); return a.props.get(k) || ask(); };
const each = (a) => a.of || (a.of = ask());
const wordsIn = (n) => { const l = n && n.type === 'ArrayExpression' && n.elements.length && n.elements.every((x) => x && typeof x.value === 'string') ? n.elements.map((x) => x.value) : null; return l && l.slice(0, 30); };
const keyOf = (n) => n.computed ? (n.property.type === 'Literal' ? String(n.property.value) : null) : n.property.name;

function survey(files) {
  const known = { fns: new Map(), tables: new Map(), classes: new Map(), words: new Map() };
  if (!available()) return known;
  for (const f of files.slice(0, 120)) {
    let ast;
    try { ast = parse(fs.readFileSync(f, 'utf8')); } catch (e) { continue; }
    const name = (k, v) => {
      if (!k || !v) return;
      if (FN.has(v.type) && !known.fns.has(k)) known.fns.set(k, v);
      const list = wordsIn(v);
      if (list && !known.words.has(k)) known.words.set(k, list);
      if (v.type === 'ClassExpression' && !known.classes.has(k)) known.classes.set(k, v);
      if (v.type === 'ObjectExpression' && !known.tables.has(k)) {
        const keys = v.properties.filter((p) => p.type === 'Property' && !p.computed).map((p) => p.key.name || String(p.key.value));
        if (keys.length) known.tables.set(k, keys);
      }
    };
    walk(ast, (n) => {
      if (n.type === 'FunctionDeclaration' && n.id) name(n.id.name, n);
      else if (n.type === 'ClassDeclaration' && n.id) known.classes.set(n.id.name, n);
      else if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') name(n.id.name, n.init);
      else if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression') name(keyOf(n.left), n.right);
      else if ((n.type === 'Property' || n.type === 'MethodDefinition') && !n.computed && n.key) name(n.key.name || String(n.key.value), n.value);
    }, null, null);
  }
  return known;
}

function reader(known) {
  const inside = new Set();
  const keys = new Map();
  const listed = (n) => wordsIn(n) || (n.type === 'Identifier' ? known.words.get(n.name) : n.type === 'MemberExpression' ? known.words.get(keyOf(n)) : null);
  let budget = 40000;

  function bind(p, a, env) {
    if (!p) return;
    if (p.type === 'AssignmentPattern') { bind(p.left, a, env); if (p.right.type === 'ArrayExpression') a.list = true; return; }
    if (p.type === 'Identifier') { env.set(p.name, a); if (CALLED.test(p.name)) a.fn = true; }
    else if (p.type === 'RestElement') bind(p.argument, a, env);
    else if (p.type === 'ArrayPattern') { a.list = true; for (const x of p.elements) bind(x, each(a), env); }
    else if (p.type === 'ObjectPattern') {
      for (const x of p.properties) {
        if (x.type === 'RestElement') bind(x.argument, a, env);
        else if (!x.computed) bind(x.value, prop(a, x.key.name || String(x.key.value)), env);
      }
    }
  }

  function body(f, args, env, me) {
    if (inside.has(f) || inside.size > 6) return;
    inside.add(f);
    const own = new Map(env);
    f.params.forEach((p, i) => bind(p, args[i] || ask(), own));
    look(f.body, own, me);
    inside.delete(f);
  }

  function value(n, env, me) {
    if (!n) return null;
    switch (n.type) {
      case 'Identifier': return env.get(n.name) || null;
      case 'ThisExpression': return me;
      case 'AwaitExpression': case 'ChainExpression': case 'ParenthesizedExpression': return value(n.argument || n.expression, env, me);
      case 'SequenceExpression': return value(n.expressions[n.expressions.length - 1], env, me);
      case 'LogicalExpression': return value(n.left, env, me) || value(n.right, env, me);
      case 'ConditionalExpression': return value(n.consequent, env, me) || value(n.alternate, env, me);
      case 'AssignmentExpression': return value(n.right, env, me);
      case 'ObjectExpression': { const s = n.properties.filter((p) => p.type === 'SpreadElement').map((p) => value(p.argument, env, me)).find(Boolean); return s || null; }
      case 'ArrayExpression': return n.elements.length === 1 && n.elements[0] && n.elements[0].type === 'SpreadElement' ? value(n.elements[0].argument, env, me) : null;
      case 'MemberExpression': {
        const on = value(n.object, env, me);
        if (!on) return null;
        const k = keyOf(n);
        if (k === null && n.property.type === 'Identifier' && keys.has(n.property.name)) return keys.get(n.property.name).map((x) => prop(on, x))[0];
        if (k === null) return on.list || on.map ? each(on) : null;
        if (PLAIN.has(k)) return null;
        return prop(on, k);
      }
      case 'CallExpression': {
        const c = n.callee;
        if (c.type === 'Identifier' && /^(String|extend|merge|defaults|clone)$/.test(c.name)) return n.arguments.map((x) => value(x, env, me)).find(Boolean) || null;
        if (c.type !== 'MemberExpression') return null;
        const k = keyOf(c);
        if (MERGE.test(k) && !value(c.object, env, me)) return n.arguments.map((x) => value(x, env, me)).find(Boolean) || null;
        if (k === 'toString' || k === 'trim' || k === 'slice' || k === 'concat') return value(c.object, env, me);
        return null;
      }
    }
    return null;
  }

  function compare(x, y, env, me) {
    if (x.type === 'Literal') [x, y] = [y, x];
    if (y.type !== 'Literal') return;
    if (x.type === 'UnaryExpression' && x.operator === 'typeof') {
      const a = value(x.argument, env, me);
      if (a && y.value === 'function') a.maybe = true;
      if (a && y.value === 'number') a.num = true;
      if (a && y.value === 'object') a.object = true;
      return;
    }
    const a = value(x, env, me);
    if (!a) return;
    if (typeof y.value === 'string' && y.value) a.words.add(y.value);
    else if (typeof y.value === 'number') a.num = true;
  }

  function call(n, env, me) {
    const c = n.callee;
    const given = n.arguments.map((x) => value(x, env, me));
    if (c.type === 'Identifier') {
      const a = env.get(c.name);
      if (a) a.fn = true;
      else if (/^(parseInt|parseFloat|Number)$/.test(c.name)) { if (given[0]) given[0].num = true; }
      else if (given.some(Boolean) && known.fns.has(c.name)) body(known.fns.get(c.name), given, new Map(), ask());
      return;
    }
    if (c.type !== 'MemberExpression') return;
    const k = keyOf(c);
    if (k === null) return;
    if (TEST.test(k) && n.arguments.length >= 2 && c.object.type === 'Identifier' && /^__fz/.test(c.object.name)) { compare(n.arguments[0], n.arguments[1], env, me); return; }
    if (k === 'isArray' && given[0]) { given[0].list = true; return; }
    if (c.object.type === 'Identifier' && c.object.name === 'Object' && /^(keys|entries|values)$/.test(k) && given[0]) { given[0].map = true; return; }
    if ((k === 'includes' || k === 'indexOf') && c.object.type === 'ArrayExpression' && given[0]) { for (const x of c.object.elements) if (x && typeof x.value === 'string') given[0].words.add(x.value); return; }
    if (FILED.test(k) && given[0]) given[0].file = true;
    const f = n.arguments[0];
    const those = EACH.has(k) && listed(c.object);
    if (those && f && FN.has(f.type) && f.params[0] && f.params[0].type === 'Identifier') { keys.set(f.params[0].name, those); return; }
    const on = value(c.object, env, me);
    if (on && on !== me) {
      if (LISTY.has(k)) on.list = true;
      else if (TEXTY.has(k)) on.text = true;
      else if (k === 'call' || k === 'apply') on.fn = true;
      else if (!PLAIN.has(k) && !/^(slice|concat|includes|indexOf|test)$/.test(k)) prop(on, k).fn = true;
      if (EACH.has(k) && f && FN.has(f.type)) bind(f.params[0], each(on), env);
      return;
    }
    if (on === me || (c.object.type === 'Identifier' && /^(self|that|_this|exports)$/.test(c.object.name))) {
      if (given.some(Boolean) && known.fns.has(k)) body(known.fns.get(k), given, new Map(), me);
      else if (on === me && me.props.has(k)) me.props.get(k).fn = true;
    }
  }

  function look(root, env, me) {
    walk(root, (n, parent, key) => {
      if (--budget < 0) return false;
      switch (n.type) {
        case 'VariableDeclarator': {
          if (!n.init) break;
          if (n.id.type === 'Identifier' && n.init.type === 'ThisExpression') { env.set(n.id.name, me); break; }
          const a = value(n.init, env, me);
          if (a) bind(n.id, a, env);
          else if (n.id.type === 'Identifier' && env.has(n.id.name)) env.delete(n.id.name);
          break;
        }
        case 'AssignmentExpression': {
          const a = value(n.right, env, me);
          if (!a) break;
          if (n.left.type === 'Identifier') env.set(n.left.name, a);
          else if (n.left.type === 'MemberExpression') {
            const on = value(n.left.object, env, me), k = keyOf(n.left);
            if (on === me && k && a !== me) me.props.set(k, a);
          }
          break;
        }
        case 'ForOfStatement': {
          const those = listed(n.right);
          if (those && n.left.type === 'VariableDeclaration' && n.left.declarations[0].id.type === 'Identifier') { keys.set(n.left.declarations[0].id.name, those); break; }
          const a = value(n.right, env, me);
          if (a) { a.list = true; const d = n.left.type === 'VariableDeclaration' ? n.left.declarations[0].id : n.left; bind(d, each(a), env); }
          break;
        }
        case 'ForInStatement': { const a = value(n.right, env, me); if (a) a.map = true; break; }
        case 'BinaryExpression':
          if (/^[!=]==?$/.test(n.operator)) compare(n.left, n.right, env, me);
          else if (/^([-*/%]|[<>]=?)$/.test(n.operator)) for (const x of [n.left, n.right]) { const a = value(x, env, me); if (a) a.num = true; }
          break;
        case 'SwitchStatement': {
          const a = value(n.discriminant, env, me);
          if (a) for (const c of n.cases) if (c.test && typeof c.test.value === 'string') a.words.add(c.test.value);
          break;
        }
        case 'MemberExpression': {
          if (!parent || parent.type !== 'CallExpression' || key !== 'callee') value(n, env, me);
          if (n.computed && n.object.type === 'Identifier' && known.tables.has(n.object.name)) {
            const a = value(n.property, env, me);
            if (a) for (const k of known.tables.get(n.object.name).slice(0, 12)) a.words.add(k);
          }
          break;
        }
        case 'CallExpression': call(n, env, me); break;
      }
    }, null, null);
  }
  return { body };
}

function source(f) {
  let s;
  try { s = Function.prototype.toString.call(f); } catch (e) { return null; }
  if (/\[native code\]/.test(s) || s.length > 200000) return null;
  for (const t of [`(${s})`, `({${s}})`, `({${s.replace(/^(async\s+)?/, '$1function ')}})`]) {
    let ast;
    try { ast = parse(t, 'script'); } catch (e) { continue; }
    const x = ast.body[0].expression;
    if (x.type === 'ClassExpression') return x;
    return x.type === 'ObjectExpression' ? x.properties[0] && x.properties[0].value : x;
  }
  return null;
}

function forCall(f, known) {
  if (!available()) return [];
  const n = source(f);
  if (!n || !FN.has(n.type)) return [];
  const args = n.params.map(ask);
  reader(known).body(n, args, new Map(), ask());
  return args;
}

function forClass(C, methods, known) {
  const none = { ctor: [], methods: new Map() };
  if (!available()) return none;
  const me = ask();
  const out = { ctor: [], methods: new Map() };
  const n = source(C);
  if (!n) return none;
  const made = n.type === 'ClassExpression' ? (n.body.body.find((m) => m.kind === 'constructor') || {}).value : n;
  if (made && FN.has(made.type)) { out.ctor = made.params.map(ask); reader(known).body(made, out.ctor, new Map(), me); }
  for (let turn = 0; turn < 2; turn++) {
    for (const [k, f] of methods) {
      const m = source(f);
      if (!m || !FN.has(m.type)) continue;
      if (!out.methods.has(k)) out.methods.set(k, m.params.map(ask));
      reader(known).body(m, out.methods.get(k), new Map(), me);
    }
  }
  return out;
}

const HINT = [[/url|uri|link|href/i, 'http://localhost/'], [/host|^ip$|addr/i, 'localhost'], [/port|count|size|width|height|timeout|^id$|pid/i, 1]];

function example(a, name, o, depth = 0) {
  if (a.fn && !a.props.size) return undefined;
  if (a.words.size) { const w = [...a.words]; return w[o.word % w.length]; }
  if (a.file) return /dir|root|folder|cwd|base/i.test(name) || o.dir ? '.' : 'package.json';
  if (depth > 5) return 'a';
  if (a.list) { const x = a.of ? example(a.of, name, o, depth + 1) : 'a'; return [x === undefined ? 'a' : x]; }
  if (a.map || a.props.size) {
    const out = {};
    const set = (k, v) => { if (v !== undefined) Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true }); };
    for (const [k, x] of a.props) set(k, example(x, k, o, depth + 1));
    if (a.map) set('k', a.of ? example(a.of, 'k', o, depth + 1) : 'a');
    if (a.map || Object.keys(out).length) return out;
  }
  if (a.object) return {};
  for (const [like, v] of HINT) if (!a.text && like.test(name) && !(o.plain && v === 1)) return v;
  return a.num && !o.plain ? 1 : 'a';
}

const WAYS = [{ word: 0 }, { word: 0, plain: true }, { word: 0, plain: true, dir: true }, { word: 1, plain: true }, { word: 2, plain: true }, { word: 3, plain: true }];

function lists(args) {
  const out = new Map();
  for (const o of WAYS) {
    const a = args.map((x, i) => example(x, '', o, 0));
    while (a.length && a[a.length - 1] === undefined) a.pop();
    if (!a.length) continue;
    const s = JSON.stringify(a.map((x) => (x === undefined ? null : x)));
    if (s.length < 4096) out.set(s, a);
  }
  return [...out.keys()].map((s) => JSON.parse(s));
}

module.exports = { survey, forCall, forClass, lists };
