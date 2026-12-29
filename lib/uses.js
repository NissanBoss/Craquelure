'use strict';
const fs = require('fs');
const path = require('path');
const Module = require('module');
const { parse, walk } = require('./instrument');
const { lineStarts, lineAt } = require('./edges');
const { locate, pickExport, real } = require('./packages');

const SKIP = /^(node_modules|bower_components|coverage|dist|build|out|vendor|fuzz-out|tests?|__tests__|__mocks__|spec|e2e|cypress|fixtures|benchmarks?|bench|docs)$|^\./;
const NOT_CODE = /\.min\.[cm]?js$|\.(test|spec|bench|stories|config)\.[cm]?[jt]s$|\.d\.[cm]?ts$|^(gulpfile|gruntfile|karma\.conf)\./i;
const GLOBALS = new Set(['undefined', 'NaN', 'Infinity', 'console', 'Object', 'Array', 'String', 'Number', 'Boolean', 'Symbol', 'Date', 'Math', 'JSON', 'Promise', 'Buffer', 'RegExp', 'Error', 'TypeError', 'URL', 'Map', 'Set']);
const MADE = new Set(['Date', 'Map', 'Set', 'RegExp', 'Error', 'TypeError', 'URL']);
const TAKEN = new Set(['given', 'cb', 'bytes', 'dflt', 'require', 'process', 'result', ...GLOBALS]);
const AFTER = new Set(['catch', 'finally', 'constructor', ...Object.getOwnPropertyNames(Array.prototype), ...Object.getOwnPropertyNames(String.prototype), ...Object.getOwnPropertyNames(Promise.prototype)]);
const TEXTUAL = /^(toString|trim\w*|toLowerCase|toUpperCase|join|replace(All)?|stringify|decodeURI(Component)?|encodeURI(Component)?|String|normalize|basename|dirname|extname)$/;
const TEXT_PATH = /\.(url|originalUrl|pathname|hostname|search|hash|href)$|\bheaders\b\W|\bcookies\b\W|\bargv\[|\bparams\.\w+$/;
const OUTSIDE = /\b(req|request|ctx|event|headers|cookies|query|params|searchParams|argv|stdin|formData|message|socket)\b|\bbody\b/;
const INTEROP = /^(__importDefault|__importStar|_interopRequireDefault|_interopRequireWildcard|__toESM|_interop_require_default|_interop_require_wildcard)$/;
const YESNO = /^([!=]==?|[<>]=?|in|instanceof)$/;
const HANDED = { req: 'req', request: 'req', res: 'res', response: 'res', reply: 'res' };
const CALLBACK = /^(next|done|cb|callback)$/;
const MAX_HOLES = 6;

const isFn = (n) => /^(Arrow)?Function(Expression|Declaration)?$/.test(n.type) || /^Class/.test(n.type);
const isCall = (n) => n.type === 'CallExpression' || n.type === 'NewExpression';
const nameOf = (spec) => spec.split('/').slice(0, spec[0] === '@' ? 2 : 1).join('/');
const outer = (spec) => typeof spec === 'string' && /^(@[\w.~-]+\/)?[\w.~-]+(\/|$)/.test(spec) && !/^\.\.?(\/|$)/.test(spec) && !Module.isBuiltin(spec);

function sources(project) {
  const out = [];
  const go = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of list.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (out.length >= 5000) return;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 12 && !SKIP.test(e.name)) go(p, depth + 1); }
      else if (/\.([cm]?[jt]s|[jt]sx)$/.test(e.name) && !NOT_CODE.test(e.name)) out.push(p);
    }
  };
  go(project, 0);
  return out;
}

const compilers = new Map();
function compiled(file, src, why) {
  const dir = homeOf(file, 'typescript');
  if (!compilers.has(dir)) {
    let ts = null;
    try { ts = dir && require(dir); } catch (e) {}
    compilers.set(dir, ts && ts.transpileModule ? ts : null);
  }
  const ts = compilers.get(dir);
  if (!ts) throw new Error(`${why}; it needs the project's own typescript installed`);
  const { outputText, sourceMapText } = ts.transpileModule(src, { fileName: file, compilerOptions: { target: 99, module: 99, jsx: 2, sourceMap: true, experimentalDecorators: true, allowJs: true } });
  const map = new Module.SourceMap(JSON.parse(sourceMapText)), starts = lineStarts(outputText);
  const line = (pos) => {
    const l = lineAt(starts, pos), e = map.findEntry(l - 1, pos - starts[l - 1]);
    return e && e.originalLine !== undefined ? e.originalLine + 1 : l;
  };
  return { src: outputText, ast: parse(outputText, 'module'), line };
}

function stripped(src) {
  const { emitWarning } = process;
  process.emitWarning = () => {};
  try { return Module.stripTypeScriptTypes(src); } finally { process.emitWarning = emitWarning; }
}

function readable(file) {
  const src = fs.readFileSync(file, 'utf8');
  if (src.length > 1048576) throw new Error('over 1 MB');
  const own = (js, type) => { const starts = lineStarts(js); return { src: js, ast: parse(js, type), line: (pos) => lineAt(starts, pos) }; };
  if (/\.[cm]?js$/.test(file)) {
    try { return own(src); } catch (e) { if (!/<\/?[A-Za-z>]/.test(src)) throw e; }
  } else if (/ts$/.test(file) && Module.stripTypeScriptTypes) {
    try { return own(stripped(src), 'module'); } catch (e) {}
  }
  return compiled(file, src, /ts$/.test(file) ? 'TypeScript this Node cannot strip' : 'JSX');
}

const string = (n) => !n ? undefined : n.type === 'Literal' && typeof n.value === 'string' ? n.value : n.type === 'TemplateLiteral' && !n.expressions.length ? n.quasis[0].value.cooked : undefined;
const keyOf = (n) => n.computed ? string(n.key || n.property) : (n.key || n.property).name !== undefined ? (n.key || n.property).name : String((n.key || n.property).value);
const bare = (n) => { while (n && (n.type === 'ChainExpression' || n.type === 'AwaitExpression' || n.type === 'ParenthesizedExpression')) n = n.expression || n.argument; return n; };

const follows = (n) => { const c = bare(n.callee); return c.type === 'MemberExpression' && AFTER.has(keyOf(c)) && isCall(bare(c.object)); };

function survey(ast) {
  const calls = [], sets = [], fields = new Map();
  const inner = new Set(), dropped = new Set();
  const scoped = (up, fn) => ({ up, fn, vars: new Map() });
  const add = (scope, pattern, b) => {
    if (!pattern) return;
    switch (pattern.type) {
      case 'Identifier': scope.vars.set(pattern.name, { name: pattern.name, sets: [], path: [], ...b, scope }); break;
      case 'AssignmentPattern': add(scope, pattern.left, b); break;
      case 'RestElement': add(scope, pattern.argument, { from: null }); break;
      case 'ArrayPattern': for (const x of pattern.elements) add(scope, x, { from: null }); break;
      case 'ObjectPattern':
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') { add(scope, p, b); continue; }
          const k = keyOf(p);
          add(scope, p.value, k === undefined ? { from: null } : { ...b, path: [...(b.path || []), k] });
        }
    }
  };
  const field = (k, n, scope) => { if (k !== undefined) fields.set(k, [...(fields.get(k) || []), { name: k, from: n, scope, path: [], sets: [], field: true }]); };
  const visit = (n, scope) => {
    if (!n || typeof n.type !== 'string') return;
    let at = scope;
    if (n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration') { if (n.id) add(scope, n.id, { from: n }); }
    if (/Function/.test(n.type)) {
      at = scoped(scope, true);
      for (const p of n.params) add(at, p, { from: null, param: true });
    } else if (/^(BlockStatement|For\w*Statement|CatchClause|SwitchStatement|StaticBlock)$/.test(n.type)) {
      at = scoped(scope, false);
      if (n.type === 'CatchClause') add(at, n.param, { from: null });
    }
    if (n.type === 'ImportDeclaration') {
      for (const s of n.specifiers) add(at, s.local, { from: { type: 'Import', spec: n.source.value, get: s.type === 'ImportDefaultSpecifier' ? 'default' : s.type === 'ImportNamespaceSpecifier' ? '*' : s.imported.name || s.imported.value } });
      return;
    }
    if (/^For(In|Of)Statement$/.test(n.type) && n.left.type === 'VariableDeclaration') add(at, n.left.declarations[0].id, { from: null });
    else if (n.type === 'VariableDeclaration') {
      let home = at;
      if (n.kind === 'var') while (home.up && !home.fn) home = home.up;
      for (const d of n.declarations) add(home, d.id, { from: d.init, in: at });
    }
    if (n.type === 'AssignmentExpression') {
      const l = n.left;
      if (l.type === 'Identifier') sets.push([l.name, at, n.operator === '=' ? n.right : null]);
      else if (l.type === 'MemberExpression' && l.object.type === 'ThisExpression') field(keyOf(l), n.operator === '=' ? n.right : null, at);
    }
    if (n.type === 'UpdateExpression' && n.argument.type === 'Identifier') sets.push([n.argument.name, at, null]);
    if (n.type === 'PropertyDefinition' && n.value) field(keyOf(n), n.value, at);
    if (n.type === 'ExpressionStatement') dropped.add(bare(n.expression));
    if (isCall(n)) {
      calls.push({ node: n, scope: at });
      let c = bare(n.callee);
      while (c && c.type === 'MemberExpression') c = bare(c.object);
      if (c && isCall(c) && !follows(n)) inner.add(c);
    }
    for (const k of Object.keys(n)) {
      if (k === 'type' || k === 'start' || k === 'end') continue;
      const v = n[k];
      if (Array.isArray(v)) { for (const x of v) visit(x, at); } else if (v && typeof v.type === 'string') visit(v, at);
    }
  };
  const top = scoped(null, true);
  visit(ast, top);
  for (const [name, scope, right] of sets) {
    if (!lookup(scope, name)) add(top, { type: 'Identifier', name }, { from: null });
    lookup(scope, name).sets.push({ right, scope });
  }
  return { calls: calls.filter((c) => !inner.has(c.node) && !follows(c.node)), fields, dropped };
}

function lookup(scope, name) {
  for (let s = scope; s; s = s.up) if (s.vars.has(name)) return s.vars.get(name);
  return null;
}

function origin(b) {
  if (b.sets.length === 1 && !b.from && !b.param && b.sets[0].right) return { node: b.sets[0].right, scope: b.sets[0].scope };
  return b.sets.length || !b.from ? null : { node: b.from, scope: b.in || b.scope };
}

const member = (s, k) => /^[A-Za-z_$][\w$]*$/.test(k) ? `${s}.${k}` : `${s}[${JSON.stringify(k)}]`;
const joined = (parts) => ({ holes: parts.some((p) => p.holes), dep: null });

class Reader {
  constructor(src, info) { Object.assign(this, { src, ...info, judged: new Map() }); }

  begin() { this.holes = []; this.mods = []; this.pre = []; this.made = new Map(); this.waits = false; }

  told(n, scope, depth = 0) {
    n = bare(n);
    const raw = () => this.src.slice(n.start, n.end).replace(/\s+/g, ' ').slice(0, 80);
    if (depth > 6) return raw();
    if (n.type === 'Identifier') {
      const b = lookup(scope, n.name);
      const from = b && origin(b);
      if (!from || from.node.type === 'Import' || isFn(from.node) || b.path.length > 3) return raw();
      return b.path.reduce(member, this.told(from.node, from.scope, depth + 1)).slice(0, 80);
    }
    if (n.type === 'MemberExpression' && !n.computed && bare(n.object).type === 'Identifier') return member(this.told(n.object, scope, depth + 1), n.property.name).slice(0, 80);
    return raw();
  }

  outside(n, scope) {
    if (OUTSIDE.test(this.told(n, scope))) return true;
    let yes = false;
    walk(n, (x, parent, key) => {
      if (yes || isFn(x)) return false;
      if (x.type !== 'Identifier' || (parent && parent.type === 'MemberExpression' && key === 'property' && !parent.computed)) return true;
      const b = lookup(scope, x.name), from = b && origin(b);
      if (!from || from.node.type === 'Import' || isFn(from.node)) return true;
      if (!this.judged.has(b)) {
        this.judged.set(b, false);
        this.judged.set(b, this.outside(from.node, from.scope));
      }
      yes = this.judged.get(b);
      return true;
    });
    return yes;
  }

  kind(n, scope, told) {
    n = bare(n);
    if (n.type === 'Identifier') {
      const b = lookup(scope, n.name), from = b && !b.path.length && origin(b);
      if (from && from.node.type !== 'Import') return this.kind(from.node, from.scope, told);
    }
    if (n.type === 'TemplateLiteral') return 'text';
    if (n.type === 'BinaryExpression' && n.operator === '+') return [n.left, n.right].some((x) => x.type === 'TemplateLiteral' || typeof x.value === 'string') ? 'text' : 'any';
    if (isCall(n)) {
      const c = bare(n.callee), name = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' ? keyOf(c) : '';
      if (/^readFile(Sync)?$/.test(name)) return n.arguments.length > 1 && !isFn(n.arguments[1]) ? 'text' : 'bytes';
      if (/^(Buffer|Uint8Array)$/.test(c.type === 'MemberExpression' ? c.object.name : c.name)) return 'bytes';
      if (TEXTUAL.test(name)) return 'text';
    }
    return TEXT_PATH.test(told) ? 'text' : 'any';
  }

  hole(n, scope, kind) {
    const text = this.told(n, scope);
    const m = bare(n);
    if (m.type === 'Identifier' && CALLBACK.test(m.name)) return { s: 'cb', holes: false, dep: null };
    const seen = m.type === 'Identifier' && lookup(scope, m.name);
    let i = this.holes.findIndex((h) => h.text === text && (!seen || h.of === seen));
    if (i < 0) i = this.holes.push({ text, kind: kind || HANDED[text] || this.kind(n, scope, text), outside: this.outside(n, scope), of: seen || null }) - 1;
    return { s: `given[${i}]`, holes: true, dep: null, bare: true };
  }

  module(spec, get) {
    if (!outer(spec)) return { s: Module.isBuiltin(spec) ? `require(${JSON.stringify(spec)})` : 'cb', holes: false, dep: null, foreign: true };
    let i = this.mods.indexOf(spec);
    if (i < 0) i = this.mods.push(spec) - 1;
    const id = `$${i}`;
    return { s: get === undefined || get === '*' ? id : get === 'default' ? `dflt(${id})` : member(id, get), holes: false, dep: spec, whole: get === undefined || get === '*' };
  }

  binding(b, n, scope, depth) {
    if (this.made.has(b)) return this.made.get(b);
    const from = origin(b);
    if (!from) return null;
    if (from.node.type === 'Import') return this.module(from.node.spec, from.node.get);
    if (isFn(from.node)) return { s: 'cb', holes: false, dep: null };
    const was = this.holes.length;
    const v = this.expr(from.node, from.scope, depth + 1);
    if (v.holes && !v.dep) { this.holes.length = was; return null; }
    let r = v;
    for (const k of b.path) r = this.pick(r, k);
    if (r.dep && !r.holes && r.calls && (b.field || !b.scope.up)) {
      let name = TAKEN.has(b.name) || !/^[A-Za-z_][\w$]*$/.test(b.name) || this.pre.some((p) => p[0] === b.name) ? `${b.name.replace(/[^\w]/g, '')}_${this.pre.length}` : b.name;
      if (/^\d|^_\d*$/.test(name)) name = `made${this.pre.length}`;
      this.pre.push([name, r.s]);
      r = { s: name, holes: false, dep: r.dep };
    }
    this.made.set(b, r);
    return r;
  }

  pick(v, k) {
    if (v.whole && k === 'default') return { ...v, s: `dflt(${v.s})`, whole: false };
    if (k === 'default' && /^dflt\(/.test(v.s)) return v;
    return { ...v, s: member(/^[{f]|^new /.test(v.s) ? `(${v.s})` : v.s, k), whole: false };
  }

  expr(n, scope, depth = 0) {
    const fixed = (s, more) => ({ s, holes: false, dep: null, ...more });
    if (!n || depth > 24) return fixed('undefined');
    if (isFn(n)) return fixed('cb');
    switch (n.type) {
      case 'Literal': return fixed(n.raw);
      case 'ParenthesizedExpression': case 'ChainExpression': return this.expr(n.expression, scope, depth);
      case 'AwaitExpression': {
        const v = this.expr(n.argument, scope, depth + 1);
        if (!v.dep || v.whole) return v;
        this.waits = true;
        return { ...v, s: `(await ${v.s})` };
      }
      case 'TemplateLiteral': {
        const parts = n.expressions.map((x) => { const v = this.arg(x, scope, depth + 1); if (v.bare) this.holes[+/\d+/.exec(v.s)[0]].kind = 'text'; return v; });
        return { s: '`' + n.quasis.map((q, i) => q.value.raw + (parts[i] ? '${' + parts[i].s + '}' : '')).join('') + '`', ...joined(parts) };
      }
      case 'UnaryExpression': {
        const v = this.arg(n.argument, scope, depth + 1);
        if (v.holes && n.operator === '!') return fixed('true');
        return v.holes || n.operator === 'delete' ? this.hole(n, scope) : fixed(`${n.operator} ${v.s}`);
      }
      case 'ArrayExpression': {
        const parts = n.elements.map((x) => (x ? this.arg(x, scope, depth + 1) : fixed('')));
        return { s: `[${parts.map((p) => p.s).join(', ')}]`, ...joined(parts) };
      }
      case 'ObjectExpression': {
        const parts = n.properties.map((p) => {
          if (p.type === 'SpreadElement') { const v = this.arg(p.argument, scope, depth + 1); return { ...v, s: `...${v.s}` }; }
          const v = p.kind === 'init' ? this.arg(p.value, scope, depth + 1) : fixed('undefined');
          if (!p.computed) return { ...v, s: `${p.key.type === 'Identifier' ? p.key.name : p.key.raw}: ${v.s}` };
          const k = this.arg(p.key, scope, depth + 1);
          return { s: `[${k.s}]: ${v.s}`, ...joined([k, v]) };
        });
        return { s: parts.length ? `{ ${parts.map((p) => p.s).join(', ')} }` : '{}', ...joined(parts) };
      }
      case 'BinaryExpression': {
        const was = this.holes.length;
        const a = this.arg(n.left, scope, depth + 1), b = this.arg(n.right, scope, depth + 1);
        if (!a.holes && !b.holes) return fixed(`(${a.s} ${n.operator} ${b.s})`);
        if (n.operator === '+' && [n.left, n.right].some((x) => typeof string(x) === 'string' || x.type === 'BinaryExpression' || x.type === 'TemplateLiteral')) {
          for (const v of [a, b]) if (v.bare) this.holes[+/\d+/.exec(v.s)[0]].kind = 'text';
          return { s: `(${a.s} + ${b.s})`, ...joined([a, b]) };
        }
        this.holes.length = was;
        return YESNO.test(n.operator) ? fixed('true') : this.hole(n, scope);
      }
      case 'LogicalExpression': case 'ConditionalExpression': {
        const was = this.holes.length;
        const parts = (n.type === 'LogicalExpression' ? [n.left, n.right] : [n.consequent, n.alternate]).map((x) => this.arg(x, scope, depth + 1));
        if (parts.every((p) => !p.holes)) return n.type === 'LogicalExpression' ? fixed(`(${parts[0].s} ${n.operator} ${parts[1].s})`) : fixed(parts[0].s);
        this.holes.length = was;
        const main = n.type === 'LogicalExpression' ? n.left : [n.consequent, n.alternate].find((x) => bare(x).type !== 'Literal') || n;
        return n.type === 'LogicalExpression' && !this.fixedAt(main, scope, depth) ? this.hole(main, scope) : this.hole(n, scope);
      }
      case 'Identifier': {
        const b = lookup(scope, n.name);
        if (b) return this.binding(b, n, scope, depth) || this.hole(n, scope);
        if (n.name === '__dirname') return fixed('process.cwd()');
        if (n.name === '__filename') return fixed("(process.cwd() + '/index.js')");
        return GLOBALS.has(n.name) ? fixed(n.name) : this.hole(n, scope);
      }
      case 'MemberExpression': return this.member(n, scope, depth);
      case 'CallExpression': case 'NewExpression': return this.call(n, scope, depth);
    }
    return this.hole(n, scope);
  }

  fixedAt(n, scope, depth) {
    const was = this.holes.length;
    const v = this.expr(n, scope, depth + 1);
    this.holes.length = was;
    return !v.holes;
  }

  arg(n, scope, depth) {
    if (n.type === 'SpreadElement') { const v = this.arg(n.argument, scope, depth); return { ...v, bare: false, s: v.holes ? `...[].concat(${v.s})` : `...${v.s}` }; }
    const was = this.holes.length;
    const v = this.expr(n, scope, depth);
    if (!v.dep || !v.holes) return v.foreign ? { ...v, s: 'cb' } : v;
    this.holes.length = was;
    return this.hole(n, scope);
  }

  member(n, scope, depth) {
    const text = this.src.slice(n.start, n.end);
    if (/^process\.env\b/.test(text)) return { s: 'undefined', holes: false, dep: null };
    if (/^import\.meta\b/.test(text)) return { s: /url/.test(text) ? "'file:///index.js'" : 'process.cwd()', holes: false, dep: null };
    const k = keyOf(n);
    if (n.object.type === 'ThisExpression') {
      const list = this.fields.get(k) || [];
      return (list.length === 1 && list[0].from && this.binding(list[0], n, scope, depth)) || this.hole(n, scope);
    }
    const was = this.holes.length;
    const o = this.expr(n.object, scope, depth + 1);
    if (o.dep) {
      if (k !== undefined) return this.pick(o, k);
      const p = this.arg(n.property, scope, depth + 1);
      return { ...o, s: `${o.s}[${p.s}]`, holes: o.holes || p.holes, whole: false };
    }
    if (o.bare && k === 'length') return { ...o, s: `${o.s}.length`, bare: false };
    if (!o.holes && k !== undefined && !o.foreign && o.s !== 'cb' && o.s !== 'undefined') return this.pick(o, k);
    this.holes.length = was;
    if (o.foreign) return { ...o, s: 'cb' };
    return this.hole(n, scope);
  }

  call(n, scope, depth) {
    const c = bare(n.callee);
    if (c.type === 'Identifier' && c.name === 'require' && !lookup(scope, 'require') && string(n.arguments[0]) !== undefined) return this.module(string(n.arguments[0]));
    const was = this.holes.length;
    if (INTEROP.test(c.type === 'MemberExpression' ? keyOf(c) : c.name) && n.arguments.length) {
      const m = this.expr(n.arguments[0], scope, depth + 1);
      if (m.whole) return m;
      this.holes.length = was;
    }
    const f = this.expr(c, scope, depth + 1);
    const args = () => n.arguments.map((a) => this.arg(a, scope, depth + 1));
    if (f.dep) {
      const list = args();
      const s = `${n.type === 'NewExpression' ? `new ${/[(\s]/.test(f.s) ? `(${f.s})` : f.s}` : f.s}(${list.map((a) => a.s).join(', ')})`;
      return { s, holes: f.holes || list.some((a) => a.holes), dep: f.dep, calls: true, list, callee: f.holes ? null : f.s };
    }
    this.holes.length = was;
    const lib = c.type === 'MemberExpression' && this.src.slice(c.start, c.end);
    if (/^path\.(posix\.)?(join|resolve)$/.test(lib)) {
      const list = args();
      if (list.every((a) => !a.holes)) return { s: `[${list.map((a) => a.s).join(', ')}].join('/')`, holes: false, dep: null };
      this.holes.length = was;
    }
    if (lib === 'process.cwd') return { s: 'process.cwd()', holes: false, dep: null };
    if (c.type === 'Identifier' && !lookup(scope, c.name) && (MADE.has(c.name) || /^(String|Number|Boolean)$/.test(c.name))) {
      const list = args();
      if (list.every((a) => !a.holes)) return { s: `${n.type === 'NewExpression' ? 'new ' : ''}${c.name}(${list.map((a) => a.s).join(', ')})`, holes: false, dep: null };
      this.holes.length = was;
    }
    return this.hole(n, scope);
  }

  trim(src, callee) {
    const pre = [];
    let text = src;
    for (const p of this.pre.slice().reverse()) if (new RegExp(`(?<![\\w$.])${p[0]}(?![\\w$])`).test(text)) { pre.unshift(p); text += `\n${p[1]}`; }
    const kept = this.mods.map((m, i) => i).filter((i) => new RegExp(`\\$${i}(?!\\d)`).test(text));
    const again = (x) => x.replace(/\$(\d+)/g, (m, i) => (kept.includes(+i) ? `$${kept.indexOf(+i)}` : m));
    return { src: again(src), pre: pre.map(([name, x]) => [name, again(x)]), mods: kept.map((i) => this.mods[i]), callee: callee ? again(callee) : null };
  }

  site({ node, scope }) {
    this.begin();
    const v = this.expr(node, scope);
    if (!v.dep || !v.calls) return null;
    const spec = v.dep;
    const at = this.holes.map((h, i) => (v.list || []).findIndex((a) => a.s === `given[${i}]`));
    const c = bare(node.callee);
    const named = c.type === 'MemberExpression' ? keyOf(c) : c.type === 'Identifier' ? c.name : null;
    const handed = this.holes.length && this.holes.every((h) => h.kind === 'req' || h.kind === 'res');
    if (!handed) for (const h of this.holes) if (h.kind === 'req' || h.kind === 'res') h.kind = 'any';
    return { spec, ...this.trim(v.s, v.callee), waits: this.waits, called: /^[\w$]+$/.test(named || '') ? named : nameOf(spec).replace(/^.*\//, ''),
      holes: this.holes.map((h, i) => ({ text: h.text, kind: h.kind, outside: h.outside, at: at[i] })), kept: !this.dropped.has(node) };
  }
}

function homeOf(file, name) {
  for (let d = path.dirname(file); ; d = path.dirname(d)) {
    const p = path.join(d, 'node_modules', name);
    if (fs.existsSync(path.join(p, 'package.json'))) return real(p);
    if (path.dirname(d) === d) return null;
  }
}

function entryOf(file, spec) {
  const name = nameOf(spec);
  const dir = homeOf(file, name);
  if (!dir) return null;
  try { return real(Module.createRequire(file).resolve(spec)); } catch (e) {}
  if (spec === name) { try { return locate(dir).entry; } catch (e) { return null; } }
  const sub = `.${spec.slice(name.length)}`;
  let pkg = {};
  try { pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); } catch (e) {}
  const at = pkg.exports && pickExport(pkg.exports[sub]);
  return [at, sub, `${sub}.js`, `${sub}.mjs`, `${sub}/index.js`].filter(Boolean).map((x) => path.join(dir, x)).find((p) => fs.existsSync(p) && fs.statSync(p).isFile()) || null;
}

function read(project) {
  const root = real(path.resolve(project));
  const out = { root, files: 0, unread: [], missing: new Map(), sites: [], fixed: new Map() };
  const seen = new Map(), names = new Set(), entries = new Map();
  let own = null;
  try { own = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).name; } catch (e) {}
  for (const file of sources(root)) {
    const rel = path.relative(root, file).replace(/\\/g, '/');
    let code;
    try { code = readable(file); out.files++; } catch (e) { out.unread.push({ file: rel, why: String(e.message).split('\n')[0].slice(0, 100) }); continue; }
    const reader = new Reader(code.src, survey(code.ast));
    for (const c of reader.calls) {
      const s = reader.site(c);
      if (!s) continue;
      const name = nameOf(s.spec);
      if (name === own) continue;
      const line = code.line(c.node.start);
      const at = { file: rel, line, text: code.src.slice(c.node.start, c.node.end).replace(/\s+/g, ' ').slice(0, 160) };
      const found = s.mods.map((spec) => {
        const k = `${path.dirname(file)}|${spec}`;
        if (!entries.has(k)) entries.set(k, entryOf(file, spec));
        return entries.get(k);
      });
      const lost = s.mods.find((m, i) => !found[i]);
      if (lost) { out.missing.set(nameOf(lost), at); continue; }
      if (!s.holes.length && !s.kept) { out.fixed.set(name, [...(out.fixed.get(name) || []), at]); continue; }
      const key = JSON.stringify([s.src, s.pre, found, s.holes.map((h) => h.kind)]);
      const twin = seen.get(key);
      if (twin) { twin.places.push(at); for (let i = 0; i < s.holes.length; i++) if (s.holes[i].outside && !twin.holes[i].outside) twin.holes[i] = s.holes[i]; continue; }
      let as = `${s.called}(${rel}:${line})`.replace(/\|/g, '_');
      if (names.has(as)) as = `${s.called}(${rel}:${line}:${c.node.start})`.replace(/\|/g, '_');
      names.add(as);
      const site = { ...s, name, as, dir: homeOf(file, name), mods: s.mods.map((spec, i) => ({ spec, file: found[i] })), places: [at], many: s.holes.length > MAX_HOLES };
      seen.set(key, site);
      out.sites.push(site);
    }
  }
  return out;
}

function closure(dir) {
  const out = new Set([dir]);
  for (const d of out) {
    let pkg = {};
    try { pkg = JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8')); } catch (e) { continue; }
    for (const name of Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies })) {
      const at = homeOf(path.join(d, 'package.json'), name);
      if (at) out.add(at);
    }
  }
  return [...out];
}

const isEsm = (file) => {
  if (/\.mjs$/.test(file)) return true;
  if (/\.cjs$/.test(file)) return false;
  for (let d = path.dirname(file); path.dirname(d) !== d; d = path.dirname(d)) {
    const p = path.join(d, 'package.json');
    if (fs.existsSync(p)) { try { return JSON.parse(fs.readFileSync(p, 'utf8')).type === 'module'; } catch (e) { return false; } }
  }
  return false;
};

const dflt = (m) => (m && (m.__esModule || m[Symbol.toStringTag] === 'Module') && m.default !== undefined ? m.default : m);

function compile(site, mods) {
  const ids = site.mods.map((m, i) => `$${i}`);
  const pre = site.pre.map(([name, s]) => `const ${name} = ${s};\n`).join('');
  const body = `return (async () => {\n${pre}return Object.assign(${site.waits ? 'async ' : ''}(given, cb) => ${site.src}, { callee: () => ${site.callee || 'null'} });\n})();`;
  return new Function(...ids, 'dflt', 'require', 'cb', body)(...mods, dflt, require, () => {});
}

const textOf = (v) => (typeof v === 'string' ? v : String(JSON.stringify(v)));
function given(site, shape, bytes) {
  const text = () => Buffer.from(bytes).toString('utf8');
  if (shape === 'str') return [text()];
  if (shape === 'buf') return [Buffer.from(bytes)];
  if (shape === 'json') return [JSON.parse(text())];
  const list = shape === 'multi' ? text().split('\0') : JSON.parse(text());
  if (!Array.isArray(list)) throw new SyntaxError('not an argument list');
  return site.holes.map((h, i) => {
    const v = i < list.length ? list[i] : shape === 'multi' ? list[0] : undefined;
    return h.kind === 'text' ? textOf(v) : h.kind === 'bytes' ? Buffer.from(textOf(v)) : v;
  });
}

function shapes(site) {
  const kinds = site.holes.map((h) => h.kind);
  if (!kinds.length || site.many) return [];
  if (/^re[qs]$/.test(kinds[0])) return ['http'];
  if (kinds.length === 1) return { text: ['str'], bytes: ['buf'], any: ['str', 'json', 'buf'] }[kinds[0]];
  return ['args', 'multi'];
}

const GIVEN = {
  str: () => ["const given = [bytes.toString('utf8')];"],
  buf: () => ['const given = [bytes];'],
  json: () => ['const given = [JSON.parse(bytes)];'],
  args: (site) => ['const given = JSON.parse(bytes);', ...sorted(site)],
  multi: (site) => ["const given = bytes.toString('utf8').split('\\0');", `while (given.length < ${site.holes.length}) given.push(given[0]);`, ...sorted(site)],
};
const sorted = (site) => {
  const text = site.holes.flatMap((h, i) => (h.kind === 'any' ? [] : [i]));
  return text.length ? [`for (const i of [${text.join(', ')}]) given[i] = typeof given[i] === 'string' ? given[i] : String(JSON.stringify(given[i]));`,
    ...site.holes.flatMap((h, i) => (h.kind === 'bytes' ? [`given[${i}] = Buffer.from(given[${i}]);`] : []))] : [];
};

function script(site, pkg, shape, hex) {
  const taken = new Set([...TAKEN, 'middleware', 'server', ...site.pre.map((p) => p[0])]);
  const ids = site.mods.map((m) => {
    let id = m.spec.replace(/^@/, '').replace(/[^\w$]+(\w?)/g, (x, c) => c.toUpperCase()).replace(/^\d/, '_$&');
    while (taken.has(id)) id += '_';
    taken.add(id);
    return id;
  });
  const own = (s) => s.replace(/\$(\d+)(?=[.)([\s]|$)/g, (m, i) => ids[i] || m);
  const src = own(site.src);
  const all = [src, ...site.pre.map((p) => own(p[1]))].join('\n');
  const head = [`// npm i ${pkg.name}${pkg.version ? `@${pkg.version}` : ''} && node repro.mjs`, ...site.places.slice(0, 3).map((p) => `// ${p.file}:${p.line}  ${p.text}`), "import { createRequire } from 'node:module';", 'const require = createRequire(import.meta.url);',
    ...site.mods.map((m, i) => (isEsm(m.file) ? `const ${ids[i]} = await import(${JSON.stringify(m.spec)});` : `const ${ids[i]} = require(${JSON.stringify(m.spec)});`))];
  if (/\bdflt\(/.test(all)) head.push("const dflt = (m) => (m && (m.__esModule || m[Symbol.toStringTag] === 'Module') && m.default !== undefined ? m.default : m);");
  if (/\bcb\b/.test(all)) head.push('const cb = () => {};');
  for (const [name, s] of site.pre) head.push(`const ${name} = ${own(s)};`);
  head.push(`const bytes = Buffer.from('${hex}', 'hex');`);
  if (shape === 'http') return { head, middleware: site.holes.length ? `(req, res, next) => ${src.replace(/given\[(\d)\]/g, (m, i) => site.holes[i].kind).replace(/\bcb\b/g, 'next')}` : `await ${src}` };
  return [...head, ...GIVEN[shape](site), `console.log('result:', await ${src});`].join('\n') + '\n';
}

const siteOf = (sites, mode) => (sites || []).find((s) => mode.startsWith(s.as) && /^(@\w+)?\|\w+$/.test(mode.slice(s.as.length)));

module.exports = { isEsm, stripped, read, siteOf, closure, compile, given, shapes, script };
