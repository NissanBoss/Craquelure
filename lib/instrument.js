'use strict';
let acorn = null;
try { acorn = require('./vendor/acorn'); } catch (e) {}

const TYPED = { Int8Array: 1, Uint8Array: 1, Uint8ClampedArray: 1, Int16Array: 2, Uint16Array: 2, Int32Array: 4, Uint32Array: 4, Float32Array: 4, Float64Array: 8, BigInt64Array: 8, BigUint64Array: 8, ArrayBuffer: 1, SharedArrayBuffer: 1, Array: 8 };
const SIZED = new Set(['repeat', 'padStart', 'padEnd']);
const MATCHES = new Set(['test', 'exec', 'match', 'matchAll', 'replace', 'replaceAll', 'split', 'search']);
const CMP = { '===': 'eq', '!==': 'ne', '==': 'leq', '!=': 'lne', '<': 'lt', '>': 'gt', '<=': 'le', '>=': 'ge' };
const EXACT = new Set(['eq', 'ne', 'leq', 'lne']);
const MAX_CMPS = 1 << 16;

function parse(src, sourceType) {
  const opts = { ecmaVersion: 'latest', allowHashBang: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: sourceType === 'module', allowSuperOutsideMethod: true, locations: false };
  if (sourceType) return acorn.parse(src, { ...opts, sourceType });
  try { return acorn.parse(src, { ...opts, sourceType: 'script' }); }
  catch (e) { return acorn.parse(src, { ...opts, sourceType: 'module' }); }
}

function walk(node, visit, parent, key) {
  if (visit(node, parent, key) === false) return;
  for (const k of Object.keys(node)) {
    if (k === 'type' || k === 'start' || k === 'end') continue;
    const v = node[k];
    if (Array.isArray(v)) { for (const x of v) if (x && typeof x.type === 'string') walk(x, visit, node, k); }
    else if (v && typeof v.type === 'string') walk(v, visit, node, k);
  }
}

function dull(n) {
  if (n.type === 'Literal') return n.value === null || typeof n.value === 'boolean';
  if (n.type === 'UnaryExpression') return n.operator === 'typeof' || n.operator === 'void';
  return n.type === 'Identifier' && n.name === 'undefined';
}

function mayStop(n) {
  if (n.type === 'MemberExpression') return n.optional || mayStop(n.object);
  return n.type === 'CallExpression' && (n.optional || mayStop(n.callee));
}

class Table {
  constructor() { this.edges = 0; this.cmps = 0; this.files = []; this.sites = []; this.cases = []; this.tokens = new Set(); }
}

function instrument(src, file, table, opt = {}) {
  if (!acorn) return null;
  const ast = parse(src, opt.sourceType);
  const ins = [];
  let order = 0;
  const first = table.edges;
  const firstCmp = table.cmps;
  const starts = [];
  const limit = opt.maxEdges || 1 << 18;
  const cmp = () => table.cmps < MAX_CMPS ? `,${table.cmps++}` : '';
  const add = (pos, text, after) => ins.push({ pos, text, after: !!after, order: order++ });
  const bump = (pos) => { if (table.edges >= limit) return null; starts.push(pos); return `__fzc[${table.edges++}]++`; };
  const site = (node, what) => { table.sites.push({ file, pos: node.start, what }); return table.sites.length - 1; };

  const wrapExpr = (n) => { const b = bump(n.start); if (b) { add(n.start, `(${b},(`); add(n.end, '))', true); } };
  const wrapStmt = (n) => {
    const b = bump(n.start);
    if (!b) return;
    if (n.type === 'BlockStatement') add(n.start + 1, `${b};`);
    else { add(n.start, `{${b};`); add(n.end, '}', true); }
  };
  const wrapLoop = (n) => {
    const b = bump(n.start);
    if (!b) return;
    const guard = `if(${b}>31)__fzk.stuck(${table.edges - 1});`;
    if (n.type === 'BlockStatement') add(n.start + 1, guard);
    else { add(n.start, `{${guard}`); add(n.end, '}', true); }
  };
  const directivesEnd = (body, from) => {
    let p = from;
    for (const s of body) { if (s.directive === undefined) break; p = s.end; }
    return p;
  };
  const fnBody = (b) => {
    const p = directivesEnd(b.body, b.start + 1);
    const t = bump(b.start);
    if (t) add(p, `;${t};`);
  };
  const call = (n, name, extra) => { if (n.type === 'SequenceExpression') return; add(n.start, `${name}(`); add(n.end, `${extra || ''})`, true); };

  walk(ast, (n, parent, key) => {
    switch (n.type) {
      case 'FunctionDeclaration': case 'FunctionExpression': fnBody(n.body); break;
      case 'ArrowFunctionExpression': if (n.body.type === 'BlockStatement') fnBody(n.body); else wrapExpr(n.body); break;
      case 'IfStatement':
        if (!n.alternate) { const b = bump(n.end); if (b) add(n.end, ` else{${b};}`, true); }
        wrapStmt(n.consequent);
        if (n.alternate) wrapStmt(n.alternate);
        break;
      case 'ForStatement': case 'ForInStatement': case 'ForOfStatement': case 'WhileStatement': case 'DoWhileStatement': wrapLoop(n.body); break;
      case 'CatchClause': { const b = bump(n.body.start); if (b) add(n.body.start + 1, `${b};`); break; }
      case 'ConditionalExpression': wrapExpr(n.consequent); wrapExpr(n.alternate); break;
      case 'LogicalExpression': wrapExpr(n.right); break;
      case 'SwitchStatement': {
        const lits = n.cases.filter((c) => c.test && c.test.type === 'Literal').map((c) => c.test.value).filter((v) => typeof v === 'string' || typeof v === 'number');
        for (const c of n.cases) if (c.consequent.length) { const b = bump(c.consequent[0].start); if (b) add(c.consequent[0].start, `${b};`); }
        if (lits.length) { table.cases.push(lits); call(n.discriminant, '__fzk.sw', `,${table.cases.length - 1}${cmp()}`); }
        break;
      }
      case 'BinaryExpression': {
        const name = CMP[n.operator];
        if (!name || dull(n.left) || dull(n.right) || n.left.type === 'PrivateIdentifier') break;
        if (n.left.type === 'Literal' && n.right.type === 'Literal') break;
        const between = src.slice(n.left.end, n.right.start);
        const at = between.lastIndexOf(n.operator);
        if (at < 0 || /\/[/*]/.test(between)) break;
        add(n.start, `__fzk.${name}(`);
        ins.push({ pos: n.left.end + at, text: ',', cut: n.operator.length, after: false, order: order++ });
        add(n.end, `${EXACT.has(name) ? cmp() : ''})`, true);
        break;
      }
      case 'NewExpression': case 'CallExpression': {
        const c = n.callee;
        const a = n.arguments;
        if (a.length && a[0].type === 'SpreadElement') break;
        if (c.type === 'Identifier' && TYPED[c.name] && (n.type === 'NewExpression' || c.name === 'Array') && a.length === 1 && a[0].type !== 'Literal') call(a[0], '__fzk.size', `,${TYPED[c.name]},${site(n, `new ${c.name}`)}`);
        else if (c.type === 'Identifier' && c.name === 'Function' && a.length && a[a.length - 1].type !== 'SpreadElement') call(a[a.length - 1], '__fzk.code', `,${site(n, 'Function')}`);
        else if (c.type === 'Identifier' && c.name === 'eval' && n.type === 'CallExpression' && a.length === 1) call(a[0], '__fzk.code', `,${site(n, 'eval')}`);
        else if (c.type === 'Identifier' && c.name === 'RegExp' && a.length && a[0].type !== 'Literal') call(a[0], '__fzk.re', `,${site(n, 'RegExp')}`);
        else if (c.type === 'MemberExpression' && !c.computed && n.type === 'CallExpression' && a.length) {
          if (c.object.type === 'Identifier' && c.object.name === 'Buffer' && /^alloc/.test(c.property.name) && a[0].type !== 'Literal') call(a[0], '__fzk.size', `,1,${site(n, `Buffer.${c.property.name}`)}`);
          else if (SIZED.has(c.property.name) && a[0].type !== 'Literal') call(a[0], '__fzk.size', `,1,${site(n, c.property.name)}`);
          else if (MATCHES.has(c.property.name) && c.property.type === 'Identifier' && !n.optional && !c.optional && c.object.type !== 'Super' && c.object.type !== 'SequenceExpression' && a[0].type !== 'SequenceExpression' && !mayStop(c.object)) { call(c.object, '__fzk.rs'); call(a[0], '__fzk.rr'); }
        }
        break;
      }
      case 'Literal':
        if (typeof n.value === 'string' && n.value.length > 1 && n.value.length <= 40 && parent.type !== 'ImportDeclaration' && parent.type !== 'ExpressionStatement') table.tokens.add(n.value);
        if (n.regex) table.tokens.add(n.value instanceof RegExp ? n.value : new RegExp(''));
        break;
      case 'Property': case 'MemberExpression':
        if (key !== 'callee' && !n.computed) {
          const k = n.type === 'Property' ? n.key : n.property;
          if (k && k.type === 'Identifier' && k.name.length > 1 && k.name.length <= 24) table.tokens.add(k.name);
        }
        break;
      case 'ImportDeclaration': case 'ExportAllDeclaration': return false;
      case 'ImportExpression': if (n.source.type !== 'Literal') call(n.source, '__fzk.load', `,${site(n, 'import')}`); break;
    }
    return undefined;
  }, null, null);

  table.files.push({ file, first, count: table.edges - first, starts, firstCmp });

  ins.sort((x, y) => x.pos - y.pos || (x.after === y.after ? (x.after ? y.order - x.order : x.order - y.order) : x.after ? -1 : 1));
  let out = '', end = '';
  let p = 0;
  for (const i of ins) {
    const last = i.pos > p ? src[i.pos - 1] : end;
    const glued = /[\w$]/.test(last) && /^[\w$]/.test(i.text);
    out += src.slice(p, i.pos) + (glued ? ' ' : '') + i.text;
    end = i.text ? i.text[i.text.length - 1] : last;
    p = i.pos + (i.cut || 0);
  }
  return out + src.slice(p);
}

module.exports = { instrument, parse, walk, Table, available: () => !!acorn };
