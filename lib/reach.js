'use strict';
const { parse, walk } = require('./instrument');
const { lineStarts, lineAt } = require('./edges');

const LOOPS = new Set(['ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement']);
const brief = (s) => { const t = s.replace(/\s+/g, ' ').trim(); return t.length > 90 ? `${t.slice(0, 87)}...` : t; };

function nameOf(fn, parent, src) {
  if (fn.id) return fn.id.name;
  if (!parent) return null;
  if (parent.type === 'VariableDeclarator') return src.slice(parent.id.start, parent.id.end);
  if (parent.type === 'AssignmentExpression') return src.slice(parent.left.start, parent.left.end);
  if (/^(Property|MethodDefinition|PropertyDefinition)$/.test(parent.type)) return src.slice(parent.key.start, parent.key.end);
  return null;
}

function regions(src) {
  const out = [];
  const code = (n) => src.slice(n.start, n.end);
  walk(parse(src), (n, parent) => {
    const add = (node, kind, text, at = node.start) => out.push({ at, from: node.start, to: node.end, kind, text: brief(text) });
    if (/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) {
      const name = nameOf(n, parent, src);
      add(n.body, name ? 'function' : 'callback', name || code(n).split('\n')[0]);
    } else if (n.type === 'IfStatement') {
      add(n.consequent, 'branch', `if (${code(n.test)})`);
      if (n.alternate && n.alternate.type !== 'IfStatement') add(n.alternate, 'branch', `else of if (${code(n.test)})`);
    } else if (LOOPS.has(n.type)) add(n.body, 'loop', src.slice(n.start, n.type === 'DoWhileStatement' ? n.start + 2 : n.body.start));
    else if (n.type === 'CatchClause') add(n.body, 'catch', src.slice(n.start, n.body.start));
    else if (n.type === 'SwitchCase' && n.consequent.length) add({ start: n.consequent[0].start, end: n.end }, 'branch', n.test ? `case ${code(n.test)}` : 'default');
    else if (n.type === 'ConditionalExpression') { add(n.consequent, 'value', `${code(n.test)} ? this : ...`); add(n.alternate, 'value', `${code(n.test)} ? ... : this`); }
    else if (n.type === 'LogicalExpression') add(n.right, 'value', `${code(n.left)} ${n.operator} this`);
  }, null, null);
  return out;
}

function shut(src, starts, ran) {
  const list = regions(src).sort((a, b) => a.from - b.from || b.to - a.to);
  const hit = new Set(starts.filter((_, i) => ran(i)));
  const known = new Set(starts);
  const cold = [...new Set(starts)].filter((p) => !hit.has(p));
  const lines = lineStarts(src);
  const open = [], out = [];
  let called = 0, functions = 0;
  for (const r of list) {
    if (!known.has(r.at)) continue;
    while (open.length && open[open.length - 1].to <= r.from) open.pop();
    const ok = hit.has(r.at);
    if (r.kind === 'function') { functions++; if (ok) called++; }
    if (!ok && (!open.length || open[open.length - 1].ok)) out.push({ line: lineAt(lines, r.from), kind: r.kind, text: r.text, blocks: cold.filter((p) => p >= r.from && p < r.to).length });
    open.push({ to: r.to, ok });
  }
  return { list: out, called, functions };
}

module.exports = { shut };
