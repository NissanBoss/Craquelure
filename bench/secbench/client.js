'use strict';
const fs = require('fs');
const path = require('path');
const { parse, walk } = require('../../lib/instrument');

const [, , test, out] = process.argv;
const PAYLOAD = /__proto__|constructor|prototype|pollut|touch |\$\(|&&|;\s*\w|\|\||\.\.\/|require\(|process\.|child_process|exec|payload/i;
const src = fs.readFileSync(test, 'utf8');
const ast = parse(src);
const swaps = [];

const outside = (n) => {
  let yes = false, asks = false;
  walk(n, (x) => {
    if (x.type === 'Literal' && typeof x.value === 'string' && (PAYLOAD.test(x.value) || x.value.length > 40)) yes = true;
    if (x.type === 'TemplateElement' && PAYLOAD.test(x.value.raw)) yes = true;
    if (x.type === 'CallExpression' && x.callee.type === 'MemberExpression' && ['repeat', 'join', 'padEnd', 'padStart'].includes(x.callee.property.name)) yes = true;
    if (x.type === 'CallExpression' && x.callee.name === 'genstr') yes = true;
    if (/Function/.test(x.type) || (x.type === 'CallExpression' && x.callee.name === 'require')) asks = true;
  });
  return yes && !asks;
};
const swap = (n) => { if (n && outside(n)) { swaps.push(n); return true; } return false; };

walk(ast, (n) => {
  if (n.type === 'CallExpression' && n.callee.type === 'Identifier' && /^(require|expect|genstr)$/.test(n.callee.name)) return false;
  if (n.type === 'VariableDeclarator' && swap(n.init)) return false;
  if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier' && swap(n.right)) return false;
  if (n.type === 'CallExpression' || n.type === 'NewExpression') for (const a of n.arguments) swap(a);
  return !swaps.includes(n);
});

let text = src, i = 0;
for (const n of [...new Set(swaps)].filter((n) => !swaps.some((x) => x !== n && x.start <= n.start && x.end >= n.end)).sort((a, b) => b.start - a.start)) text = `${text.slice(0, n.start)}req.body.v${i++}${text.slice(n.end)}`;
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, 'package.json'), '{"name":"client","version":"1.0.0"}\n');
fs.writeFileSync(path.join(out, 'app.js'), text);
