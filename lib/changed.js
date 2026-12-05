'use strict';
const fs = require('fs');
const path = require('path');
const { parse } = require('./instrument');

const MAX_EDITS = 1500;
const MAX_DIST = 5;

function changedLines(a, b) {
  const out = new Set();
  let s = 0;
  while (s < a.length && s < b.length && a[s] === b[s]) s++;
  let ea = a.length, eb = b.length;
  while (ea > s && eb > s && a[ea - 1] === b[eb - 1]) { ea--; eb--; }
  const A = a.slice(s, ea), B = b.slice(s, eb);
  const N = A.length, M = B.length;
  if (!N && !M) return out;
  const all = () => { for (let i = s; i < eb; i++) out.add(i); if (N && eb < b.length) out.add(eb); return out; };
  if (!N || !M) return all();
  const off = N + M;
  const V = new Int32Array(2 * off + 2);
  const trace = [];
  let done = -1;
  for (let d = 0; d <= Math.min(off, MAX_EDITS) && done < 0; d++) {
    trace.push(V.slice(off - d, off + d + 1));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && V[off + k - 1] < V[off + k + 1]) ? V[off + k + 1] : V[off + k - 1] + 1;
      let y = x - k;
      while (x < N && y < M && A[x] === B[y]) { x++; y++; }
      V[off + k] = x;
      if (x >= N && y >= M) { done = d; break; }
    }
  }
  if (done < 0) return all();
  let x = N, y = M;
  for (let d = done; d > 0; d--) {
    const v = trace[d];
    const at = (k) => v[k + d];
    const k = x - y;
    const prev = k === -d || (k !== d && at(k - 1) < at(k + 1)) ? k + 1 : k - 1;
    const px = at(prev), py = px - prev;
    out.add(Math.min(s + py, b.length - 1));
    x = px; y = py;
  }
  return out;
}

const splitLines = (src) => src.split(/\r?\n/).map((l) => l.trim());

function nameOf(fn, parent) {
  if (fn.id && fn.id.name) return fn.id.name;
  if (!parent) return '<anonymous>';
  const key = (k) => !k ? null : k.type === 'Identifier' || k.type === 'PrivateIdentifier' ? k.name : k.type === 'Literal' ? String(k.value) : null;
  if (parent.type === 'VariableDeclarator') return key(parent.id) || '<anonymous>';
  if (parent.type === 'Property' || parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') return key(parent.key) || '<anonymous>';
  if (parent.type === 'AssignmentExpression') {
    const l = parent.left;
    if (l.type === 'Identifier') return l.name;
    if (l.type === 'MemberExpression') {
      const obj = l.object.type === 'Identifier' ? l.object.name : l.object.type === 'MemberExpression' && !l.object.computed ? key(l.object.property) : null;
      const prop = key(l.property);
      if (prop === null) return obj || '<anonymous>';
      return l.computed ? `${obj || ''}[${prop}]` : obj && obj !== 'exports' && obj !== 'prototype' ? `${obj}.${prop}` : prop;
    }
  }
  return '<anonymous>';
}

function shape(src) {
  const ast = parse(src);
  const regions = [];
  const fns = [];
  const stack = [];
  const region = (n, end) => regions.push({ start: n.start, end: end === undefined ? n.end : end });
  const go = (n, parent) => {
    let fn = null;
    switch (n.type) {
      case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression':
        fn = { name: nameOf(n, parent), start: n.start, end: n.end, body: n.body.start, calls: new Set() };
        fns.push(fn);
        region(n.body);
        break;
      case 'IfStatement': region(n.consequent); if (n.alternate) region(n.alternate); break;
      case 'ForStatement': case 'ForInStatement': case 'ForOfStatement': case 'WhileStatement': case 'DoWhileStatement': region(n.body); break;
      case 'CatchClause': region(n.body); break;
      case 'ConditionalExpression': region(n.consequent); region(n.alternate); break;
      case 'LogicalExpression': region(n.right); break;
      case 'SwitchCase': if (n.consequent.length) region(n.consequent[0], n.consequent[n.consequent.length - 1].end); break;
      case 'CallExpression': case 'NewExpression': {
        const c = n.callee;
        const name = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && !c.computed && c.property.type === 'Identifier' ? c.property.name : null;
        if (name && stack.length) stack[stack.length - 1].calls.add(name);
        break;
      }
      case 'ImportDeclaration': case 'ExportAllDeclaration': return;
    }
    if (fn) stack.push(fn);
    for (const k of Object.keys(n)) {
      if (k === 'type' || k === 'start' || k === 'end') continue;
      const v = n[k];
      if (Array.isArray(v)) { for (const x of v) if (x && typeof x.type === 'string') go(x, n); }
      else if (v && typeof v.type === 'string') go(v, n);
    }
    if (fn) stack.pop();
  };
  go(ast, null);
  return { regions, fns };
}

function lineStarts(src) {
  const l = [0];
  for (let k = 0; k < src.length; k++) if (src.charCodeAt(k) === 10) l.push(k + 1);
  return l;
}

function lineOf(starts, pos) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= pos) lo = mid; else hi = mid - 1; }
  return lo + 1;
}

function packageRoot(file) {
  for (let d = path.dirname(file), i = 0; i < 12; d = path.dirname(d), i++) {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8'));
      if (pkg.name) return { dir: d, name: pkg.name, version: pkg.version };
    } catch (e) {}
    if (path.dirname(d) === d) break;
  }
  return null;
}

function oldRoot(given, name) {
  const named = (d) => { try { return JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8')).name === name; } catch (e) { return false; } };
  for (const d of [given, path.join(given, 'node_modules', name), path.join(given, name), path.join(given, 'package')]) if (named(d)) return d;
  return null;
}

const SOURCE = /\.(c|m)?js$/;
function sources(dir, depth = 0, out = []) {
  let list;
  try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return out; }
  for (const e of list) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (depth < 8 && e.name !== 'node_modules' && e.name !== '.git') sources(p, depth + 1, out); }
    else if (SOURCE.test(e.name)) out.push(p);
  }
  return out;
}

function map(oldGiven, edgeStarts) {
  const files = [...edgeStarts.keys()];
  const out = { files: {}, blocks: [], fns: [], unwatched: [], missing: [], roots: [], same: 0 };
  const rootOf = new Map();
  for (const f of files) {
    const r = packageRoot(f);
    if (!r || rootOf.has(r.dir)) continue;
    const old = oldRoot(path.resolve(oldGiven), r.name);
    rootOf.set(r.dir, old);
    if (old) out.roots.push({ name: r.name, version: r.version, now: r.dir, old, oldVersion: packageRoot(path.join(old, 'package.json')).version });
    else out.missing.push(r.name);
  }

  const shapes = new Map();
  const changed = new Map();
  const byName = new Map();
  for (const f of files) {
    const r = packageRoot(f);
    const old = r && rootOf.get(r.dir);
    if (!old) continue;
    const src = fs.readFileSync(f, 'utf8');
    const prior = path.join(old, path.relative(r.dir, f));
    let lines;
    if (!fs.existsSync(prior)) lines = null;
    else {
      const was = fs.readFileSync(prior, 'utf8');
      if (was === src) { out.same++; continue; }
      lines = changedLines(splitLines(was), splitLines(src));
      if (!lines.size) { out.same++; continue; }
    }
    let sh;
    try { sh = shape(src); } catch (e) { continue; }
    shapes.set(f, sh);
    changed.set(f, { lines, starts: lineStarts(src) });
    for (const fn of sh.fns) { fn.file = f; if (!byName.has(fn.name)) byName.set(fn.name, []); byName.get(fn.name).push(fn); }
  }

  const near = new Map();
  for (const [f, { lines, starts }] of changed) {
    const sh = shapes.get(f);
    const ids = new Map();
    edgeStarts.get(f).forEach((p, i) => { if (!ids.has(p)) ids.set(p, []); ids.get(p).push(i); });
    const blocks = new Set();
    const src = fs.readFileSync(f, 'utf8');
    const at = lines ? [...lines].map((i) => {
      const p = starts[Math.min(i, starts.length - 1)];
      const m = /\S/.exec(src.slice(p, p + 400));
      return m ? p + m.index : p;
    }) : sh.regions.map((g) => g.start);
    if (lines) {
      for (const i of lines) {
        const from = starts[Math.min(i, starts.length - 1)], to = i + 1 < starts.length ? starts[i + 1] : src.length;
        for (const g of sh.regions) if (g.start >= from && g.start < to) for (const k of ids.get(g.start) || []) blocks.add(k);
      }
    }
    for (const p of at) {
      let best = null;
      for (const g of sh.regions) if (g.start <= p && p < g.end && (!best || g.end - g.start < best.end - best.start)) best = g;
      if (!best) continue;
      for (const i of ids.get(best.start) || []) blocks.add(i);
      for (const fn of sh.fns) if (fn.start <= p && p < fn.end) near.set(fn, 1);
    }
    const local = out.files[f] = { blocks: [...blocks], watch: [] };
    const seen = new Set();
    for (const i of local.blocks) {
      const p = edgeStarts.get(f)[i];
      const fn = sh.fns.filter((x) => x.start <= p && p < x.end).sort((x, y) => (x.end - x.start) - (y.end - y.start))[0];
      const line = lineOf(starts, p);
      const key = `${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.blocks.push({ file: f, edge: i, line, fn: fn ? fn.name : '<top level>' });
    }
  }

  const callers = new Map();
  for (const sh of shapes.values()) for (const fn of sh.fns) for (const c of fn.calls) { if (!callers.has(c)) callers.set(c, []); callers.get(c).push(fn); }
  let ring = [...near.keys()];
  for (let d = 2; d <= MAX_DIST && ring.length; d++) {
    const next = [];
    for (const fn of ring) {
      for (const up of (fn.name !== '<anonymous>' && callers.get(fn.name)) || []) if (!near.has(up)) { near.set(up, d); next.push(up); }
    }
    ring = next;
  }
  for (const [fn, d] of near) {
    const ids = edgeStarts.get(fn.file);
    const i = ids ? ids.indexOf(fn.body) : -1;
    if (i < 0) continue;
    const local = out.files[fn.file] || (out.files[fn.file] = { blocks: [], watch: [] });
    local.watch.push([i, d]);
    if (d === 1) out.fns.push(fn.name);
  }
  return out;
}

function unwatched(m, watched) {
  const out = [];
  const seen = new Set([...watched].map((f) => path.resolve(f)));
  for (const r of m.roots) {
    for (const f of sources(r.now)) {
      if (seen.has(path.resolve(f)) || /\.min\.js$/.test(f)) continue;
      const prior = path.join(r.old, path.relative(r.now, f));
      let now, was = null;
      try { now = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
      try { was = fs.readFileSync(prior, 'utf8'); } catch (e) {}
      if (was === now) continue;
      const n = was === null ? null : changedLines(splitLines(was), splitLines(now)).size;
      if (n === 0) continue;
      out.push({ file: path.relative(r.now, f).replace(/\\/g, '/'), lines: n });
    }
  }
  return out;
}

async function loadOld(file, list) {
  const Module = require('module');
  const { real } = require('./packages');
  const roots = list.map((r) => ({ now: real(r.now), old: r.old }));
  const swap = (p) => {
    for (const r of roots) {
      if (p !== r.now && !p.startsWith(r.now + path.sep)) continue;
      const o = r.old + p.slice(r.now.length);
      if (fs.existsSync(o)) return o;
    }
    return p;
  };
  const key = require.resolve(file);
  const m = new Module(key, module);
  m.filename = key;
  m.paths = Module._nodeModulePaths(path.dirname(key));
  m.require = function (id) { return Module._load(swap(Module._resolveFilename(id, m)), m, false); };
  m._compile(fs.readFileSync(key, 'utf8'), key);
  const t = m.exports;
  if (t.setup) await t.setup();
  return { target: t, run: (bytes, mode) => t.run(bytes, mode) };
}

module.exports = { changedLines, shape, map, unwatched, packageRoot, oldRoot, loadOld };
