'use strict';
const fs = require('fs');
const path = require('path');
const Module = require('module');
const { Readable } = require('stream');
const { fileURLToPath, pathToFileURL } = require('url');
const { K, begin, within, owner } = require('./probe');
const { CANARY } = require('./payloads');
const { commands } = require('./packages');
const { isEsm } = require('./uses');

const COUNTS = new Set(['exec', 'cmd', 'arg', 'code', 'sql', 'pollution']);
const SLOW_START = 250;
const MAX_COMMANDS = 4;
const MAX_TOOLS = 40;
const TURNS = 12;
const ONE_OF = /[\\/]node_modules[\\/](commander|yargs|@caporal[\\/]core)[\\/]/;
const SPEAKS = /StdioServerTransport|FastMCP|['"]tools\/call['"]/;
const WAYS = ['--stdio', 'stdio', 'mcp', 'serve', 'server', 'start'];
const later = () => new Promise((ok) => setImmediate(ok));
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const bytesOf = (v) => new Uint8Array(Buffer.from(JSON.stringify(v)));
const text = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch (e) { return ''; } };

const heard = { line: null, said: '' };
let turn = 0, home = null, entry = null, before = null, live = new Set(), ready = false;

const own = (file) => !!home && file.startsWith(home + path.sep) && !file.slice(home.length).includes(`${path.sep}node_modules${path.sep}`);

function input(open) {
  const s = new Readable({ read() {} });
  Object.assign(s, { fd: 0, isTTY: false, setRawMode: () => s, ref: () => s, unref: () => s });
  if (!open) s.push(null);
  Object.defineProperty(process, 'stdin', { value: s, configurable: true, writable: true, enumerable: true });
  Module.syncBuiltinESMExports();
  return s;
}

function listen() {
  let rest = '';
  const take = (s) => {
    if (!heard.line) return;
    rest += s;
    let at;
    while ((at = rest.indexOf('\n')) >= 0) { const l = rest.slice(0, at).trim(); rest = rest.slice(at + 1); if (l[0] === '{') heard.line(l); }
    if (rest.length > 4e6) rest = '';
  };
  const note = (s) => { if (heard.said.length < 2000) heard.said += s; };
  for (const [out, to] of [[process.stdout, take], [process.stderr, note]]) {
    const { write } = out;
    out.write = function (chunk, ...a) { to(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')); return write.call(this, chunk, ...a); };
  }
  for (const [name, to] of [['log', take], ['error', note]]) {
    const print = console[name];
    console[name] = (...a) => { to(a.map(String).join(' ') + '\n'); return print.apply(console, a); };
  }
}

function hook() {
  if (typeof Module.registerHooks !== 'function') return;
  Module.registerHooks({
    resolve(request, context, next) {
      const r = next(request, context);
      const from = /[?&]fzturn=(\d+)/.exec(context.parentURL || '');
      if (!from || !r.url.startsWith('file:') || r.url.includes('fzturn=')) return r;
      const file = fileURLToPath(r.url);
      return own(file) || ONE_OF.test(file) ? { ...r, url: `${r.url}${r.url.includes('?') ? '&' : '?'}fzturn=${from[1]}` } : r;
    },
    load(url, context, next) {
      const r = next(url, context);
      if (!url.includes('fzturn=') || r.format !== 'module' || !r.source) return r;
      const clean = url.replace(/[?&]fzturn=\d+/, '');
      const src = typeof r.source === 'string' ? r.source : Buffer.from(r.source).toString('utf8');
      return { ...r, source: `${src.replace(/\bimport\.meta\.url\b/g, JSON.stringify(clean)).replace(/\bimport\.meta\.main\b/g, String(fileURLToPath(clean) === entry))}\n//# sourceURL=${clean}` };
    },
  });
}

function prepare(dir) {
  if (ready) return;
  ready = K.starts = true;
  home = dir;
  listen();
  hook();
  process.chdir = () => { K.faked = true; };
  for (const name of ['setInterval', 'setTimeout']) {
    const real = globalThis[name];
    globalThis[name] = function (...a) {
      const t = real.apply(this, a);
      if (owner().started) live.add(t);
      return t;
    };
  }
}

function clean() {
  for (const t of live) clearTimeout(t);
  live = new Set();
  process.exitCode = undefined;
  if (before) for (const e of process.eventNames()) for (const f of process.rawListeners(e)) if (!(before.get(e) || []).includes(f)) process.removeListener(e, f);
  before = new Map(process.eventNames().map((e) => [e, process.rawListeners(e)]));
}

function start(file, args) {
  for (const k of Object.keys(require.cache)) if (own(k) || ONE_OF.test(k)) delete require.cache[k];
  entry = file;
  process.argv = [process.execPath, file, ...args];
  if (!isEsm(file)) { Module._load(file, null, true); return Promise.resolve(); }
  return import(`${pathToFileURL(file).href}?fzturn=${++turn}`);
}

const quits = (e) => !!e && e.code === 'FZ_QUIT';

function argvOf(b) {
  const a = JSON.parse(Buffer.from(b).toString('utf8'));
  if (!Array.isArray(a) || a.length > 64 || a.some((x) => x === null || typeof x === 'object')) throw new SyntaxError('not a command line');
  const list = a.map(String);
  if (list.some((x) => x.includes('\0'))) throw new SyntaxError('no system passes that on');
  return list;
}

function command(file) {
  return (b) => {
    const args = argvOf(b);
    clean();
    input(false);
    const run = K.run;
    run.started = true;
    run.counts = COUNTS;
    let over = false;
    const quit = new Promise((ok) => { run.quit = () => { over = true; ok(); }; });
    const whole = async () => {
      try { await start(file, args); } catch (e) { if (quits(e)) return undefined; throw e; }
      for (let i = 0; i < TURNS && !over; i++) await later();
      return undefined;
    };
    return Promise.race([whole(), quit]);
  };
}

const FLAG = /(?<![\w-])--[a-z][\w-]{1,40}/gi;
const NAMED = /\b(?:argv|args|opts|options|flags|values)\.([a-z][A-Za-z\d]{1,30})\b/g;
const VERB = /\.command\(\s*['"`]([a-z][\w:-]*)|\bcase\s+['"]([a-z][\w:-]*)['"]\s*:|===?\s*['"]([a-z][\w:-]*)['"]/gi;
const dashed = (s) => s.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);

function shown(dir, name) {
  const readme = fs.readdirSync(dir).find((x) => /^readme/i.test(x));
  const out = [];
  const re = new RegExp(`(?:^|[\\s$/])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[ \\t]+([^\\n\`|&;<>#]+)`, 'gm');
  for (const block of (readme ? text(path.join(dir, readme)) : '').matchAll(/```[^\n]*\n([\s\S]*?)```/g)) {
    for (const m of block[1].matchAll(re)) out.push([...m[1].matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((x) => x[1] ?? x[2] ?? x[3]));
  }
  return out.slice(0, 20);
}

function lines(dir, name, files) {
  const flags = new Map(), verbs = new Map();
  const add = (into, k) => { if (k && k.length < 40) into.set(k, (into.get(k) || 0) + 1); };
  for (const f of files) {
    const src = text(f).slice(0, 5e5);
    for (const m of src.matchAll(FLAG)) add(flags, m[0]);
    for (const m of src.matchAll(NAMED)) add(flags, `--${dashed(m[1])}`);
    for (const m of src.matchAll(VERB)) add(verbs, m[1] || m[2] || m[3]);
  }
  const most = (map, n) => [...map].sort((a, b) => b[1] - a[1]).slice(0, n).map(([k]) => k);
  const said = shown(dir, name);
  const cmds = most(verbs, 12), opts = most(flags, 24);
  const out = [[], ['--help'], ['a'], [CANARY], ['a', 'b'], ...said];
  for (const c of cmds) out.push([c], [c, 'a'], [c, 'a', 'b']);
  for (const f of opts) out.push([f, 'a'], ['a', f, 'b'], [`${f}=a`]);
  for (const c of cmds.slice(0, 4)) for (const f of opts.slice(0, 8)) out.push([c, 'a', f, 'b']);
  const seen = new Set();
  return out.map(bytesOf).filter((b) => { const k = Buffer.from(b).toString(); return !seen.has(k) && seen.add(k); }).slice(0, 160);
}

class Server {
  constructor(file, args) {
    this.file = file;
    this.args = args;
    this.id = 0;
    this.open = new Map();
    this.gone = null;
  }

  hear(line) {
    let m;
    try { m = JSON.parse(line); } catch (e) { return; }
    const ok = m && this.open.get(m.id);
    if (!ok || !('result' in m || 'error' in m)) return;
    this.open.delete(m.id);
    ok(m);
  }

  tell(m) { this.stdin.push(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n'); }

  ask(method, params) {
    const id = `fz${++this.id}`;
    if (this.open.size > 200) this.open.delete(this.open.keys().next().value);
    return new Promise((ok) => { this.open.set(id, ok); this.tell({ id, method, params }); });
  }

  async greet(ms) {
    heard.said = '';
    heard.line = (l) => this.hear(l);
    this.stdin = input(true);
    begin(ms, new Uint8Array(0));
    const run = K.run;
    const over = new Promise((ok) => { run.quit = () => { this.gone = 'it ended'; ok(null); }; });
    const failed = new Promise((ok) => {
      const e = (x) => { if (!quits(x)) this.gone = String(x && x.message).split('\n')[0].slice(0, 120); ok(null); };
      try { within(() => start(this.file, this.args)).then(() => {}, e); } catch (x) { e(x); }
    });
    try {
      const all = (p) => Promise.race([p, over, failed, wait(ms).then(() => null)]);
      const hello = await all(within(() => this.ask('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'craquelure', version: '1' } })));
      if (!hello || !hello.result) return [];
      this.tell({ method: 'notifications/initialized' });
      const tools = [];
      for (let cursor, i = 0; i < 5; i++) {
        const r = await all(within(() => this.ask('tools/list', cursor ? { cursor } : {})));
        if (!r || !r.result) break;
        tools.push(...(r.result.tools || []));
        cursor = r.result.nextCursor;
        if (!cursor) break;
      }
      return tools.filter((t) => t && /^[^|\s]+$/.test(t.name));
    } finally { K.active = false; K.hits = []; delete run.quit; }
  }

  call(name) {
    return async (b) => {
      const given = JSON.parse(Buffer.from(b).toString('utf8'));
      if (!given || typeof given !== 'object' || Array.isArray(given)) throw new SyntaxError('not the arguments of a tool');
      heard.line = (l) => this.hear(l);
      const r = await this.ask('tools/call', { name, arguments: given });
      if (r.error) throw new Error(String(r.error.message));
      if (r.result && r.result.isError) throw new Error((r.result.content || []).map((c) => c.text || '').join('\n'));
      return r.result;
    };
  }
}

function sample(s, word, root = s, depth = 0) {
  if (!s || typeof s !== 'object' || depth > 6) return word;
  if (typeof s.$ref === 'string') {
    const to = s.$ref.replace(/^#\/?/, '').split('/').filter(Boolean).reduce((o, k) => (o ? o[k] : undefined), root);
    return sample(to, word, root, depth + 1);
  }
  if ('const' in s) return s.const;
  if (Array.isArray(s.enum) && s.enum.length) return s.enum[0];
  const any = s.anyOf || s.oneOf || s.allOf;
  if (Array.isArray(any) && any.length && !s.properties) return sample(any.find((x) => x && x.type !== 'null') || any[0], word, root, depth + 1);
  const type = Array.isArray(s.type) ? s.type.find((t) => t !== 'null') : s.type;
  if (type === 'object' || s.properties) return Object.fromEntries(Object.entries(s.properties || {}).map(([k, v]) => [k, sample(v, word, root, depth + 1)]));
  if (type === 'array') return [sample(s.items, word, root, depth + 1)];
  if (type === 'number' || type === 'integer') return s.default ?? s.minimum ?? 1;
  if (type === 'boolean') return true;
  if (type === 'null') return null;
  if (s.format === 'uri' || s.format === 'url') return `http://${word}/`;
  if (s.format === 'email') return `${word}@a.b`;
  return word;
}

function asked(tool) {
  const s = tool.inputSchema || {};
  const need = new Set(s.required || []);
  const out = [{}];
  for (const word of ['a', '1', CANARY]) {
    const all = sample(s, word) || {};
    if (typeof all !== 'object') continue;
    out.push(all, Object.fromEntries(Object.entries(all).filter(([k]) => need.has(k))));
    for (const k of Object.keys(all)) if (!need.has(k)) out.push(Object.fromEntries(Object.entries(all).filter(([x]) => need.has(x) || x === k)));
  }
  for (const [k, p] of Object.entries(s.properties || {})) for (const v of (p && p.enum || []).slice(0, 12)) out.push({ ...sample(s, 'a'), [k]: v });
  const seen = new Set();
  return out.map(bytesOf).filter((b) => { const k = Buffer.from(b).toString(); return !seen.has(k) && seen.add(k); }).slice(0, 80);
}

function listOf(at) {
  if (!at.pkg.name) return [];
  const list = commands(at.dir, at.pkg);
  const deps = Object.keys({ ...at.pkg.dependencies, ...at.pkg.peerDependencies });
  const mcp = deps.some((d) => /modelcontextprotocol|fastmcp|(^|[/-])mcp([/-]|$)/i.test(d));
  if (!list.length && mcp) list.push({ name: '.', file: at.entry, at: path.relative(at.dir, at.entry).replace(/\\/g, '/') });
  return list.map((c) => ({ ...c, mcp: mcp || SPEAKS.test(text(c.file)) }));
}

async function served(c, files) {
  const src = [c.file, ...files().filter(own)].map(text).join('\n');
  const ways = [[], ...WAYS.filter((w) => new RegExp(`['"\`]${w}['"\`]`).test(src)).slice(0, 3).map((w) => [w])];
  let why = '';
  for (const args of ways) {
    clean();
    const s = new Server(c.file, args);
    const tools = await s.greet(3000);
    if (tools.length) return { out: tools.slice(0, MAX_TOOLS).map((t) => ({ name: `bin ${[c.name, ...args].join(' ')}>${t.name}|json`, program: 'tool', seeds: asked(t), run: s.call(t.name) })), left: tools.length - MAX_TOOLS };
    why = why || heard.said.trim().split('\n')[0].slice(0, 120) || s.gone || '';
  }
  return { out: [], why };
}

async function modes(at, files) {
  const out = [], shut = [];
  const list = listOf(at);
  K.again = true;
  for (const c of list.slice(MAX_COMMANDS)) shut.push(`${c.name} (only the first ${MAX_COMMANDS} commands are started)`);
  for (const c of list.slice(0, MAX_COMMANDS)) {
    if (isEsm(c.file) && typeof Module.registerHooks !== 'function') { shut.push(`${c.name} (this Node cannot start an ES module twice; 22.15 or later can)`); continue; }
    let why = '';
    if (c.mcp) {
      const s = await served(c, files);
      out.push(...s.out);
      if (s.left > 0) shut.push(`${s.left} tools of ${c.name} (only the first ${MAX_TOOLS} are called)`);
      if (s.out.length) continue;
      why = s.why;
    }
    heard.line = null;
    if (c.name === '.') { shut.push(`the MCP server of ${at.name} (it did not answer${why ? `: ${why}` : ''})`); continue; }
    const run = command(c.file);
    let ms = 0, failed = null;
    for (let i = 0; i < 2; i++) {
      begin(5000, new Uint8Array(0));
      const t0 = performance.now();
      failed = null;
      try { await within(() => run(bytesOf([]))); } catch (e) { failed = e; } finally { ms = performance.now() - t0; K.active = false; K.hits = []; }
    }
    if (ms > SLOW_START) { shut.push(`${c.name} (it takes ${Math.round(ms)} ms to start)`); continue; }
    if (failed && /MODULE_NOT_FOUND|SyntaxError/.test(`${failed.code} ${failed.name}`)) { shut.push(`${c.name} (${String(failed.message).split('\n')[0].slice(0, 100)})`); continue; }
    if (why) shut.push(`${c.name} as an MCP server (it did not answer: ${why})`);
    out.push({ name: `bin ${c.name}|args`, program: 'argv', seeds: lines(at.dir, c.name, [...new Set([c.file, ...files().filter(own)])]), run });
  }
  K.again = false;
  return { out, shut };
}

const PROGRAM = /^bin ([^\s>|]+)((?: [^\s>|]+)*)(?:>([^|]+))?\|(args|json)$/;
const isProgram = (mode) => PROGRAM.test(mode);

function script(at, mode, hex) {
  const [, name, more, tool] = PROGRAM.exec(mode);
  const c = listOf(at).find((x) => x.name === name);
  const fixed = more.split(' ').filter(Boolean);
  const out = [
    `// npm i ${at.name}${at.pkg.version ? '@' + at.pkg.version : ''} && node repro.mjs`,
    "import fs from 'node:fs';", "import path from 'node:path';", `import Module, { createRequire${tool ? ', syncBuiltinESMExports' : ''} } from 'node:module';`, ...(tool ? ["import { Readable } from 'node:stream';"] : []),
    `const dir = createRequire(import.meta.url).resolve.paths(${JSON.stringify(at.name)}).map((p) => path.join(p, ${JSON.stringify(at.name)})).find((p) => fs.existsSync(p));`,
    `const bytes = Buffer.from('${hex}', 'hex');`,
    `process.argv = [process.execPath, path.join(dir, ${JSON.stringify(c ? c.at : '')})${tool ? fixed.map((x) => `, ${JSON.stringify(x)}`).join('') : ', ...JSON.parse(bytes).map(String)'}];`,
  ];
  if (!tool) return [...out, 'Module.runMain();'].join('\n') + '\n';
  return [...out,
    'const stdin = new Readable({ read() {} });',
    "Object.defineProperty(process, 'stdin', { value: stdin });",
    'syncBuiltinESMExports();',
    "const send = async (m) => { stdin.push(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\\n'); await new Promise((ok) => setTimeout(ok, 500)); };",
    'Module.runMain();',
    "await send({ id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'repro', version: '1' } } });",
    "await send({ method: 'notifications/initialized' });",
    `await send({ id: 2, method: 'tools/call', params: { name: ${JSON.stringify(tool)}, arguments: JSON.parse(bytes) } });`,
    'process.exit();',
  ].join('\n') + '\n';
}

module.exports = { prepare, modes, listOf, isProgram, script, sample, COUNTS };
