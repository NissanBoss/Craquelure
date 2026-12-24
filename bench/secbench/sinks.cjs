'use strict';
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const vm = require('vm');
const net = require('net');
const acorn = require('../../lib/vendor/acorn.js');

const MARKS = ['fzcanary', 'jaz_zer'];
const roots = [process.cwd(), ...(process.env.SB_ROOTS || '').split(path.delimiter).filter(Boolean)].map((r) => path.resolve(r));
const seen = [];
const { writeSync } = fs;
const text = (x) => Buffer.isBuffer(x) ? x.toString() : x instanceof URL ? x.href : typeof x === 'string' ? x : '';
const marked = (s) => MARKS.some((m) => s.includes(m));
const at = (s, i) => MARKS.some((m) => s.startsWith(m, i));

function asCode(s) {
  try {
    for (const t of acorn.tokenizer(s, { ecmaVersion: 'latest', allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true })) {
      if (t.type.label === 'name' && marked(String(t.value))) return true;
    }
  } catch (e) {}
  return false;
}

function asCommand(s) {
  let quote = '', start = true;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote === "'") { if (c === "'") quote = ''; continue; }
    if (c === '\\') { i++; start = false; continue; }
    if (quote === '"') {
      if (c === '"') quote = '';
      else if (c === '`' || (c === '$' && s[i + 1] === '(')) { if (c === '$') i++; start = true; quote = ''; }
      continue;
    }
    if (c === "'" || c === '"') { quote = c; start = false; continue; }
    if (';&|\n(`'.includes(c) || (c === '$' && s[i + 1] === '(')) { start = true; if (c === '$') i++; continue; }
    if (c === ' ' || c === '\t') continue;
    if (start && at(s, i)) return true;
    start = false;
    while (i + 1 < s.length && !/[\s;&|()`'"\\]/.test(s[i + 1])) i++;
  }
  return false;
}

function asCall(s) {
  let last = null, before = null;
  try {
    for (const t of acorn.tokenizer(s, { ecmaVersion: 'latest', sourceType: 'module' })) {
      if (t.type.label === '(' && last && last.type.label === 'name' && marked(String(last.value)) && !(before && /^(function|\.)$/.test(before.type.label))) return true;
      before = last;
      last = t;
    }
  } catch (e) {}
  return false;
}

const outside = (p) => { const r = path.resolve(p); return roots.every((root) => r !== root && !r.startsWith(root + path.sep)); };

function note(kind, what, value) {
  const stack = (new Error().stack || '').split('\n').slice(3, 16).map((l) => l.trim()).join(' | ');
  seen.push({ kind, what, value: String(value).slice(0, 200), stack });
}

const blocked = () => Object.assign(new Error('blocked by sinks.cjs'), { code: 'EACCES' });

for (const name of ['exec', 'execSync']) {
  const orig = cp[name];
  cp[name] = function (cmd, ...rest) {
    if (asCommand(text(cmd))) { note('command', name, cmd); throw blocked(); }
    if (marked(text(cmd))) note('marked', name, cmd);
    return orig.call(this, cmd, ...rest);
  };
}
for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']) {
  const orig = cp[name];
  cp[name] = function (file, args, opts) {
    const list = Array.isArray(args) ? args : [];
    const o = Array.isArray(args) ? opts : args;
    const shell = o && o.shell;
    const c = /(^|[\\/])(ba|da|z|k)?sh$/.test(text(file)) ? list.findIndex((x) => /^-\w*c$/.test(text(x))) : -1;
    if (c >= 0 && asCommand(text(list[c + 1]))) { note('command', name, [file, ...list].join(' ')); throw blocked(); }
    if ((shell ? asCommand([text(file), ...list.map(text)].join(' ')) : marked(text(file)))) { note('command', name, [file, ...list].join(' ')); throw blocked(); }
    if (marked([text(file), ...list.map(text)].join(' '))) note('marked', name, [file, ...list].join(' '));
    return orig.call(this, file, args, opts);
  };
}

const RealScript = vm.Script;
const compiles = (s) => { try { new RealScript(s); return true; } catch (e) { return false; } };
const evals = (s, what, whole = s) => { if (typeof s === 'string' && marked(s) && asCode(s) && compiles(whole)) { note('code', what, s); throw blocked(); } };
const built = (args) => { const body = String(args.length ? args[args.length - 1] : ''); return [body, `(function anonymous(${args.slice(0, -1).map(String).join(',')}\n) {\n${body}\n})`]; };
const realEval = globalThis.eval;
globalThis.eval = function (s) { evals(s, 'eval'); return realEval(s); };
const RealFunction = Function;
const FakeFunction = new Proxy(RealFunction, {
  apply(t, self, args) { const [body, whole] = built(args); evals(body, 'Function', whole); return Reflect.apply(t, self, args); },
  construct(t, args) { const [body, whole] = built(args); evals(body, 'Function', whole); return Reflect.construct(t, args); },
});
globalThis.Function = FakeFunction;
Object.defineProperty(RealFunction.prototype, 'constructor', { value: FakeFunction, writable: true, configurable: true });
for (const name of ['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction']) {
  const orig = vm[name];
  vm[name] = function (s, ...rest) { evals(s, `vm.${name}`); return orig.call(this, s, ...rest); };
}
vm.Script = class extends RealScript { constructor(s, ...rest) { evals(s, 'vm.Script'); super(s, ...rest); } };

const PATHS = ['readFile', 'readFileSync', 'createReadStream', 'open', 'openSync', 'readdir', 'readdirSync', 'stat', 'statSync', 'lstat', 'lstatSync',
  'access', 'accessSync', 'existsSync', 'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'unlink', 'unlinkSync',
  'rm', 'rmSync', 'rmdir', 'rmdirSync', 'mkdir', 'mkdirSync', 'rename', 'renameSync', 'copyFile', 'copyFileSync', 'symlink', 'symlinkSync', 'realpath', 'realpathSync'];
const WRITES = /^(write|append|createWrite|unlink|rm|mkdir|rename|copy|symlink)/;
for (const [obj, prefix] of [[fs, 'fs'], [fs.promises, 'fs.promises']]) {
  for (const name of PATHS) {
    const orig = obj[name];
    if (typeof orig !== 'function') continue;
    obj[name] = function (p, ...rest) {
      const s = text(p);
      if (s && marked(s) && outside(s)) { note('path', `${prefix}.${name}`, s); throw Object.assign(new Error(`ENOENT: ${s}`), { code: 'ENOENT' }); }
      if (/^(write|append)File/.test(name) && /\.[cm]?[jt]sx?$/.test(s) && asCall(text(rest[0]))) { note('code', `${prefix}.${name}`, s); throw blocked(); }
      if (WRITES.test(name) && s && outside(s)) { note('write', `${prefix}.${name}`, s); throw blocked(); }
      return orig.call(this, p, ...rest);
    };
  }
}

const realConnect = net.Socket.prototype.connect;
const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|::ffff:127\.\d+\.\d+\.\d+|localhost)$/i;
net.Socket.prototype.connect = function (...a) {
  const o = Array.isArray(a[0]) ? a[0][0] : a[0];
  const host = o && typeof o === 'object' ? (o.path ? 'localhost' : o.host || 'localhost') : typeof a[1] === 'string' ? a[1] : 'localhost';
  if (LOOPBACK.test(String(host))) return realConnect.apply(this, a);
  note('network', 'connect', JSON.stringify(a[0]).slice(0, 200));
  throw blocked();
};

process.on('exit', () => {
  if (seen.length) writeSync(2, `\nSINKS ${JSON.stringify(seen)}\n`);
});

module.exports = { asCode, asCommand };
