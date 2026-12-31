'use strict';
const { EventEmitter } = require('events');
const { Readable, Writable } = require('stream');
const util = require('util');
const { K, trace } = require('./probe');
const { digest } = require('./alike');
const { setImmediate, setTimeout } = globalThis;

const SAYS = { EACCES: 'permission denied', ENOSPC: 'no space left on device', EPERM: 'operation not permitted', EISDIR: 'illegal operation on a directory' };
const FILES = {
  EACCES: ['readFile', 'open', 'readdir', 'opendir', 'stat', 'lstat', 'realpath', 'readlink'],
  ENOSPC: ['writeFile', 'appendFile', 'write', 'mkdir', 'mkdtemp', 'copyFile', 'cp', 'link', 'symlink'],
  EPERM: ['rename', 'unlink', 'rm', 'rmdir', 'truncate', 'chmod', 'utimes'],
  EISDIR: ['read'],
};
const CALLS = { readFile: 'open', writeFile: 'open', appendFile: 'open', readdir: 'scandir', createWriteStream: 'open' };
const codeOf = new Map(Object.entries(FILES).flatMap(([code, names]) => names.map((n) => [n, code])));
const MOST = 200;
const LATE_MS = 40;
const TURN_MS = 15;

function about(name) {
  const last = name.split('.').pop();
  if (name.startsWith('child_process.')) return last === 'exec' ? { message: 'Command failed: it is not installed', code: 127 } : { message: 'spawn ENOENT', code: 'ENOENT' };
  const code = codeOf.get(last) || 'ENOSPC';
  const syscall = CALLS[last] || last;
  return { message: `${code}: ${SAYS[code]}, ${syscall}`, code, syscall };
}

function failure(name) {
  const { message, ...more } = about(name);
  return Object.assign(new Error(message), more);
}

function asked(name) {
  const f = K.fault;
  if (!f || !K.armed || f.calls.length >= MOST) return null;
  const c = { name, nth: f.calls.filter((x) => x.name === name).length + 1, stack: trace(20) };
  c.mine = f.at === 'all' || f.at === f.calls.length;
  f.calls.push(c);
  return c;
}

function due(name) {
  const c = asked(name);
  return !!c && c.mine && !K.fault.slow;
}

function waits() {
  const f = K.fault;
  if (!f || !f.slow || !K.armed || !f.calls.length) return null;
  const c = f.calls[f.calls.length - 1];
  if (c.open !== undefined) return null;
  c.open = true;
  const open = f.calls.filter((x) => x.open);
  if (open.length > 1) for (const x of open) x.among = true;
  const all = f.at === 'all';
  const ahead = (x) => f.calls.slice(0, f.calls.indexOf(x)).some((y) => y.open && !y.gone && (all || !y.mine));
  const answer = (x) => {
    if (x.gone) return;
    x.gone = true;
    const next = f.calls.find((y) => y.go && !y.gone && (all || !y.mine) && !ahead(y));
    if (next) setImmediate(answer, next);
    const go = () => { x.open = false; x.go(); };
    if (all) setTimeout(go, LATE_MS); else go();
  };
  return (go) => {
    c.go = go;
    if (c.mine && !all) setTimeout(answer, LATE_MS, c);
    else if (ahead(c)) setTimeout(answer, TURN_MS, c);
    else answer(c);
  };
}

function slowly(a) {
  const at = a.findIndex((x) => typeof x === 'function');
  const wait = at < 0 ? null : waits();
  if (!wait) return a;
  const cb = a[at];
  a[at] = function (...r) { wait(() => cb.apply(this, r)); };
  return a;
}

function slower(p) {
  const wait = waits();
  if (!wait) return p;
  return p.then((v) => new Promise((ok) => wait(() => ok(v))), (e) => new Promise((ok, no) => wait(() => no(e))));
}

function dead(error) {
  const c = new EventEmitter();
  c.stdout = Readable.from([]);
  c.stderr = Readable.from([]);
  c.stdin = new Writable({ write(x, e, cb) { cb(); } });
  c.kill = () => false;
  c.ref = c.unref = () => {};
  setImmediate(() => {
    setImmediate(() => c.emit('close', error ? -2 : 127, null));
    if (error) c.emit('error', error); else c.emit('exit', 127, null);
  });
  return c;
}

function install(wrap) {
  const fs = require('fs');
  const cp = require('child_process');
  for (const name of codeOf.keys()) {
    wrap(fs, name, (orig) => function (...a) {
      const cb = a.find((x) => typeof x === 'function');
      if (!cb || !due(`fs.${name}`)) return orig.apply(this, cb ? slowly(a) : a);
      setImmediate(() => cb(failure(`fs.${name}`)));
      return undefined;
    });
    wrap(fs.promises, name, (orig) => function (...a) { return due(`fs.promises.${name}`) ? Promise.reject(failure(`fs.promises.${name}`)) : slower(orig.apply(this, a)); });
  }
  wrap(fs, 'createWriteStream', (orig) => function (...a) {
    if (!due('fs.createWriteStream')) return orig.apply(this, a);
    return new Writable({ construct(cb) { setImmediate(() => cb(failure('fs.createWriteStream'))); }, write(x, e, cb) { cb(); } });
  });
  for (const name of ['exec', 'execFile', 'spawn']) {
    const full = `child_process.${name}`;
    wrap(cp, name, (orig) => function (...a) {
      if (!due(full)) return orig.apply(this, slowly(a));
      const cb = a.find((x) => typeof x === 'function');
      if (cb) setImmediate(() => cb(failure(full), '', ''));
      return dead(cb || name === 'exec' ? null : failure(full));
    });
    const promised = cp[name][util.promisify.custom];
    if (promised) Object.defineProperty(cp[name], util.promisify.custom, { value: (...a) => due(full) ? Promise.reject(failure(full)) : slower(promised(...a)), configurable: true });
  }
}

const HOW = { escapes: 'the error escapes the caller', never: 'the call never ends', twice: 'the callback runs twice', silent: 'the caller hears that it went well', other: 'the answer is another', order: 'its items come in another order', left: 'a file it opened stays open' };
const WRITES = /\.(writeFile|appendFile|write|createWriteStream|copyFile|cp|rename)$/;
const KEEPS = /(^|[^a-z])(write|save|store|persist|append|dump|copy|move|export|update|put|set|keep)(?![a-z])|(Write|Save|Store|Persist|Append|Dump|Copy|Move|Export|Update|Put|Set|Keep)(?![a-z])/;
const emits = (x) => x instanceof EventEmitter;
const holds = (x) => emits(x) || (!!x && typeof x === 'object' && Object.values(Object.getOwnPropertyDescriptors(x)).slice(0, 50).some((d) => emits(d.value)));

function outcome(r) {
  if (r.errors.length) return 'escapes';
  if (r.how === 'open') return 'never';
  return r.back > 1 ? 'twice' : null;
}

const answer = (r) => (r.promised ? r.gave : r.told && (r.told.length > 2 ? r.told.slice(1) : r.told[1]));
const said = (r) => (r.refused ? `throws ${digest(r.refused.e)}` : r.promised ? digest(r.gave) : digest(r.told));

function unheard(base, r, at, name) {
  if (!WRITES.test(base.calls[at].name) || !KEEPS.test(name) || base.refused || r.refused) return false;
  if ([base, r].some((x) => !x.promised && (x.told[0] || x.told[0] === false))) return false;
  return !r.calls.slice(at + 1).some((c) => WRITES.test(c.name)) && said(base) === said(r);
}

function moved(base, r) {
  if (said(base) === said(r)) return null;
  const a = answer(base), b = answer(r);
  if (base.refused || r.refused || !Array.isArray(a) || !Array.isArray(b)) return 'other';
  const sorted = (x) => digest(x.map((y) => digest(y)).sort());
  return sorted(a) === sorted(b) ? 'order' : 'other';
}

function worth(calls, most) {
  const seen = new Set();
  const first = [], rest = [];
  calls.forEach((c, i) => {
    const key = `${c.name} ${c.stack.split('\n').slice(1).join('\n')}`;
    (seen.has(key) ? rest : first).push(i);
    seen.add(key);
  });
  return first.concat(rest).slice(0, most);
}

const error = (name) => {
  const { message, ...more } = about(name);
  return `Object.assign(new Error(${JSON.stringify(message)}), ${JSON.stringify(more)})`;
};

const HOLD = '(ok) => setTimeout(ok, ms)';
function lags(name, nth) {
  const program = name.startsWith('child_process.');
  const at = name.replace(/^child_process/, 'cp');
  return [
    program ? "import cp from 'node:child_process';" : "import fs from 'node:fs';", ...(program ? ["import { promisify } from 'node:util';"] : []),
    "import { inspect } from 'node:util';", "import { syncBuiltinESMExports as sync } from 'node:module';",
    'let asked = 0, last = 0;', 'const wait = () => (++asked === last ? 200 : Math.min(asked, 6) * 8);', '{', `  const real = ${at};`, `  ${at} = function (...a) {`, '    const ms = wait();',
    ...(name.startsWith('fs.promises.') ? [`    return real.apply(this, a).finally(() => new Promise(${HOLD}));`]
      : ["    const at = a.findIndex((x) => typeof x === 'function'), cb = a[at];", '    a[at] = (...r) => setTimeout(cb, ms, ...r);', '    return real.apply(this, a);']),
    '  };',
    ...(program ? [`  ${at}[promisify.custom] = (...a) => { const ms = wait(); return real[promisify.custom](...a).finally(() => new Promise(${HOLD})); };`] : []),
    '  sync();', '}',
    "process.on('uncaughtException', (e) => { console.log('it escapes the caller:', e && e.message); process.exit(1); });",
    `const late = ${nth};`, '',
  ].join('\n');
}

function breaks({ name, nth, slow }) {
  const at = name.replace(/^child_process/, 'cp');
  const last = name.split('.').pop();
  const program = at !== name;
  const fails = name.startsWith('fs.promises.') ? ['    return Promise.reject(error);']
    : last === 'createWriteStream' ? ['    return new Writable({ construct: (done) => setImmediate(done, error) });']
      : program ? [
        "    const cb = a.find((x) => typeof x === 'function');",
        '    const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough().end(), stderr: new PassThrough().end(), kill() {}, unref() {} });',
        "    setImmediate(() => { setImmediate(() => child.emit('close', 127)); if (cb) cb(error, '', ''); else child.emit(" + (last === 'exec' ? "'exit', 127" : "'error', error") + '); });',
        '    return child;']
        : ["    setImmediate(a.find((x) => typeof x === 'function'), error);", '    return;'];
  const promised = program && last !== 'spawn';
  if (slow) return lags(name, nth);
  return [
    "import fs from 'node:fs';", ...(program ? ["import cp from 'node:child_process';", "import { EventEmitter } from 'node:events';", "import { promisify } from 'node:util';"] : []),
    "import { PassThrough, Writable } from 'node:stream';", "import { syncBuiltinESMExports as sync } from 'node:module';",
    'let left = Infinity;', '{', `  const real = ${at};`, `  const error = ${error(name)};`,
    `  ${at} = function (...a) {`, '    if (--left) return real.apply(this, a);', ...fails, '  };',
    ...(promised ? [`  ${at}[promisify.custom] = (...a) => (--left ? real[promisify.custom](...a) : Promise.reject(error));`] : []),
    '  sync();', '}',
    "process.on('uncaughtException', (e) => { console.log('it escapes the caller:', e && e.message); process.exit(1); });",
    `const arm = () => { left = ${nth}; };`, '',
  ].filter((l) => program || last === 'createWriteStream' || !/node:stream/.test(l)).join('\n');
}

const idle = () => !K.fault || !K.fault.calls.some((c) => c.open);

module.exports = { install, idle, about, outcome, unheard, moved, said, worth, holds, breaks, HOW };
