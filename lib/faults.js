'use strict';
const { EventEmitter } = require('events');
const { Readable, Writable } = require('stream');
const util = require('util');
const { K, trace } = require('./probe');
const { setImmediate } = globalThis;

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

function due(name) {
  const f = K.fault;
  if (!f || !K.armed || f.calls.length >= MOST) return false;
  f.calls.push({ name, nth: f.calls.filter((c) => c.name === name).length + 1, stack: trace(20) });
  return f.calls.length - 1 === f.at;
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
      if (!cb || !due(`fs.${name}`)) return orig.apply(this, a);
      setImmediate(() => cb(failure(`fs.${name}`)));
      return undefined;
    });
    wrap(fs.promises, name, (orig) => function (...a) { return due(`fs.promises.${name}`) ? Promise.reject(failure(`fs.promises.${name}`)) : orig.apply(this, a); });
  }
  wrap(fs, 'createWriteStream', (orig) => function (...a) {
    if (!due('fs.createWriteStream')) return orig.apply(this, a);
    return new Writable({ construct(cb) { setImmediate(() => cb(failure('fs.createWriteStream'))); }, write(x, e, cb) { cb(); } });
  });
  for (const name of ['exec', 'execFile', 'spawn']) {
    const full = `child_process.${name}`;
    wrap(cp, name, (orig) => function (...a) {
      if (!due(full)) return orig.apply(this, a);
      const cb = a.find((x) => typeof x === 'function');
      if (cb) setImmediate(() => cb(failure(full), '', ''));
      return dead(cb || name === 'exec' ? null : failure(full));
    });
    const promised = cp[name][util.promisify.custom];
    if (promised) Object.defineProperty(cp[name], util.promisify.custom, { value: (...a) => due(full) ? Promise.reject(failure(full)) : promised(...a), configurable: true });
  }
}

const HOW = { escapes: 'the error escapes the caller', never: 'the call never ends', twice: 'the callback runs twice' };
const emits = (x) => x instanceof EventEmitter;
const holds = (x) => emits(x) || (!!x && typeof x === 'object' && Object.values(Object.getOwnPropertyDescriptors(x)).slice(0, 50).some((d) => emits(d.value)));

function outcome(r) {
  if (r.errors.length) return 'escapes';
  if (r.how === 'open') return 'never';
  return r.back > 1 ? 'twice' : null;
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

function breaks({ name, nth }) {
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

module.exports = { install, about, outcome, worth, holds, breaks, HOW };
