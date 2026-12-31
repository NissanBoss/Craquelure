'use strict';
const path = require('path');
const os = require('os');
const util = require('util');
const { EventEmitter } = require('events');
const { Writable, Readable } = require('stream');
const threads = require('worker_threads');
const { K, trace, lookalike, owner, adrift } = require('./probe');
const { parse, walk, available } = require('./instrument');
const json = require('./json');
const faults = require('./faults');
const files = require('./files');
const replies = require('./replies');
const { stripped } = require('./uses');
const { CANARY, PAYLOADS, payloads } = require('./payloads');

function hit(cat, sink, msg) {
  const run = owner(), mine = run === K.run;
  if (run.counts && (!run.counts.has(cat) || sink === 'require' || sink === 'import')) return;
  const list = mine ? K.hits : K.strays;
  if (list.some((h) => h.cat === cat && h.sink === sink)) return;
  list.push({ cat, sink, msg, stack: trace() });
  if (mine && !K.active) K.lateHit = true;
}

function refuseNul(list) {
  if (list.some((s) => typeof s === 'string' && s.includes('\0'))) throw Object.assign(new TypeError('The argument must be a string without null bytes'), { code: 'ERR_INVALID_ARG_VALUE' });
}

K.verbatim = verbatim;
function verbatim(s) {
  const { input, given } = owner();
  if (!K.guess || !input || typeof s !== 'string') return false;
  if (given) return given.includes(s);
  const text = Buffer.from(input).toString();
  if (text === s || text.split('\0').includes(s) || text.includes(JSON.stringify(s))) return true;
  if (!text.includes('\\')) return false;
  const quoted = /"(?:[^"\\]|\\.)*"/y;
  for (let at = text.indexOf('"'), open = 0; at >= 0 && open < 32;) {
    quoted.lastIndex = at;
    const m = quoted.exec(text);
    if (!m) open++;
    else try { if (JSON.parse(m[0]) === s) return true; } catch (e) {}
    at = text.indexOf('"', at + (m ? m[0].length : 1));
  }
  return false;
}

const carries = (s) => /fzcanary/i.test(s);

function shellInjected(cmd) {
  let q = null, start = true;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (q === "'") { if (ch === "'") q = null; continue; }
    if (ch === '\\') { i++; start = false; continue; }
    if (ch === '`' || (ch === '$' && cmd[i + 1] === '(')) {
      if (cmd.slice(i + (ch === '`' ? 1 : 2)).trimStart().startsWith(CANARY)) return true;
      if (q) continue;
      if (ch === '$') i++;
      start = true;
      continue;
    }
    if (q === '"') { if (ch === '"') q = null; continue; }
    if (ch === "'" || ch === '"') { q = ch; start = false; continue; }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '\n' || ch === '(') { start = true; continue; }
    if (/\s/.test(ch)) continue;
    if (start && cmd.startsWith(CANARY, i)) return true;
    start = false;
  }
  return false;
}

function cmdInjected(cmd) {
  let quoted = false, start = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (ch === '"') { quoted = !quoted; start = false; continue; }
    if (quoted) { if (ch === '\n') quoted = false; else continue; }
    if (ch === '^') { i++; start = false; continue; }
    if (ch === '&' || ch === '|' || ch === '\n') { start = true; continue; }
    if (/[\s(]/.test(ch)) continue;
    if (start && cmd.startsWith(CANARY, i)) return true;
    start = false;
  }
  return false;
}

function codeInjected(src) {
  if (!available() || !carries(src)) return false;
  let ast;
  try { ast = parse(src); } catch (e) { return false; }
  let found = false;
  walk(ast, (n, parent, key) => {
    if (n.type !== 'Identifier' || n.name.toLowerCase() !== CANARY) return;
    if (parent.type === 'MemberExpression' && key === 'property' && !parent.computed) return;
    if (parent.type === 'Property' && key === 'key' && !parent.computed) return;
    found = true;
  }, null, null);
  return found;
}

function generates(p, code) {
  const file = p instanceof URL ? p.pathname : String(p);
  const kind = /\.[cm]?([jt])sx?$/.exec(file);
  const src = typeof code === 'string' ? code : ArrayBuffer.isView(code) ? Buffer.from(code.buffer, code.byteOffset, code.byteLength).toString() : '';
  if (!kind || !available() || !carries(src) || src.length > 2e6 || verbatim(src)) return;
  const given = Buffer.from(owner().input || '').toString().replace(/\\u([0-9a-f]{4})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
  if (!/fzcanary\s*\(/i.test(given)) return;
  let ast = null;
  for (const read of [() => parse(src), () => parse(stripped(src), 'module')]) { try { ast = read(); break; } catch (e) {} }
  if (!ast) return;
  let at = -1;
  walk(ast, (n) => { if (at < 0 && n.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name.toLowerCase() === CANARY) at = n.start; }, null, null);
  if (at >= 0) hit('code', 'fs.writeFile', `writes ${path.basename(file)} with code taken from the input: ${src.slice(Math.max(0, src.search(/fzcanary\s*\(/i) - 80)).slice(0, 200)}`);
}

function labels(s, full) {
  return path.dirname(full).toLowerCase() + path.sep === TMP && !s.split(path.sep === '/' ? '/' : /[\\/]/).includes('..') && carries(path.basename(full)) && !path.basename(full).toLowerCase().startsWith(CANARY);
}

function pathEscapes(p, root) {
  if (typeof p === 'string' && p.includes('\0')) return null;
  const s = p instanceof URL ? decodeURIComponent(p.pathname) : Buffer.isBuffer(p) ? p.toString() : p;
  if (typeof s !== 'string' || !carries(s)) return null;
  const bases = (Array.isArray(root) ? root : [root || process.cwd()]).map((x) => path.resolve(x));
  const full = path.resolve(bases[0], s);
  if (labels(s, full)) return null;
  return bases.some((base) => full === base || full.startsWith(base.endsWith(path.sep) ? base : base + path.sep)) ? null : s;
}

function replace(obj, name, make) {
  const orig = obj[name];
  if (typeof orig !== 'function') return;
  const was = Object.getOwnPropertyDescriptor(obj, name);
  const f = lookalike(orig, make(orig));
  for (const s of Object.getOwnPropertySymbols(orig)) Object.defineProperty(f, s, { ...Object.getOwnPropertyDescriptor(orig, s), configurable: true });
  Object.defineProperty(obj, name, { value: f, writable: true, configurable: true, enumerable: was ? was.enumerable : true });
}

const STEPS = 5000;
function hookTimers() {
  for (const name of ['setImmediate', 'setTimeout']) {
    const make = (orig) => function (f, ...a) {
      if (!K.armed || typeof f !== 'function') return orig.call(this, f, ...a);
      const step = K.step + 1;
      if (step > STEPS) f = () => {};
      const g = function (...x) { K.step = step; return f.apply(this, x); };
      return orig.call(this, g, ...a);
    };
    replace(globalThis, name, make);
    replace(require('timers'), name, make);
  }
}

function fakeChild(out = '') {
  K.faked = true;
  const c = new EventEmitter();
  c.stdout = Readable.from(out ? [Buffer.from(out)] : []);
  c.stderr = Readable.from([]);
  c.stdin = new Writable({ write(x, e, cb) { cb(); } });
  c.pid = 0;
  c.kill = () => true;
  c.unref = c.ref = () => {};
  setImmediate(() => { c.emit('exit', 0, null); c.emit('close', 0, null); });
  return c;
}

const PRINTED = ['', '4242\n', 'COMMAND PID USER\nnode 4242 root\n', ''];
function printed() {
  const run = owner();
  if (!run.input || !run.input.length) return '';
  let h = run.input.length;
  for (const b of run.input.subarray(0, 4096)) h = (h * 31 + b) >>> 0;
  const out = PRINTED[(h >>> 4) % PRINTED.length];
  if (out) K.faked = true;
  run.printed = out;
  return out;
}

const SYSTEMS = { linux: 'Linux', darwin: 'Darwin', win32: 'Windows_NT', freebsd: 'FreeBSD', openbsd: 'OpenBSD', sunos: 'SunOS', aix: 'AIX' };
function hookSystem() {
  const real = process.platform;
  Object.defineProperty(process, 'platform', { get: () => owner().os || real, set() {}, configurable: true, enumerable: true });
  replace(os, 'platform', (orig) => function () { return owner().os || orig.call(this); });
  replace(os, 'type', (orig) => function () { return SYSTEMS[owner().os] || orig.call(this); });
}

const SHELL = /(^|[\\/])(sh|bash|dash|zsh|ksh|cmd|powershell|pwsh)(\.exe)?$/i;
const callbackOf = (a) => a.find((x) => typeof x === 'function');
const optsOf = (a) => a.find((x) => x && typeof x === 'object' && !Array.isArray(x));

function hookProcesses() {
  const cp = require('child_process');
  const command = (sink, cmd, dos) => {
    refuseNul([cmd]);
    K.reach('shell', sink, cmd);
    if (typeof cmd !== 'string' || !carries(cmd) || verbatim(cmd)) return;
    const low = cmd.toLowerCase();
    const after = owner().printed ? ` (after an earlier command printed ${JSON.stringify(owner().printed)})` : '';
    if (!dos && shellInjected(low)) hit('exec', sink, `${sink} would run: ${cmd.slice(0, 300)}${after}`);
    else if (cmdInjected(low)) hit('cmd', sink, `${sink} would run on Windows: ${cmd.slice(0, 300)}${after}`);
  };
  const argv = (sink, file, args, opts) => {
    const list = Array.isArray(args) ? args.map(String) : [];
    refuseNul([file, ...list]);
    if (opts && opts.shell) { command(sink, [file, ...list].join(' ')); return; }
    K.reach('program', sink, String(file));
    if (SHELL.test(String(file))) {
      const at = list.findIndex((x) => /^(-\w*c|\/[cCkK]|-command)$/i.test(x));
      if (at >= 0 && at + 1 < list.length) {
        const dos = /cmd(\.exe)?$/i.test(String(file));
        const line = /^-\w*c$/.test(list[at]) ? list[at + 1] : list.slice(at + 1).join(' ');
        command(`${sink} ${path.basename(String(file))}`, dos ? line.replace(/^"([^]*)"$/, '$1') : line, dos);
      }
    }
    if (carries(String(file)) && !verbatim(String(file))) hit('exec', sink, `${sink} runs a program the input names: ${String(file).slice(0, 200)}`);
    const dd = list.indexOf('--');
    list.forEach((a, i) => {
      K.reach('option', sink, a);
      if ((dd < 0 || i < dd) && (/^--?fzcanary/i.test(a))) hit('arg', sink, `${sink} ${file}: the input becomes an option: ${a.slice(0, 200)}`);
    });
  };
  const done = (r) => { const cb = callbackOf(r), out = printed(); if (cb) setImmediate(() => cb(null, out, '')); return fakeChild(out); };
  const bytes = (r) => { const o = optsOf(r); return o && o.encoding && o.encoding !== 'buffer' ? printed() : Buffer.from(printed()); };

  replace(cp, 'exec', (orig) => function (cmd, ...r) {
    if (!K.armed) return orig.call(this, cmd, ...r);
    command('child_process.exec', cmd);
    return done(r);
  });
  const promised = (name, look) => {
    const real = cp[name][util.promisify.custom];
    Object.defineProperty(cp[name], util.promisify.custom, { value: (...a) => {
      if (!K.armed) return real(...a);
      look(...a);
      return Promise.resolve({ stdout: printed(), stderr: '' });
    }, configurable: true });
  };
  promised('exec', (cmd) => command('child_process.exec', cmd));
  replace(cp, 'execSync', (orig) => function (cmd, ...r) {
    if (!K.armed) return orig.call(this, cmd, ...r);
    command('child_process.execSync', cmd);
    return bytes(r);
  });
  for (const name of ['spawn', 'execFile', 'fork']) {
    replace(cp, name, (orig) => function (file, ...r) {
      if (!K.armed) return orig.call(this, file, ...r);
      argv(`child_process.${name}`, file, r.find(Array.isArray), optsOf(r));
      return done(r);
    });
  }
  promised('execFile', (file, ...r) => argv('child_process.execFile', file, r.find(Array.isArray), optsOf(r)));
  for (const name of ['spawnSync', 'execFileSync']) {
    replace(cp, name, (orig) => function (file, ...r) {
      if (!K.armed) return orig.call(this, file, ...r);
      argv(`child_process.${name}`, file, r.find(Array.isArray), optsOf(r));
      const out = bytes(r);
      return name === 'spawnSync' ? { pid: 0, status: 0, signal: null, output: [null, out, out], stdout: out, stderr: out } : out;
    });
  }
}

const READS = ['readFile', 'open', 'readdir', 'opendir', 'readlink', 'realpath'];
const WRITES = ['writeFile', 'appendFile', 'mkdir', 'mkdtemp', 'mkdtempDisposable', 'unlink', 'rm', 'rmdir', 'truncate', 'chmod', 'lchmod', 'chown', 'lchown', 'utimes', 'lutimes'];
const PAIRS = ['rename', 'copyFile', 'cp', 'link', 'symlink'];
const KNOWN = new Set([...READS, ...WRITES, ...PAIRS, 'stat', 'lstat', 'fstat', 'statfs', 'access', 'exists', 'glob', 'openAsBlob', 'read', 'readv', 'write', 'writev', 'close', 'fsync', 'fdatasync', 'fchmod', 'fchown', 'futimes', 'ftruncate', 'watch', 'watchFile', 'unwatchFile', 'createReadStream', 'createWriteStream']);

const passing = (at, promised) => ({ path: at, remove: promised ? async () => {} : () => {}, ...(promised ? { async [Symbol.asyncDispose]() {} } : { [Symbol.dispose]() {} }) });

const TMP = path.resolve(os.tmpdir()).toLowerCase() + path.sep;
function temp(p, flags) {
  if (!K.active || owner() !== K.run || typeof p !== 'string' || (typeof flags === 'string' && flags.includes('x'))) return;
  const full = path.resolve(p);
  if (full.toLowerCase().startsWith(TMP) && !files.ours(full) && !verbatim(p) && !verbatim(path.basename(p))) K.temps.push(full);
}

function remote(p) {
  if (p instanceof URL && p.host) return true;
  const s = p instanceof URL ? p.pathname.replace(/^\/(?=[A-Za-z]:)/, '') : Buffer.isBuffer(p) ? p.toString() : p;
  if (typeof s !== 'string') return false;
  return /^[\\/]{2}/.test(s) || /^[\\/]{2}/.test(path.resolve(s)) || /(^|[\\/])(con|conin\$|conout\$|aux|prn|nul|com\d|lpt\d)(\.[^\\/]*|:)?[\\/ .]*$/i.test(s);
}

function hookRemote() {
  const fs = require('fs');
  const gone = (name, p) => Object.assign(new Error(`ENOENT: no such file or directory, ${name} '${p}'`), { code: 'ENOENT', errno: -4058, syscall: name, path: String(p) });
  const twoPaths = new Set(PAIRS);
  const out = (name, a) => K.armed && (remote(a[0]) || (twoPaths.has(name.replace(/Sync$/, '')) && remote(a[1])));
  for (const name of Object.keys(fs)) {
    if (typeof fs[name] !== 'function' || /^[A-Z_]|^f[a-z]+(Sync)?$|^(read|write|close|readv|writev|unwatchFile|mkdtemp)(Sync)?$/.test(name) && !/^(f?)(stat|access)/.test(name)) continue;
    replace(fs, name, (orig) => function (...a) {
      if (!out(name, a)) return orig.apply(this, a);
      K.faked = true;
      if (name === 'existsSync') return false;
      if (/Sync$/.test(name)) throw gone(name.replace(/Sync$/, ''), a[0]);
      if (/Stream$|^watch(File)?$/.test(name)) return orig.call(this, path.join(os.tmpdir(), 'fz-not-here'), ...a.slice(1));
      const cb = callbackOf(a);
      if (cb) setImmediate(() => name === 'exists' ? cb(false) : cb(gone(name, a[0])));
      return undefined;
    });
  }
  for (const name of Object.keys(fs.promises)) {
    if (typeof fs.promises[name] !== 'function') continue;
    replace(fs.promises, name, (orig) => function (...a) { if (!out(name, a)) return orig.apply(this, a); K.faked = true; return Promise.reject(gone(name, a[0])); });
  }
}

const { closeSync } = require('fs');
const opened = new Set();
function hold(h, p, stack) {
  K.opens++;
  K.held.set(h, { path: String(p), stack });
}

function release(h) {
  K.held.delete(h);
  if (typeof h !== 'number') return void h.close().catch(() => {});
  opened.delete(h);
  try { closeSync(h); } catch (e) {}
}

function hookNumbers() {
  const fs = require('fs');
  const closed = (name) => Object.assign(new Error(`EBADF: bad file descriptor, ${name}`), { code: 'EBADF', syscall: name });
  replace(fs, 'openSync', (orig) => function (...a) { const fd = orig.apply(this, a); if (K.armed) { opened.add(fd); hold(fd, a[0], trace(20)); } return fd; });
  replace(fs, 'open', (orig) => function (...a) {
    const i = a.findIndex((x) => typeof x === 'function');
    if (K.armed && i >= 0) { const cb = a[i], stack = trace(20); a[i] = (e, fd) => { if (!e) { opened.add(fd); hold(fd, a[0], stack); } cb(e, fd); }; }
    return orig.apply(this, a);
  });
  for (const name of ['fchmod', 'fchown', 'futimes', 'ftruncate']) {
    replace(fs, `${name}Sync`, (orig) => function (...a) { if (!K.armed) return orig.apply(this, a); K.faked = true; return undefined; });
    replace(fs, name, (orig) => function (...a) {
      if (!K.armed) return orig.apply(this, a);
      K.faked = true;
      const cb = callbackOf(a);
      if (cb) setImmediate(() => cb(null));
      return undefined;
    });
  }
  const handles = new WeakSet();
  replace(fs.promises, 'open', (orig) => async function (...a) {
    const stack = K.armed && trace(20);
    const h = await orig.apply(this, a);
    if (K.armed) {
      const { close } = h;
      hold(h, a[0], stack);
      h.close = function () { K.held.delete(h); return close.call(h); };
    }
    const p = Object.getPrototypeOf(h);
    if (!handles.has(p)) {
      handles.add(p);
      for (const name of ['chmod', 'chown', 'utimes', 'truncate']) replace(p, name, (f) => function (...x) { if (!K.armed) return f.apply(this, x); K.faked = true; return Promise.resolve(); });
    }
    return h;
  });
  for (const base of ['readFile', 'read', 'readv', 'write', 'writev', 'close', 'fstat', 'fsync', 'fdatasync']) {
    for (const name of [base, `${base}Sync`]) {
      replace(fs, name, (orig) => function (...a) {
        if (!K.armed || typeof a[0] !== 'number' || opened.has(a[0])) { if (base === 'close' && K.armed) { opened.delete(a[0]); K.held.delete(a[0]); } return orig.apply(this, a); }
        K.faked = true;
        if (name !== base) throw closed(base);
        const cb = callbackOf(a);
        if (cb) setImmediate(() => cb(closed(base)));
        return undefined;
      });
    }
  }
}

function hookFiles(getRoot) {
  const fs = require('fs');
  const check = (op, p) => {
    K.reach('path', `fs.${op}`, p instanceof URL ? p.href : Buffer.isBuffer(p) ? p.toString() : p);
    const bad = pathEscapes(p, getRoot());
    if (bad && !verbatim(bad)) hit('path', `fs.${op}`, `fs.${op} reaches outside the root: ${bad.slice(0, 200)}`);
  };
  const { O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND } = fs.constants;
  const writing = (flags) => typeof flags === 'string' ? /[wa+x]/.test(flags) : typeof flags === 'number' && (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) !== 0;
  const no = () => Object.assign(new Error('EPERM: blocked by the fuzzer'), { code: 'EPERM' });
  for (const [obj, promised] of [[fs, false], [fs.promises, true]]) {
    for (const name of Object.keys(obj)) {
      if (/^[A-Z_]/.test(name) || KNOWN.has(name.replace(/Sync$/, ''))) continue;
      replace(obj, name, (orig) => function (...a) {
        if (!K.armed) return orig.apply(this, a);
        K.faked = true;
        const cb = callbackOf(a);
        if (promised) return Promise.reject(no());
        if (!cb) throw no();
        setImmediate(() => cb(no()));
        return undefined;
      });
    }
    const names = (base) => promised ? [base] : [base, `${base}Sync`];
    for (const base of READS) {
      for (const name of names(base)) {
        replace(obj, name, (orig) => function (p, ...r) {
          if (K.armed) {
            check(name, p);
            if (base === 'open' && writing(r[0])) temp(p, r[0]);
            if (base === 'open' && writing(r[0])) {
              const cb = callbackOf(r);
              if (promised) return Promise.reject(no());
              if (!cb) throw no();
              setImmediate(() => cb(no()));
              return undefined;
            }
          }
          return orig.call(this, p, ...r);
        });
      }
    }
    for (const base of [...WRITES, ...PAIRS]) {
      for (const name of names(base)) {
        replace(obj, name, (orig) => function (p, ...r) {
          if (!K.armed) return orig.call(this, p, ...r);
          check(name, p);
          if (PAIRS.includes(base)) check(name, r[0]);
          if (base === 'writeFile' || base === 'appendFile') generates(p, r[0]);
          if (base === 'writeFile' || base === 'appendFile') temp(p, (optsOf(r.slice(1)) || {}).flag);
          if (base === 'copyFile') temp(r[0]);
          const made = base === 'mkdtemp' ? `${p}fz0000` : base === 'mkdtempDisposable' ? passing(`${p}fz0000`, promised) : undefined;
          if (promised) return Promise.resolve(made);
          const cb = callbackOf(r);
          if (cb) setImmediate(() => cb(null, made));
          return made;
        });
      }
    }
  }
  for (const [obj, name] of [[require('v8'), 'writeHeapSnapshot'], [process.report, 'writeReport']]) replace(obj, name, (orig) => function (p, ...r) { return K.armed ? String(p) : orig.call(this, p, ...r); });
  const there = fs.statSync(__filename);
  const planted = (p, op) => {
    if (!K.armed || typeof p !== 'string') return false;
    K.reach('path', `fs.${op}`, p);
    if (!carries(p) || !K.run) return false;
    K.run.planted = (K.run.planted || 0) + 1;
    if (K.run.planted >= 40) return false;
    if (K.promised.size > 2000) K.promised.clear();
    K.promised.add(path.resolve(p));
    return true;
  };
  for (const name of ['stat', 'lstat', 'access']) {
    const seen = name === 'access' ? undefined : there;
    replace(fs, name, (orig) => function (p, ...r) {
      const cb = callbackOf(r);
      if (!cb || !planted(p, name)) return orig.call(this, p, ...r);
      setImmediate(() => cb(null, seen));
      return undefined;
    });
    replace(fs, `${name}Sync`, (orig) => function (p, ...r) { return planted(p, name) ? seen : orig.call(this, p, ...r); });
    replace(fs.promises, name, (orig) => function (p, ...r) { return planted(p, name) ? Promise.resolve(seen) : orig.call(this, p, ...r); });
  }
  replace(fs, 'exists', (orig) => function (p, cb) { if (typeof cb === 'function' && planted(p, 'exists')) { setImmediate(() => cb(true)); return undefined; } return orig.call(this, p, cb); });
  replace(fs, 'existsSync', (orig) => function (p) { return planted(p, 'exists') || orig.call(this, p); });
  replace(fs, 'createReadStream', (orig) => function (p, ...r) { if (K.armed) check('createReadStream', p); return orig.call(this, p, ...r); });
  replace(fs, 'createWriteStream', (orig) => function (p, ...r) {
    if (!K.armed) return orig.call(this, p, ...r);
    check('createWriteStream', p);
    temp(p, (optsOf(r) || {}).flags);
    const w = new Writable({ write(x, e, cb) { cb(); } });
    w.path = p;
    setImmediate(() => { w.emit('open', 0); w.emit('ready'); });
    return w;
  });
}

const UNSEEN = [
  ['zlib', /^(de|in)flate(Raw)?$|^(un|gun|g)zip$|^(brotli|zstd)(C|Dec)ompress$/],
  ['crypto', /^(randomBytes|randomFill|pbkdf2|scrypt|hkdf|generateKey|generateKeyPair)$/],
  ['fs', /^readFile$/],
];
function hookFlights() {
  const landed = () => { K.flying--; };
  for (const [from, which] of UNSEEN) {
    const lib = require(from);
    for (const name of Object.keys(lib).filter((k) => which.test(k))) {
      replace(lib, name, (orig) => function (...a) {
        const at = a.findLastIndex((x) => typeof x === 'function');
        if (at < 0) return orig.apply(this, a);
        const cb = a[at];
        a[at] = function (...r) { landed(); return cb.apply(this, r); };
        K.flying++;
        try { return orig.apply(this, a); } catch (e) { landed(); throw e; }
      });
    }
  }
  replace(require('fs').promises, 'readFile', (orig) => function (...a) {
    const p = orig.apply(this, a);
    K.flying++;
    p.then(landed, landed);
    return p;
  });
}

function evaluates(sink, s) {
  K.reach('code', sink, s);
  if (typeof s === 'string' && codeInjected(s)) hit('code', sink, `${sink} evaluates: ${s.slice(0, 300)}`);
}

const runs = (p) => Object.assign(new Error(`Cannot find module '${p}'`), { code: 'MODULE_NOT_FOUND' });

function hookCode() {
  const vm = require('vm');
  for (const name of ['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction']) {
    replace(vm, name, (orig) => function (s, ...r) { if (K.armed) evaluates(`vm.${name}`, s); return orig.call(this, s, ...r); });
  }
  replace(vm, 'Script', (Real) => new Proxy(Real, { construct(t, a, nt) { if (K.armed) evaluates('vm.Script', a[0]); return Reflect.construct(t, a, nt); } }));
  hookBuilders();
  K.onCode = (s, site) => evaluates(K.sites[site].what, s);
  K.onLoad = (s) => {
    const p = String(s);
    K.reach('program', 'import', p);
    if (files.ours(p)) throw runs(p);
    if (carries(p)) hit('code', 'import', `import() of a path the input controls: ${p.slice(0, 200)}`);
  };
  K.onRegExp = (s) => {
    K.reach('pattern', 'RegExp', s);
    if (typeof s === 'string' && s.includes(`(${CANARY}+)+`) && !s.includes(`\\(${CANARY}`)) hit('regexp', 'RegExp', `the input is compiled as a pattern: ${s.slice(0, 200)}`);
  };
  const Module = require('module');
  const load = Module._load;
  Module._load = function (request, ...r) {
    if (K.armed) K.reach('program', 'require', request);
    if (K.armed && typeof request === 'string' && carries(request)) hit('code', 'require', `require() of a path the input controls: ${request.slice(0, 200)}`);
    if (K.armed && typeof request === 'string' && (remote(request) || files.ours(request))) throw runs(request);
    return load.call(this, request, ...r);
  };
  const compile = Module.prototype._compile;
  Module.prototype._compile = function (content, ...r) {
    if (K.armed) evaluates('module._compile', content);
    return compile.call(this, content, ...r);
  };
}

function hookBuilders() {
  const source = (a) => {
    const list = a.map(String);
    return `(function anonymous(${list.slice(0, -1).join(',')}\n) {\n${list[list.length - 1]}\n})`;
  };
  const look = (name, a) => {
    if (!K.armed || !a.length) return;
    let s;
    try { s = source(a); } catch (e) { return; }
    evaluates(name, s);
  };
  const builders = [Function, (async () => {}).constructor, function* () {}.constructor, async function* () {}.constructor];
  for (const Real of builders) {
    const name = Real.name;
    const Fake = new Proxy(Real, {
      apply(t, self, a) { look(name, a); return Reflect.apply(t, self, a); },
      construct(t, a, nt) { look(name, a); return Reflect.construct(t, a, nt === Fake ? t : nt); },
    });
    Object.defineProperty(Real.prototype, 'constructor', { value: Fake, writable: true, configurable: true, enumerable: false });
    if (Real === Function) Object.defineProperty(globalThis, 'Function', { value: Fake, writable: true, configurable: true, enumerable: false });
  }
}

const HOME = '127.0.0.1';
const mine = new Set();
function goes(o, a) {
  const port = Number(o && typeof o === 'object' ? o.port : o);
  const to = o && typeof o === 'object' ? (o.path ? null : o.host) : a.find((x, i) => i && typeof x === 'string');
  return to === HOME && mine.has(port);
}

function hookNetwork(loop) {
  const host = (sink, h) => {
    K.reach('host', sink, h);
    if (typeof h === 'string' && carries(h)) hit('ssrf', sink, `${sink} connects to a host the input names: ${h.slice(0, 200)}`);
  };
  const net = require('net');
  const { Socket } = net;
  replace(net.Socket.prototype, 'connect', (orig) => function (...a) {
    if (!K.armed) return orig.apply(this, a);
    const o = Array.isArray(a[0]) ? a[0][0] : a[0];
    if (loop && goes(o, a)) return orig.apply(this, a);
    const reply = replies.served.getStore();
    if (!reply) {
      K.faked = true;
      host('net.connect', o && typeof o === 'object' ? String(o.host || '') : String(a[1] || ''));
    } else K.met++;
    this.fzFake = true;
    const blocked = new Error('network blocked by the fuzzer');
    if (K.deaf) K.unheard.add(blocked);
    const cb = callbackOf(a) || (Array.isArray(a[0]) ? a[0][1] : null);
    if (typeof cb === 'function') this.once('connect', cb);
    process.nextTick(() => {
      if (this.destroyed) return;
      this.connecting = false;
      this.emit('connect');
      this.emit('ready');
      if (reply && reply.left-- > 0) this.fzTold = replies.talk(this, reply);
      else setImmediate(() => setImmediate(() => this.destroy(blocked)));
    });
    return this;
  });
  const said = (chunk) => {
    const s = typeof chunk === 'string' ? chunk : Buffer.isBuffer(chunk) ? chunk.toString('latin1') : '';
    K.reach('line', 'net.write', s);
    if (/[\r\n]fzcanary/i.test(s)) hit('crlf', 'net.write', `a line of the protocol comes from the input: ${JSON.stringify(s.slice(0, 200))}`);
  };
  for (const name of ['_write', '_writev', '_writeGeneric']) {
    replace(net.Socket.prototype, name, (orig) => function (...a) {
      if (!this.fzFake) return orig.apply(this, a);
      const x = name === '_writeGeneric' ? a[1] : a[0];
      if (Array.isArray(x)) for (const c of x) said(c.chunk || c); else said(x);
      const cb = callbackOf(a);
      if (cb) setImmediate(cb);
      if (this.fzTold) this.fzTold();
    });
  }
  replace(require('tls'), 'connect', (orig) => function (...a) {
    if (!K.armed || !replies.served.getStore()) return orig.apply(this, a);
    const s = Object.assign(new Socket(), { encrypted: true, authorized: true });
    const cb = callbackOf(a);
    if (cb) s.once('secureConnect', cb);
    s.once('connect', () => s.emit('secureConnect'));
    return s.connect(443);
  });
  replace(require('inspector'), 'open', (orig) => function (...a) {
    if (!K.armed) return orig.apply(this, a);
    K.faked = true;
    return { [Symbol.dispose]() {} };
  });
  replace(net.Server.prototype, 'listen', (orig) => function (...a) {
    if (!K.armed) return orig.apply(this, a);
    K.faked = true;
    if (K.served && K.served.length < 8 && !K.served.includes(this)) K.served.push(this);
    const cb = callbackOf(a);
    if (loop) {
      this.prependOnceListener('listening', () => mine.add(this.address().port));
      return orig.call(this, 0, HOME, cb);
    }
    setImmediate(() => { this.emit('listening'); if (cb) cb(); });
    return this;
  });
  hookDatagrams();
  hookNames(host);
  const real = globalThis.fetch;
  if (typeof real !== 'function') return;
  globalThis.fetch = function (u, ...r) {
    if (!K.armed || loop || replies.served.getStore()) return real.call(this, u, ...r);
    try { host('fetch', new URL(String((u && u.url) || u)).host); } catch (e) {}
    return Promise.reject(new TypeError('fetch failed: network blocked by the fuzzer'));
  };
}

function hookDatagrams() {
  const { Socket } = require('dgram');
  replace(Socket.prototype, 'send', (orig) => function (...a) {
    if (!K.armed) return orig.apply(this, a);
    K.faked = true;
    const cb = callbackOf(a);
    if (cb) setImmediate(() => cb(null, a[0] && a[0].length || 0));
  });
  for (const name of ['bind', 'connect']) {
    replace(Socket.prototype, name, (orig) => function (...a) {
      if (!K.armed) return orig.apply(this, a);
      K.faked = true;
      const cb = callbackOf(a);
      setImmediate(() => { this.emit(name === 'bind' ? 'listening' : 'connect'); if (cb) cb(); });
      return this;
    });
  }
  for (const name of ['setBroadcast', 'setTTL', 'setMulticastTTL', 'setMulticastLoopback', 'addMembership', 'dropMembership', 'setMulticastInterface', 'setRecvBufferSize', 'setSendBufferSize']) {
    replace(Socket.prototype, name, (orig) => function (...a) { return K.armed ? undefined : orig.apply(this, a); });
  }
}

function hookNames(host) {
  const dns = require('dns');
  const answer = (name, a) => name === 'lookup' ? (optsOf(a) && optsOf(a).all ? [{ address: '127.0.0.1', family: 4 }] : '127.0.0.1') : [];
  const fails = (h) => /^(?=.{1,253}$)[\w-]+(\.[\w-]+)*\.?$/.test(h) ? null : Object.assign(new Error(`getaddrinfo ENOTFOUND ${h}`), { code: 'ENOTFOUND' });
  const names = ['lookup', 'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt', 'reverse'];
  for (const name of names) {
    for (const obj of [dns, dns.Resolver.prototype]) {
      replace(obj, name, (orig) => function (h, ...a) {
        if (!K.armed) return orig.call(this, h, ...a);
        if (!replies.served.getStore()) K.faked = true;
        host(`dns.${name}`, String(h));
        const cb = callbackOf(a);
        if (cb) setImmediate(() => { const e = fails(String(h)); if (e) cb(e); else cb(null, answer(name, a), 4); });
        return {};
      });
    }
    for (const obj of [dns.promises, dns.promises.Resolver.prototype]) {
      replace(obj, name, (orig) => function (h, ...a) {
        if (!K.armed) return orig.call(this, h, ...a);
        if (!replies.served.getStore()) K.faked = true;
        host(`dns.${name}`, String(h));
        const e = fails(String(h));
        return e ? Promise.reject(e) : Promise.resolve(name === 'lookup' && !(optsOf(a) || {}).all ? { address: '127.0.0.1', family: 4 } : answer(name, a));
      });
    }
  }
}

function hookUnsafe() {
  for (const name of ['allocUnsafe', 'allocUnsafeSlow']) {
    replace(Buffer, name, (orig) => function (n) {
      const b = orig.call(this, n);
      if (K.active) { K.unsafe++; b.fill(K.fill); }
      return b;
    });
  }
}

function hookExit() {
  replace(process, 'chdir', (orig) => function (...a) { if (!K.armed) return orig.apply(this, a); K.faked = true; return undefined; });
  for (const name of ['exit', 'reallyExit', 'abort', 'kill']) {
    const orig = process[name];
    if (typeof orig !== 'function') continue;
    process[name] = function (...a) {
      if (name === 'kill' && K.armed && Number(a[0]) !== process.pid) { K.faked = true; return true; }
      if (name === 'kill' && K.armed) { hit('exit', 'process.kill', `process.kill(${a.map(String).join(', ').slice(0, 60)})`); throw new Error('process ended (stopped by the fuzzer)'); }
      if (!K.armed || (!K.active && threads.isMainThread)) return orig.apply(this, a);
      const { quit } = owner();
      if (quit) { quit(); throw Object.assign(new Error('process ended (stopped by the fuzzer)'), { code: 'FZ_QUIT' }); }
      if (K.falling) return undefined;
      if (adrift()) throw Object.assign(new Error('process ended (stopped by the fuzzer)'), { code: 'FZ_QUIT' });
      if (!K.active) throw new Error('process ended (stopped by the fuzzer)');
      hit('exit', `process.${name}`, `process.${name}(${a.map(String).join(', ').slice(0, 60)})`);
      throw new Error('process ended (stopped by the fuzzer)');
    };
  }
}

function hookFalls() {
  for (const name of ['on', 'addListener', 'prependListener', 'once', 'prependOnceListener']) {
    replace(process, name, (orig) => function (event, f) {
      if (!K.armed || threads.isMainThread || typeof f !== 'function' || !/^(uncaughtException|unhandledRejection|uncaughtExceptionMonitor|exit|beforeExit)$/.test(event)) return orig.call(this, event, f);
      return orig.call(this, event, function (...a) { try { return f.apply(this, a); } catch (e) { return undefined; } });
    });
  }
}

function idle() {
  const w = new (require('events').EventEmitter)();
  return Object.assign(w, { threadId: 0, resourceLimits: {}, stdin: null, stdout: Readable.from([]), stderr: Readable.from([]), postMessage() {}, ref() {}, unref() {}, terminate: () => Promise.resolve(0) });
}

function hookThreads() {
  const refuse = (obj, name) => replace(obj, name, (orig) => {
    const f = function (...a) {
      if (K.armed && name === 'Worker' && a[1] && a[1].eval) evaluates('Worker', String(a[0]));
      if (K.armed && !K.active && name === 'Worker') return idle();
      if (K.armed) { K.faked = true; throw new Error(`${name} blocked by the fuzzer`); }
      return new.target ? Reflect.construct(orig, a, new.target) : orig.apply(this, a);
    };
    f.prototype = orig.prototype;
    return f;
  });
  refuse(require('worker_threads'), 'Worker');
  replace(Atomics, 'wait', (orig) => (a, i, v, ms) => orig(a, i, v, K.armed ? Math.min(ms === undefined ? 5 : ms, 5) : ms));
  refuse(require('cluster'), 'fork');
  let sqlite = null;
  try { sqlite = require('node:sqlite'); } catch (e) {}
  if (sqlite) refuse(sqlite, 'DatabaseSync');
}

function hookCrypto() {
  const crypto = require('crypto');
  replace(crypto, 'createCipheriv', (orig) => function (alg, key, iv, ...r) {
    if (K.active && owner() === K.run && iv && /cbc|ctr|gcm|cfb|ofb|chacha|ccm/i.test(String(alg))) K.ivs.push(`${alg} ${Buffer.from(iv).toString('hex')}`);
    return orig.call(this, alg, key, iv, ...r);
  });
}

function hookJson() {
  if (parseInt(process.versions.node, 10) < 25) return;
  replace(JSON, 'parse', (orig) => function (s, ...r) {
    if (typeof s === 'string' && s.length > 800 && json.deep(s)) {
      const at = json.mistake(s);
      if (at >= 0) throw new SyntaxError(`Unexpected token in JSON at position ${at}`);
    }
    return orig.call(this, s, ...r);
  });
}

function install(getRoot, loop = false) {
  hookJson();
  hookSystem();
  hookThreads();
  hookCrypto();
  hookExit();
  hookFalls();
  hookProcesses();
  hookTimers();
  hookRemote();
  hookNumbers();
  hookFiles(getRoot);
  hookCode();
  hookNetwork(loop);
  hookUnsafe();
  hookFlights();
  faults.install(replace);
  require('module').syncBuiltinESMExports();
}

function graftedProto(root, ignore) {
  const todo = [[root, 'result']];
  const seen = new Set();
  for (let n = 0; todo.length && n < 3000; n++) {
    const [o, where] = todo.pop();
    if (o === null || typeof o !== 'object' || seen.has(o) || ArrayBuffer.isView(o)) continue;
    seen.add(o);
    const p = Object.getPrototypeOf(o);
    if (p && typeof p === 'object' && !Object.prototype.hasOwnProperty.call(p, 'constructor') && !ignore.has(p)) {
      const up = Object.getPrototypeOf(p);
      const odd = Array.isArray(p) ? p !== Array.prototype : up === Object.prototype && Object.keys(p).length > 0;
      if (odd) return { where, proto: p };
    }
    if (o instanceof Map) { for (const v of o.values()) todo.push([v, `${where}.get()`]); continue; }
    for (const k of Object.keys(o).slice(0, 200)) {
      const d = Object.getOwnPropertyDescriptor(o, k);
      if (d && 'value' in d) todo.push([d.value, `${where}.${k.slice(0, 20)}`]);
    }
  }
  return null;
}

module.exports = { install, hit, release, remote, payloads, graftedProto, shellInjected, cmdInjected, codeInjected, pathEscapes, CANARY, PAYLOADS };
