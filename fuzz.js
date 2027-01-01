#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Runner, Hub } = require('./lib/runner');
const { Mutator } = require('./lib/mutate');
const { Corpus, loadDir, safeMode } = require('./lib/corpus');
const { minimize, taller } = require('./lib/minimize');
const dict = require('./lib/dict');
const { makeRng } = require('./lib/rng');
const { makeFilter } = require('./lib/filter');
const packages = require('./lib/packages');
const instrument = require('./lib/instrument');
const guided = require('./lib/guided');
const regexgen = require('./lib/regexgen');
const { PAYLOADS } = require('./lib/payloads');
const report = require('./lib/report');
const changed = require('./lib/changed');
const faults = require('./lib/faults');
const cancel = require('./lib/cancel');
const files = require('./lib/files');
const replies = require('./lib/replies');
const { isProgram } = require('./lib/programs');

if (!process.env.FUZZ_NO_RELAUNCH) {
  const cp = require('child_process');
  const t0 = Date.now();
  let lives = 0, crashes = 0, last = false, quitting = false, death = '', running = null;
  const noise = /^\s*\d+: [0-9A-Fa-f]{8,16} |^<--- (Last few GCs|JS stacktrace) --->|^\[\d+:[0-9A-Fa-f]+\]\s+\d+ ms: |^----- Native stack trace -----|^\s*$/;
  const go = () => {
    const child = running = cp.spawn(process.execPath, [...process.execArgv, __filename, ...process.argv.slice(2)], {
      stdio: ['inherit', 'inherit', 'pipe', 'ipc'],
      env: { ...process.env, FUZZ_NO_RELAUNCH: '1', FUZZ_LIVES: String(lives + crashes), FUZZ_DEATH: death, FUZZ_LAST: last ? '1' : '', FUZZ_SPENT: String(Date.now() - t0) },
    });
    let rest = '', fatal = '';
    const heard = (l) => {
      const m = /FATAL ERROR: (.*)/.exec(l);
      if (m && !fatal) fatal = m[1].trim();
      if (m && !/Allocation failed|out of memory|heap limit/i.test(m[1])) return false;
      return !noise.test(l);
    };
    child.stderr.on('data', (d) => {
      const lines = (rest + d).split('\n');
      rest = lines.pop();
      const kept = lines.map((l) => l.replace(/\r$/, '')).filter(heard);
      if (kept.length) process.stderr.write(kept.join('\n') + '\n');
    });
    child.stderr.on('end', () => { if (rest && heard(rest)) process.stderr.write(rest); });
    let fuzzing = null, done = false;
    child.on('message', (m) => {
      if (m.fuzzing) { fuzzing = m.fuzzing; return; }
      done = true;
      setTimeout(() => { child.kill('SIGKILL'); process.exit(m.code); }, 1500);
    });
    child.on('close', (code, sig) => {
      const died = fuzzing && !done && !quitting && !last && (sig || (code > 2 && code !== 130));
      const heap = fatal ? /Allocation failed|out of memory|heap limit/i.test(fatal) : !(sig === 'SIGSEGV' || code === 139 || code === 3221225477);
      if (!fatal && !heap) fatal = 'segmentation fault';
      death = died ? (heap ? 'oom' : 'node') : '';
      if (died && heap && lives < 3) {
        lives++;
        console.error(`\nthe fuzzer died (${sig || `exit ${code}`}), most likely V8 out of heap in a worker; starting again where it was (${lives} of 3)`);
        go();
        return;
      }
      if (died && !heap && crashes < 10) {
        crashes++;
        console.error(`\nNode itself crashed (${fatal}), not the target, and no finding comes of it; starting again where it was (${crashes} of 10)`);
        go();
        return;
      }
      if (died && fs.existsSync(path.join(fuzzing, 'findings'))) {
        console.error(`\nthe fuzzer died ${lives + crashes + 1} times; stopping here`);
        last = true;
        go();
        return;
      }
      process.exit(sig ? 1 : code);
    });
  };
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => { quitting = true; if (running.connected) running.send('stop', () => {}); });
  go();
  return;
}

const USAGE = `usage: craquelure <target.js> [options]
       craquelure --auto <package dir or file> [options]
       craquelure --deps <project dir> [options]
       craquelure --scan <dir> [--reveal]
       craquelure --report <fuzz-out/target dir>

  -j, --jobs N        parallel workers (default 1)
  -o, --out DIR       output dir (default fuzz-out/<target>)
  --timeout MS        per-input hang limit (default 1000)
  --slow MS           report inputs slower than this (default 250)
  --mem MB            worker heap limit, above it is an OOM (default 512)
  --mem-warn MB       report one input allocating more than this (default 64)
  --max-len N         largest input to try (default 4096)
  --time S            stop after S seconds, loading the package included
  --runs N            stop after N executions
  --until CAT,CAT     stop once there is a finding of each of these
  --corpus DIR        extra seeds, one subdir per mode; with --auto, loose files go to every mode that takes bytes (repeatable)
  --dict FILE         AFL-style dictionary (repeatable)
  --against PKG       with --auto: every input is read by this package too, and
                      where they disagree is a finding; give it more than once
  --used-by PROJECT   with --auto: make only the calls this project makes, with
                      the options it passes, and fuzz what it fills in
  --changed OLD       aim at the code that differs from this older version, and
                      compare the answers of both where it runs; with --auto, a
                      finding the older version shows too is not new
  --no-stubs          with --auto: stop if a dependency is missing
  --reveal            with --scan: print the keys it finds whole, not masked
  --no-cov            blind mode, no coverage feedback
  --no-inst           V8 coverage instead of instrumenting the source
  --deep-len N        largest input for the growth search (default 65536)
  --internal          also report TypeErrors the target didn't raise itself
  --perf              also keep inputs that make any block run much more
  --seed N            PRNG seed, to replay a run
  --ignore REGEX      treat matching signatures as known (repeatable)
  --min-throws        minimize and save plain exceptions too
  --verbose           let the target print

  --repro FILE        run one input and print what it does
  --minimize FILE     shrink an input while it keeps its signature
  --recheck DIR       run the findings of an earlier session again, and look for
                      a way around the ones that are gone
  --cmin              write the smallest corpus with the same coverage
  --ci                fuzz for --time (60 s if not given) and exit 1 when there
                      is a finding that is not in reported.txt
  --mode M            fuzz only this function, or this one way of calling it; with
                      --repro and --minimize, the mode of the input`;

const QUIET = new Set(['ok', 'known', 'throw', 'internal']);
const DEATHS = new Set(['oom', 'hang', 'crash']);
const LOOSE = new Set(['hang', 'oom', 'slow', 'crash']);
const BLIND = new Set(['hang', 'oom', 'crash']);
const FOLLOWS = 8;
const FRESH_MS = 8000;
const loose = (cat, sig) => LOOSE.has(cat) || (cat === 'memory' && /^memory \(/.test(sig || ''));
const loopOf = (sig) => { const m = /^hang @ ([^ (]\S*)/.exec(sig || ''); return m ? m[1] : null; };
const sameLoop = (findings, sig) => { const at = loopOf(sig); return at ? [...findings.values()].find((x) => x.cat === 'hang' && loopOf(x.sig) === at) : null; };
const ORDER = report.ORDER;

function sameRecursion(a, b) {
  const [x, y] = [a, b].map((s) => / @ (\S+) (.+)$/.exec(s));
  return !!(x && y && x[1] === y[1] && x[2].split(' < ').some((f) => y[2].split(' < ').includes(f)));
}

let halt = () => process.exit(130);
if (process.channel) {
  process.on('message', (m) => { if (m === 'stop') halt(); });
  process.on('disconnect', () => { setTimeout(() => process.exit(130), 60000).unref(); halt(); });
  process.channel.unref();
}

function leave(code) {
  if (process.connected) process.send({ code }, () => process.exit(code)); else process.exit(code);
}

function die(msg) { console.error(msg); process.exit(2); }

function parseArgs(argv) {
  const o = {
    jobs: 1, out: null, timeout: 1000, slow: 250, mem: 512, memWarn: 64, maxLen: 4096,
    time: 0, runs: 0, corpus: [], dict: [], cov: true, perf: false, seed: null,
    until: [], ignore: [], minThrows: false, verbose: false, repro: null, minimize: null, cmin: false, mode: null,
    instrument: true, stubs: true, against: null, usedBy: null, used: null, deps: null, changed: null, deepLen: 65536, internal: false, auto: null, scan: null, report: null, early: [],
  };
  const num = (flag, v) => { const n = Number(v); if (!Number.isFinite(n) || n < 0) die(`${flag} wants a number, got ${v}`); return n; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { if (i + 1 >= argv.length) die(`${a} needs a value`); return argv[++i]; };
    switch (a) {
      case '-h': case '--help': console.log(USAGE); process.exit(0); break;
      case '-j': case '--jobs': o.jobs = Math.max(1, num(a, val()) | 0); break;
      case '-o': case '--out': o.out = val(); break;
      case '--timeout': o.timeout = num(a, val()); break;
      case '--slow': o.slow = num(a, val()); break;
      case '--mem': o.mem = num(a, val()); break;
      case '--mem-warn': o.memWarn = num(a, val()); break;
      case '--max-len': o.maxLen = Math.max(1, num(a, val()) | 0); break;
      case '--time': o.time = num(a, val()); break;
      case '--runs': o.runs = num(a, val()); break;
      case '--until': {
        o.until = val().split(',');
        const odd = o.until.filter((c) => !ORDER.includes(c));
        if (odd.length) die(`--until: there is no category ${odd.join(', ')}; these are: ${ORDER.join(', ')}`);
        break;
      }
      case '--corpus': o.corpus.push(val()); break;
      case '--dict': o.dict.push(val()); break;
      case '--no-cov': o.cov = false; break;
      case '--against': o.against = (o.against || []).concat(packages.real(path.resolve(val()))); break;
      case '--used-by': o.usedBy = packages.real(path.resolve(val())); break;
      case '--deps': o.deps = packages.real(path.resolve(val())); break;
      case '--changed': o.changed = packages.real(path.resolve(val())); break;
      case '--no-stubs': o.stubs = false; break;
      case '--reveal': o.reveal = true; break;
      case '--no-inst': o.instrument = false; break;
      case '--deep-len': o.deepLen = num(a, val()); break;
      case '--internal': o.internal = true; break;
      case '--auto': o.auto = packages.real(path.resolve(val())); break;
      case '--scan': o.scan = val(); break;
      case '--report': o.report = val(); break;
      case '--perf': o.perf = true; break;
      case '--seed': o.seed = num(a, val()) >>> 0; break;
      case '--ignore': { const re = val(); try { o.ignore.push(new RegExp(re)); } catch (e) { die(`--ignore: ${e.message}`); } break; }
      case '--min-throws': o.minThrows = true; break;
      case '--verbose': o.verbose = true; break;
      case '--repro': o.repro = val(); break;
      case '--minimize': o.minimize = val(); break;
      case '--recheck': o.recheck = packages.real(path.resolve(val())); break;
      case '--cmin': o.cmin = true; break;
      case '--ci': o.ci = true; break;
      case '--mode': o.mode = val(); break;
      default:
        if (a.startsWith('-')) die(`unknown option ${a}\n\n${USAGE}`);
        if (o.target) die(`two targets given: ${o.target} and ${a}`);
        o.target = a;
    }
  }
  if (o.scan || o.report || o.deps) return o;
  o.soft = Math.min(o.timeout, Math.max(150, o.slow + 50));
  if (!o.target && !o.auto) die(USAGE);
  if (o.auto) {
    o.target = o.auto;
    if (!o.out) o.out = path.join('fuzz-out', require('./lib/auto').locate(o.auto).name.replace(/[^\w.-]+/g, '_'));
  }
  o.target = packages.real(path.resolve(o.target));
  if (!o.out) o.out = path.join('fuzz-out', path.basename(o.target, '.js'));
  o.out = packages.real(path.resolve(o.out));
  if (!o.repro && !o.minimize && !o.recheck && !o.cmin) o.only = o.mode;
  for (const d of o.corpus) if (!fs.existsSync(d) || !fs.statSync(d).isDirectory()) die(`--corpus ${d}: there is no such directory`);
  if (o.seed === null) o.seed = crypto.randomBytes(4).readUInt32LE(0);
  return o;
}

function toU8(x) {
  if (x instanceof Uint8Array) return new Uint8Array(x);
  if (Array.isArray(x)) return Uint8Array.from(x, (v) => v & 255);
  if (typeof x === 'string') return new Uint8Array(Buffer.from(x, 'utf8'));
  if (x instanceof ArrayBuffer) return new Uint8Array(x.slice(0));
  throw new Error('target gave an input that is not bytes: ' + Object.prototype.toString.call(x));
}

function item(x, mode) {
  if (x && typeof x === 'object' && 'bytes' in x) return { bytes: toU8(x.bytes), mode: x.mode || mode };
  return { bytes: toU8(x), mode };
}

const hex = (b) => Buffer.from(b).toString('hex');
const short = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 8);
const fmt = (n) => n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(0) + 'k' : String(n);
const ago = (ms) => ms < 60e3 ? `${(ms / 1e3).toFixed(0)}s` : ms < 3600e3 ? `${(ms / 60e3).toFixed(0)}m` : `${(ms / 3600e3).toFixed(1)}h`;

function readInput(spec) {
  if (/^hex:/i.test(spec)) return new Uint8Array(Buffer.from(spec.slice(4), 'hex'));
  return new Uint8Array(fs.readFileSync(spec));
}

function modeFor(file, o, modes) {
  if (o.mode) return o.mode;
  try {
    const info = JSON.parse(fs.readFileSync(path.join(path.dirname(file), 'info.json'), 'utf8'));
    if (info.mode) return info.mode;
  } catch (e) {}
  const parent = path.basename(path.dirname(path.resolve(file)));
  return modes.find((m) => safeMode(m) === parent) || modes[0];
}

const EXPECT = {
  hang: 'This should never finish. Kill it after a few seconds.',
  slow: 'Time it: it takes far longer than its size justifies.',
  memory: 'Watch its memory: it allocates far more than its size justifies.',
  oom: 'Run with --max-old-space-size=512 to see it exhaust the heap.',
  complexity: 'Time it, then double the repeat count: the time grows faster than the input.',
  growth: 'Time it, then double the repeat count: the time grows faster than the input, slowly.',
  proto: 'Look at the prototype of the result: the input chose it.',
  exec: 'Look at the command line it builds: fzcanary is where a command would go.',
  code: 'Look at the code it evaluates: fzcanary() is a call in it.',
  path: 'Look at the path it opens: it leaves the directory it was given.',
  uninit: 'Run it twice and compare the bytes: some were never written.',
  async: 'The error surfaces after decode returns, as an uncaught exception.',
  sql: 'Look at the query it builds: fzcanary is where SQL would go.',
  env: 'It sets FZSECRET first: the value comes back in the result.',
  leftover: 'The first call leaves its words behind; the second result carries them.',
  alias: 'Keep the result, call it again with other input, and look at the first result again.',
  shared: 'Put your own words in the calls, make a second object, and look for them in what it returns.',
  stale: 'Put your own words in the calls, empty the object, and call again: they come back.',
  race: 'Start two calls at once and compare with one after the other.',
  redirect: 'Look at the Location header: the host in it comes from the request.',
  xss: 'Look at the body: the markup in it comes from the URL.',
  twice: 'Count how many times the callback runs.',
  guard: 'Pass the input and the result through new URL() or path.join: they read what the check let through.',
  law: 'Run repro-then.mjs too: the package keeps this rule for every other input.',
  changed: 'Run it with the old version installed too: the answer is different, and the code that gives it is what changed.',
  never: 'It ends without an answer: Node leaves with code 13 when a top-level await can never go on.',
  handle: 'The first lines keep count of the files that are opened and closed, and say which are still open when there is nothing left to run.',
  fault: 'The first lines make one call fail, as a full disk, a folder without permission or a missing program would.',
  cancel: 'The first lines hand the call a signal, as a caller that may cancel would.',
  timing: 'It makes the same call twice, with the answers in the order they were asked for and then with one of them last, as a slower disk would give it.',
  gadget: 'The first line is what a prototype pollution elsewhere would leave.',
};

const few = (list, n) => list.slice(0, n).join(', ') + (list.length > n ? ` and ${list.length - n} more` : '');
const named = (mode) => mode.split('|')[0].replace(/^new /, '').replace(/^\/[\w/-]+\.?/, '').replace(/\(.*$/, '').split('#')[0] || null;
const said = (text, name) => new RegExp(`(^|[^\\w$])${name.replace(/[.$]/g, '\\$&')}(?![\\w$])`).test(text);

const oneLine = (s) => String(s).split('\n')[0].replace(/[\x00-\x1f\x7f\u2028\u2029]/g, ' ');
const WATCH = String.raw`{
  const watched = { Object, Array, JSON, Math, Reflect };
  for (const c of [Object, Array, Function, String, Number, Boolean, Symbol, RegExp, Promise, Map, Set, Error, Date, Object.getPrototypeOf(Uint8Array), Uint8Array, ArrayBuffer, DataView]) watched[c.name + '.prototype'] = c.prototype;
  const { ownKeys, defineProperty, deleteProperty } = Reflect;
  const { is, setPrototypeOf, getOwnPropertyDescriptor } = Object;
  const read = (o, k) => setPrototypeOf(getOwnPropertyDescriptor(o, k) || {}, null);
  const names = ownKeys(watched), parts = ['value', 'get', 'set', 'writable', 'enumerable', 'configurable'];
  const before = names.map((n) => new Map(ownKeys(watched[n]).map((k) => [k, read(watched[n], k)])));
  const globals = new Set(ownKeys(globalThis));
  const undo = () => {
    const seen = [], old = [];
    const drop = (n, o, k, had) => { seen.push([n, k, read(o, k)]); if (!deleteProperty(o, k)) had(); };
    for (let i = 0; i < names.length; i++) {
      const n = names[i], o = watched[n], was = before[i];
      ownKeys(o).forEach((k) => { if (!was.has(k)) drop(n, o, k, () => was.set(k, read(o, k))); });
      was.forEach((then, k) => {
        const now = read(o, k);
        if (!parts.every((p) => is(now[p], then[p]))) { seen.push([n, k, now]); old.push([o, k, then]); }
      });
    }
    ownKeys(globalThis).forEach((k) => { if (!globals.has(k)) drop('globalThis', globalThis, k, () => globals.add(k)); });
    old.forEach((x) => defineProperty(x[0], x[1], x[2]));
    seen.forEach((x) => console.log('polluted: ' + x[0] + '[' + JSON.stringify(String(x[1])) + '] =', x[2].get || x[2].value));
  };
  process.on('uncaughtException', (e) => { undo(); console.log('then it threw:', String(e && e.message || e).split('\n')[0]); });
  process.on('exit', undo);
}`;

function ends(body, back = '() => { ended = true; }') {
  const said = ["let ended = false;", "process.on('exit', (code) => { if (!ended && code !== 1) console.log('it never ended'); });", ''].join('\n');
  if (body.includes("s.write(head")) return said + body.replace("(d) => process.stdout.write(d)", '(d) => { ended = true; process.stdout.write(d); }');
  if (/\(\) => \{\}/.test(body)) return said + body.replace(/\(\) => \{\}/, back).replace(/console\.log\('result:', ([^]*)\);\s*$/, "const out = $1;\nconsole.log('result:', out);\nif (out && typeof out.then === 'function') { await out; ended = true; }\n");
  return `${said}${body.replace(/console\.log\('result:', (?:await )?([^]*)\);\s*$/, "console.log('result:', await ($1));\n")}ended = true;\n`;
}

const WATCHED = `const held = new Map();
{
  const { open, openSync, close, closeSync } = fs;
  const real = fs.promises.open;
  fs.openSync = (...a) => { const fd = openSync(...a); held.set(fd, a[0]); return fd; };
  fs.open = (...a) => { const cb = a.pop(); open(...a, (e, fd) => { if (!e) held.set(fd, a[0]); cb(e, fd); }); };
  fs.closeSync = (fd) => { held.delete(fd); closeSync(fd); };
  fs.close = (fd, ...a) => { held.delete(fd); close(fd, ...a); };
  fs.promises.open = async (...a) => {
    const h = await real(...a), end = h.close;
    held.set(h, a[0]);
    h.close = () => { held.delete(h); return end.call(h); };
    return h;
  };
  sync();
}
process.on('exit', () => held.forEach((p) => console.log('it leaves a file open:', String(p))));
`;
const MADE = new RegExp(`${files.SHAPE.source}|${replies.SHAPE.source}`);
const BUILTINS = ["import fs from 'node:fs';", "import { syncBuiltinESMExports as sync } from 'node:module';", ''].join('\n');
const later = (body) => body.replace(/^import \* as ns from (.*);$/m, 'const ns = await import($1);');

function slowed(fault, body) {
  const m = /^const bytes = [^]*?(?=console\.log\('result:', (?:await )?([^]*)\);\s*$)/m.exec(body);
  if (!m) throw new Error('no call to delay');
  const back = /\(\) => \{\}/.test(m[0] + m[1]);
  const call = (m[0] + (back ? `const given = ${m[1]};\nconst out = given && typeof given.then === 'function' ? await given : await heard;` : `const out = await (${m[1]});`)).replace(/\(\) => \{\}/, 'called');
  return [
    faults.breaks(fault) + body.slice(0, m.index).replace(/^import \* as ns from (.*);$/m, 'const ns = await import($1);').trimEnd(), '',
    'let ended = false;', "process.on('exit', (code) => { if (!ended && code !== 1) console.log('it never ended'); });",
    'async function run(nth) {', '  asked = 0;', '  last = nth;',
    ...(back ? ['  let times = 0, called;', "  const heard = new Promise((ok) => { called = (...a) => { if (times++) console.log('it called back twice'); ok(a); }; });"] : []),
    '  try {', ...call.split('\n').map((l) => `    ${l}`), '    return inspect(out, { depth: 9 });', '  } catch (e) { return `it throws ${e && e.message}`; }', '}',
    'const usual = await run(0);', 'const slow = await run(late);', 'ended = true;',
    "console.log('usual:', usual);", "console.log('slow: ', slow);", "if (usual !== slow) console.log('it answers something else');", '',
  ].join('\n');
}

function broken(fault, body) {
  if (fault.slow) return slowed(fault, body);
  const says = { silent: 'it says it went well', ignored: 'it answers although it was cancelled' }[fault.how];
  const well = says ? `if (!e) console.log('${says}'); ` : '';
  const lines = ends(body, `(${well ? 'e' : ''}) => { if (ended) console.log('it called back twice'); ${well}ended = true; }`).replace(/^import \* as ns from (.*);$/m, 'const ns = await import($1);').trimEnd().split('\n');
  const at = lines.findIndex((l) => l.startsWith('const bytes = '));
  if (at < 0) throw new Error('no call to wrap');
  const by = lines.findIndex((l) => l.startsWith('if (out && '));
  if (well && by < 0) lines.push(`console.log('${says}');`);
  else if (well) lines[by] = lines[by].replace(/ }$/, ` console.log('${says}'); }`);
  const first = fault.stop ? cancel.arms(fault) : faults.breaks(fault) + (fault.how === 'left' ? WATCHED : '');
  return [first, ...lines.slice(0, at), 'try {', ...(fault.stop ? [] : ['  arm();']), ...(fault.stop ? cancel.handed(lines.slice(at).join('\n')).split('\n') : lines.slice(at)).map((l) => `  ${l}`), '} catch (e) {', '  ended = true;', "  console.log('the caller is told:', e && e.message);", '}', ''].join('\n');
}

function reproScript(f, body) {
  const head = [
    `// ${f.cat}: ${oneLine(f.sig)}`,
    f.msg ? `// ${oneLine(f.msg).slice(0, 200)}` : null,
    EXPECT[f.cat] ? `// ${EXPECT[f.cat]}` : null,
    '',
  ].filter((l) => l !== null);
  if (f.gadget) head.push(`Object.prototype[${JSON.stringify(f.gadget.name)}] = ${JSON.stringify(f.gadget.value)};`, '');
  if (f.gadget) return head.join('\n') + body.replace(/^import \* as ns from (.*);$/m, 'const ns = await import($1);');
  if (f.fault) return head.join('\n') + broken(f.fault, body);
  if (f.cat === 'never') return head.join('\n') + ends(body);
  if (MADE.test(f.mode)) body = body.replace('() => {}', '(e) => { if (e) throw e; }');
  const cut = f.cat === 'chunk' && /^cut at (\d+) of/.exec(f.msg);
  if (cut) body = body.replace('const cut = 0;', body.includes('const answer = bytes;') ? `const cut = ${cut[1]};` : `const cut = answer.length - bytes.length + ${cut[1]};`);
  if (f.cat === 'handle') return head.join('\n') + BUILTINS + WATCHED + later(body);
  if (f.cat === 'env') return head.join('\n') + "process.env.FZSECRET = 'this-should-stay-in-the-environment';\n" + body;
  if (f.cat === 'leftover' && f.first) {
    const lines = body.split('\n');
    const at = lines.findIndex((l) => l.startsWith('const bytes = '));
    if (at >= 0) {
      const call = lines.slice(at + 1).join('\n  ').trimEnd();
      return head.join('\n') + lines.slice(0, at).join('\n') + `\n{\n  const bytes = Buffer.from('${f.first}', 'hex');\n  ${call}\n}\n{\n  ${lines[at]}\n  ${call}\n}\n`;
    }
  }
  if (f.cat !== 'pollution' && f.cat !== 'global') return head.join('\n') + body;
  const lines = body.split('\n');
  lines.splice(Math.max(0, lines.findIndex((l) => l.startsWith('const bytes = '))), 0, WATCH);
  return head.concat(lines).join('\n');
}

class Session {
  constructor(o, target, accept) {
    this.o = o;
    this.target = target;
    this.accept = accept;
    this.modes = target.modes && target.modes.length ? target.modes : ['default'];
    this.rng = makeRng(o.seed);
    this.hub = new Hub();
    this.runners = [];
    this.features = new Set();
    this.peaks = new Map();
    this.findings = new Map();
    this.inflight = new Set();
    this.hangs = new Map();
    this.recursions = new Set();
    this.leakTries = new Map();
    this.spent = new Map();
    this.corpus = new Corpus(null, this.rng);
    this.mut = new Mutator(this.rng, { user: dict.BUILTIN.map(dict.toBytes), auto: [] }, o.maxLen);
    this.reported = [...new Set([__dirname, process.cwd()])].flatMap((d) => report.reported(path.join(d, 'reported.txt')));
    this.throws = new Set();
    this.cats = {};
    this.execs = 0;
    this.flaky = 0;
    this.stop = false;
    this.start = Date.now();
    this.lastNew = Date.now();
    this.lastNewExec = 0;
    this.genFails = 0;
    this.statusLen = 0;
    this.queue = [];
    this.toCompare = [];
    this.asked = new Map();
    this.askers = new Map();
    this.toFollow = [];
    this.follows = new Map();
    this.toPump = [];
    this.rePumps = [];
    this.options = [];
    this.broken = new Set();
    this.batchSize = 8;
    this.aimed = new Map();
    this.shot = new Set();
    this.aims = [];
    this.aimAt = 0;
    this.starts = [];
    this.hurt = new Map();
    this.fresh = new Set();
    this.paths = [];
  }

  async seeds() {
    let list = [];
    if (this.target.seeds) list = await this.target.seeds();
    list = (list || []).map((x) => item(x, this.modes[0]));
    if (!list.length) list = [item([0], this.modes[0]), item('AAAA', this.modes[0])];
    return list;
  }

  async startRunners(n, warm) {
    if (this.o.auto) warm = [];
    for (let i = 0; i < n; i++) {
      const r = new Runner({ ...this.o, journal: this.o.journal ? path.join(this.o.out, `.running-${i}`) : null, onLeftover: (l) => this.leftover(l), onMore: (m) => this.more(m) }, this.hub, this.accept);
      r.warm = warm;
      this.runners.push(r);
    }
    await this.runners[0].ensure();
    const info = this.runners[0].info;
    if (info.changed) {
      for (const r of this.runners) r.opts.changedMap = info.changed;
      this.changes = info.changed;
      for (const b of info.changed.blocks) if (b.key && !this.aimed.has(b.key)) this.aimed.set(b.key, { ...b, at: null });
    }
    if (this.o.auto) {
      const kin = info.modes.flatMap((m) => info.seeds.filter((x) => x.mode === m).slice(0, 10));
      for (const r of this.runners) Object.assign(r.opts, { autoModes: this.o.autoModes || info.modes, kin });
    }
    await Promise.all(this.runners.map((r) => r.ensure()));
    if (info.modes && info.modes.length) this.modes = info.modes;
    let off = [];
    if (+process.env.FUZZ_LIVES) try { off = fs.readFileSync(path.join(this.o.out, '.fatal-modes'), 'utf8').split('\n').filter(Boolean); } catch (e) {}
    if (this.o.only && !this.o.auto) {
      if (!this.modes.includes(this.o.only)) die(`there is no mode ${this.o.only}; these are: ${this.modes.join(', ')}`);
      this.modes = [this.o.only];
    }
    const left = this.modes.filter((m) => !off.includes(m));
    if (left.length && left.length < this.modes.length) { this.aside = this.modes.filter((m) => off.includes(m)); this.modes = left; }
    this.paths = report.roots(info.files || []);
    this.stubs = info.stubs || [];
    this.options = info.options || [];
  }

  async closeRunners() {
    await Promise.all(this.runners.map((r) => r.close()));
    this.sweep();
  }

  sweep() { try { fs.rmSync(path.join(this.o.out, files.FOLDER), { recursive: true, force: true, maxRetries: 3 }); } catch (e) {} }

  say(msg) {
    if (process.stdout.isTTY) process.stdout.write('\r\x1b[K');
    process.stdout.write(msg + '\n');
  }

  statusLine() {
    const now = Date.now();
    const dt = (now - (this.rateAt || this.start)) / 1000;
    const rate = dt > 0 ? (this.execs - (this.rateExecs || 0)) / dt : 0;
    this.rateAt = now;
    this.rateExecs = this.execs;
    const byCat = {};
    for (const f of this.findings.values()) byCat[f.cat] = (byCat[f.cat] || 0) + 1;
    const found = ORDER.filter((c) => byCat[c]).map((c) => `${c} ${byCat[c]}`).join(' ') || 'none';
    return `${fmt(this.execs)} execs  ${rate.toFixed(0)}/s  cov ${fmt(this.features.size)}  corpus ${this.corpus.entries.length}` +
      `  len ${this.mut.maxLen}${this.aimed.size ? `  changed ${this.reached()}/${this.aimed.size}` : ''}  findings: ${found}  throws ${this.throws.size}  last new ${ago(now - this.lastNew)}`;
  }

  reached() { let n = 0; for (const b of this.aimed.values()) if (b.at !== null) n++; return n; }

  describeChanges(end) {
    const c = this.changes;
    const at = (b) => `${b.fn} @ ${path.basename(b.file)}:${b.line}`;
    if (!c.roots.length) return [`--changed: no loaded file belongs to a package found in ${this.o.changed}`];
    const vs = c.roots.map((r) => `${r.name} ${r.version} against ${r.oldVersion}`).join(', ');
    const lines = [];
    if (!end) {
      const fns = new Set(c.blocks.map((b) => b.fn)).size;
      lines.push(`changed ${vs}: ${this.aimed.size} place${this.aimed.size === 1 ? '' : 's'} in ${fns} function${fns === 1 ? '' : 's'}${c.same ? `, ${c.same} file${c.same === 1 ? '' : 's'} the same` : ''}`);
    } else {
      const left = [...this.aimed.values()].filter((b) => b.at === null);
      lines.push(`changed code run: ${this.aimed.size - left.length} of ${this.aimed.size} places`);
      for (const b of left.slice(0, 20)) lines.push(`  never run: ${at(b)}`);
    }
    for (const u of (c.unwatched || []).slice(0, 10)) lines.push(`  not watched: ${u.file} ${u.lines === null ? 'is new' : `has ${u.lines} changed line${u.lines === 1 ? '' : 's'}`}, and this target never runs it`);
    if (!end && !this.aimed.size) lines.push('  nothing the target runs has changed');
    return lines;
  }

  writeChanges() {
    if (!this.changes) return;
    const c = this.changes;
    const out = {
      versions: c.roots.map((r) => ({ name: r.name, now: r.version, before: r.oldVersion })),
      places: [...this.aimed.values()].map((b) => ({ fn: b.fn, where: `${path.basename(b.file)}:${b.line}`, run: b.at !== null, afterExecs: b.at === null ? undefined : b.at })),
      unwatched: c.unwatched || [],
    };
    fs.writeFileSync(path.join(this.o.out, 'changed.json'), JSON.stringify(out, null, 2) + '\n');
  }

  writeStatus() {
    const lines = [
      `target   ${this.o.target}`,
      `seed     ${this.o.seed}`,
      `up       ${ago(Date.now() - this.start)}`,
      `status   ${this.statusLine()}`,
      `outcomes ${JSON.stringify(this.cats)}`,
      `respawns ${this.runners.reduce((s, r) => s + r.spawns, 0)}  flaky ${this.flaky}`,
      '',
      'findings:',
      ...[...this.findings.values()].map((f) => `  ${f.cat.padEnd(9)} x${String(f.hits).padEnd(5)} ${f.id}  ${f.sig}`),
      '',
      'operators (wins/uses):',
      ...this.mut.report().map((x) => `  ${x.name.padEnd(9)} ${x.wins}/${x.uses}`),
    ];
    fs.writeFileSync(path.join(this.o.out, 'status.txt'), lines.join('\n') + '\n');
  }

  nextInput() {
    const t = this.target;
    if (t.generate && this.genFails < 20 && this.rng.chance(0.05)) {
      try {
        const g = item(t.generate(this.rng), this.modes[0]);
        if (g.bytes.length > this.o.maxLen) g.bytes = g.bytes.subarray(0, this.o.maxLen);
        return this.rng.chance(0.5) ? { ...g, ops: [] } : this.mut.mutate(g, this.corpus);
      } catch (e) {
        if (++this.genFails === 20) this.say(`target.generate keeps failing, turning it off: ${e && e.message}`);
      }
    }
    const e = this.pick();
    e.picks++;
    return e;
  }

  pick() {
    const e = this.corpus.pick();
    const share = this.share(e.mode);
    if (share < 1.5 || this.rng.chance(1 / (share * share))) return e;
    const others = [...this.corpus.byMode.keys()].filter((m) => this.share(m) < 1.5);
    return others.length ? this.rng.pick(this.corpus.byMode.get(this.rng.pick(others))) : e;
  }

  share(mode) {
    const x = this.spent.get(mode);
    if (!x || x.ms < x.runs || this.spent.size < 2) return 0;
    let sum = 0;
    for (const y of this.spent.values()) sum += y.ms;
    return sum > 2000 ? x.ms / sum * this.spent.size : 0;
  }

  spend(mode, ms, runs = 1) {
    const x = this.spent.get(mode) || { ms: 0, runs: 0 };
    x.ms += ms;
    x.runs += runs;
    this.spent.set(mode, x);
  }

  async exec(runner, it, o) {
    const t0 = Date.now();
    const r = await runner.run(it, o);
    this.spend(it.mode, Date.now() - t0);
    this.execs++;
    this.corpus.clock = this.execs;
    return r;
  }

  async handle(it, r, runner, initial) {
    if (initial) this.cats[r.cat] = (this.cats[r.cat] || 0) + 1;
    if ((r.sig && this.o.ignore.some((re) => re.test(r.sig))) || (r.stubbed && BLIND.has(r.cat))) r.cat = 'known';
    if (/^bin [^>|]*\|args$/.test(it.mode) && DEATHS.has(r.cat)) r.cat = 'known';
    if (r.cat === 'internal' && this.o.internal && r.sig) await this.finding(it, r, runner);

    let fresh = null;
    if (r.fresh) {
      fresh = r.fresh.filter((f) => !this.features.has(f));
      for (const f of fresh) this.features.add(f);
      if (this.aimed.size) {
        for (const f of fresh) {
          const b = this.aimed.get(f.slice(0, f.lastIndexOf(':')));
          if (b && b.at === null) b.at = this.execs;
        }
      }
    }
    let perf = false;
    if (r.peaks) {
      for (const [k, c] of r.peaks) {
        if (c > (this.peaks.get(k) || 0) * 1.5) { this.peaks.set(k, c); perf = true; }
      }
    }
    const blind = !this.o.cov && (initial || (r.cat === 'ok' && this.rng.chance(0.02)));
    if ((fresh && fresh.length) || perf || blind) {
      let bytes = it.bytes;
      if (fresh && fresh.length && !initial && QUIET.has(r.cat) && bytes.length > 16) bytes = await this.trim(it, fresh, runner);
      const e = this.corpus.add(bytes, it.mode, { feat: fresh ? fresh.length : 0, ms: r.ms, perf, near: r.near });
      if (e && it.parent) it.parent.finds++;
      if (e && this.o.instrument && e.bytes.length <= 4096) this.toCompare.push(e);
      if (e) this.toPump.push(e);
      if (it.ops) this.mut.reward(it.ops);
      if (fresh && fresh.length) { this.lastNew = Date.now(); this.lastNewExec = this.execs; }
    }

    if ((r.cat === 'throw' || r.cat === 'internal') && r.sig) await this.noteThrow(it, r, runner);
    else if (!QUIET.has(r.cat)) await this.finding(it, r, runner);
  }

  async trim(it, fresh, runner) {
    if (this.share(it.mode) > 2) return it.bytes;
    const t0 = Date.now();
    const r = await runner.trim(it, fresh, 200);
    this.spend(it.mode, Date.now() - t0);
    this.execs += r.tries || 1;
    return r.min || it.bytes;
  }

  async noteThrow(it, r, runner) {
    if (this.throws.has(r.sig)) return;
    this.throws.add(r.sig);
    fs.appendFileSync(path.join(this.o.out, 'throws.log'), `${r.sig}\tmode=${it.mode}\tlen=${it.bytes.length}\thex=${hex(it.bytes)}\n`);
    if (this.o.minThrows) await this.finding(it, r, runner);
  }

  async confirm(it, r, runner) {
    const o = this.o;
    const fell = (x) => x.cat === 'oom' || x.cat === 'crash';
    if (r.cat === 'hang') {
      await runner.restart();
      let alone = true;
      let again = await this.exec(runner, it, { timeout: o.timeout * 3, inspect: false });
      if (again.cat !== 'hang' && !fell(again) && !(again.ms > o.slow)) { alone = false; again = await this.exec(runner, it, { timeout: o.timeout * 3 }); }
      if (again.cat === 'hang') return { r: /^hang \(/.test(r.sig) ? again : r, repro: 'clean', alone };
      if (fell(again)) return { r: again, repro: 'clean', alone };
      if (again.ms > o.slow && again.cat !== 'known') {
        await runner.restart();
        const more = await this.exec(runner, it, { timeout: o.timeout * 3 });
        if (fell(more)) return { r: more, repro: 'clean', alone: false };
        if (!(more.ms > o.slow)) return null;
        const ms = Math.min(again.ms, more.ms);
        return { r: { ...again, cat: 'slow', sig: `slow (${it.mode})`, ms, msg: `${ms.toFixed(0)} ms (the first run hung past ${o.timeout} ms)` }, repro: 'clean' };
      }
      return null;
    }
    if (r.cat === 'slow') {
      let best = r.ms;
      for (let i = 0; i < 2; i++) {
        const again = await this.exec(runner, it, { timeout: o.timeout * 3 });
        if (again.cat !== 'slow' && again.cat !== 'hang') return null;
        best = Math.min(best, again.ms);
      }
      return { r: { ...r, ms: best }, repro: 'clean' };
    }
    const same = (x) => x.cat === r.cat && (loose(r.cat, r.sig) || x.sig === r.sig);
    const timeout = o.timeout * 2;
    let warm = false, last = null;
    if (r.cat !== 'oom' && r.cat !== 'crash') warm = same(await this.exec(runner, it, { timeout }));
    for (const alone of r.cat === 'oom' || r.cat === 'crash' ? [true, false] : [false]) {
      await runner.restart();
      for (let i = 0; i < (r.cat === 'memory' ? 3 : 1); i++) {
        const again = await this.exec(runner, it, { detail: true, timeout, inspect: !alone });
        last = r.cat === 'memory' ? again : null;
        if (same(again)) return { r: { ...r, msg: again.msg || r.msg, stack: again.stack || r.stack }, repro: 'clean', alone };
      }
    }
    if (last && fell(last)) return { r: last, repro: 'clean', alone: false };
    if (/^memory: a loop @/.test(r.sig)) return null;
    return { r, repro: warm ? 'warm' : 'no' };
  }

  async finding(it, r0, runner) {
    if (['hang', 'oom', 'crash'].includes(r0.cat) && r0.running && !Buffer.from(it.bytes).equals(Buffer.from(r0.running))) it = { ...it, bytes: r0.running };
    const key0 = r0.cat + '|' + r0.sig;
    const seen = this.findings.get(key0);
    if (seen) { seen.hits++; if (seen.repro === 'clean' || seen.tries >= 4) return; seen.tries++; }
    if (this.inflight.has(key0)) return;
    const loop = r0.cat === 'hang' && !seen ? loopOf(r0.sig) : null;
    if (loop) {
      const same = sameLoop(this.findings, r0.sig);
      if (same) { same.hits++; return; }
      if (this.inflight.has('loop|' + loop)) return;
    }
    if (r0.cat === 'hang') {
      const n = (this.hangs.get(key0) || 0) + 1;
      this.hangs.set(key0, n);
      if (n > (/^hang \(/.test(r0.sig) ? 3 : 8) || (n > 1 && this.share(it.mode) > 2)) return;
    }
    this.inflight.add(key0);
    if (loop) this.inflight.add('loop|' + loop);
    try {
      const c = await this.confirm(it, r0, runner);
      if (!c) { this.flaky++; return; }
      const { r, repro } = c;
      const key = r.cat + '|' + r.sig;
      if (r.cat === 'hang' && /^hang \(/.test(r.sig)) {
        const known = [...this.findings.values()].find((x) => x.cat === 'hang' && x.mode === it.mode && !/^hang \(/.test(x.sig));
        if (known) { known.hits++; return; }
      }
      if (r.cat === 'stack') {
        const known = [...this.findings.values()].find((x) => x.cat === 'stack' && x.sig !== r.sig && sameRecursion(x.sig, r.sig));
        if (known) { known.hits++; return; }
        if ([...this.recursions].some((s) => s !== r.sig && sameRecursion(s, r.sig))) return;
        this.recursions.add(r.sig);
      }
      if (key !== key0 && this.findings.has(key)) { this.findings.get(key).hits++; return; }
      const loopSeen = r.cat === 'hang' && !seen && sameLoop(this.findings, r.sig);
      if (loopSeen) { loopSeen.hits++; return; }
      if (seen && repro !== 'clean') return;

      const o = this.o;
      const costly = r.cat === 'hang' || r.cat === 'oom';
      const hang = r.cat === 'hang';
      const timeout = hang ? Math.max(o.soft, o.timeout / 3) : Math.min(o.timeout * 2, Math.max(o.soft, 4 * (r.ms || 0) + 100));
      const same = (x) => x.cat === r.cat && (loose(r.cat, r.sig) || x.sig === r.sig);
      const clean = repro === 'clean';
      let min = clean
        ? await minimize(it.bytes, async (b) => same(await this.exec(runner, { bytes: b, mode: it.mode }, { timeout, where: false, quick: r.cat !== 'memory', inspect: !c.alone })), costly ? 40 : 500, { zero: !costly, ms: costly ? 5000 : 8000 })
        : it.bytes;

      if (clean && r.cat === 'stack') {
        const tall = taller(min);
        if (tall.length > min.length && same(await this.exec(runner, { bytes: tall, mode: it.mode }, { timeout }))) min = tall;
      }
      const cut = hang && min.length !== it.bytes.length ? await this.exec(runner, { bytes: min, mode: it.mode }, { inspect: !c.alone }) : null;
      if (cut && cut.cat !== 'hang') min = it.bytes;
      if (['pollution', 'static', 'global'].includes(r.cat) && min.length !== it.bytes.length) {
        await runner.restart();
        if (!same(await this.exec(runner, { bytes: min, mode: it.mode }, { timeout }))) min = it.bytes;
      }

      let msg = cut && cut.cat === 'hang' && cut.sig === r.sig ? cut.msg : r.msg, stack = r.stack, also = r.also, first = r.first;
      if (clean && !costly) {
        const d = await this.exec(runner, { bytes: min, mode: it.mode }, { detail: true, timeout });
        if (same(d)) { msg = d.msg || msg; stack = d.stack || stack; also = d.also || also; first = d.first || first; }
      }
      if (it.note) msg = msg ? `${msg}; ${it.note}` : it.note;
      let why = null, needs = null;
      if (clean && !costly && this.o.instrument) { try { ({ why, needs } = await runner.cause({ bytes: min, mode: it.mode }, r.cat, r.sig)); } catch (e) {} }
      this.save({ key, cat: r.cat, sig: r.sig, msg, stack, ms: r.ms, mode: it.mode, input: it.bytes, min, repro, also, why, needs, first });
    } finally {
      this.inflight.delete(key0);
      if (loop) this.inflight.delete('loop|' + loop);
    }
  }

  tidy(text, code, from) { return typeof text === 'string' ? report.tidy(text, this.paths, code, from) : text; }

  shorter(f, body) {
    if (!f.pump) return body;
    return body.split(`'${hex(f.min)}'`).join(`'${hex(f.pump.head)}' + '${hex(f.pump.unit)}'.repeat(${f.pump.n}) + '${hex(f.pump.tail)}'`);
  }

  called(mode) {
    const s = require('./lib/uses').siteOf(this.o.used, mode);
    return s ? { by: s.places, given: s.holes.map((h) => h.text), outside: s.holes.some((h) => h.outside) || mode.endsWith('|http') } : undefined;
  }

  undocumented(mode) {
    if (!this.o.auto || this.o.used || !mode) return null;
    if (this.readme === undefined) {
      this.readme = null;
      try {
        const { dir } = require('./lib/auto').locate(this.o.auto);
        const name = fs.readdirSync(dir).find((x) => /^readme(\.md|\.markdown|\.txt)?$/i.test(x));
        const text = name ? fs.readFileSync(path.join(dir, name), 'utf8') : '';
        if (text.length > 1500 && this.modes.some((m) => named(m) && said(text, named(m)))) this.readme = text;
      } catch (e) {}
    }
    const n = named(mode);
    return this.readme && n && !said(this.readme, n) ? n : null;
  }

  save(f) {
    const id = `${f.cat}-${short(f.key)}`;
    const dir = path.join(this.o.out, 'findings', id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'input.bin'), f.input);
    fs.writeFileSync(path.join(dir, 'min.bin'), f.min);
    const info = {
      category: f.cat, signature: f.sig, reproduces: f.repro, mode: f.mode, undocumented: this.undocumented(f.mode) || undefined,
      called: this.called(f.mode),
      length: f.input.length, minLength: f.min.length, ms: f.ms !== undefined ? Math.round(f.ms) : undefined,
      message: this.tidy(f.msg), stack: report.frames(this.tidy(f.stack)) || undefined, source: report.original(f.stack) || undefined, cause: f.why && f.why.length ? f.why : undefined, matters: f.needs || undefined, hex: hex(f.min),
      pump: f.pump ? { head: hex(f.pump.head), unit: hex(f.pump.unit), n: f.pump.n, tail: hex(f.pump.tail) } : undefined,
      stubs: this.stubs && this.stubs.length ? this.stubs : undefined,
      packages: this.paths.length ? this.paths.map((x) => `${x.name}@${x.version}`) : undefined,
      foundAt: new Date().toISOString(), afterExecs: this.execs, seed: this.o.seed, target: path.basename(this.o.target),
      gadget: f.gadget ? { name: f.gadget.name, value: f.gadget.value } : undefined,
      fault: f.fault,
    };
    info.reported = report.already(this.reported, info);
    if (!info.reported && !this.findings.has(f.key)) this.fresh.add(id);
    fs.writeFileSync(path.join(dir, 'info.json'), JSON.stringify(info, null, 2) + '\n');
    if (this.target.repro) {
      try {
        fs.writeFileSync(path.join(dir, this.o.auto ? 'repro.mjs' : 'repro.js'), this.tidy(reproScript(f, this.shorter(f, this.target.repro(hex(f.min), f.mode))), true, dir));
        if (this.o.auto) (this.made = this.made || new Set()).add(dir);
      }
      catch (e) { this.say(`target.repro failed for ${id}: ${e && e.message}`); }
    }
    for (const a of f.also || []) {
      const at = require('./lib/auto').locate(a.at === undefined ? this.o.auto : this.o.against[a.at]);
      const as = a.then ? 'then' : a.at === undefined ? a.mode.split('|')[0] : at.name;
      try { fs.writeFileSync(path.join(dir, `repro-${as.replace(/[^\w.-]+/g, '_')}.mjs`), this.tidy(reproScript(f, require('./lib/auto').reproFor(at, a.mode, a.then || hex(f.min), this.o.used)), true, dir)); }
      catch (e) { this.say(`no repro for ${at.name} in ${id}: ${e && e.message}`); }
    }
    if (f.repro !== 'fatal' && f.min.length <= this.o.maxLen) this.corpus.note(f.min, f.mode);
    const old = this.findings.get(f.key);
    this.findings.set(f.key, { id, cat: f.cat, sig: f.sig, mode: f.mode, hits: old ? old.hits : 1, repro: f.repro, tries: old ? old.tries : 0 });
    fs.appendFileSync(path.join(this.o.out, 'findings.log'),
      `${info.foundAt}\t${f.cat}\t${f.sig}\tmode=${f.mode}\tlen=${f.min.length}\trepro=${f.repro}\thex=${info.hex}\n`);
    const note = { clean: '', warm: '  (only in a warmed-up worker)', no: '  (did not reproduce)', fatal: '  (took the whole process down; not run again)' }[f.repro] + (info.reported ? `  (${info.reported})` : '');
    const rel = path.relative(process.cwd(), dir);
    const shown = rel.startsWith('..') ? dir : rel;
    this.say(`[${f.cat}] ${f.sig}${note}${info.source ? `\n        in ${info.source}` : ''}\n        ${f.min.length} bytes -> ${shown}${f.msg ? '\n        ' + String(f.msg).split('\n')[0].slice(0, 160) : ''}${f.why && f.why.length ? `\n        only when ${f.why[0].where}: ${f.why[0].code.slice(0, 80)}` : ''}`);
  }

  async inOld() {
    const o = this.o, { name } = packages.locate(o.auto);
    const list = [...this.findings.values()].filter((f) => f.cat !== 'changed' && f.repro !== 'fatal').map((f) => ({ ...report.load(o.out, f.id)[0], dir: path.join(o.out, 'findings', f.id) })).filter((f) => f.hex !== undefined && !f.reported);
    if (!list.length) return;
    const at = packages.real(changed.oldRoot(o.changed, name) || o.changed);
    const runner = new Runner({ ...o, auto: at, target: at, changed: null, autoModes: [...new Set(list.map((f) => f.mode))], journal: null }, this.hub, makeFilter(require('./lib/auto').filterOf(at), __dirname));
    try {
      const { version } = packages.locate(at).pkg;
      await runner.ensure();
      let same = 0;
      for (const f of list) {
        if (!runner.info.modes.includes(f.mode)) continue;
        const inputs = ['min.bin', 'input.bin'].map((x) => new Uint8Array(fs.readFileSync(path.join(f.dir, x))));
        if (!await this.still(runner, f, inputs)) continue;
        const { id, dir, ...info } = f;
        fs.writeFileSync(path.join(dir, 'info.json'), JSON.stringify({ ...info, before: `${name}@${version || '?'}` }, null, 2) + '\n');
        same++;
        this.fresh.delete(id);
      }
      this.say(`${same} of ${list.length} finding${list.length === 1 ? '' : 's'} already in ${name}@${version || '?'}`);
    } catch (e) {
      this.gaps.push(['old', `the older version did not run, so every finding counts as new: ${String(e && e.message).trim().split('\n').slice(0, 2).join(' ').slice(0, 200)}`]);
      this.say(this.gaps.at(-1)[1]);
    } finally { await runner.close(); }
  }

  async scripts() {
    const done = await require('./lib/check').scripts([...this.made], { ...require('./lib/auto').locate(this.o.auto), used: this.o.used }, this.o.timeout);
    const count = (...k) => done.filter((d) => k.includes(d.shows)).length;
    for (const d of done) if (d.shows === 'no' || d.shows === 'cannot run') this.say(`repro.mjs of ${d.id} ${d.shows === 'no' ? 'does not show it' : 'cannot run'}: ${d.why}`);
    const parts = [`${count('yes')} show the bug`, `${count('runs')} run to the end (read what they print)`, `${count('stops')} stop with an error`, `${count('no', 'cannot run')} do not show it`, `${count('not checked')} not checked`];
    this.say(`ran each new repro.mjs in a process of its own: ${parts.filter((x) => !x.startsWith('0 ')).join(', ')}`);
  }

  leftover(names) {
    this.left = this.left || new Set();
    const fresh = names.filter((n) => !this.left.has(n));
    for (const n of fresh) this.left.add(n);
    if (fresh.length) this.say(`the fuzzer left ${fresh.join(', ')} changed after a run; put back, and nothing was blamed on the package`);
  }

  more({ files, words }) {
    this.later = this.later || new Set();
    const fresh = files.filter((f) => !this.later.has(f));
    if (!fresh.length) return;
    for (const f of fresh) this.later.add(f);
    for (const w of words) this.mut.learn(Buffer.from(w));
    this.say(`the package loaded ${fresh.length} more file${fresh.length === 1 ? '' : 's'} while running; their words are now in the dictionary`);
  }

  nextBatch() {
    const out = [];
    while (out.length < this.batchSize) out.push(this.queue.length ? this.queue.pop() : this.nextInput());
    return out;
  }

  async runBatch(runner, items) {
    const t0 = Date.now();
    this.mut.reweigh();
    const r = await runner.batch(items, this.corpus, this.mut, this.rng.int(2 ** 32));
    const made = (x, a) => x.hash ? { bytes: a.bytes, mode: x.mode, ops: a.ops || [], parent: x } : x;
    for (const i in r.uses || []) this.mut.uses[i] += r.uses[i];
    if (r.batch) {
      this.execs += r.n;
      for (const c of Object.keys(r.cats)) this.cats[c] = (this.cats[c] || 0) + r.cats[c];
      for (const m of Object.keys(r.spent || {})) this.spend(m, r.spent[m].ms, r.spent[m].runs);
      const ms = Math.max(1, Date.now() - t0);
      if (items.length >= this.batchSize) this.batchSize = Math.max(1, Math.min(4096, Math.round(this.batchSize * Math.min(2, Math.max(0.5, 25 / ms)))));
      this.corpus.clock = this.execs;
      const first = r.broken && r.broken.split('\n')[0];
      if (first && !this.broken.has(first)) { this.broken.add(first); this.say(`batch failed in the harness: ${r.broken}`); }
      for (const ans of r.batch) await this.handle(made(items[ans.i], ans), ans, runner, false);
      for (const h of r.hints || []) if (h.bytes.length <= this.o.maxLen && this.queue.length < 4096) this.queue.push({ bytes: h.bytes, mode: h.mode, ops: [] });
      for (const w of r.words || []) this.mut.learn(Buffer.from(w));
      return;
    }
    const at = Math.min(items.length - 1, r.at || 0);
    this.execs += at + 1;
    this.spend(items[at].mode, Date.now() - t0);
    this.cats[r.cat] = (this.cats[r.cat] || 0) + 1;
    this.corpus.clock = this.execs;
    this.batchSize = Math.max(1, this.batchSize >> 2);
    for (let i = 0; i < items.length; i++) if (i !== at && !items[i].hash && this.queue.length < 4096) this.queue.push(items[i]);
    for (const ans of r.parts || []) await this.handle(made(items[ans.i], ans), ans, runner, false);
    if (!items[at].hash || r.running) await this.handle(made(items[at], { bytes: r.running }), r, runner, false);
  }

  async replaceOperands(runner) {
    const e = this.toCompare.pop();
    const known = this.asked.get(e.mode) || new Map();
    this.asked.set(e.mode, known);
    const { pairs, rx, reached, inputs, asked } = await runner.compares(e, Object.fromEntries([...known].map(([at, ks]) => [at, [...ks]])));
    const grew = new Set();
    for (const [at, k] of asked) {
      const keys = known.get(at) || new Set();
      if (!keys.has(k)) grew.add(at);
      known.set(at, keys.add(k));
      const id = `${e.mode}|${at}`;
      const who = this.askers.get(id) || [];
      if (!who.includes(e)) { who.push(e); if (who.length > 8) who.shift(); }
      this.askers.set(id, who);
    }
    for (const at of grew) for (const x of this.askers.get(`${e.mode}|${at}`)) if (x !== e && !this.toCompare.includes(x)) this.toCompare.push(x);
    for (const bytes of inputs) if (bytes.length <= this.o.maxLen) this.queue.push({ bytes, mode: e.mode, ops: [], parent: e });
    for (const [, k] of asked) if (k.length > 1 && k.length <= 32) this.mut.learn(Buffer.from(k));
    this.execs++;
    for (const [source, , subject] of rx) this.aim(e.mode, e.bytes, source, subject);
    if (reached.length) this.toFollow.push({ e, reached });
    for (const bytes of guided.replacements(e.bytes, pairs)) {
      if (bytes.length <= this.o.maxLen) this.queue.push({ bytes, mode: e.mode, ops: [], parent: e });
    }
    for (const [x, y] of pairs) {
      for (const v of [x, y]) if (typeof v === 'string' && v.length > 1 && v.length <= 32) this.mut.learn(Buffer.from(v));
    }
    if (this.queue.length > 8192) this.queue.splice(0, this.queue.length - 8192);
  }

  aim(mode, bytes, source, subject) {
    const key = `${mode}|${source}`;
    if (this.shot.has(key) || this.shot.size > 400 || !regexgen.risky(source)) return;
    const plans = regexgen.aim(bytes, subject, source, this.rng, /\|(json|args|life)$/.test(mode));
    if (!plans.length) return;
    this.shot.add(key);
    const stars = regexgen.stars(source);
    const at = this.aims.findIndex((a) => a.stars < stars);
    this.aims.splice(at < 0 ? this.aims.length : at, 0, { mode, plans, stars });
  }

  nextAim() {
    while (this.aims.length) {
      const i = this.aimAt++ % this.aims.length;
      const a = this.aims[i];
      const p = a.plans.shift();
      if (!a.plans.length) this.aims.splice(i, 1);
      if (p) return { p, mode: a.mode };
    }
    return null;
  }

  async follow(runner) {
    const t0 = Date.now();
    const { e, reached } = this.toFollow.pop();
    const n = (k) => this.follows.get(`${e.mode}|${k}`) || 0;
    if (reached.every((k) => n(k) >= FOLLOWS)) return;
    const { inputs, sinks } = await runner.follow(e);
    for (const k of reached) this.follows.set(`${e.mode}|${k}`, n(k) + (sinks.includes(k) ? 1 : 0.5));
    for (const bytes of inputs) if (bytes.length <= this.o.maxLen) this.queue.push({ bytes, mode: e.mode, ops: [], parent: e });
    this.spend(e.mode, Date.now() - t0);
    runner.nextFollow = Date.now() + 4 * (Date.now() - t0);
  }

  async pump(runner) {
    const t0 = Date.now();
    const again = await this.pumpOnce(runner);
    runner.nextPump = Date.now() + Math.max(this.rePumps.length || this.aims.length ? 10 : this.toPump.length ? 100 : 400, again ? 0 : 5 * (Date.now() - t0));
  }

  async pumpOnce(runner) {
    const planned = this.nextAim() || this.rePumps.pop();
    const e = planned ? { mode: planned.mode } : this.toPump.length ? this.toPump.pop() : this.pick();
    const had = this.findings.size;
    let promising = false, cut = false;
    for (let i = 0; i < (planned ? 1 : 4) && !this.stop; i++) {
      const p = planned ? planned.p : guided.pickPump(e.bytes, this.rng, this.mut.token());
      if (!p) continue;
      const list = guided.series(p, this.o.deepLen);
      if (!list.length) continue;
      const t0 = Date.now();
      const r = await this.curve(list, e.mode, runner, this.o.slow);
      this.spend(e.mode, Date.now() - t0);
      if (r.cat) {
        promising = true;
        const x = list[Math.min(list.length - 1, r.at || 0)];
        await this.handle({ bytes: x.bytes, mode: e.mode, ops: [] }, r, runner, false);
        cut = r.cat === 'hang' && r.at >= 4 && this.findings.size > had;
        break;
      }
      this.execs += r.runs.length;
      const deep = r.runs.findIndex((x) => x.stack);
      if (deep >= 0) {
        const x = { bytes: list[Math.min(deep + 1, list.length - 1)].bytes, mode: e.mode, ops: [] };
        await this.handle(x, await this.exec(runner, x), runner, false);
      }
      const g = guided.growth(r.runs);
      if (g) { promising = true; await this.superlinear(p, e.mode, g, runner); }
    }
    if (!planned || !promising || (!cut && this.findings.size > had) || planned.tries >= 3) return false;
    this.rePumps.splice(cut ? this.rePumps.length : Math.max(0, this.rePumps.length - 6), 0, { ...planned, tries: (planned.tries || 0) + 1 });
    return cut;
  }

  async leak(runner) {
    const t0 = Date.now();
    runner.nextLeak = t0 + 1500;
    const e = this.leastLeaked();
    if (!e) return;
    const key = `leak|leak (${e.mode})`;
    this.inflight.add(key);
    try {
      let pool = this.rng.chance(0.5) ? Array.from({ length: 120 }, () => this.mut.mutate(e, this.corpus).bytes) : [e.bytes];
      const cycle = (list) => (n) => Array.from({ length: n }, (_, i) => list[i % list.length]);
      if (!await this.grown(runner, e, cycle(pool), 6, 120)) {
        if (pool.length > 1 || !e.bytes.length || e.bytes.length >= 64) return;
        pool = [Buffer.concat(Array(Math.ceil(64 / e.bytes.length)).fill(e.bytes))];
        if (!await this.grown(runner, e, cycle(pool), 6, 120)) return;
      }
      await runner.restart();
      if (!await this.grown(runner, e, cycle(pool), 8, 400)) { this.flaky++; return; }
      let one = null, again = 0;
      for (const b of pool.length > 1 ? [e.bytes, ...Array.from({ length: 8 }, () => this.rng.pick(pool))] : pool) {
        await runner.restart();
        again = await this.keeps(runner, e, b);
        if (again) { one = b; break; }
      }
      if (!one) return;
      const msg = `${again.toFixed(0)} bytes stay behind per call, with the same input every time`;
      this.save({ key, cat: 'leak', sig: `leak (${e.mode})`, msg, mode: e.mode, input: one, min: one, repro: 'clean' });
    } finally {
      this.inflight.delete(key);
      runner.nextLeak = Date.now() + Math.max(1500, 20 * (Date.now() - t0));
    }
  }

  async nested(runner) {
    const t0 = Date.now();
    runner.nextNest = t0 + 2000;
    const fits = (m) => !m.includes('|') || /\|(str|buf|u8|ab|feed|chunks)$/.test(m) || MADE.test(m);
    const pool = [...this.corpus.byMode].filter(([m]) => fits(m)).flatMap(([, list]) => list.filter((e) => !e.nested && e.ms <= 20 && e.bytes.length >= 16));
    if (!pool.length) { runner.nextNest = t0 + 10000; return; }
    const e = this.rng.pick(pool);
    e.nested = true;
    const all = guided.containers(e.bytes);
    for (let tries = 0; tries < 3 && all.length && !this.stop; tries++) {
      const box = all.splice(this.rng.int(all.length), 1)[0];
      const n = guided.nest(e.bytes, box, all.concat(box), this.o.deepLen);
      if (!n) continue;
      const it = { bytes: n.bytes, mode: e.mode, ops: [] };
      const r = await this.exec(runner, it);
      if (r.cat && !['ok', 'throw', 'known'].includes(r.cat)) {
        it.note = `reached by nesting the length-prefixed block at byte ${n.at} of a corpus input ${n.depth} deep inside itself, with every length fixed`;
        await this.handle(it, r, runner, false);
        break;
      }
    }
    runner.nextNest = Date.now() + Math.max(2000, 10 * (Date.now() - t0));
  }

  async gadget(runner) {
    const t0 = Date.now();
    const items = [...this.corpus.byMode.values()].flatMap((list) => list.filter((e) => e.ms <= 5 && !e.lent).slice(0, 3)).slice(0, 16);
    if (!items.length) { runner.nextGadget = Date.now() + 10000; return; }
    for (const e of items) e.lent = true;
    const r = await runner.gadgets(items, this.options);
    this.execs += items.length * (2 + Math.ceil((r.read || 0) / 8)) + (r.reached || 0) * 4;
    for (const g of r.found || []) {
      const sig = `gadget Object.prototype.${g.name} reaches ${g.sink}`;
      const key = `gadget|${sig}`;
      if (this.findings.has(key) || this.o.ignore.some((re) => re.test(sig))) continue;
      await runner.restart();
      const again = await runner.gadgets([{ bytes: g.bytes, mode: g.mode }], [g.name]);
      if (!again.found || !again.found.length) { this.flaky++; continue; }
      this.save({ key, cat: 'gadget', sig, msg: g.msg, mode: g.mode, input: g.bytes, min: g.bytes, repro: 'clean', gadget: g });
    }
    runner.nextGadget = Date.now() + 5 * (Date.now() - t0);
  }

  async fault(runner) {
    const t0 = Date.now();
    const bare = this.modes.filter((m) => !this.corpus.byMode.has(m)).map((m) => [m, this.starts.filter((s) => s.mode === m).slice(0, 2)]);
    const times = (m) => this.hurt.get(m) || 0;
    const items = [...this.corpus.byMode, ...bare].filter(([m]) => !isProgram(m) && !/\|(told|seq|life)$/.test(m)).sort(([a], [b]) => times(a) - times(b))
      .flatMap(([, list]) => list.filter((e) => !(e.ms > 60) && !e.struck).slice(0, 1)).slice(0, 12);
    if (!items.length) { runner.nextFault = t0 + 10000; return; }
    for (const e of items) { e.struck = true; this.hurt.set(e.mode, times(e.mode) + 1); }
    const r = await runner.faults(items);
    const spent = Date.now() - t0;
    if (r.none) { runner.nextFault = Infinity; return; }
    this.execs += r.runs || 0;
    if (r.tried) for (const e of items.slice(r.tried)) e.struck = false;
    for (const x of r.found || []) {
      const cat = x.stop ? 'cancel' : x.slow ? 'timing' : 'fault';
      const key = `${cat}|${x.sig}`;
      if (this.findings.has(key) || this.inflight.has(key) || this.o.ignore.some((re) => re.test(x.sig))) continue;
      this.inflight.add(key);
      try {
        await runner.restart();
        const only = x.stop ? { stop: true, how: x.how, when: x.when, spot: x.spot } : { name: x.name, nth: x.nth, how: x.how, slow: x.slow };
        const again = async (bytes) => ((await runner.faults([{ bytes, mode: x.mode }], only)).found || []).some((y) => y.sig === x.sig);
        if (!await again(x.bytes)) { this.flaky++; continue; }
        const min = await minimize(x.bytes, again, 60, { ms: 4000 });
        this.save({ key, cat, sig: x.sig, msg: x.msg, stack: x.stack, mode: x.mode, input: x.bytes, min, repro: 'clean', fault: only });
      } finally { this.inflight.delete(key); }
    }
    runner.nextFault = Date.now() + Math.max(500, 5 * spent);
  }

  async reach(runner) {
    const been = new Set();
    for (const f of this.features) { const m = /^(\w+:\d+):\d+$/.exec(f); if (m) been.add(m[1]); }
    let r = null;
    try { r = await runner.reach([...been]); } catch (e) {}
    if (!r || !r.blocks) return;
    fs.writeFileSync(path.join(this.o.out, 'reach.json'), JSON.stringify(r, null, 2) + '\n');
    for (const l of report.reached(r, 3)) console.log(l);
    if (r.shut > 3) console.log(`  and ${r.shut - 3} more in ${path.join(this.o.out, 'reach.json')}`);
  }

  async chains(runner) {
    const read = (id) => { try { return JSON.parse(fs.readFileSync(path.join(this.o.out, 'findings', id, 'info.json'), 'utf8')); } catch (e) { return null; } };
    const all = [...this.findings.values()];
    const sources = all.filter((x) => x.cat === 'pollution').map((x) => ({ id: x.id, info: read(x.id) })).filter((x) => x.info && x.info.hex);
    const tools = all.filter((x) => x.cat === 'gadget').map((x) => ({ id: x.id, info: read(x.id) })).filter((x) => x.info && x.info.gadget);
    for (const t of tools) {
      for (const s of sources) {
        const key = /added Object\.prototype\[("(?:[^"\\]|\\.)*")\]/.exec(s.info.message || '');
        if (!key) continue;
        let r;
        try {
          await runner.restart();
          r = await runner.chain({ bytes: Buffer.from(s.info.hex, 'hex'), mode: s.info.mode, key: JSON.parse(key[1]) }, { bytes: Buffer.from(t.info.hex, 'hex'), mode: t.info.mode, ...t.info.gadget });
        } catch (e) { continue; }
        if (!r || !r.hex) continue;
        t.info.chain = { from: s.id, mode: s.info.mode, hex: r.hex, sink: r.sink };
        const dir = path.join(this.o.out, 'findings', t.id);
        fs.writeFileSync(path.join(dir, 'info.json'), JSON.stringify(t.info, null, 2) + '\n');
        if (this.target.repro) {
          const first = this.target.repro(r.hex, s.info.mode).split('\n');
          const rest = this.target.repro(t.info.hex, t.info.mode).split('\n').filter((l) => l && !l.startsWith('//') && !/^const pick = /.test(l));
          const imports = rest.filter((l) => l.startsWith('import ') && !first.includes(l));
          const second = rest.filter((l) => !l.startsWith('import ')).map((l) => `  ${l}`);
          const text = [`// chain: ${s.id} writes Object.prototype.${t.info.gadget.name}, then ${t.id} takes it to ${r.sink}`, ...imports, ...first,
            `console.log('Object.prototype.${t.info.gadget.name} =', Object.prototype[${JSON.stringify(t.info.gadget.name)}]);`, '{', ...second, '}', ''].join('\n');
          fs.writeFileSync(path.join(dir, 'repro-chain.mjs'), this.tidy(text, true, dir));
        }
        this.say(`chain: ${s.id} + ${t.id} reach ${r.sink}`);
        break;
      }
    }
  }

  leastLeaked() {
    let best = null, least = Infinity;
    for (const [mode, list] of this.corpus.byMode) {
      const key = `leak|leak (${mode})`;
      const tries = this.leakTries.get(mode) || 0;
      if (tries >= least || this.share(mode) > 2 || this.findings.has(key) || this.inflight.has(key) || this.o.ignore.some((re) => re.test(key))) continue;
      const fast = list.filter((e) => e.ms <= 2);
      if (!fast.length) continue;
      best = this.rng.pick(fast);
      least = tries;
    }
    if (best) this.leakTries.set(best.mode, least + 1);
    return best;
  }

  async grown(runner, e, make, rounds, n) {
    const r = await runner.leak(Array.from({ length: rounds }, () => make(n)), e.mode);
    this.execs += rounds * n;
    if (!r.marks) return 0;
    const steps = r.marks.slice(1).map((x, i) => (x - r.marks[i]) / n).slice(2);
    const least = Math.min(...steps), usual = steps.slice().sort((a, b) => a - b)[steps.length >> 1];
    return least > 48 && least > usual * 0.4 ? least : 0;
  }

  async keeps(runner, e, bytes) {
    const same = (n) => Array(n).fill(bytes);
    return await this.grown(runner, e, same, 8, 400) && this.grown(runner, e, same, 8, 400);
  }

  async superlinear(p, mode, g, runner) {
    const list = guided.series(p, this.o.deepLen);
    const probe = await runner.measure([list[Math.min(list.length, Math.max(1, list.findIndex((x) => x.bytes.length >= g.end.len) + 1)) - 1].bytes], mode, this.o.slow, true);
    const hot = (probe.runs && probe.runs[0].hot) || g.end.hot;
    const sig = `complexity @ ${hot || mode}`;
    const key = `complexity|${sig}`;
    if (this.o.ignore.some((re) => re.test(sig)) || this.findings.has(key) || this.findings.has(key.replace(/complexity/g, 'growth')) || this.inflight.has(key)) return;
    this.inflight.add(key);
    try {
      const shrunk = await this.shrinkPump(p, mode, runner);
      let again = null;
      const tried = [];
      for (let i = 0; i < 3 && !again; i++) {
        await runner.restart();
        await runner.settled();
        again = await this.grows(shrunk, mode, runner, this.o.slow, tried);
      }
      if (!again) { this.flaky++; return; }
      const last = again.list[again.runs.length - 1];
      const end = again.runs[again.runs.length - 1];
      const at100k = end.ms * Math.pow(Math.max(1, 102400 / end.len), again.g.exponent);
      const cat = at100k >= 1000 ? 'complexity' : 'growth';
      const how = `${again.g.by} grows with the length to the power ${again.g.exponent.toFixed(1)}: ${again.runs.slice(-4).map((x) => `${x.len} bytes ${x.ms.toFixed(0)} ms`).join(', ')}${cat === 'growth' ? `; about ${at100k.toFixed(0)} ms at 100 KB` : ''}`;
      this.save({ key: `${cat}|${sig}`, cat, sig: cat === 'growth' ? sig.replace(/^complexity/, 'growth') : sig, msg: how, ms: again.g.end.ms, mode, input: last.bytes, min: last.bytes, repro: 'clean', pump: { ...shrunk, n: last.n } });
    } finally { this.inflight.delete(key); }
  }

  async grows(p, mode, runner, stop = this.o.slow, tried = []) {
    const list = guided.series(p, this.o.deepLen);
    const r = await this.curve(list, mode, runner, stop);
    if (!r.runs) return null;
    tried.push(r.runs);
    for (const runs of [r.runs, guided.least(tried)]) {
      const g = guided.growth(runs);
      if (g) return { g, runs, list };
    }
    return null;
  }

  async curve(list, mode, runner, stop) {
    const r = await runner.measure(list.map((x) => x.bytes), mode, stop);
    if (r.cat !== 'hang' || !(r.at >= 4)) return r;
    const before = await runner.measure(list.slice(0, r.at).map((x) => x.bytes), mode, stop);
    return before.runs && guided.growth(before.runs) ? before : r;
  }

  async shrinkPump(p, mode, runner) {
    let cur = p;
    const until = Date.now() + 4000;
    for (const part of ['head', 'tail', 'unit']) {
      const min = await minimize(cur[part], async (b) => (part !== 'unit' || b.length > 0) && !this.stop && Date.now() < until && !!(await this.grows({ ...cur, [part]: b }, mode, runner, 60)), 24, { zero: false });
      cur = { ...cur, [part]: min };
    }
    return cur;
  }

  async renew(runner) {
    const t0 = Date.now();
    await runner.restart();
    runner.nextFresh = Date.now() + Math.max(FRESH_MS, 30 * (Date.now() - t0));
    for (const mode of this.modes) {
      const own = this.corpus.entries.filter((e) => e.mode === mode && e.bytes.length <= 4096);
      if (own.length && this.toCompare.length < 24) this.toCompare.push(this.rng.pick(own));
    }
  }

  async loop(runner) {
    const o = this.o;
    runner.nextFresh = Date.now() + FRESH_MS;
    while (!this.stop) {
      if (o.runs && this.execs >= o.runs) { this.stop = true; break; }
      if (o.time && Date.now() - this.start >= o.time * 1000) { this.stop = true; break; }
      if (o.until.length && o.until.every((c) => [...this.findings.values()].some((f) => f.cat === c))) { this.stop = true; break; }
      if (this.mut.maxLen < o.maxLen && this.execs - this.lastNewExec > 20000) {
        this.mut.maxLen = Math.min(o.maxLen, this.mut.maxLen * 2);
        this.lastNewExec = this.execs;
      }
      if (o.auto && Date.now() >= runner.nextFresh) await this.renew(runner);
      if (this.toCompare.length && this.queue.length < 2048) await this.replaceOperands(runner);
      if (this.toFollow.length && this.queue.length < 2048 && Date.now() >= (runner.nextFollow || 0)) await this.follow(runner);
      if (o.auto && Date.now() >= (runner.nextFault || 0)) await this.fault(runner);
      if (o.deepLen && Date.now() >= (runner.nextPump || 0)) await this.pump(runner);
      if (o.instrument && Date.now() >= (runner.nextLeak || 0)) await this.leak(runner);
      if (o.auto && this.options.length && Date.now() >= (runner.nextGadget || 0)) await this.gadget(runner);
      if (o.deepLen && Date.now() >= (runner.nextNest || 0)) await this.nested(runner);
      await this.runBatch(runner, this.nextBatch());
    }
  }

  fatal() {
    const lives = +process.env.FUZZ_LIVES || 0;
    if (lives) {
      const spent = +process.env.FUZZ_SPENT || 0;
      if (this.o.time) this.o.time = Math.max(5, this.o.time - spent / 1000);
      this.o.journal = true;
    }
    const out = [];
    const oom = process.env.FUZZ_DEATH !== 'node';
    let kept = false;
    for (const name of fs.readdirSync(this.o.out).filter((x) => /^\.running-[\d-]+$/.test(x))) {
      const file = path.join(this.o.out, name);
      let buf = null;
      try { buf = fs.readFileSync(file); } catch (e) {}
      fs.rmSync(file, { force: true });
      kept = true;
      if (!oom || !buf || buf.length < 8 || buf[0] !== 1) continue;
      const m = buf.readUInt16LE(2), n = buf.readUInt32LE(4);
      if (buf.length < 8 + m + n) continue;
      const bytes = new Uint8Array(buf.subarray(8 + m, 8 + m + n));
      const mode = buf.subarray(8, 8 + m).toString();
      const sig = 'oom (whole process)';
      out.push({ key: `oom|${sig}|${mode}`, cat: 'oom', sig, mode, input: bytes, min: bytes, repro: 'fatal',
        msg: 'V8 stopped the whole process at its heap limit while a worker ran this input; a worker heap limit cannot catch a single allocation this large' });
    }
    if (out.length > 1) {
      const cp = require('child_process');
      const base = this.o.auto ? ['--auto', this.o.auto, ...(this.o.usedBy ? ['--used-by', this.o.usedBy] : [])] : [this.o.target];
      const dies = (f) => {
        const r = cp.spawnSync(process.execPath, [...process.execArgv, __filename, ...base, '--repro', `hex:${hex(f.input)}`, '--mode', f.mode],
          { env: { ...process.env, FUZZ_NO_RELAUNCH: '1' }, encoding: 'utf8', stdio: 'pipe', timeout: 120000 });
        if (r.error) return false;
        return r.status === null || r.status > 2 || /^outcome\s+oom/m.test(r.stdout || '');
      };
      const guilty = out.filter(dies);
      if (guilty.length) out.splice(0, out.length, ...guilty);
    }
    if (out.length) fs.appendFileSync(path.join(this.o.out, '.fatal-modes'), out.map((f) => f.mode).join('\n') + '\n');
    if (!out.length && lives && oom && !kept) out.note = 'the input that did it was not kept; from now on each worker writes down what it runs, so the next one is';
    return out;
  }

  untried(info) {
    return [
      this.aside && ['aside', `${this.aside.join(', ')}: took the whole process down, so the rest go on without it`],
      this.stubs.length && ['missing', `${this.stubs.join(', ')}: stood in for; only injection and pollution count in what uses them`],
      info.unprobed && ['short', `${info.unprobed} ways of calling it were not tried: the package is slow and the time for choosing ran out`],
      info.shut && info.shut.length && ['closed', `not opened: ${few(info.shut, 6)}`],
      info.unread && info.unread.length && ['unread', `${info.unread.length} file${info.unread.length > 1 ? 's' : ''} of the package that nothing opened, so nothing in them was tried: ${few(info.unread, 4)}`],
    ].filter(Boolean);
  }

  async fuzz() {
    const o = this.o;
    fs.mkdirSync(path.join(o.out, 'findings'), { recursive: true });
    this.sweep();
    const died = this.fatal();
    if (process.connected) process.send({ fuzzing: o.out });
    const seeds = await this.seeds();
    const warm = [];
    for (const m of this.modes) { const s = seeds.find((x) => x.mode === m); if (s) warm.push(s); }
    if (+process.env.FUZZ_LIVES) for (const f of report.load(o.out)) if (!f.reported && Date.parse(f.foundAt) >= this.start - (+process.env.FUZZ_SPENT || 0)) this.fresh.add(f.id);
    for (const f of died) this.save(f);
    if (died.note) this.say(died.note);
    if (process.env.FUZZ_LAST) { console.log(`summary in ${report.write(o.out)}`); return; }
    this.readme = undefined;
    await this.startRunners(o.jobs, warm.slice(0, 8));

    const user = [...dict.BUILTIN, ...(this.target.dict || [])].map(dict.toBytes);
    for (const f of o.dict) user.push(...dict.parseDict(fs.readFileSync(f, 'utf8')));
    const info = this.runners[0].info;
    this.gaps = this.untried(info);
    const ready = Date.now();
    const auto = dict.fromSource(info.files, 1500);
    for (const t of info.tokens) auto.push(dict.toBytes(t));
    for (const [src] of info.regexes.slice(0, 400)) for (const t of regexgen.generate(src, this.rng, 2)) auto.push(dict.toBytes(t));
    const texts = this.modes.filter((m) => !m.includes('|') || /\|(str|buf|u8|ab|multi)$/.test(m) || MADE.test(m));
    const each = info.regexes.slice(0, 200).map(([src]) => regexgen.pumps(src, this.rng).slice(0, 6)).map((list) => ['!', '\n!', '', '\n\n'].flatMap((tail) => list.map(([head, unit]) => ({ head: Buffer.from(head), unit: Buffer.from(unit), tail: Buffer.from(tail) }))));
    for (let k = 0; this.rePumps.length < 600 && each.some((x) => x.length > k); k++) {
      for (const list of each) if (list[k]) for (const mode of texts) this.rePumps.push({ p: list[k], mode });
    }
    this.rePumps.reverse();
    for (const a of info.aims || []) if (this.modes.includes(a.mode)) this.aim(a.mode, a.bytes, a.source, a.subject);
    for (const t of info.payloads) user.push(dict.toBytes(t));
    if (o.auto) seeds.splice(0, seeds.length, ...info.seeds.map((x) => item(x, this.modes[0])));
    const whole = new Set([...PAYLOADS.sandbox, ...PAYLOADS.env]);
    for (const t of new Set(info.payloads)) if (typeof t === 'string' && whole.has(t)) for (const mode of texts) seeds.push(item(Buffer.from(t), mode));
    this.corpus = new Corpus(path.join(o.out, 'corpus'), this.rng);
    const maxSeed = seeds.reduce((m, s) => Math.max(m, s.bytes.length), 0);
    this.mut = new Mutator(this.rng, { user, auto }, Math.min(o.maxLen, Math.max(64, maxSeed * 2)));

    const resumed = loadDir(path.join(o.out, 'corpus'), this.modes);
    const raw = o.auto ? this.modes.filter((m) => /\|(str|buf|u8|ab|feed|chunks)$/.test(m) || MADE.test(m)) : [];
    const extra = o.corpus.flatMap((d) => loadDir(path.resolve(d), this.modes, raw.length ? raw : this.modes.slice(0, 1)));
    this.starts = seeds;
    const initial = [...resumed, ...extra, ...seeds].filter((x) => !(this.aside || []).includes(x.mode) && (!o.only || this.modes.includes(x.mode)));
    console.log(`target  ${o.target}\nout     ${o.out}\nseed    ${o.seed}   jobs ${o.jobs}   coverage ${!o.cov ? 'off' : info.instrumented ? `${info.edges} edges in ${info.files.length} files` : 'V8'}${o.perf ? ' +perf' : ''}${info.skipped.length ? `, ${info.skipped.length} files not instrumented` : ''}\n` +
      (o.auto ? `modes   ${this.modes.join(', ')}\n` : '') +
      (info.kept && info.kept.length ? `keeps   ${info.kept.join(', ')}\n` : '') +
      this.gaps.map(([label, text]) => `${label.padEnd(8)}${text}\n`).join('') +
      `inputs  ${seeds.length} seeds, ${resumed.length} resumed, ${extra.length} extra   dict ${user.length} given + ${auto.length} from source`);
    if (this.changes) console.log(this.describeChanges(false).join('\n'));

    const turns = new Map();
    const turn = (x) => { const n = turns.get(x.mode) || 0; turns.set(x.mode, n + 1); return n >> 2; };
    const firsts = initial.map((x, at) => ({ x, at, turn: turn(x) })).sort((a, b) => a.turn - b.turn || a.at - b.at).map((y) => y.x);
    const enough = o.time ? Math.min(ready + Math.max(10000, o.time * 400), Math.max(ready + 5000, this.start + o.time * 1000)) : Infinity;
    let qi = 0;
    await Promise.all(this.runners.map(async (runner) => {
      while (qi < firsts.length && !this.stop && Date.now() < enough) {
        const it = firsts[qi++];
        if (it.bytes.length > o.maxLen * 4) continue;
        const r = await this.exec(runner, it);
        if (r.cat === 'ok' && it.bytes.length <= 4096 && this.mut.examples.length < 300) this.mut.examples.push(it.bytes);
        await this.handle(it, r, runner, true);
      }
    }));
    if (!this.corpus.entries.length) for (const s of seeds) this.corpus.add(s.bytes, s.mode, { save: false });
    this.lastNewExec = this.execs;
    this.say(`initial corpus ${this.corpus.entries.length} inputs, ${this.features.size} features. Fuzzing; Ctrl+C to stop.`);

    const tty = process.stdout.isTTY;
    const tick = setInterval(() => {
      if (tty) process.stdout.write('\r\x1b[K' + this.statusLine());
      this.writeStatus();
    }, tty ? 1000 : 5000);
    const slowTick = tty ? null : setInterval(() => console.log(this.statusLine()), 30000);

    let interrupts = 0;
    process.on('SIGINT', () => {
      if (++interrupts > 1) process.exit(130);
      halt();
    });
    halt = () => {
      if (!this.stop) this.say('stopping after the current inputs (Ctrl+C again to quit now)');
      this.stop = true;
    };

    await Promise.all(this.runners.map((r) => this.loop(r)));
    clearInterval(tick);
    if (slowTick) clearInterval(slowTick);
    this.say(this.statusLine());
    const over = Date.now();
    this.writeStatus();
    if (this.changes) { this.writeChanges(); console.log(this.describeChanges(true).join('\n')); }
    if (o.used) {
      const ran = (s) => this.modes.some((m) => require('./lib/uses').siteOf([s], m));
      const say = (s) => ({ as: s.as, by: s.places[0] });
      fs.writeFileSync(path.join(o.out, 'calls.json'), JSON.stringify({ ran: o.used.filter(ran).map(say), idle: o.used.filter((s) => s.holes.length && !s.many && !ran(s)).map(say) }, null, 2) + '\n');
    }
    if (o.auto) await this.chains(this.runners[0]);
    if (o.auto && o.changed) await this.inOld();
    if (o.cov && o.instrument) await this.reach(this.runners[0]);
    await this.closeRunners();
    if (this.made && this.made.size) await this.scripts();
    const loading = Math.round((ready - this.start) / 1000), left = Math.round((over - ready) / 1000);
    console.log(`time    ${loading} s loading and choosing, ${left} s fuzzing, ${Math.round((Date.now() - over) / 1000)} s checking`);
    if (o.time && loading > o.time / 2) {
      const short = ['short', `loading took ${loading} of the ${o.time} s, so only ${fmt(this.execs)} inputs ran; --time ${Math.ceil((loading + o.time) / 30) * 30} gives it what it asked for`];
      this.gaps.push(short);
      console.log(short[0].padEnd(8) + short[1]);
    }
    fs.writeFileSync(path.join(o.out, 'gaps.json'), JSON.stringify(this.gaps.map(([, text]) => report.unplaced(this.tidy(text))), null, 2) + '\n');
    const n = this.findings.size;
    console.log(n ? `\n${n} finding${n > 1 ? 's' : ''} in ${path.join(o.out, 'findings')}` : '\nno findings');
    if (n || this.changes || o.ci) console.log(`summary in ${report.write(o.out)}`);
  }

  async open(file) {
    if (this.o.auto) await this.startRunners(1, []);
    const mode = modeFor(file, this.o, this.modes);
    if (this.o.auto && !this.modes.includes(mode)) die(`there is no mode ${mode}; these are: ${this.modes.join(', ')}`);
    if (!this.o.auto) await this.startRunners(1, (await this.seeds()).filter((s) => s.mode === mode).slice(0, 1));
    return mode;
  }

  async repro(file) {
    const bytes = readInput(file);
    const mode = await this.open(file);
    const r = await this.runners[0].run({ bytes, mode }, { detail: true, timeout: this.o.timeout * 5 });
    console.log(`mode      ${mode}\nlength    ${bytes.length}\noutcome   ${r.cat}${r.ms !== undefined ? `  (${r.ms.toFixed(1)} ms)` : ''}`);
    if (r.sig) console.log(`signature ${r.sig}`);
    if (r.msg) console.log(`message   ${r.msg}`);
    if (r.stack) console.log(`\n${r.stack}`);
    await this.closeRunners();
    return QUIET.has(r.cat) ? 0 : 1;
  }

  async shrink(file) {
    const bytes = readInput(file);
    const mode = await this.open(file);
    const runner = this.runners[0];
    const first = await runner.run({ bytes, mode }, { timeout: this.o.timeout * 2 });
    if (first.cat === 'ok') { console.log('input runs fine, nothing to keep while shrinking'); await this.closeRunners(); return 1; }
    console.log(`keeping: ${first.cat}${first.sig ? '  ' + first.sig : ''}`);
    const costly = first.cat === 'hang' || first.cat === 'oom';
    const timeout = first.cat === 'hang' ? this.o.timeout * 1.5 : this.o.timeout * 2;
    const min = await minimize(bytes, async (b) => {
      const r = await runner.run({ bytes: b, mode }, { timeout, where: false });
      return r.cat === first.cat && (loose(r.cat, r.sig) || r.sig === first.sig);
    }, costly ? 200 : 4000, { zero: !costly });
    const out = (file.startsWith('hex:') ? path.join(this.o.out, 'minimized') : file) + '.min';
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, min);
    console.log(`${bytes.length} -> ${min.length} bytes, written to ${out}\nhex ${hex(min)}`);
    await this.closeRunners();
    return 0;
  }

  async recheck(dir) {
    const list = report.load(dir).filter((f) => f.hex !== undefined);
    if (!list.length) { console.log(`no findings in ${dir}`); return 1; }
    const seeds = this.target.seeds ? await this.seeds() : [];
    if (this.o.auto) this.o.autoModes = [...new Set(list.map((f) => f.mode))];
    await this.startRunners(1, seeds.slice(0, 1));
    const runner = this.runners[0];
    let open = 0, shut = 0;
    const doors = new Map();
    for (const f of list) {
      const at = path.join(dir, 'findings', f.id);
      const inputs = ['min.bin', 'input.bin'].map((x) => new Uint8Array(fs.readFileSync(path.join(at, x))));
      let verdict = await this.still(runner, f, inputs);
      if (!verdict) verdict = await this.around(runner, f, inputs);
      let why = null;
      if (verdict) open++;
      else {
        if (!doors.has(f.mode)) doors.set(f.mode, await this.closed(runner, f.mode, dir, seeds));
        why = doors.get(f.mode);
        if (why) shut++;
      }
      const note = verdict || why;
      console.log(`${verdict ? 'OPEN ' : why ? 'shut ' : 'gone '} ${f.id}  ${f.signature}${note ? `\n        ${note}` : ''}`);
    }
    console.log(`\n${open} of ${list.length} still open${shut ? `, ${shut} can't be told: nothing gets in that way any more, try them through another mode` : ''}`);
    await this.closeRunners();
    return open || shut ? 1 : 0;
  }

  async closed(runner, mode, dir, seeds) {
    if (!this.modes.includes(mode)) return `there is no ${mode} any more`;
    const saved = loadDir(path.join(dir, 'corpus'), [mode]).filter((x) => x.mode === mode);
    const list = seeds.filter((x) => x.mode === mode).concat(saved).slice(0, 40);
    if (list.length < 2) return null;
    let sig = null;
    for (const it of list) {
      const r = await this.exec(runner, it);
      if (r.cat !== 'throw' || (sig !== null && r.sig !== sig)) return null;
      sig = r.sig;
    }
    return `every input of ${mode} now ends in: ${sig}`;
  }

  async still(runner, f, inputs) {
    if ((f.category === 'complexity' || f.category === 'growth') && f.pump) {
      const part = (x) => new Uint8Array(Buffer.from(x, 'hex'));
      const g = await this.grows({ head: part(f.pump.head), unit: part(f.pump.unit), tail: part(f.pump.tail) }, f.mode, runner);
      return g ? `still grows to the power ${g.g.exponent.toFixed(1)}` : null;
    }
    if (f.category === 'leak') {
      const e = { bytes: inputs[0], mode: f.mode };
      const per = await this.keeps(runner, e, e.bytes);
      return per ? `${per.toFixed(0)} bytes per call` : null;
    }
    if (f.category === 'gadget') {
      const name = /Object\.prototype\.(\S+)/.exec(f.signature)[1];
      const r = await runner.gadgets([{ bytes: inputs[0], mode: f.mode }], [name]);
      return r.found && r.found.length ? `still reaches ${r.found[0].sink}` : null;
    }
    if (['fault', 'timing', 'cancel'].includes(f.category)) {
      const r = await runner.faults([{ bytes: inputs[0], mode: f.mode }], f.fault);
      return r.found && r.found.length ? (r.found[0].sig === f.signature ? 'same place' : `now at ${r.found[0].sig}`) : null;
    }
    for (const bytes of inputs) {
      const r = await this.exec(runner, { bytes, mode: f.mode }, { timeout: this.o.timeout * 2 });
      if (r.cat === f.category) return r.sig === f.signature ? 'same place' : `now at ${r.sig}`;
    }
    return null;
  }

  async around(runner, f, inputs) {
    if (['complexity', 'growth', 'leak', 'oom', 'gadget', 'fault', 'timing', 'cancel'].includes(f.category)) return null;
    const e = { bytes: inputs[0], mode: f.mode };
    for (let i = 0; i < 60; i++) {
      const items = Array.from({ length: 64 }, () => this.mut.mutate(i % 2 ? e : { bytes: inputs[1], mode: f.mode }, this.corpus));
      const r = await runner.batch(items);
      for (const a of r.batch || [{ ...r, i: Math.min(items.length - 1, r.at || 0) }]) {
        if (a.cat !== f.category) continue;
        const again = await this.exec(runner, items[a.i], { timeout: this.o.timeout * 2 });
        if (again.cat === f.category) return `comes back as ${again.sig} with hex:${hex(items[a.i].bytes).slice(0, 400)}`;
      }
    }
    return null;
  }

  async cmin() {
    const o = this.o;
    await this.startRunners(o.jobs, (await this.seeds()).slice(0, 1));
    const all = [...loadDir(path.join(o.out, 'corpus'), this.modes), ...o.corpus.flatMap((d) => loadDir(path.resolve(d), this.modes))];
    if (!all.length) { console.log('no corpus to minimize'); await this.closeRunners(); return 1; }
    const sets = new Array(all.length);
    let qi = 0;
    await Promise.all(this.runners.map(async (runner) => {
      while (qi < all.length) {
        const i = qi++;
        const r = await runner.run(all[i], { collect: true, where: false });
        sets[i] = QUIET.has(r.cat) && r.all ? new Set(r.all) : new Set();
      }
    }));
    const covered = new Set();
    const keep = [];
    const order = all.map((_, i) => i).sort((a, b) => sets[b].size - sets[a].size || all[a].bytes.length - all[b].bytes.length);
    let changed = true;
    while (changed) {
      changed = false;
      let best = -1, bestGain = 0;
      for (const i of order) {
        let gain = 0;
        for (const f of sets[i]) if (!covered.has(f)) gain++;
        if (gain > bestGain || (gain === bestGain && gain > 0 && all[i].bytes.length < all[best].bytes.length)) { best = i; bestGain = gain; }
      }
      if (best >= 0 && bestGain > 0) {
        for (const f of sets[best]) covered.add(f);
        keep.push(best);
        changed = true;
      }
    }
    const dest = new Corpus(path.join(o.out, 'corpus-min'), this.rng);
    for (const i of keep) dest.add(all[i].bytes, all[i].mode);
    console.log(`${all.length} inputs -> ${dest.entries.length}, ${covered.size} features kept, in ${dest.dir}`);
    await this.closeRunners();
    return 0;
  }
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.deps) { leave(await require('./lib/deps').main(o)); return; }
  if (o.scan) { require('./lib/scan').main(o.scan, o.reveal); return; }
  if (o.report) { console.log(report.write(path.resolve(o.report))); process.exit(0); }
  if (!instrument.available() && o.instrument) console.log('acorn is not reachable in this Node, falling back to V8 coverage');
  o.instrument = o.instrument && instrument.available();
  if (o.changed && (!o.instrument || !o.cov)) die('--changed needs the instrumented coverage, without --no-inst or --no-cov');
  if (o.against && !o.auto) die('--against works with --auto');
  if (o.against && o.changed) die('--against and --changed both bring a second package; use one at a time');
  for (const a of o.against || []) if (!fs.existsSync(a)) die(`--against: ${a} does not exist`);
  if (o.usedBy && (!o.auto || o.against || o.changed)) die('--used-by works with --auto, and without --against or --changed');
  if (o.usedBy) {
    const { name } = packages.locate(o.auto);
    o.used = require('./lib/uses').read(o.usedBy).sites.filter((s) => s.dir === o.auto);
    if (!o.used.length) die(`${o.usedBy} makes no call to ${name} with anything to fill in`);
  }
  if (o.changed && !fs.existsSync(o.changed)) die(`--changed: ${o.changed} does not exist`);
  let target;
  if (o.auto) {
    const auto = require('./lib/auto');
    const found = auto.locate(o.auto);
    target = { ...auto.filterOf(o.auto, o.used), run() {}, repro: (h, mode) => auto.reproFor(found, mode, h, o.used) };
  } else {
    packages.openDirs();
    try { target = await packages.harness(o.target); } catch (e) { die(unloadable(e) || `cannot load target ${o.target}:\n${e && e.stack}`); }
  }
  if (typeof target.run !== 'function') die(`${o.target} must export run(bytes, mode)`);
  const accept = makeFilter(target, __dirname);
  o.early = Object.keys(require.cache).filter(accept);
  const cover = target.coverage;
  if (!o.auto && (typeof cover === 'string' || cover instanceof RegExp || (Array.isArray(cover) && cover.every((x) => typeof x === 'string')))) o.cover = cover;
  const s = new Session(o, target, accept);
  let code = 0;
  if (o.repro) code = await s.repro(o.repro);
  else if (o.minimize) code = await s.shrink(o.minimize);
  else if (o.recheck) code = await s.recheck(o.recheck);
  else if (o.cmin) code = await s.cmin();
  else {
    if (o.ci && !o.time) o.time = 60;
    await s.fuzz();
    if (o.ci && s.fresh.size) { console.log(`${s.fresh.size} new finding${s.fresh.size > 1 ? 's' : ''}; failing the build`); code = 1; }
  }
  leave(code);
}

function unloadable(e) {
  const m = packages.missingName(e);
  if (!m) return null;
  if (!m.path) return `the target needs '${m.name}', which is not installed next to it`;
  if (!m.installed) return `the target asks for ${m.name}, which does not exist`;
  return `${m.name} is there, but Node would not open it by its path${m.pkg ? `; require('${m.pkg}') by name, or give the folder to --auto` : ''}\n${String(e.message).split('\n').slice(0, 4).join('\n')}`;
}

main().catch((e) => {
  const plain = /^(?:Error: )?(no entry point.*|there is no mode .*|\S+ does not accept text.*|nothing (?:exported by|in) .*)$/m.exec(String(e && e.message));
  if (plain) console.error(plain[1]);
  else console.error(unloadable(e) || (e && e.stack) || e);
  leave(1);
});
