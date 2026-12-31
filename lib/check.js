'use strict';
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const { pathToFileURL } = require('url');
const { subpaths } = require('./packages');
const { isProgram } = require('./programs');
const { leads } = require('./web');
const files = require('./files');

const SHOWN = {
  hang: (r, limit) => r.timedOut || r.ms > 1.5 * limit,
  stack: (r) => /Maximum call stack size exceeded/.test(r.err),
  oom: (r) => /heap out of memory|Allocation failed|Invalid array length|Invalid typed array length|Array buffer allocation failed/i.test(r.err),
  pollution: (r) => /^polluted: /m.test(r.out),
  global: (r) => /^polluted: /m.test(r.out),
  never: (r) => /^it never ended$/m.test(r.out),
  handle: (r) => /^it leaves a file open/m.test(r.out),
  fault: (r) => /^it (leaves a file open|escapes the caller|never ended$|called back twice$|says it went well$)/m.test(r.out),
  cancel: (r) => /^it (leaves a listener on the signal$|escapes the caller|never ended$|called back twice$|answers although it was cancelled$)/m.test(r.out),
  timing: (r) => /^it (escapes the caller|never ended$|called back twice$|answers something else$)/m.test(r.out),
  env: (r) => r.out.includes('this-should-stay-in-the-environment'),
  xss: (r) => /<fzcanary/i.test(r.out) && !/^content-type: *(?!\S*(html|svg|xml))/im.test(r.out),
  redirect: (r) => [...r.out.matchAll(/^location: *([^\r\n]*)/gim)].some((m) => leads(m[1])),
};
const THROWN = new Set(['crash', 'async', 'internal']);
const COSTLY = new Set(['slow', 'complexity', 'growth']);
const WAIT_MS = 15000;
const REACHED = new Set(['exec', 'cmd', 'arg', 'path', 'code', 'ssrf', 'crlf']);
const LOCKED = ['--permission', '--experimental-permission'].find((f) => process.allowedNodeEnvironmentFlags.has(f));
const NET = process.allowedNodeEnvironmentFlags.has('--allow-net') ? ['--allow-net'] : [];
const GUARD = [...(LOCKED ? [LOCKED, '--allow-fs-read=*', '--allow-addons'] : []), '--no-warnings', '--require', path.join(__dirname, 'guard.js')];

function core(message) {
  const line = String(message || '').split('\n')[0].trim();
  return line.replace(/^(Uncaught )?[A-Z]\w*: /, '').slice(0, 60);
}

function firstError(err) {
  const lines = err.split('\n').map((l) => l.trim()).filter(Boolean);
  return (lines.find((l) => /^\w*(Error|Exception)\b|^Error\b/.test(l)) || lines[0] || '').slice(0, 200);
}

const hitsIn = (err) => [...new Set([...err.matchAll(/^fz-hits (\[.*\])$/gm)].flatMap((m) => JSON.parse(m[1])))];

function run(file, guard, args, ms, wanted) {
  return new Promise((done) => {
    const c = cp.spawn(process.execPath, [...(guard.loop ? NET : []), ...GUARD, ...args, file], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NODE_OPTIONS: '', FZ_GUARD: JSON.stringify(guard) }, windowsHide: true });
    let out = '', err = '', timedOut = false;
    const t0 = Date.now();
    c.stdout.on('data', (d) => { if (out.length < 1048576) out += d; });
    c.stderr.on('data', (d) => { if (err.length < 1048576) err += d; if (wanted && hitsIn(err).includes(wanted)) c.kill('SIGKILL'); });
    const t = setTimeout(() => { timedOut = true; c.kill('SIGKILL'); }, ms);
    c.on('close', (code) => { clearTimeout(t); done({ out, err: err.replace(/^fz-hits .*$/gm, ''), hits: hitsIn(err), code, timedOut, ms: Date.now() - t0 }); });
    c.on('error', (e) => { clearTimeout(t); done({ out, err: String(e && e.message), hits: [], code: -1, timedOut, ms: Date.now() - t0 }); });
  });
}

function judge(info, r, limit = Infinity) {
  const cat = info.category;
  const stopped = firstError(r.err);
  if (REACHED.has(cat) && r.hits.includes(cat)) return { shows: 'yes' };
  if (cat === 'crlf' && /^fzcanary:/m.test(r.out)) return { shows: 'yes' };
  if (/ERR_ACCESS_DENIED/.test(cat === 'timing' ? r.err + r.out : r.err)) return { shows: 'not checked', why: 'it needs something the check does not let it do' };
  if (/\bMODULE_NOT_FOUND|ERR_MODULE_NOT_FOUND|ERR_PACKAGE_PATH_NOT_EXPORTED|ERR_UNSUPPORTED_DIR_IMPORT/.test(r.err)) return info.stubs ? { shows: 'not checked', why: 'a dependency is not installed' } : { shows: 'cannot run', why: stopped };
  if (/^SyntaxError/m.test(r.err) && /\.check\.mjs:\d+/.test(r.err.split('SyntaxError')[0])) return { shows: 'cannot run', why: stopped };
  if (SHOWN[cat]) {
    if (SHOWN[cat](r, limit)) return { shows: 'yes' };
    return { shows: 'no', why: r.timedOut ? 'it was still running when stopped' : r.code ? `it stops with ${stopped}` : `it finished in ${r.ms} ms without showing it` };
  }
  if (REACHED.has(cat) && !r.timedOut) return { shows: 'no', why: r.code ? `it stops with ${stopped}` : 'it finished and the input never got there' };
  if (THROWN.has(cat)) {
    const want = core(info.message);
    if (want && r.err.includes(want)) return { shows: 'yes' };
    return { shows: 'no', why: r.timedOut ? 'it was still running when stopped' : r.code ? `it stops with ${stopped} instead` : 'it finished without an error' };
  }
  if (r.timedOut && COSTLY.has(cat)) return { shows: 'yes' };
  if (r.timedOut) return { shows: 'not checked', why: 'it was still running when stopped' };
  if (r.code) return { shows: 'stops', why: stopped };
  return { shows: 'runs' };
}

const QUIET = (what, re) => `assert.doesNotMatch(r.${what}, ${re});`;
const FIXED = {
  hang: () => "assert.ok(!r.error, 'it did not finish in 10 s');",
  stack: () => QUIET('stderr', '/Maximum call stack size exceeded/'),
  oom: () => QUIET('stderr', '/heap out of memory|Allocation failed|Invalid array length|Invalid typed array length/'),
  pollution: () => QUIET('stdout', '/^polluted: /m'),
  global: () => QUIET('stdout', '/^polluted: /m'),
  never: () => QUIET('stdout', '/^it never ended$/m'),
  handle: () => QUIET('stdout', '/^it leaves a file open/m'),
  fault: () => QUIET('stdout', '/^it (leaves a file open|escapes the caller|never ended$|called back twice$|says it went well$)/m'),
  cancel: () => QUIET('stdout', '/^it (leaves a listener on the signal$|escapes the caller|never ended$|called back twice$|answers although it was cancelled$)/m'),
  timing: () => QUIET('stdout', '/^it (escapes the caller|never ended$|called back twice$|answers something else$)/m'),
  env: () => QUIET('stdout', '/this-should-stay-in-the-environment/'),
  crash: (want) => `assert.ok(!r.stderr.includes(${JSON.stringify(want)}));`,
};
FIXED.async = FIXED.internal = FIXED.crash;

function regression(info, src, specs) {
  const [, spec] = /^(?:import \* as ns from |const ns = await import\()(".*?")/m.exec(src) || [];
  const at = spec && specs.get(JSON.parse(spec));
  if (!FIXED[info.category] || !at || isProgram(info.mode || '') || info.called) return null;
  const code = src.replace(/^(\/\/.*\n)+/, '').trim().replace(/[\\`]|\$\{/g, '\\$&');
  const args = `${info.category === 'oom' ? "'--max-old-space-size=512', " : ''}'--input-type=module', '--eval', code`;
  return `// Fails while the package does this and passes once it is fixed. Run it with
// node --test in a project that has the package installed. In the repository of
// the package itself, change ${spec} below to "./${at}".
import test from 'node:test';
import assert from 'node:assert';
import { spawnSync } from 'node:child_process';

const code = \`
${code}
\`;

test(${JSON.stringify(`${info.mode.split('|')[0]}: ${info.signature}`.slice(0, 160))}, () => {
  const r = spawnSync(process.execPath, [${args}], { encoding: 'utf8', timeout: 10000 });
  assert.doesNotMatch(r.stderr, /ERR_MODULE_NOT_FOUND|ERR_PACKAGE_PATH_NOT_EXPORTED|Cannot find module/, 'the package did not load');
  ${FIXED[info.category](core(info.message))}
});
`;
}

async function one(dir, at, timeout) {
  const file = path.join(dir, 'repro.mjs');
  let info, src;
  try { info = JSON.parse(fs.readFileSync(path.join(dir, 'info.json'), 'utf8')); src = fs.readFileSync(file, 'utf8'); } catch (e) { return null; }
  const specs = new Map([[at.spec || at.name, at.entry], ...subpaths(at.dir, at.pkg).open.map((s) => [at.name + s.at, s.file])]);
  let swapped = false;
  const uses = new Map((at.used || []).flatMap((s) => s.mods.map((m) => [m.spec, m.file])));
  let body = info.called ? src.replace(/(= require\(|= await import\()(".*?")/g, (m, how, q) => {
    const to = uses.get(JSON.parse(q));
    if (!to) return m;
    swapped = true;
    return how + JSON.stringify(/import/.test(how) ? pathToFileURL(to).href : to);
  }) : src.replace(/^(import \* as ns from |const ns = await import\()(".*?")/m, (m, a, q) => {
    const to = specs.get(JSON.parse(q));
    if (!to) return m;
    swapped = true;
    return a + JSON.stringify(pathToFileURL(to).href);
  });
  let verdict;
  if (isProgram(info.mode || '')) { body = src.replace(/^const dir = createRequire.*$/m, () => `const dir = ${JSON.stringify(at.dir)};`); swapped = body !== src; }
  if (!swapped) verdict = { shows: 'not checked', why: 'it does not import the package by its name' };
  else {
    const copy = path.join(dir, '.check.mjs');
    const inputs = [];
    body = files.ready(body, (name, bytes) => { const input = path.join(dir, name); fs.writeFileSync(input, bytes); inputs.push(input); return input; });
    fs.writeFileSync(copy, body);
    try {
      const args = info.category === 'oom' ? ['--max-old-space-size=512'] : [];
      verdict = judge(info, await run(copy, { input: path.join(dir, 'min.bin'), roots: [process.cwd(), at.dir], loop: /^import net from 'node:net';$/m.test(src) }, args, info.category === 'hang' ? Math.max(3000, 3 * timeout) : WAIT_MS, REACHED.has(info.category) ? info.category : null), timeout);
    } finally { for (const x of [copy, ...inputs]) fs.rmSync(x, { force: true }); }
  }
  const test = verdict.shows === 'yes' && regression(info, src, new Map([...specs].map(([k, f]) => [k, path.relative(at.dir, f).replace(/\\/g, '/')])));
  if (test) fs.writeFileSync(path.join(dir, 'test.mjs'), test);
  info.test = !!test;
  info.script = verdict;
  fs.writeFileSync(path.join(dir, 'info.json'), JSON.stringify(info, null, 2) + '\n');
  return { id: path.basename(dir), ...verdict };
}

async function scripts(dirs, at, timeout, width = 4) {
  const out = [];
  const queue = dirs.slice();
  await Promise.all(Array.from({ length: Math.min(width, queue.length) }, async () => {
    while (queue.length) {
      const r = await one(queue.shift(), at, timeout);
      if (r) out.push(r);
    }
  }));
  return out;
}

module.exports = { scripts, judge, core, regression };
