'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseFrames } = require('./oracles');
const { toPath } = require('./filter');
const NAME = require('../package.json').name;

const KIND = {
  exec: ['OS command injection', 'CWE-78', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Pass arguments as an array to execFile/spawn without a shell.'],
  code: ['Code injection', 'CWE-94', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Do not build source text from input; use data or a lookup table.'],
  pollution: ['Prototype pollution', 'CWE-1321', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', 'Reject __proto__, constructor and prototype as keys, or use Object.create(null) or a Map.'],
  sql: ['SQL injection', 'CWE-89', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Use placeholders; names that cannot be placeholders go through a list of allowed ones.'],
  path: ['Path traversal', 'CWE-22', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 'Resolve the path and check that it stays under the base directory.'],
  ssrf: ['Server-side request forgery', 'CWE-918', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 'Restrict hosts and schemes before connecting.'],
  env: ['Environment variable read through the input', 'CWE-497', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'Resolve names only in the data the caller passed, never in process or globalThis.'],
  crlf: ['Line injection into a header or protocol', 'CWE-93', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Reject CR and LF.'],
  xss: ['Cross-site scripting', 'CWE-79', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'Escape what comes from the request.'],
  escape: ['Escaping or sanitizing that can be broken out of', 'CWE-116', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Escape every character the context gives a meaning to.'],
  alias: ['Result shared between calls', 'CWE-488', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Copy before returning; do not hand out scratch buffers or shared defaults.'],
  shared: ['Data of one object reaches another', 'CWE-488', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Create arrays, maps and buffers in the constructor, not on the prototype or the module.'],
  race: ['Concurrent calls get mixed up', 'CWE-362', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Keep the state of a call in the call.'],
  bypass: ['Validation that accepts more than one value', 'CWE-777', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N', 'Anchor the pattern with ^ and $ and without the m flag.'],
  guard: ['Check that the parser behind it reads differently', 'CWE-184', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Parse first with new URL() or path.join, and decide on what the parser returns, never on the text.'],
  host: ['Address read differently from what connects to it', 'CWE-436', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Normalize with the WHATWG URL parser first, then decide.'],
  redirect: ['Open redirect', 'CWE-601', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'Collapse leading slashes and backslashes, or redirect to a fixed origin.'],
  random: ['Predictable secret', 'CWE-338', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Use crypto.randomBytes or crypto.randomUUID.'],
  iv: ['Constant IV', 'CWE-329', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N', 'A new random IV for each message.'],
  tmp: ['Predictable temporary file', 'CWE-377', 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N', 'Use fs.mkdtemp, or open with wx.'],
  gadget: ['Prototype pollution gadget', 'CWE-1321', null, 'Read options with Object.hasOwn, or copy them into an object without a prototype. Needs a pollution somewhere else.'],
  uninit: ['Uninitialized memory exposure', 'CWE-908', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'Use Buffer.alloc, or fill every byte that is returned.'],
  leftover: ['Data from an earlier call in the result', 'CWE-226', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'Clear scratch buffers before reusing them, and return only the bytes written for this call.'],
  arg: ['Argument injection', 'CWE-88', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'Put -- before operands, or reject values that start with a dash.'],
  proto: ['Attacker-controlled prototype of the result', 'CWE-1321', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N', 'Define own properties with Object.defineProperty, or skip __proto__.'],
  oom: ['Memory exhaustion', 'CWE-400', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Bound what is allocated by what was received.'],
  hang: ['Infinite or very long loop', 'CWE-835', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Make every iteration consume input.'],
  complexity: ['Algorithmic complexity', 'CWE-407', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Make the cost linear, or cap the length. If it is a regex, CWE-1333.'],
  memory: ['Allocation sized by untrusted input', 'CWE-789', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Check the declared size against the bytes that remain before allocating.'],
  bomb: ['Output out of proportion to the input', 'CWE-409', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 'Cap what one input can expand to.'],
  twice: ['Callback called more than once', 'CWE-675', null, 'Return after calling back, and keep the callback out of the try.'],
  stack: ['Uncontrolled recursion', 'CWE-674', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 'Limit the depth.'],
  async: ['Error that escapes the caller', 'CWE-248', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Catch it, or reject the promise the caller holds.'],
  never: ['Call that never ends', 'CWE-755', null, 'Settle the promise, call back or answer on every path, also when the input ends early or is not what was expected.'],
  timing: ['Answer that depends on which call finishes first', 'CWE-362', null, 'Put each answer in the place of the call it belongs to, and go on only when all of them have come.'],
  cancel: ['Cancelling a call is not handled', 'CWE-755', null, 'Look at signal.aborted before starting, end the call with the reason when it aborts, and take the listener off when the call is over.'],
  fault: ['Failure of a file or a program that is not handled', 'CWE-755', null, 'Pass the error on: to the callback, the promise or the error event the caller listens to, once.'],
  crash: ['Process crash', 'CWE-400', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'See the stack.'],
  invariant: ['Wrong result', 'CWE-20', null, 'See the failed check.'],
  diff: ['Interpretation conflict', 'CWE-436', null, 'Check each reading against the specification. The package that reads it alone is where to start, not proof that it is the wrong one; repro-*.mjs runs the input through each of the others.'],
  roundtrip: ['Output it cannot read back', 'CWE-436', null, 'Compare the encoder with the decoder.'],
  law: ['A rule it keeps everywhere else', 'CWE-182', null, 'repro.mjs and repro-then.mjs are the two calls. A clean-up that needs a second pass should loop until nothing changes or reject the input; an answer that depends on key order should pick the winner by name.'],
  changed: ['Answer that changed between versions', 'CWE-436', null, 'Check that the new answer is the one the change meant to give.'],
  cmd: ['OS command injection on Windows', 'CWE-78', 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Pass arguments as an array to execFile/spawn without a shell.'],
  exit: ['Input ends the process', 'CWE-705', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Throw, and let the caller decide.'],
  leak: ['Memory that is never released', 'CWE-401', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 'Bound the cache, or drop the reference when the call ends.'],
  handle: ['File left open', 'CWE-775', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 'Close it in a finally, or open it with a stream that destroys itself. A process may hold only so many files open: after that every open fails.'],
  chunk: ['Result depends on how the input is split', 'CWE-436', null, 'Keep incomplete input until the rest arrives.'],
  stale: ['Data survives a reset', 'CWE-459', null, 'Clear everything the methods read. Settings that are meant to stay are fine.'],
  counter: ['Count that cannot be', 'CWE-682', null, 'Check before subtracting.'],
  mutates: ['Writes into the buffer it was given', 'CWE-374', null, 'Work on a copy. Documented unmasking in place is fine.'],
  state: ['One call changes the result of the next', 'CWE-665', null, 'Reset what is shared between calls; a /g regex keeps lastIndex.'],
  regexp: ['Regular expression injection', 'CWE-625', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 'Escape the text before compiling it.'],
  alloc: ['Absurd length reaches an allocation', 'CWE-789', null, 'Check the declared size first. On its own this is only an exception.'],
  global: ['Leaked global', 'CWE-1108', null, 'Declare the variable.'],
  static: ['New key on a built-in', 'CWE-1321', null, 'Skip constructor keys as well as __proto__. A new key breaks nothing; one that replaces a method like Object.keys would be a pollution.'],
  growth: ['Mild growth', 'CWE-407', null, 'It grows faster than the length but stays under a second at 100 KB; it matters only for larger inputs.'],
  slow: ['Slow input', 'CWE-400', null, 'Find out whether it grows; on its own this is weak.'],
  internal: ['Unchecked value', 'CWE-755', null, 'Validate before use. Weak unless the caller cannot catch it.'],
};
const ORDER = [...Object.keys(KIND), 'throw'];
const BUILDS = /^(encode|stringify|serial|pack(?!et)|dump|tojson|tostring|tobuffer|tobytes)/i;
const DEBUGS = /^(comment|inspect|diagnos|debug|pretty|explain|annotate)/i;
const COSTS = new Set(['hang', 'complexity', 'growth', 'slow', 'stack', 'memory', 'oom']);

const RUNS = /^(run|exec|execute|eval|evaluate|interpret|compile)|(VM|Sandbox|Script|Interpreter)$/;
const TEMPLATES = /templ|render|compile|mustache/i;
const HOLES = /\$\{|<%|\{\{|\{%|#\{/;
const WRAPPED = /^[\s(]*(?:(?:async\s+)?function[^{]*\{\s*|["']use strict["'];?\s*|return\b[\s(]*)*$/;

function handed(f) {
  const text = Buffer.from(f.hex || '', 'hex').toString();
  const out = new Set([text, ...text.split('\0'), ...text.split('\n').map((l) => l.slice(l.indexOf(' ') + 1))]);
  const go = (v, depth) => {
    if (typeof v === 'string') out.add(v);
    else if (v && typeof v === 'object' && depth < 6) for (const x of Object.values(v)) go(x, depth + 1);
  };
  try { go(JSON.parse(text), 0); } catch (e) {}
  return [...out].filter((x) => x.includes('fzcanary'));
}

const bare = (s) => s.replace(/[\^"']/g, '');

function meant(f) {
  const m = /^\S+(?: \S+)? (?:evaluates|would run(?: on Windows)?): ([^]*)$/.exec(f.message || '');
  if (!m || !f.mode || (f.called && f.called.outside)) return null;
  const names = [f.mode.split('|')[0], ...(f.mode.endsWith('|seq') ? Buffer.from(f.hex || '', 'hex').toString().split('\n').map((l) => l.split(' ')[0]) : [])];
  const said = names.flatMap((n) => n.replace(/^new /, '').replace(/\(.*$/, '').split(/[.#]/));
  const given = handed(f);
  if (f.category === 'code') {
    if (said.some((n) => RUNS.test(n)) && given.some((x) => m[1].includes(x) && WRAPPED.test(m[1].slice(0, m[1].indexOf(x))))) return `running the code it is given is what ${said.filter(Boolean).pop()} is for; it is only a bug if that code comes from outside, or gets out of a sandbox that promises to hold it`;
    if ([...said, f.target || ''].some((n) => TEMPLATES.test(n)) && given.some((x) => HOLES.test(x))) return 'a template is a program: this is only a bug if the template itself, and not just its data, comes from outside';
  }
  if (/^(exec|cmd)$/.test(f.category) && given.some((x) => bare(m[1]).startsWith(bare(x) + ' '))) return 'the input is the name of the program to start, which the caller usually picks; it is only a bug if that name comes from outside';
  return null;
}

function aside(f) {
  const by = meant(f);
  if (by) return by;
  if (f.undocumented) return `${f.undocumented} is not in the package README, so it may be internal: check that the documented API gets there before reporting`;
  if (!COSTS.has(f.category) || !f.mode || (f.called && f.called.outside)) return null;
  const fn = f.mode.split('|')[0].replace(/^new /, '').replace(/\(.*$/, '').split(/[.#]/).pop();
  if (BUILDS.test(fn)) return `${fn} turns values the program already holds into output; this needs a caller that passes such a value, not only bytes from outside`;
  if (DEBUGS.test(fn)) return `${fn} is a debugging aid; few programs run it on what they receive`;
  return null;
}

const COUNTED = ['Loop count taken from the input', 'CWE-1284', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'Check the count against the bytes left before looping or allocating for it.'];
const kindOf = (f) => f.category === 'hang' && / the input (sets|spells out) at byte /.test(f.message || '') ? COUNTED : KIND[f.category] || [f.category, '', null, ''];

const WEAK = new Set(['alloc', 'global', 'static', 'growth', 'slow', 'internal', 'diff', 'changed', 'roundtrip', 'law', 'state', 'chunk', 'mutates', 'gadget', 'host', 'twice', 'fault', 'timing', 'cancel', 'stale', 'counter']);

function roots(files) {
  const out = new Map();
  for (const f of files) {
    for (let d = path.dirname(f), i = 0; i < 12; d = path.dirname(d), i++) {
      const p = path.join(d, 'package.json');
      if (fs.existsSync(p)) {
        try {
          const pkg = JSON.parse(fs.readFileSync(p, 'utf8'));
          if (pkg.name) { out.set(d, { dir: d, name: pkg.name, version: pkg.version || '?', main: pkg.main }); break; }
        } catch (e) {}
      }
      if (path.dirname(d) === d) break;
    }
  }
  return [...out.values()].sort((x, y) => y.dir.length - x.dir.length);
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const anySlash = (dir) => dir.split(/[\\/]/).map(escape).join('(?:\\\\\\\\|\\\\|/)');

function tidy(text, pkgs, code, from) {
  let out = text;
  const own = path.dirname(__dirname);
  for (const p of pkgs) {
    if (path.resolve(p.dir) === own) continue;
    const re = new RegExp(`(?:file:/+)?${anySlash(p.dir)}((?:\\\\\\\\|\\\\|/)[^"'\\s():]*)?`, 'gi');
    out = out.replace(re, (m, rest) => {
      const rel = (rest || '').replace(/\\+/g, '/').replace(/^\//, '');
      if (code) return !rel || (p.main && rel === p.main.replace(/^\.\//, '')) ? p.name : `${p.name}/${rel}`;
      return rel ? `<${p.name}>/${rel}` : `<${p.name}>`;
    });
  }
  out = out.replace(new RegExp(`(?:file:/+)?${anySlash(own)}((?:\\\\\\\\|\\\\|/)[^"'\\s():]*)?`, 'gi'), (m, rest) => {
    const rel = (rest || '').replace(/\\+/g, '/').replace(/^\//, '');
    if (!code || !from) return `<fuzz>/${rel}`;
    const p = path.relative(from, path.join(own, rel)).replace(/\\/g, '/');
    return p.startsWith('.') || path.isAbsolute(p) ? p : `./${p}`;
  });
  if (code) return out;
  out = out.replace(/(?<=^|[\s(\x22'`])(?:file:\/+)?(?:[A-Za-z]:)?(?:[\\/]+[^\\/\n:"'<>]+)+[\\/]+([^\\/\n:"'<>]+)(?=:\d+:\d+)/g, (m, base) => `<...>/${base}`);
  return out.replace(new RegExp(anySlash(os.homedir()), 'gi'), '~');
}

const unplaced = (text) => text.replace(/(?<=^|[\s('"`])(?:file:\/+)?(?:[A-Za-z]:[\\/]|\/(?=[^\s/]+\/))[^'"`)]*/g, '<path>');

function frames(stack) {
  return String(stack || '').split('\n').filter((l) => l && l !== 'Error: here' && !/<fuzz>\/lib\/|node:internal|\(node:/.test(l)).join('\n');
}

const maps = new Map();
function mapOf(file) {
  if (!maps.has(file)) {
    let m = null;
    try {
      const text = fs.readFileSync(file, 'utf8');
      const url = /\/\/# sourceMappingURL=([^\s]+)\s*$/.exec(text);
      if (url && !url[1].startsWith('data:')) {
        const { SourceMap } = require('module');
        m = { map: new SourceMap(JSON.parse(fs.readFileSync(path.resolve(path.dirname(file), url[1]), 'utf8'))), lines: text.split('\n') };
      }
    } catch (e) { m = null; }
    maps.set(file, m);
  }
  return maps.get(file);
}

function original(stack, n = 3) {
  const out = [];
  for (const f of parseFrames(`\n${stack || ''}`)) {
    const file = toPath(f.file), { line } = f;
    if (out.length >= n || !/\.[cm]?js$/.test(file) || file.startsWith(__dirname + path.sep)) continue;
    const m = mapOf(file);
    if (!m) continue;
    const text = m.lines[line - 1] || '';
    const e = m.map.findEntry(line - 1, Math.max(0, text.search(/\S/)));
    if (!e || !e.originalSource) continue;
    const src = e.originalSource.replace(/^[a-z]+:\/\/\/?/i, '').replace(/^(\.\.?\/)+/, '');
    out.push(`${src}:${e.originalLine + 1}`);
  }
  return out.length ? out.join(' < ') : null;
}

function load(dir, only) {
  const base = path.join(dir, 'findings');
  if (!fs.existsSync(base)) return [];
  const out = [];
  for (const id of only ? [only] : fs.readdirSync(base)) {
    try { out.push({ id, ...JSON.parse(fs.readFileSync(path.join(base, id, 'info.json'), 'utf8')) }); }
    catch (e) {}
  }
  const rank = (f) => { if (f.reported || f.before) return 1000; const i = ORDER.indexOf(f.category); return (i < 0 ? ORDER.length : i) + (aside(f) ? 100 : 0); };
  const repro = { clean: 0, fatal: 1, warm: 1, no: 2 };
  return out.sort((x, y) => rank(x) - rank(y) || (repro[x.reproduces] || 0) - (repro[y.reproduces] || 0) || x.minLength - y.minLength);
}

function changes(dir) {
  let c;
  try { c = JSON.parse(fs.readFileSync(path.join(dir, 'changed.json'), 'utf8')); } catch (e) { return []; }
  const out = ['## What changed', ''];
  for (const v of c.versions) out.push(`${v.name} ${v.now}, against ${v.before}.`);
  const left = c.places.filter((p) => !p.run);
  out.push('', `${c.places.length - left.length} of ${c.places.length} changed places ran at least once.`, '');
  for (const p of c.places) out.push(`- ${p.run ? 'ran' : '**never ran**'}: ${p.fn} at ${p.where}`);
  for (const u of c.unwatched) out.push(`- **not watched**: ${u.file} ${u.lines === null ? 'is new' : `has ${u.lines} changed line${u.lines === 1 ? '' : 's'}`}, and the target never runs it`);
  out.push('');
  return out;
}

function gaps(dir) {
  let list = [];
  try { list = JSON.parse(fs.readFileSync(path.join(dir, 'gaps.json'), 'utf8')); } catch (e) {}
  return list.length ? ['## What was not tried', '', ...list.map((x) => `- ${x}`), ''] : [];
}

const SHUT = { function: 'is never called', callback: 'never runs', value: 'never runs', catch: 'never runs: nothing threw' };
function shutBy(x) {
  return `${x.where}  \`${x.text.replace(/`/g, "'")}\` ${SHUT[x.kind] || 'never goes in'} (${x.blocks} block${x.blocks === 1 ? '' : 's'})`;
}

function reached(r, n) {
  const part = Math.floor((100 * r.ran) / r.blocks);
  return [`reached ${r.ran} of ${r.blocks} blocks (${part}%) and ${r.called} of ${r.functions} named functions${r.unread ? `; ${r.unread} files not looked at` : ''}`,
    ...r.list.slice(0, n).map((x) => `  shut  ${shutBy(x)}`)];
}

function notReached(dir) {
  let r = null;
  try { r = JSON.parse(fs.readFileSync(path.join(dir, 'reach.json'), 'utf8')); } catch (e) { return []; }
  const [first] = reached(r, 0);
  if (!r.list.length) return ['## What was not reached', '', `It ${first}.`, ''];
  return ['## What was not reached', '', `It ${first}. Finding nothing says nothing about the rest. These are the doors with the most code behind them; an input that gets through one, given with --corpus, opens it for the fuzzer too.`, '',
    ...r.list.slice(0, 20).map((x) => `- ${shutBy(x)}`), ...(r.shut > 20 ? [`- and ${r.shut - 20} more, the first 200 in reach.json`] : []), ''];
}

function printable(h) {
  const b = Buffer.from(h, 'hex').subarray(0, 400);
  const s = b.toString('utf8');
  return /^[\t\n\r\x20-\x7e]*$/.test(s) ? JSON.stringify(s) : null;
}

function matters(f) {
  if (!f.matters) return null;
  const { list, together } = f.matters;
  const b = Buffer.from(f.hex, 'hex');
  const span = (p) => p.from === p.to ? `byte ${p.from}` : `bytes ${p.from}-${p.to}`;
  const few = (l, say) => l.slice(0, 4).map(say).join(', ') + (l.length > 4 ? ` and ${l.length - 4} more` : '');
  const of = (how) => list.filter((p) => p.how === how);
  const fixed = of('fixed'), free = of('free');
  if (!fixed.length && !free.length) return null;
  if (free.length === list.length && together) return `only its length: any ${b.length} byte${b.length === 1 ? ' does' : 's do'} the same`;
  if (fixed.length === list.length) return b.length === 1 ? 'that one byte' : `every byte: none of the ${b.length} can be another`;
  const said = [];
  if (fixed.length) said.push(`${few(fixed, (p) => { const h = b.subarray(p.from, p.to + 1).toString('hex'); return `${printable(h) || `hex ${h.slice(0, 40)}`} (${span(p)})`; })} as it is`);
  if (free.length) said.push(`${few(free, span)} can be anything${together ? '' : ', though not all of them at once'}`);
  if (of('some').length) said.push(`${few(of('some'), span)} can take some other values`);
  if (of('untried').length) said.push(`${few(of('untried'), span)} not tried`);
  return said.join('; ');
}

const strong = (f) => (!WEAK.has(f.category) || !!f.chain) && f.reproduces === 'clean' && !f.reported && !f.before && !aside(f);

function write(dir) {
  const list = load(dir);
  const out = [`# Findings for ${path.basename(dir)}`, ''];
  const good = list.filter(strong);
  const causeOf = (f) => (f.cause && f.cause.length ? `${(f.packages || []).join()}|${f.cause[0].where}` : null);
  const kin = (a, b) => String(a.packages || '') === String(b.packages || '');
  const lead = [], under = new Map();
  for (const f of list) {
    const k = causeOf(f);
    if (k && under.has(k)) under.get(k).push(f);
    else {
      lead.push(f);
      if (k) under.set(k, []);
    }
  }
  out.push(`${list.length} in total${lead.length < list.length ? ` from ${lead.length} likely causes` : ''}, ${good.length} worth a closer look: they reproduce in a clean worker and are not in the weak categories. Draft text: check novelty against OSV, confirm the impact by hand, and report privately first.`, '');
  lead.forEach((f, i) => {
    const [title, cwe, cvss, fix] = kindOf(f);
    out.push(`## ${i + 1}. ${title}`, '');
    out.push(`- id: ${f.id}`);
    if (f.reported) out.push(`- already reported: ${f.reported}`);
    if (f.before) out.push(`- not new: ${f.before} does the same with this input`);
    if (f.packages) out.push(`- package: ${f.packages.join(', ')}`);
    if (f.stubs) out.push(`- found with stand-ins for ${f.stubs.join(', ')}: check it with the real ones installed`);
    out.push(`- entry point: ${f.mode}`);
    for (const p of (f.called ? f.called.by : []).slice(0, 5)) out.push(`- your code: ${p.file}:${p.line} \`${p.text.replace(/`/g, "'")}\``);
    if (f.called && f.called.given.length) out.push(`- filled in: ${f.called.given.join(', ')}`);
    out.push(`- where: ${f.signature}`);
    if (f.source) out.push(`- in the source: ${f.source}`);
    out.push(`- observed: ${f.message || 'see the reproducer'}`);
    const chain = /^gadget Object\.prototype\.(\S+) reaches (.+)$/;
    const polluter = lead.findIndex((x) => x.category === 'pollution' && kin(x, f));
    const tools = lead.map((x, j) => [chain.exec(x.signature || ''), j]).filter(([m, j]) => m && kin(lead[j], f));
    const mine = chain.exec(f.signature || '');
    const from = f.chain && lead.findIndex((x) => x.id === f.chain.from);
    if (mine && f.chain) out.push(`- chain, confirmed: ${from >= 0 ? `#${from + 1}` : f.chain.from} writes ${mine[1]} to Object.prototype, and this takes it to ${f.chain.sink}; repro-chain.mjs runs both`);
    else if (mine && polluter >= 0) out.push(`- chain: #${polluter + 1} writes to Object.prototype from the input; if it can write ${mine[1]}, this takes it to ${mine[2]}`);
    if (f.category === 'pollution' && tools.length) out.push(`- chain: what it writes can reach a sink through ${tools.map(([m, j]) => `${m[1]} (#${j + 1}, ${m[2]})`).join(', ')}`);
    if (f.cause && f.cause.length) out.push(`- only when: ${f.cause.map((c) => `${c.where} \`${c.code.replace(/`/g, "'")}\`${c.byte === undefined ? '' : ` (byte ${c.byte})`}`).join('; ')}`);
    out.push(`- reproduces: ${{ clean: 'yes, in a fresh worker', warm: 'only in a warmed-up worker', no: 'no', fatal: 'not run again: it took the whole process down, which a worker heap limit cannot stop' }[f.reproduces] || f.reproduces}`);
    if (f.script) out.push(`- repro.mjs on its own: ${{ yes: 'shows it', runs: 'runs to the end; read what it prints', stops: `stops with ${f.script.why}`, no: `does not show it: ${f.script.why}`, 'cannot run': `cannot run: ${f.script.why}`, 'not checked': `not checked: ${f.script.why}` }[f.script.shows] || f.script.shows}`);
    if (f.test) out.push('- test.mjs: fails until this is fixed; copy it into your tests');
    out.push(`- weakness: ${cwe}${cvss ? `, starting point ${cvss}` : ''}`);
    out.push(`- fix: ${fix}`);
    if (f.pump) out.push(`- input: ${printable(f.pump.head) || 'hex ' + f.pump.head} + ${printable(f.pump.unit) || 'hex ' + f.pump.unit} x ${f.pump.n} + ${printable(f.pump.tail) || 'hex ' + f.pump.tail}`);
    else out.push(`- input: ${printable(f.hex) || 'hex ' + f.hex.slice(0, 400)} (${f.minLength} bytes)`);
    const needs = matters(f);
    if (needs) out.push(`- what matters in it: ${needs}`);
    const off = aside(f);
    if (off) out.push(`- reach: ${off}`);
    if ((WEAK.has(f.category) && !f.chain) || off) out.push('- weak on its own');
    const same = under.get(causeOf(f)) || [];
    if (same.length) out.push(`- ${same.length} more with the same likely cause:`, ...same.slice(0, 8).map((x) => `  - ${x.id}: ${x.signature.slice(0, 90)}`));
    if (same.length > 8) out.push(`  - and ${same.length - 8} more in findings/`);
    out.push('');
    if (frames(f.stack)) out.push('```', ...frames(f.stack).split('\n').slice(0, 12), '```', '');
  });
  out.push(...changes(dir), ...gaps(dir), ...notReached(dir));
  const file = path.join(dir, 'report.md');
  fs.writeFileSync(file, out.join('\n'));
  fs.writeFileSync(path.join(dir, 'report.sarif'), JSON.stringify(sarif(list), null, 2) + '\n');
  return file;
}

function sarif(list, from = '') {
  const rules = new Map();
  const results = list.filter((f) => !f.reported).map((f) => {
    const kind = kindOf(f), [title, cwe, , fix] = kind;
    const id = kind === COUNTED ? `${f.category}-counted` : f.category;
    if (!rules.has(id)) rules.set(id, { id, name: title.replace(/(?:^|\W+)(\w)/g, (m, c) => c.toUpperCase()), shortDescription: { text: title }, help: { text: fix || title }, properties: { tags: cwe ? ['security', cwe] : ['security'] } });
    const at = /\(<[^>]+>\/([^:)]+):(\d+):\d+\)/.exec(f.stack || '') || /@ ([^\s:(]+):(\d+)/.exec(f.signature || '');
    const weak = (WEAK.has(f.category) && !f.chain) || aside(f) || f.reproduces !== 'clean';
    const out = {
      ruleId: id,
      level: weak ? 'warning' : 'error',
      message: { text: `${f.signature}${f.message ? `: ${String(f.message).split('\n')[0].slice(0, 300)}` : ''}. Input and reproducer in findings/${f.id}` },
      partialFingerprints: { signature: `${f.category}|${f.signature}` },
    };
    if (f.called) out.locations = f.called.by.slice(0, 1).map((p) => ({ physicalLocation: { artifactLocation: { uri: `${from}${p.file}` }, region: { startLine: p.line } } }));
    else if (at) out.locations = [{ physicalLocation: { artifactLocation: { uri: at[1].replace(/\\/g, '/'), uriBaseId: 'PACKAGE' }, region: { startLine: Number(at[2]) } } }];
    return out;
  });
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: NAME, rules: [...rules.values()] } }, results }] };
}

function reported(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#')).map((l) => {
    const [name, category, text, note] = l.split('|').map((x) => x.trim());
    return { name, category, text: text || '', note: note || 'already reported' };
  });
}

function already(list, f) {
  const names = (f.packages || []).map((p) => p.replace(/@[^@]*$/, ''));
  const hit = list.find((r) => (r.name === '*' || names.includes(r.name)) && (r.category === '*' || r.category === f.category) &&
    `${f.signature}\n${f.stack || ''}\n${f.mode}`.includes(r.text));
  return hit ? hit.note : undefined;
}

module.exports = { reached, matters, aside, reported, already, write, strong, sarif, roots, tidy, unplaced, frames, original, load, kindOf, ORDER };
