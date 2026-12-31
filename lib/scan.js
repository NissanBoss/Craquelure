'use strict';
const fs = require('fs');
const path = require('path');
const { parse, walk, available } = require('./instrument');
const { lineStarts, lineAt } = require('./edges');
const { time } = require('./retime');

const SKIP = new Set(['node_modules', '.git', 'coverage', 'test', 'tests', '__tests__', 'spec', 'bench', 'benchmark', 'examples', 'docs', 'fixtures']);
const EXEC = new Set(['exec', 'execSync']);
const SPAWN = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync']);
const FS = /^(readFile|writeFile|appendFile|createReadStream|createWriteStream|open|unlink|rm|rmdir|mkdir|rename|copyFile|symlink|link)(Sync)?$/;
const SECRET = /signature|hmac|digest|token|password|passwd|secret|\bmac\b|checksum/i;
const RANK = ['exec', 'code', 'sql', 'pollution', 'redos', 'path', 'ssrf', 'xxe', 'xss', 'redirect', 'cors', 'bomb', 'size', 'uninit', 'timing', 'random', 'crypto', 'tls', 'tmp', 'perm', 'secret', 'install', 'proto'];
const SQL = /^\s*(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|drop\s+table|alter\s+table)\b/is;
const KEYS = /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[baprs]-[0-9A-Za-z-]{10,}|\bsk_live_[0-9a-zA-Z]{20,}/;
const mask = (s) => s.replace(new RegExp(KEYS, 'g'), (k) => `${k.slice(0, 6)}${'*'.repeat(8)}`);

function files(dir, skipped) {
  const out = [];
  const tried = (p, f) => { try { return f(); } catch (e) { skipped.push(`${p}: ${e.code || e.message}`); return null; } };
  const go = (d) => {
    for (const e of tried(d, () => fs.readdirSync(d, { withFileTypes: true })) || []) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (!SKIP.has(e.name)) go(p); continue; }
      if (!/\.[cm]?js$/.test(e.name) || /\.min\.js$|\.(test|spec)\.[cm]?js$/.test(e.name)) continue;
      const at = tried(p, () => fs.statSync(p));
      if (at && at.size >= 2e6) skipped.push(`${p}: ${(at.size / 1e6).toFixed(0)} MB, too large to read`);
      else if (at && at.isFile()) out.push(p);
    }
  };
  if (fs.statSync(dir).isDirectory()) go(dir); else out.push(dir);
  return out;
}

const constant = (n) => !n || n.type === 'Literal' || (n.type === 'TemplateLiteral' && !n.expressions.length) ||
  (n.type === 'BinaryExpression' && constant(n.left) && constant(n.right)) ||
  (n.type === 'MemberExpression' && n.property.name === 'length') || (n.type === 'ArrayExpression' && n.elements.every(constant));
const built = (n) => n && ((n.type === 'TemplateLiteral' && n.expressions.length > 0) || (n.type === 'BinaryExpression' && n.operator === '+' && !constant(n)));
const nameOf = (n) => !n ? '' : n.type === 'Identifier' ? n.name : n.type === 'MemberExpression' ? `${nameOf(n.object)}.${n.computed ? '[]' : n.property.name}` : n.type === 'CallExpression' ? nameOf(n.callee) : '';

const text = (n) => !n ? '' : n.type === 'Literal' ? String(n.value) : n.type === 'TemplateLiteral' ? n.quasis.map((q) => q.value.cooked || '').join('x') : n.type === 'BinaryExpression' ? text(n.left) + (n.right.type === 'Literal' ? text(n.right) : 'x') : 'x';
const prop = (o, name) => o && o.type === 'ObjectExpression' ? o.properties.find((p) => p.type === 'Property' && !p.computed && (p.key.name === name || p.key.value === name)) : null;

function functionsOf(ast) {
  const list = [];
  const names = (p, out) => {
    if (!p) return;
    if (p.type === 'Identifier') out.add(p.name);
    else if (p.type === 'AssignmentPattern') names(p.left, out);
    else if (p.type === 'RestElement') names(p.argument, out);
    else if (p.type === 'ObjectPattern') for (const q of p.properties) names(q.type === 'Property' ? q.value : q, out);
    else if (p.type === 'ArrayPattern') for (const q of p.elements) names(q, out);
  };
  walk(ast, (n) => {
    if (!/Function/.test(n.type) || !n.params) return;
    const from = new Map();
    for (const p of n.params) { const s = new Set(); names(p, s); for (const x of s) from.set(x, x); }
    list.push({ n, from });
  }, null, null);
  for (const f of list) {
    for (let pass = 0; pass < 2; pass++) {
      walk(f.n.body, (n) => {
        const [left, right] = n.type === 'VariableDeclarator' ? [n.id, n.init] : n.type === 'AssignmentExpression' ? [n.left, n.right] : [];
        if (!right) return;
        const src = comesFrom(right, f.from);
        if (src) { const s = new Set(); names(left, s); for (const x of s) if (!f.from.has(x)) f.from.set(x, src); }
      }, null, null);
    }
  }
  return list;
}

function comesFrom(node, from) {
  let src = null;
  walk(node, (n, parent, key) => {
    if (src || /Function/.test(n.type)) return false;
    if (n.type === 'Identifier' && from.has(n.name) && !(parent && parent.type === 'MemberExpression' && key === 'property' && !parent.computed) && !(parent && parent.type === 'Property' && key === 'key')) src = from.get(n.name);
    return undefined;
  }, null, null);
  return src;
}

function scanFile(file, hits, regexes, reveal) {
  const src = fs.readFileSync(file, 'utf8');
  let ast;
  try { ast = parse(src); } catch (e) { return `${file}: ${e.message}`; }
  const lines = lineStarts(src);
  const fns = functionsOf(ast);
  const say = reveal ? (s) => s : mask;
  const add = (kind, n, why, shown) => {
    const hit = { kind, file, line: lineAt(lines, n.start), why, text: say(shown || src.slice(n.start, n.start + 400)).split('\n')[0].slice(0, shown ? undefined : 110) };
    if (n.arguments) {
      for (const f of fns.filter((x) => x.n.start <= n.start && x.n.end >= n.end).reverse()) {
        const from = n.arguments.map((a) => comesFrom(a, f.from)).find(Boolean);
        if (from) { hit.from = from; break; }
      }
    }
    hits.push(hit);
  };
  const guarded = /__proto__|hasOwn|Object\.create\(null\)/.test(src);
  const usesShell = /child_process/.test(src);
  const usesFs = /['"](?:node:)?fs(?:\/promises)?['"]|graceful-fs|fs-extra/.test(src);
  let loops = [];

  walk(ast, (n, parent, key) => {
    if (n.type === 'ForInStatement') loops.push(n);
    loops = loops.filter((l) => n.start >= l.start && n.end <= l.end);
    switch (n.type) {
      case 'Literal':
        if (n.regex && n.value) regexes.push({ source: n.regex.pattern, flags: n.regex.flags, file, line: lineAt(lines, n.start) });
        if (typeof n.value === 'string' && KEYS.test(n.value)) add('secret', n, 'a key in the source', KEYS.exec(n.value)[0]);
        if (n.value === '__proto__' && parent.type !== 'BinaryExpression' && key !== 'test' && parent.type !== 'ArrayExpression') add('proto', n, 'handles __proto__ by name');
        break;
      case 'AssignmentExpression': {
        const l = n.left;
        if (l.type === 'MemberExpression' && !l.computed && /^(innerHTML|outerHTML|srcdoc)$/.test(l.property.name) && !constant(n.right)) add('xss', n, 'markup from a variable');
        if (/NODE_TLS_REJECT_UNAUTHORIZED$/.test(nameOf(l))) add('tls', n, 'certificate checks turned off for the whole process');
        if (l.type !== 'MemberExpression' || !l.computed || constant(l.property)) break;
        const deep = l.object.type === 'MemberExpression' && l.object.computed && !constant(l.object.property);
        const climbs = n.right.type === 'LogicalExpression' || n.right.type === 'AssignmentExpression';
        if (deep) add('pollution', n, `writes through two keys taken from variables${guarded ? ', the file has some guard' : ''}`);
        else if (loops.length && !guarded) add('pollution', n, 'copies keys in a for-in with no guard in the file');
        else if (climbs && /^(cur|current|obj|o|target|node|ref|ptr|p|dest)$/.test(nameOf(l.object)) && !guarded) add('pollution', n, 'walks down by a variable key');
        break;
      }
      case 'NewExpression': case 'CallExpression': {
        const callee = nameOf(n.callee);
        const last = callee.split('.').pop();
        const a = n.arguments;
        if (usesShell && EXEC.has(last) && !/^(re|regex|regexp|pattern|rx)/i.test(callee) && a[0] && !constant(a[0]) && n.callee.type !== 'Literal' && !(n.callee.type === 'MemberExpression' && n.callee.object.type === 'Literal')) add('exec', n, built(a[0]) ? 'builds a shell command from parts' : 'shell command from a variable');
        if (usesShell && SPAWN.has(last) && a.length > 1 && /shell\s*:\s*true/.test(src.slice(n.start, n.end))) add('exec', n, 'spawn with a shell');
        if ((callee === 'eval' || callee === 'Function') && a.length && !constant(a[a.length - 1])) add('code', n, 'evaluates text it built');
        if (/^vm\.(runIn|compileFunction|Script)/.test(callee) && a[0] && !constant(a[0])) add('code', n, 'vm is not a sandbox');
        if (callee === 'require' && a[0] && !constant(a[0]) && a[0].type !== 'ArrayExpression') add('code', n, 'require() of a variable');
        if (usesFs && FS.test(last) && a[0] && !constant(a[0]) && !/^__(dir|file)name/.test(src.slice(a[0].start, a[0].end))) {
          if (/\b(entry|name|file|path|header|key|id|url|src|dest|target)\w*/i.test(src.slice(a[0].start, a[0].end))) add('path', n, 'path from a variable');
        }
        if (/^(https?|axios|got|request|needle|superagent)(\.(get|post|request|put|head))?$|^fetch$/.test(callee) && a[0] && !constant(a[0]) && a[0].type !== 'ObjectExpression') add('ssrf', n, 'connects to a URL from a variable');
        if ((/^(Array|Uint\w+Array|Int\w+Array|Float\w+Array|ArrayBuffer)$/.test(callee) && n.type === 'NewExpression' || /^Buffer\.alloc/.test(callee)) && a.length === 1 && !constant(a[0]) && /len|size|count|num|\bn\b|read|total/i.test(src.slice(a[0].start, a[0].end)) && !/\.(length|byteLength)\b/.test(src.slice(a[0].start, a[0].end))) add('size', n, 'allocates a size it may have read from the input');
        if (/^Buffer\.allocUnsafe/.test(callee) || (callee === 'Buffer' && n.type === 'NewExpression' && a[0] && !constant(a[0]))) add('uninit', n, 'uninitialized memory if not fully written');
        if (callee === 'Math.random') { const near = src.slice(Math.max(0, n.start - 200), n.end + 100); if (/token|secret|session|nonce|password|uuid|csrf|salt|boundary/i.test(near)) add('random', n, 'Math.random near something secret'); }
        if (/^(query|execute|raw|run|all|get|each|exec|prepare|unsafe)$/.test(last) && a[0] && built(a[0]) && SQL.test(text(a[0]))) add('sql', n, 'SQL built from parts');
        if (/^(gunzip|inflate|inflateRaw|unzip|brotliDecompress|zstdDecompress)(Sync)?$/.test(last) && /zlib|^(gunzip|inflate|unzip|brotli)/.test(callee) && !/maxOutputLength/.test(src.slice(n.start, n.end))) add('bomb', n, 'decompresses without maxOutputLength');
        if (/^(document\.write(ln)?|\w+\.insertAdjacentHTML)$/.test(callee) && a.length && !constant(a[a.length - 1])) add('xss', n, 'markup from a variable');
        if (/^(setTimeout|setInterval)$/.test(callee) && a[0] && built(a[0])) add('code', n, 'evaluates text it built');
        if (/(^|\.)res(ponse)?\.redirect$/.test(callee) && a.length && !constant(a[a.length - 1])) add('redirect', n, 'redirects to a variable');
        if (/setHeader$|\.header$|\.set$/.test(callee) && a[0] && /^location$/i.test(text(a[0])) && a[1] && !constant(a[1])) add('redirect', n, 'Location from a variable');
        if (/setHeader$|\.header$|\.set$/.test(callee) && a[0] && /^access-control-allow-origin$/i.test(text(a[0])) && a[1] && /origin/i.test(src.slice(a[1].start, a[1].end)) && !constant(a[1])) add('cors', n, 'answers with the Origin it was given');
        if (/parseXml(String)?$/.test(last) && /noent\s*:\s*true|replaceEntities\s*:\s*true/.test(src.slice(n.start, n.end))) add('xxe', n, 'resolves external entities');
        if (/(^|\.)(createCipher|createDecipher)$/.test(callee)) add('crypto', n, 'key and IV derived from the password with MD5');
        if (/(^|\.)create(De)?[cC]ipheriv$/.test(callee) && a[0] && /ecb/i.test(text(a[0]))) add('crypto', n, 'ECB shows which blocks are equal');
        if (/(^|\.)createCipheriv$/.test(callee) && a[2] && (a[2].type === 'Literal' && a[2].value !== null || /^Buffer\.alloc\(\d+\)$/.test(src.slice(a[2].start, a[2].end)))) add('crypto', n, 'constant IV');
        if (/(^|\.)createDecipheriv$/.test(callee) && a[0] && /gcm/i.test(text(a[0])) && !/authTagLength/.test(src.slice(n.start, n.end))) add('crypto', n, 'accepts a GCM tag of any length');
        if (/(^|\.)createHash$/.test(callee) && a[0] && /^(md5|sha1)$/i.test(text(a[0])) && /passw|secret|token/i.test(src.slice(Math.max(0, n.start - 200), n.end + 200))) add('crypto', n, 'fast hash near a password');
        if (/(^|\.)pbkdf2(Sync)?$/.test(callee) && a[2] && a[2].type === 'Literal' && a[2].value < 100000) add('crypto', n, `${a[2].value} iterations`);
        if (/(^|\.)(jwt|jsonwebtoken)\.verify$/.test(callee) && !/algorithms/.test(src.slice(n.start, n.end))) add('crypto', n, 'verifies a token without saying which algorithms');
        if (/(^|\.)(unserialize|deserialize)$/.test(callee) && /node-serialize|funcster|serialize-to-js/.test(src)) add('code', n, 'deserializes functions');
        if (/(^|\.)tmpdir$/.test(callee) && /\.(tmp|txt|json|log|sock|pid)['"`]/.test(src.slice(n.start, n.end + 60))) add('tmp', n, 'a fixed name in the temporary folder');
        if (/^(chmod|chmodSync|mkdir|mkdirSync)$/.test(last) && a[1] && /0?o?777\b/.test(src.slice(a[1].start, a[1].end))) add('perm', n, 'anyone may write to it');
        if (callee === 'RegExp' && a[0] && !constant(a[0]) && !/escape/i.test(src.slice(a[0].start, a[0].end))) add('code', n, 'compiles a pattern from a variable');
        break;
      }
      case 'BinaryExpression':
        if (/^[!=]==?$/.test(n.operator) && !constant(n.left) && !constant(n.right) && SECRET.test(nameOf(n.left)) && SECRET.test(nameOf(n.right))) add('timing', n, 'compares secrets without timingSafeEqual');
        break;
      case 'Property':
        if (!n.computed && nameOf(n.key) === 'rejectUnauthorized' && n.value.value === false) add('tls', n, 'certificate checks turned off');
        if (!n.computed && nameOf(n.key) === 'checkServerIdentity' && /Function/.test(n.value.type) && src.slice(n.value.start, n.value.end).length < 40) add('tls', n, 'any certificate is good for any host');
        if (!n.computed && nameOf(n.key) === 'dangerouslySetInnerHTML') add('xss', n, 'markup from a variable');
        break;
    }
  }, null, null);
  return null;
}

async function run(dir, reveal = false) {
  if (!available()) throw new Error('the scanner needs acorn, which this Node does not expose');
  const hits = [], regexes = [], skipped = [];
  const list = files(path.resolve(dir), skipped);
  for (const f of list) { const bad = scanFile(f, hits, regexes, reveal); if (bad) skipped.push(bad); }
  const seen = new Set();
  const unique = regexes.filter((r) => { const k = r.source + '/' + r.flags; if (seen.has(k)) return false; seen.add(k); return true; });
  await time(unique, (m) => {
    const r = unique[m.found];
    const how = m.exponent === Infinity ? 'did not finish in 3 s' : `${m.ms.toFixed(0)} ms at ${m.len} characters, power ${m.exponent.toFixed(1)}`;
    hits.push({ kind: 'redos', file: r.file, line: r.line, why: `measured: ${how}`, text: `/${r.source.slice(0, 90)}/ on ${JSON.stringify(m.head.slice(0, 20))} + ${JSON.stringify(m.unit.slice(0, 20))} repeated + ${JSON.stringify(m.tail)}` });
  });
  const pkg = path.join(path.resolve(dir), 'package.json');
  if (fs.existsSync(pkg)) {
    let scripts = {};
    try { scripts = JSON.parse(fs.readFileSync(pkg, 'utf8')).scripts || {}; } catch (e) { skipped.push(`${pkg}: ${e.message}`); }
    for (const k of ['preinstall', 'install', 'postinstall']) if (scripts[k]) hits.push({ kind: 'install', file: pkg, line: 1, why: `${k} script`, text: String(scripts[k]).slice(0, 110) });
  }
  hits.sort((x, y) => RANK.indexOf(x.kind) - RANK.indexOf(y.kind) || (x.from ? 0 : 1) - (y.from ? 0 : 1) || x.file.localeCompare(y.file) || x.line - y.line);
  return { hits, skipped, files: list.length, regexes: unique.length };
}

function main(dir, reveal) {
  run(dir, reveal).then((r) => {
    let kind = '';
    for (const h of r.hits) {
      if (h.kind !== kind) { kind = h.kind; console.log(`\n${kind}`); }
      console.log(`  ${path.relative(path.resolve(dir), h.file) || path.basename(h.file)}:${h.line}  ${h.why}${h.from ? `, from the parameter ${h.from}` : ''}\n      ${h.text}`);
    }
    console.log(`\n${r.files} files, ${r.regexes} regexes timed, ${r.hits.length} leads`);
    for (const s of r.skipped) console.log(`not read: ${s}`);
    process.exit(0);
  }).catch((e) => { console.error(e && e.stack || e); process.exit(1); });
}

module.exports = { run, main };
