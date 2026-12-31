'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const probe = require('../lib/probe');
const { instrument, Table } = require('../lib/instrument');
const detect = require('../lib/detect');
const oracle = require('../lib/oracles');
const guided = require('../lib/guided');
const { generate, pumps, risky, aim } = require('../lib/regexgen');
const { makeRng } = require('../lib/rng');
const { Mutator } = require('../lib/mutate');
const report = require('../lib/report');

probe.install();
const { K } = probe;

function both(body) {
  const src = `return (function () {${body}})()`;
  const table = new Table();
  const text = instrument(src, 'x.js', table);
  K.sites = table.sites;
  K.cases = table.cases;
  return { plain: new Function(src)(), inst: new Function(text)(), table, text };
}

test('instrumented code gives the same answers', () => {
  const bodies = [
    'let s = 0; for (let i = 0; i < 10; i++) if (i % 2) s += i; else s -= 1; return s;',
    'let i = 0; do i++; while (i < 5); return i;',
    'let i = 0; while (i < 7) i += 2; return i;',
    'const f = (a, b = a ? 1 : 2) => a && b || 3; return [f(0), f(1), f(1, 0)];',
    'const o = {}; for (const k in { a: 1, b: 2 }) o[k] = k === "a" ? 1 : 2; return o;',
    'switch ("x" + 1) { case "x1": return 1; default: return 2; }',
    'if (1) if (0) return 1; else return 2; return 3;',
    'try { throw new Error("q") } catch (e) { return e.message } finally { }',
    'lab: for (const a of [1, 2, 3]) { for (const b of [1, 2]) { if (a === 2) continue lab; if (b == 2) break; } } return 4;',
    'return [1, 2, 3].map((x) => x > 1 ? { v: x } : null);',
    'class A { #p = 1; has(o) { return #p in o; } get v() { return this.#p; } } const a = new A(); return [a.has(a), a.v];',
    'const a = [3, 1, 2]; a.sort((x, y) => (x, x - y)); return [a, new Array(3).length, new Array(1, 2)];',
    'function f() { "use strict"; return this === undefined; } return f();',
    'return eval("1+1") + Function("a", "return a")(3);',
    'const r = []; for (let i = 0, n = 3; i < n; i++) r.push(() => i); return r.map((f) => f());',
    'let x = null; x ??= 5; x ||= 6; return x /* === */ === 5 ? "y" : "n";',
    'return `${1 < 2 ? `${3}` : 4}`;',
    'async function f() { for await (const x of [1]) return x; } return typeof f().then;',
  ];
  for (const b of bodies) {
    const r = both(b);
    assert.deepStrictEqual(r.inst, r.plain, b);
    assert.strictEqual(r.text.split('\n').length, 1, 'no newline may be added');
  }
});

test('a loop that never ends is stopped from inside', () => {
  const { text } = (() => { const t = new Table(); return { text: instrument('while (true) { try { f(); } catch (e) {} }', 'x.js', t) }; })();
  probe.counts.fill(0);
  probe.begin(30);
  assert.throws(() => new Function('f', text)(() => {}), /stopped by the fuzzer/);
  K.active = false;
  assert.strictEqual(K.hits[0].cat, 'hang');
});

test('an absurd allocation is stopped before it happens', () => {
  const table = new Table();
  const text = instrument('return new Float64Array(n).length', 'x.js', table);
  K.sites = table.sites;
  K.warn = 1e6;
  K.cap = 2e6;
  probe.begin(1000);
  assert.throws(() => new Function('n', text)(2 ** 31), /allocation failed/);
  K.active = false;
  assert.strictEqual(K.hits[0].cat, 'memory');
});

test('comparisons are logged with both operands', () => {
  const text = instrument('return a === "MAGIC" || b > 513', 'x.js', new Table());
  probe.startLog();
  new Function('a', 'b', text)('input', 7);
  const pairs = probe.stopLog();
  assert.ok(pairs.some(([x, y]) => x === 'input' && y === 'MAGIC'));
  assert.ok(pairs.some(([x, y]) => x === 7 && y === 513));
});

test('operand replacement writes the wanted value over the old one', () => {
  const bytes = Uint8Array.from([1, 2, 0, 7, 0, 9]);
  const out = guided.replacements(bytes, [[7, 513]]).map((x) => Buffer.from(x).toString('hex'));
  assert.ok(out.includes('010200010209'), 'u16 big endian');
  const text = guided.replacements(Buffer.from('k=input'), [['input', 'MAGIC']]).map((x) => Buffer.from(x).toString());
  assert.ok(text.includes('k=MAGIC'));
});

test('shell position, not presence', () => {
  const bad = ['convert a;fzcanary;', 'x $(fzcanary)', 'x "`fzcanary`"', 'x\nfzcanary', 'fzcanary -v', "x '';fzcanary", 'x "a" && fzcanary'];
  const good = ["x 'a;fzcanary'", 'x "a;fzcanary"', 'x a\\;fzcanary', 'x fzcanary', "x '$(fzcanary)'", 'x \\$(echo'];
  for (const c of bad) assert.ok(detect.shellInjected(c), c);
  for (const c of good) assert.ok(!detect.shellInjected(c), c);
});

test('cmd.exe reads quotes its own way', () => {
  for (const c of ["x 'a&fzcanary&'", 'x a & fzcanary', 'x "a" | fzcanary', 'x "\\"&fzcanary"']) assert.ok(detect.cmdInjected(c), c);
  for (const c of ['x "a&fzcanary"', 'x a^&fzcanary', 'x fzcanary', "x '$(fzcanary)'", 'x \\"&fzcanary']) assert.ok(!detect.cmdInjected(c), c);
});

test('what was reported already is recognised across versions', () => {
  const fs = require('fs');
  const file = path.join(require('os').tmpdir(), `fz-reported-${process.pid}.txt`);
  fs.writeFileSync(file, '# note\n@a/lib | hang | decodeAll | sent\n');
  const list = report.reported(file);
  fs.unlinkSync(file);
  const f = { category: 'hang', signature: 'hang @ index.cjs:261', stack: '    at In.decodeAll (<@a/lib>/index.cjs:261:1)', packages: ['@a/lib@5.0.1'] };
  assert.strictEqual(report.already(list, f), 'sent');
  assert.strictEqual(report.already(list, { ...f, packages: ['b@5.0.1'] }), undefined);
  assert.strictEqual(report.already(list, { ...f, category: 'stack' }), undefined);
});

test('code position, not presence', () => {
  for (const c of ['fzcanary()', 'var a = ""+fzcanary()+""', 'x[fzcanary]', '`${fzcanary()}`']) assert.ok(detect.codeInjected(c), c);
  for (const c of ['"fzcanary()"', 'a.fzcanary', '({ fzcanary: 1 })', '// fzcanary()', 'fzcanary(((']) assert.ok(!detect.codeInjected(c), c);
});

test('paths count only when they leave the root', () => {
  const root = path.resolve('some', 'root');
  assert.ok(detect.pathEscapes('../fzcanary', root));
  assert.ok(detect.pathEscapes(path.join(root, '..', 'fzcanary'), root));
  assert.ok(detect.pathEscapes(path.join(root + '2', 'fzcanary'), root));
  assert.ok(!detect.pathEscapes('a/fzcanary', root));
  assert.ok(!detect.pathEscapes('a/../fzcanary', root));
  assert.ok(!detect.pathEscapes('../other', root));
  const tmp = require('os').tmpdir();
  for (const p of ['app-17-fzcanary', 'app-17-..fzcanary', ...(path.sep === '/' ? ['app-17-\\..\\fzcanary'] : [])]) assert.ok(!detect.pathEscapes(path.join(tmp, p), root), p);
  for (const p of [path.join(tmp, 'fzcanary'), path.join(tmp, 'x', 'app-fzcanary'), path.join(tmp, 'app-', '..', '..', 'fzcanary'), `${tmp}/../app-fzcanary`]) assert.ok(detect.pathEscapes(p, root), p);
});

test('a prototype from the input is told from an honest one', () => {
  const none = new WeakSet();
  assert.ok(detect.graftedProto({ a: Object.setPrototypeOf({}, { isAdmin: true }) }, none));
  class Point { constructor() { this.x = 1; } }
  for (const v of [{}, [], Object.create(null), new Point(), new Map([['a', {}]]), { d: new Date(), b: Buffer.alloc(1) }]) assert.strictEqual(detect.graftedProto(v, none), null);
});

test('the same complaint about another input is the same finding', () => {
  const said = (v) => { try { require('fs').readFileSync(v); } catch (e) { return oracle.normalize(e.message); } return null; };
  assert.strictEqual(said('{"a""a":1,"b\0c'), said("x'y\0"));
  assert.notStrictEqual(said('a\0'), said(undefined));
});

test('rejections are not bugs and bugs are not rejections', () => {
  const c = (e, g) => oracle.classify(e, g);
  assert.strictEqual(c(new RangeError('Maximum call stack size exceeded')), 'stack');
  assert.strictEqual(c(new RangeError('Invalid array length')), 'alloc');
  assert.strictEqual(c(new RangeError('Invalid typed array length: 12')), 'throw');
  assert.strictEqual(c(new RangeError('Invalid typed array length: 4000000000')), 'alloc');
  assert.strictEqual(c(new RangeError('Invalid typed array length: 4000000000'), true), 'throw');
  assert.strictEqual(c(new TypeError("Cannot read properties of undefined (reading 'x')")), 'internal');
  assert.strictEqual(c(new TypeError('expected a string')), 'throw');
});

test('one recursive bug, one signature', () => {
  const at = (lines) => ({ constructor: RangeError, message: 'Maximum call stack size exceeded', stack: 'RangeError: x\n' + lines.map((l) => `    at ${l[0]} (/lib/a.js:${l[1]}:1)`).join('\n') });
  const sig = (lines) => oracle.signature(at(lines), () => true, { recursion: true });
  const deep = (k) => Array.from({ length: 24 }, (_, i) => (i + k) % 2 ? ['decode', 10 + k] : ['item', 20 + k]);
  assert.strictEqual(sig(deep(0)), sig(deep(1)));
});

test('pollution is seen and undone', () => {
  const snap = oracle.snapshot();
  Object.prototype.fz = 1;
  Object.defineProperty(Object, 'hidden', { value: 1, configurable: true });
  const d = oracle.diff(snap);
  oracle.restore(snap, d);
  assert.deepStrictEqual(d.map((x) => x.where).sort(), ['Object', 'Object.prototype']);
  assert.strictEqual({}.fz, undefined);
  assert.strictEqual(oracle.diff(snap).length, 0);
});

test('growth needs both size and agreement', () => {
  const runs = (f) => [1024, 2048, 4096, 8192, 16384].map((len) => ({ len, ms: f(len), total: 0, hot: '' }));
  assert.ok(guided.growth(runs((n) => n * n / 1e6)).exponent > 1.9);
  assert.strictEqual(guided.growth(runs((n) => n / 100)), null);
  assert.strictEqual(guided.growth(runs((n) => n * n / 1e9)), null, 'quadratic but too small to matter');
  const timed = (...ms) => ms.map((x, i) => ({ len: 1024 << i, ms: x, total: 5 }));
  const busy = [timed(1.6, 14.8, 30.9, 177.8, 496.1), timed(1.5, 10.1, 92, 121.4, 416), timed(1.6, 10.9, 48, 119.3, 410.8)];
  assert.ok(busy.every((x) => guided.growth(x) === null));
  assert.ok(guided.growth(guided.least(busy)).exponent > 1.7, 'what a busy machine adds is left out');
  assert.strictEqual(guided.growth(guided.least([timed(10, 20, 40, 160, 640), timed(10, 80, 60, 80, 160), timed(10, 20, 40, 80)])), null, 'a size that not every try reached does not count');
});

test('strings made from a regex match it', () => {
  const r = makeRng(1);
  for (const re of [/^#EXTINF:([0-9.]*)?,/, /(\d{4})-(\d\d)/, /^[a-z_$][\w$]*=/i, /<(a|b|script)[^>]*>/]) {
    const out = generate(re.source, r, 5);
    assert.ok(out.length && out.every((s) => re.test(s)), String(re));
  }
  assert.ok(pumps('^(a+)+$', r).some(([, u]) => /^a+$/.test(u)));
  assert.deepStrictEqual(pumps('^data:(.*?),(.*?)(?:#(.*))?$', r)[0], ['data:', ',']);
  assert.ok(!pumps('^([^,]*),$', r).some(([, u]) => u === ','));
});

test('a regex attack goes where the input reaches the regex', () => {
  const r = makeRng(1);
  assert.ok(risky('\\s+$') && risky('^(a+)+$') && risky('^[^\\s-_](?!.*?[-_]{2,})(.*)[^\\s-_]$'));
  assert.ok(!risky('^\\s+') && !risky('^abc$') && !risky('^[a*+]+$'));
  assert.deepStrictEqual(pumps('\\x1b[[;]*(?:;\\d*)*m', r)[0], ['\x1b', ';']);
  const plans = aim(Buffer.from('{"headers":{"x-for":"a, b"}}'), 'a, b', ' *, *', r, true);
  assert.ok(plans.length);
  for (const p of plans) {
    const sent = JSON.parse(Buffer.concat([p.head, p.unit, p.unit, p.tail]).toString());
    assert.ok(sent.headers['x-for'].includes(p.unit.toString()));
  }
  const quoted = aim(Buffer.from('["a\\nb"]'), 'a\nb', '\\n+x', r, true)[0];
  assert.ok(JSON.parse(Buffer.concat([quoted.head, quoted.unit, quoted.unit, quoted.tail]).toString())[0].includes('\n\n'));
  const value = aim(Buffer.from('{"headers":{"x-for":"x"}}'), 'x', ' *, *', r, true)[0];
  assert.strictEqual(JSON.parse(Buffer.concat([value.head, value.unit, value.tail]).toString()).headers['x-for'], value.unit.toString() + '!');
  assert.deepStrictEqual(aim(Buffer.from('abc'), 'zzz', 'z+y', r), []);
});

test('a long repeated argument is written as a repeat', () => {
  const src = require('../lib/sequence').source(Buffer.from('\nlookup ' + 'h'.repeat(5000) + '.js'));
  assert.match(src, /call\("lookup", "h"\.repeat\(5000\) \+ "\.js"\);/);
});

test('resize keeps a length field true', () => {
  const m = new Mutator(makeRng(3), { user: [], auto: [] }, 4096);
  const resize = require('../lib/mutate').OPS.find(([n]) => n === 'resize')[1];
  let kept = 0;
  for (let i = 0; i < 300; i++) {
    const a = [4, 1, 2, 3, 4];
    if (resize(a, { r: m.r, m }) && a[0] === a.length - 1 && a.length > 5) kept++;
  }
  assert.ok(kept > 20, `${kept} of 300`);
});

test('nothing in a report says where it was found', () => {
  const dir = path.join(path.sep, 'home', 'someone', 'clones', 'lib');
  const text = report.tidy(`at f (${path.join(dir, 'src', 'a.js')}:1:2)\nat g (/home/someone/other/b.js:3:4)`, [{ dir, name: 'lib' }]);
  assert.ok(!/someone/.test(text), text);
  assert.match(text, /<lib>\/src\/a\.js:1:2/);
  assert.strictEqual(report.tidy('    at f (<@a/lib>/index.cjs:2:1)', []), '    at f (<@a/lib>/index.cjs:2:1)');
  const own = path.join(__dirname, '..', 'targets', 'example.js');
  const code = report.tidy(`require(${JSON.stringify(own)})`, [], true, path.join(__dirname, '..', 'fuzz-out', 'x', 'findings', 'y'));
  assert.strictEqual(code, 'require("../../../../targets/example.js")');
  assert.strictEqual(report.frames('Error: here\n    at f (<fuzz>/lib/probe.js:1:1)\n    at g (<lib>/a.js:1:1)\n    at h (node:internal/x:1:1)'), '    at g (<lib>/a.js:1:1)');
});

test('SQL outside of strings and comments', () => {
  const { sqlInjected } = require('../lib/stubs');
  for (const q of ["SELECT '' OR fzcanary--'", 'SELECT 1; fzcanary', "SELECT 'a\\'' OR fzcanary"]) assert.ok(sqlInjected(q), q);
  for (const q of ["SELECT 'fzcanary'", "SELECT 'it''s fzcanary'", 'SELECT `fzcanary`', 'SELECT 1 -- fzcanary', "SELECT 'a\\' OR fzcanary'"]) assert.ok(!sqlInjected(q), q);
});

test('the ways to write one address', () => {
  const { address } = require('../lib/semantic');
  for (const s of ['0x7f.1', '0177.0.0.1', '127.1', '2130706433', '::ffff:127.0.0.1', '::ffff:7f00:1']) assert.strictEqual(address(s), '127.0.0.1', s);
  for (const s of ['localhost', 'a.b', '', '999.1.1.1', ' 127.0.0.1']) assert.strictEqual(address(s), null, s);
});

test('only the rules a name calls for', () => {
  const { rulesFor } = require('../lib/semantic');
  const names = (p, f) => rulesFor(p, f).map((x) => x.name);
  assert.deepStrictEqual(names('lodash', 'escapeRegExp'), ['regexpEscape']);
  assert.deepStrictEqual(names('shell-escape', 'default'), ['shellQuote']);
  assert.deepStrictEqual(names('he', 'unescape'), []);
  assert.deepStrictEqual(names('hjson', 'parse'), []);
  assert.ok(names('validator', 'isEmail').includes('oneLine'));
  assert.ok(names('ip', 'isPrivate').includes('samePlace'));
});

test('a request the way a middleware sees it', async () => {
  const web = require('../lib/web');
  const out = await web.call((req, res) => { res.setHeader('X-A', req.headers.a); res.end(req.url); }, Buffer.from('GET /p HTTP/1.1\nHost: h\nA: b\n\n'));
  assert.deepStrictEqual([out.status, out.headers['x-a'], out.body], [200, 'b', '/p']);
  for (const line of ['T ../x HTTP/1.1', 'GET ../x HTTP/1.1', 'GET /x', 'GET /x HTTP/2.0', 'CONNECT h:80 HTTP/1.1']) {
    await assert.rejects(async () => web.call((req, res) => res.end(), Buffer.from(`${line}\nHost: h\n\n`)), line);
  }
  await assert.rejects(async () => web.call((req, res) => res.end(), Buffer.from('GET /x HTTP/1.1\n\n')));
  await web.call((req, res) => res.end(), Buffer.from('GET /x HTTP/1.0\n\n'));
  assert.ok(web.takesRequest((req, res, next) => {}));
  assert.ok(!web.takesRequest((text, opts) => {}));
});

test('a request that a server of Node turns down is not a request here', async () => {
  const http = require('http');
  const net = require('net');
  const { readRequest } = require('../lib/web');
  const server = http.createServer((req, res) => res.end('fine'));
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const served = (text) => new Promise((ok) => {
    let out = '';
    const s = net.connect(server.address().port, '127.0.0.1');
    s.write(text.replace(/\n/g, '\r\n').replace('\r\n\r\n', '\r\nConnection: close\r\n\r\n'), 'latin1');
    s.setTimeout(5000, () => s.destroy()).on('data', (d) => { out += d; }).on('error', () => {}).on('close', () => ok(out.endsWith('fine\r\n0\r\n\r\n') || out.endsWith('fine')));
  });
  const ask = (line, ...headers) => [line, 'Host: h', ...headers].join('\n') + '\n\n';
  const texts = [
    ask('GET /go//\xadx HTTP/1.1'), ask('GET /\x7f HTTP/1.1'), ask('GET x+y://a/ HTTP/1.1'), ask('GET http://a/ HTTP/1.1'), ask('GET /a HTTP/1.1', 'A: b'),
    ...['A', ': b', 'A b: c', 'A: \x01', 'A: \xe9', 'A:', 'Content-Length: x', 'Content-Length:', 'Content-Length: 0', 'Content-Length: 0\nContent-Length: 0', 'Expect: x', 'Transfer-Encoding: chunked\nContent-Length: 3'].map((h) => ask('GET / HTTP/1.1', h)),
  ];
  try {
    for (const text of texts) {
      let taken = true;
      try { readRequest(Buffer.from(text, 'latin1')); } catch (e) { taken = false; }
      assert.strictEqual(taken, await served(text), JSON.stringify(text));
    }
  } finally { server.close(); }
});

test('a way out of the code around a mark, wherever it lands', () => {
  const { escapes } = require('../lib/follow');
  const { codeInjected } = require('../lib/detect');
  for (const src of ['f({a:"zqmk"});', 'f({zqmk:1});', 'x = [`${a} zqmk`]', 'g(function () { zqmk });', 'v = o.zqmk', '// zqmk\nh()', "eval('(function(){ zqmk })')"]) {
    const at = src.indexOf('zqmk');
    assert.ok(escapes(src, at).some((p) => codeInjected(src.slice(0, at) + p + src.slice(at + 4))), src);
  }
});

test('paths that leave the machine', () => {
  const { remote } = require('../lib/detect');
  for (const p of ['//host/share', '\\\\host\\share\\f', '\\\\.\\pipe\\x', 'CON', 'a/con.txt', 'nul:']) assert.ok(remote(p), p);
  assert.ok(remote(new URL('file://host/share/f')));
  for (const u of ['file:///home/a/b.mjs', 'file:///C:/a/b.mjs']) assert.ok(!remote(new URL(u)), u);
  for (const p of ['/a/b', 'a//b', './con/x', 'console.txt', 'C:\\a\\b', '../x']) assert.ok(!remote(p), p);
});

test('a program is read the way it is written down', () => {
  const q = require('../lib/sequence');
  const steps = q.parse(Buffer.from('set a\t{"b":1}\nnot a name!\nend\npush %x\x1cy\t$0\t@\t&peek'));
  assert.deepStrictEqual(steps.map((s) => s.name), ['set', 'not', 'end', 'push']);
  assert.deepStrictEqual(steps[3].args.map((a) => a.kind), ['bytes', 'back', 'self', 'cb']);
  assert.strictEqual(steps[3].args[0].v.toString(), 'x\ny');
  const log = [];
  const o = { peek: () => log.push('peek'), set: (k, v) => { log.push(k, v.b); return o; }, end: () => { throw new Error('closed'); }, push: (b, r, me, f) => { log.push(String(b), r, me === o); f(); return 'done'; } };
  const out = q.play(o, steps, () => () => {});
  assert.deepStrictEqual([...out], ['this', undefined, undefined, 'done']);
  assert.deepStrictEqual(log, ['a', 1, 'x\ny', 'this', true, 'peek']);
  assert.ok(!Object.keys(out).includes('object'));
  new (require('vm').Script)(`async () => { let o; ${q.source(Buffer.from('set a\t{"b":1}\npush %x\t$0\t@\t&end'))} }`);
});

test('a word of ours in every text, and only there', () => {
  const q = require('../lib/sequence');
  const [s] = q.marked(q.parse(Buffer.from('set a\t{"b":["c",1]}\t7\t%z')), '#');
  assert.deepStrictEqual(s.args.map((a) => Buffer.isBuffer(a.v) ? a.v.toString() : a.v), ['a#', { b: ['c#', 1] }, 7, 'z#']);
});

test('the bytes that reach a function are found through what decodes them', async () => {
  const { follow, put } = require('../lib/follow');
  const shell = (decode) => async (b) => { try { return [{ kind: 'shell', sink: 'exec', text: `id ${decode(Buffer.from(b).toString())}` }]; } catch (e) { return []; } };
  const got = async (input, decode) => {
    const { inputs, sinks } = await follow(new Uint8Array(Buffer.from(input)), shell(decode), Date.now() + 5000);
    return sinks.length ? inputs.map((b) => { try { return decode(Buffer.from(b).toString()); } catch (e) { return ''; } }) : [];
  };
  const base64 = (s) => Buffer.from(s, 'base64').toString();
  for (const [input, decode] of [
    ['abcd', base64], ['a=616263', (s) => Buffer.from(s.slice(2), 'hex').toString()], ['x=abc', (s) => s.slice(2).split('').reverse().join('')],
    ['{"a":"b"}', (s) => JSON.parse(s).a], [Buffer.from('{"a":"b"}').toString('base64'), (s) => JSON.parse(base64(s)).a],
    ['q=abc', (s) => decodeURIComponent(decodeURIComponent(s.slice(2)))],
  ]) assert.ok((await got(input, decode)).includes(';fzcanary;'), input);
  assert.deepStrictEqual(await got('abc', () => 'fixed'), []);
  assert.deepStrictEqual([...put(Uint8Array.from([0x61, 0x61, 1]), [1, 2], 'bcd')], [0x63, 0x62, 0x63, 0x64, 1]);
});

test('pieces of a format, without knowing which', () => {
  const { pieces } = require('../lib/shape');
  const got = (s) => [...pieces(new Uint8Array(Buffer.from(s)))].map(([k, a, b]) => `${k}=${s.slice(a, b)}`);
  assert.deepStrictEqual(got('[a]\nx = [1, {y: "]"}]'), ['b91=[a]', 'l0|[a=[a]', 'v=[1, {y: "]"}]', 'b91=[1, {y: "]"}]', 'b123={y: "]"}', 'v="]"', 'b34="]"', 'l0|x=x = [1, {y: "]"}]']);
  assert.ok(got('<a b="c"><d>e</d></a>').includes('b60=<d>e</d>'));
  assert.ok(got('#EXT-X-KEY:METHOD=AES').includes('l0|#EXT-X-KEY=#EXT-X-KEY:METHOD=AES'));
});

test('a line from one sample goes into another', () => {
  const { Mutator } = require('../lib/mutate');
  const examples = ['[x]\nmode = "fast"\n', '[y]\nsize = [1, [2]]\n'].map((s) => new Uint8Array(Buffer.from(s)));
  const m = new Mutator(makeRng(1), { user: [], auto: [], examples }, 4096);
  const corpus = { entries: [{ bytes: examples[0], mode: 'p' }], other: () => null };
  const shape = require('../lib/mutate').OPS.find((o) => o[0] === 'shape')[1];
  let both = 0;
  for (let i = 0; i < 2000; i++) {
    const a = Array.from(examples[0]);
    shape(a, { r: m.r, m, corpus });
    if (/^\[x\]\n(.*\n)*size = \[1, \[2\]\]$/m.test(Buffer.from(a).toString())) both++;
  }
  assert.ok(both > 20, `${both}`);
});

test('what changed between two versions, as counters of the new one', () => {
  const { changedLines, map } = require('../lib/changed');
  assert.deepStrictEqual([...changedLines(['a', 'b', 'c'], ['a', 'x', 'c'])], [1]);
  assert.deepStrictEqual([...changedLines(['a', 'b', 'c'], ['z', 'a', 'b', 'c'])], [0]);
  assert.deepStrictEqual([...changedLines(['a', 'if (x) throw e', 'b'], ['a', 'b'])], [1]);

  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-changed-'));
  const put = (v, src) => {
    fs.mkdirSync(path.join(dir, v));
    fs.writeFileSync(path.join(dir, v, 'package.json'), JSON.stringify({ name: 'twice', version: v }));
    fs.writeFileSync(path.join(dir, v, 'index.js'), src);
    return path.join(dir, v, 'index.js');
  };
  const body = (check) => [
    'function size(b) {',
    '  const n = b[0];',
    `  if (${check}) throw new Error('too big');`,
    '  return n;',
    '}',
    'function read(b) { if (b.length) return size(b); return 0; }',
    'function other(b) { return b.length > 3 ? 1 : 2; }',
    'exports.read = read; exports.other = other;',
  ].join('\n');
  put('1.0.0', body('n > b.length'));
  const now = put('2.0.0', body('n > b.length && b[1] !== 7'));
  try {
    const table = new Table();
    instrument(fs.readFileSync(now, 'utf8'), now, table);
    const m = map(path.join(dir, '1.0.0'), new Map([[now, table.files[0].starts]]));
    assert.deepStrictEqual(m.blocks.map((b) => [b.fn, b.line]).sort(), [['size', 1], ['size', 3]]);
    assert.deepStrictEqual(m.roots.map((r) => [r.version, r.oldVersion]), [['2.0.0', '1.0.0']]);
    const dist = new Map(m.files[now].watch.map(([i, d]) => [table.files[0].starts[i], d]));
    const src = fs.readFileSync(now, 'utf8');
    const at = (fn) => dist.get(src.indexOf('{', src.indexOf(`function ${fn}(`)));
    assert.strictEqual(at('size'), 1);
    assert.strictEqual(at('read'), 2);
    assert.strictEqual(at('other'), undefined);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the old version loads as the old version, next to the new one', async () => {
  const { loadOld } = require('../lib/changed');
  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-old-'));
  try {
    for (const v of ['1', '2']) {
      fs.mkdirSync(path.join(dir, v));
      fs.writeFileSync(path.join(dir, v, 'package.json'), JSON.stringify({ name: 'which', version: v }));
      fs.writeFileSync(path.join(dir, v, 'index.js'), `exports.v = ${v};`);
    }
    const target = path.join(dir, 'target.js');
    fs.writeFileSync(target, `const path = require('path');
      let lib;
      module.exports = { setup() { lib = require(path.join(__dirname, '2', 'index.js')); }, run() { return lib.v; } };`);
    const now = require(target);
    now.setup();
    const old = await loadOld(target, [{ now: path.join(dir, '2'), old: path.join(dir, '1') }]);
    assert.deepStrictEqual([now.run(), old.run()], [2, 1]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a hang before the first input of a shorter batch still names its mode', async () => {
  const { Runner } = require('../lib/runner');
  const r = new Runner({ soft: 20, timeout: 100 }, null, () => true);
  r.w = { postMessage() {}, terminate: async () => {} };
  r.beat = new Int32Array(new SharedArrayBuffer(16));
  r.beat[0] = 9;
  r.beat[3] = -1;
  r.cur = new Uint8Array(16);
  const out = await r.batch([{ bytes: new Uint8Array([1]), mode: 'parse|str' }]);
  assert.strictEqual(out.cat, 'hang');
  assert.strictEqual(out.sig, 'hang (parse|str)');
});

test('two readers that only differ in how they hold the same value agree', () => {
  const { difference } = require('../lib/alike');
  class Tag { constructor(tag, value) { this.tag = tag; this.value = value; } }
  class Tagged { constructor(tag, contents) { this.tag = tag; this.contents = contents; } }
  const same = [
    [Buffer.from('ab'), new Uint8Array([97, 98])],
    [new Map([['a', 1], [2, new Map([['x', 3n]])]]), { a: 1, 2: { x: 3 } }],
    [2n ** 64n, 2 ** 64],
    [new Tag(1, 5), new Date(5000)],
    [new Tag(32, 'u'), new Tagged(32, 'u')],
    [[Buffer.from('x'), new Set([1])], [new Uint8Array([120]), [1]]],
  ];
  for (const [a, b] of same) assert.strictEqual(difference(a, b, 0, true), null);
  const apart = [
    [Buffer.from('ab'), new Uint8Array([97, 99])],
    [2n ** 64n - 1n, 2 ** 64],
    [new Tag(32, 'u'), new Tagged(33, 'u')],
    [new Tag(32, 'u'), new Tagged(32, 'v')],
    [new Float32Array([1]), new Uint8Array([0, 0, 128, 63])],
  ];
  for (const [a, b] of apart) assert.ok(difference(a, b, 0, true), `${a} and ${b}`);
  assert.ok(difference(Buffer.from('ab'), new Uint8Array([97, 98]), 0, false));
});

test('a package folder with only exports opens by its path, and a missing one says so', () => {
  const fs = require('fs');
  const os = require('os');
  const packages = require('../lib/packages');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-pkg-'));
  try {
    const at = path.join(dir, 'node_modules', 'onlyexp');
    fs.mkdirSync(at, { recursive: true });
    fs.writeFileSync(path.join(at, 'package.json'), JSON.stringify({ name: 'onlyexp', exports: { '.': { require: './lib/main.cjs' } } }));
    fs.mkdirSync(path.join(at, 'lib'));
    fs.writeFileSync(path.join(at, 'lib', 'main.cjs'), 'exports.ok = 1;');
    assert.throws(() => require(at));
    packages.openDirs();
    assert.strictEqual(require(at).ok, 1);
    const gone = path.join(dir, 'node_modules', 'nothere');
    let err = null;
    try { require(gone); } catch (e) { err = e; }
    assert.deepStrictEqual(packages.missingName(err), { name: gone, path: true, pkg: 'nothere', installed: false });
    assert.deepStrictEqual(packages.missingName(new Error("Cannot find module 'left-pad'")), { name: 'left-pad', installed: false });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('hangs in encoders and debugging aids are kept apart from what reads input', () => {
  const fs = require('fs');
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-aside-'));
  try {
    const put = (id, info) => { fs.mkdirSync(path.join(dir, 'findings', id), { recursive: true }); fs.writeFileSync(path.join(dir, 'findings', id, 'info.json'), JSON.stringify({ reproduces: 'clean', minLength: 3, hex: '616263', ...info })); };
    put('hang-1', { category: 'hang', signature: 'hang @ a', mode: 'Encoder#encode|json' });
    put('hang-2', { category: 'hang', signature: 'hang @ b', mode: 'decode|str' });
    put('complexity-3', { category: 'complexity', signature: 'complexity @ c', mode: 'comment|str' });
    const text = fs.readFileSync(report.write(dir), 'utf8');
    assert.match(text, /1 worth a closer look/);
    assert.match(text, /## 1\. [^\n]+\n\n- id: hang-2/);
    assert.match(text, /reach: encode turns values/);
    assert.match(text, /reach: comment is a debugging aid/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('declaration files give constructor options, argument lists and words', () => {
  const fs = require('fs');
  const os = require('os');
  const typed = require('../lib/types');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-dts-'));
  try {
    fs.writeFileSync(path.join(dir, 'index.d.ts'), [
      '/** a comment with { braces } */',
      "export interface Options { format: 'csv' | 'tsv'; depth?: number; onRow?: (row: string[]) => void }",
      'export declare class Reader<T = any> extends Base { constructor(options: Options); read(text: string): T[]; }',
      'declare class Base { reset(): void; }',
      "export declare function decode(data: Uint8Array, opts?: Partial<More> & { mode?: 'fast' | 'safe' }): unknown;",
      'interface More { maxDepth: number }',
      'export declare const helpers: { parse(s: string, level: 1 | 2): object };',
    ].join('\n'));
    const types = typed.read(dir, {});
    const ctor = typed.argLists(typed.ctorOf(types, 'Reader'), types);
    assert.deepStrictEqual(ctor[0], [{ format: 'csv', depth: 1, onRow: null }]);
    assert.ok(ctor.some((a) => a[0].format === 'tsv'));
    assert.deepStrictEqual(types.classes.get('Reader').methods.map((m) => m.key), ['read', 'reset']);
    const decode = typed.argLists(typed.forName(types, 'decode|args'), types);
    assert.deepStrictEqual(decode[0], [[1, 2, 3], { maxDepth: 1, mode: 'fast' }]);
    assert.ok(decode.some((a) => a[1] && a[1].mode === 'safe'));
    assert.deepStrictEqual(typed.argLists(typed.forName(types, 'helpers.parse|args'), types).map((a) => a[1]), [1, 1, 2]);
    for (const w of ['format', 'csv', 'tsv', 'mode', 'fast', 'safe', 'maxDepth']) assert.ok(typed.words(types).includes(w), w);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a redirect that only lets its own site through stays quiet however its host is spelled', () => {
  const guards = require('../lib/guards');
  const g = { cls: 'link to another site', kind: 'value' };
  const own = (to) => { let u; try { u = new URL(to, 'https://self.invalid/'); } catch (e) { return '/'; } return u.origin === 'https://self.invalid' && to.startsWith('/') ? to : '/'; };
  const loose = (to) => (to.startsWith('/') && !to.startsWith('//') ? to : '/');
  const kept = (f, text) => {
    if (!guards.check(g, text, f(text))) return false;
    const other = guards.elsewhereAs(g, text, f(text));
    return other !== false && (other === null || !!guards.check(g, other, f(other), 'evil.example'));
  };
  for (const t of ['//self.invalid/x', '//sel%66.invalid/x', '//self.inv\talid/x', '//self.invali\nd/self.invalid']) assert.strictEqual(kept(own, t), false, t);
  for (const t of ['/\\evil.example/x', '/\\ev%69l.example/x', '/\\atta\tcker.example/']) assert.strictEqual(kept(loose, t), true, t);
});

test('the comparison hooks look like the built-ins they replace and leave nothing behind', () => {
  const names = ['startsWith', 'endsWith', 'includes', 'indexOf', 'lastIndexOf', 'split'];
  const was = names.map((n) => Object.getOwnPropertyDescriptor(String.prototype, n));
  const text = (f) => Function.prototype.toString.call(f);
  probe.startLog();
  for (const n of names) {
    const f = String.prototype[n];
    assert.notStrictEqual(f, was[names.indexOf(n)].value, n);
    assert.strictEqual(f.name, n);
    assert.strictEqual(f.length, was[names.indexOf(n)].value.length, n);
    assert.strictEqual(text(f), text(was[names.indexOf(n)].value), n);
    assert.strictEqual('prototype' in f, false, n);
    assert.strictEqual(Object.getOwnPropertyDescriptor(String.prototype, n).enumerable, false, n);
  }
  assert.strictEqual('a,b'.split(',').length, 2);
  assert.deepStrictEqual(probe.leftover().filter((x) => x.startsWith('String.')), names.map((n) => `String.prototype.${n}`));
  names.forEach((n, i) => assert.deepStrictEqual(Object.getOwnPropertyDescriptor(String.prototype, n), was[i], n));
  assert.deepStrictEqual(probe.leftover(), []);
  assert.strictEqual(text(Function.prototype.toString), 'function toString() { [native code] }');
});

test('the sink hooks keep the name, length and source of what they wrap', () => {
  const fs = require('fs');
  const cp = require('child_process');
  const real = [fs.readFileSync, cp.execSync, fs.writeFile];
  const before = real.map((f) => [f.name, f.length, Function.prototype.toString.call(f)]);
  detect.install(() => process.cwd());
  assert.deepStrictEqual([fs.readFileSync, cp.execSync, fs.writeFile].map((f, i) => f !== real[i]), [true, true, true]);
  const after = [fs.readFileSync, cp.execSync, fs.writeFile].map((f) => [f.name, f.length, Function.prototype.toString.call(f)]);
  assert.deepStrictEqual(after, before);
  assert.strictEqual(Object.getOwnPropertyDescriptor(fs, 'readFileSync').enumerable, true);
});

test('a repro is judged by what it shows when run on its own', () => {
  const { judge } = require('../lib/check');
  const r = (x) => ({ out: '', err: '', hits: [], code: 0, timedOut: false, ms: 5, ...x });
  const crash = { category: 'crash', message: "TypeError: Cannot read properties of undefined (reading 'length')" };
  assert.strictEqual(judge({ category: 'hang' }, r({ timedOut: true, code: null })).shows, 'yes');
  assert.strictEqual(judge({ category: 'hang' }, r({})).shows, 'no');
  assert.strictEqual(judge({ category: 'hang' }, r({ ms: 2500 }), 1000).shows, 'yes');
  assert.strictEqual(judge(crash, r({ code: 1, err: "file:///x/.check.mjs:5\nTypeError: Cannot read properties of undefined (reading 'length')\n    at f" })).shows, 'yes');
  assert.match(judge(crash, r({ code: 1, err: 'TypeError: pick(...) is not a function' })).why, /stops with TypeError: pick/);
  assert.strictEqual(judge(crash, r({})).shows, 'no');
  assert.strictEqual(judge(crash, r({ code: 1, err: "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'x'" })).shows, 'cannot run');
  assert.strictEqual(judge({ category: 'pollution' }, r({ out: 'result: {}\npolluted: Object.prototype["x"] = 1\n' })).shows, 'yes');
  for (const [to, shows] of [['//fzcanary', 'yes'], ['/\t/fzcanary', 'yes'], ['https:fzcanary', 'yes'], ['/a//fzcanary', 'no'], ['//h/fzcanary', 'no']]) assert.strictEqual(judge({ category: 'redirect' }, r({ out: `HTTP/1.1 302 Found\r\nLocation: ${to}\r\n\r\n` })).shows, shows, to);
  assert.strictEqual(judge({ category: 'proto' }, r({ out: 'result: {}' })).shows, 'runs');
  assert.strictEqual(judge({ category: 'proto' }, r({ code: 1, err: 'RangeError: boom' })).shows, 'stops');
  assert.strictEqual(judge({ category: 'exec' }, r({ hits: ['exec'] })).shows, 'yes');
  assert.strictEqual(judge({ category: 'exec' }, r({ hits: ['path'] })).shows, 'no');
  assert.strictEqual(judge({ category: 'crlf' }, r({ out: 'result: a=\nfzcanary:\n' })).shows, 'yes');
  assert.strictEqual(judge({ category: 'crlf' }, r({ out: 'result: a=%0Afzcanary:\n' })).shows, 'no');
  assert.strictEqual(judge({ category: 'slow' }, r({ timedOut: true, code: null })).shows, 'yes');
  assert.strictEqual(judge({ category: 'diff' }, r({ timedOut: true, code: null })).shows, 'not checked');
  assert.strictEqual(judge({ category: 'proto' }, r({ code: 1, err: 'Error: Access to this API has been restricted\n  code: \'ERR_ACCESS_DENIED\'' })).shows, 'not checked');
});

test('asking whether the input holds a text as it is takes time in line with its length', () => {
  const { K } = require('../lib/probe');
  require('../lib/detect');
  const was = { run: K.run, guess: K.guess };
  K.guess = true;
  try {
    K.run = { input: Buffer.from('{"a":"x\\ty","b":"ls \\"q\\""}'), given: null };
    assert.ok(K.verbatim('x\ty'));
    assert.ok(K.verbatim('ls "q"'));
    assert.ok(!K.verbatim('ls q'));
    K.run = { input: Buffer.from('\\"'.repeat(1 << 17)), given: null };
    const t0 = performance.now();
    assert.ok(!K.verbatim('not there'));
    assert.ok(performance.now() - t0 < 1000);
  } finally { Object.assign(K, was); }
});

test('what a call asks for is read from the source: options, lists, files, choices and callbacks', () => {
  const asks = require('../lib/asks');
  const file = path.join(os.tmpdir(), `fz-asks-${process.pid}.js`);
  fs.writeFileSync(file, `
    const by = { port: 1, pid: 2 };
    function check(o) { if (!o.host) throw new Error('host'); }
    exports.publish = (o, cb) => { check(o); if (!Array.isArray(o.list)) throw 1; for (const x of o.list) x.name.trim(); cb(o['deep-key'].inner); };
    exports.find = (kind, value) => by[kind](value);
    exports.read = (p, cb) => require('fs').exists(p, () => cb());
    exports.Box = class { constructor(o) { this.o = Object.assign({}, o); } open() { return this.o.binary; } put(list) { return list.map((x) => x); } };`);
  try {
    const m = require(file), known = asks.survey([file]);
    const lists = (f) => asks.lists(asks.forCall(f, known));
    assert.deepStrictEqual(lists(m.publish)[0], [{ host: 'localhost', list: [{ name: 'a' }], 'deep-key': { inner: 'a' } }]);
    assert.deepStrictEqual(lists(m.find).map((a) => a[0]), ['port', 'pid']);
    assert.deepStrictEqual(lists(m.read), [['package.json'], ['.']]);
    const told = asks.forClass(m.Box, [['open', m.Box.prototype.open], ['put', m.Box.prototype.put]], known);
    assert.deepStrictEqual(asks.lists(told.ctor), [[{ binary: 'a' }]]);
    assert.deepStrictEqual(asks.lists(told.methods.get('put')), [[['a']]]);
  } finally { fs.rmSync(file, { force: true }); }
});

test('broken JSON is told from good JSON without recursion, exactly as JSON.parse does', () => {
  const { deep, mistake } = require('../lib/json');
  const r = makeRng(3);
  const bits = ['[', ']', '{', '}', ',', ':', '"a"', '"\\u00e9"', '"\\x"', '1', '-0.5e3', '01', 'true', 'nul', ' ', '"', '[]', '{}', '"k":1', '[1,2]', '{"a":[]}'];
  for (let i = 0; i < 20000; i++) {
    const s = Array.from({ length: 1 + r.int(8) }, () => r.pick(bits)).join('');
    let ok = true;
    try { JSON.parse(s); } catch (e) { ok = false; }
    assert.strictEqual(mistake(s) === -1, ok, s);
  }
  const nested = '[[],'.repeat(20000);
  assert.ok(deep(nested));
  assert.ok(!deep('[1,2,[3]]'));
  assert.strictEqual(mistake(`${nested}1${']'.repeat(20000)}`), -1);
  assert.ok(mistake(`${nested}"" ""`) > 0);
});

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-uses-'));
  for (const [name, src] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), src);
  }
  for (const name of ['alpha', 'beta']) {
    fs.mkdirSync(path.join(dir, 'node_modules', name), { recursive: true });
    fs.writeFileSync(path.join(dir, 'node_modules', name, 'package.json'), JSON.stringify({ name, version: '1.0.0' }));
    fs.writeFileSync(path.join(dir, 'node_modules', name, 'index.js'), 'module.exports = () => 1;');
  }
  return dir;
}

test('the calls of a project are read with what it passes, and what it fills in', () => {
  const uses = require('../lib/uses');
  const calls = (src, file = 'a.js') => {
    const dir = project({ [file]: src });
    try { return uses.read(dir).sites.filter((s) => s.holes.length).map((s) => [[...s.pre.map((p) => p.join(' = ')), s.src].join('; '), s.holes.map((h) => h.text)]); }
    finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  const one = (src, want, holes, file) => assert.deepStrictEqual(calls(src, file), [[want, holes]], src);
  one("const { parse: p } = require('alpha'); const O = { deep: true, n: -1 }; app.get('/', (req) => { const { q } = req.query; p(q, O); });", '$0.parse(given[0], { deep: true, n: - 1 })', ['req.query.q']);
  one("import make from 'alpha'; const md = make({ html: true, hl: (x) => x }); export const f = (t) => md.render('# ' + t);", "md = dflt($0)({ html: true, hl: cb }); md.render(('# ' + given[0]))", ['t']);
  one("import { X } from 'alpha'; class S { constructor() { this.x = new X('fixed'); } go(s) { return this.x.run(s, s.length).then((r) => r).catch(() => 0); } }", "x = new $0.X('fixed'); x.run(given[0], given[0].length)", ['s']);
  one("const a = require('alpha'), b = require('beta'); function f(body) { a.use(b).merge({}, JSON.parse(body), a.parse(body)); }".replace(', a.parse(body)', ''), '$0.use($1).merge({}, given[0])', ['JSON.parse(body)']);
  one("let a; a = require('alpha'); function parse(a) { return a(1, x); } function g(x) { a(x || {}, process.env.K, __dirname + '/v'); }", "$0(given[0], undefined, (process.cwd() + '/v'))", ['x']);
  const typed = "import a from 'alpha'; export function f(v: string, n?: number): void { a(v as any, n!); }";
  let strips = true;
  try { require('node:module').stripTypeScriptTypes('let a: 1;'); } catch (e) { strips = false; }
  if (strips) one(typed, 'dflt($0)(given[0], given[1])', ['v', 'n'], 'a.ts');
  else {
    const dir = project({ 'a.ts': typed });
    try { assert.match(uses.read(dir).unread[0].why, /typescript installed/); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  assert.deepStrictEqual(calls("const a = require('alpha'); a('fixed', { x: 1 }); require('./local')(x); JSON.parse(x);"), []);
});

test('a project is read honestly: what is missing, fixed or unreadable is said', () => {
  const uses = require('../lib/uses');
  const dir = project({
    'src/a.js': "const a = require('alpha'); a(1);\nrequire('gone')(x);\nconst b = require('beta');\nb.one(x);\nb.one(x);",
    'src/bad.js': 'const = 1;', 'test/t.js': "require('beta').two(x);", 'src/c.test.js': "require('beta').two(x);", 'dist/b.js': "require('beta').two(x);",
  });
  try {
    const r = uses.read(dir);
    assert.strictEqual(r.files, 1);
    assert.deepStrictEqual(r.unread.map((u) => u.file), ['src/bad.js']);
    assert.deepStrictEqual([...r.missing.keys()], ['gone']);
    assert.deepStrictEqual([...r.fixed.keys()], ['alpha']);
    assert.deepStrictEqual(r.sites.map((s) => [s.name, s.as, s.places.map((p) => p.line)]), [['beta', 'one(src/a.js:4)', [4, 5]]]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('what the project fills in goes where the call has it', async () => {
  const uses = require('../lib/uses');
  const site = { mods: [{ spec: 'm' }], pre: [['k', '$0.make(2)']], src: 'k(given[0], cb, [given[1]])', callee: 'k', waits: false, holes: [{ kind: 'text' }, { kind: 'any' }] };
  const call = await uses.compile(site, [{ make: (n) => (a, f, b) => [n, a, typeof f, b] }]);
  assert.deepStrictEqual(call(uses.given(site, 'args', Buffer.from('[{"x":1},{"y":2}]')), () => {}), [2, '{"x":1}', 'function', [{ y: 2 }]]);
  assert.deepStrictEqual(uses.given(site, 'multi', Buffer.from('one')), ['one', 'one']);
  assert.throws(() => uses.given(site, 'args', Buffer.from('3')), /not an argument list/);
  assert.deepStrictEqual(uses.siteOf([{ as: 'f(a.js:1)' }, { as: 'f(a.js:1:9)' }], 'f(a.js:1:9)@win32|str'), { as: 'f(a.js:1:9)' });
});

test('what a function is for goes aside, and the same reach by another way does not', () => {
  const { aside } = require('../lib/report');
  const hex = (t) => Buffer.from(t).toString('hex');
  const code = (mode, input, ran, more) => aside({ category: 'code', mode, hex: hex(input), message: `vm.Script evaluates: ${ran}`, ...more });
  assert.match(code('new VM|seq', 'run fzcanary()//', 'fzcanary()//'), /what run is for/);
  assert.match(code('NodeVM.code|args', '["fzcanary",{}]', '(function (exports, require) { fzcanary\n});'), /what code is for|what NodeVM/);
  assert.match(code('default|str', '${fzcanary()}', 'return function(obj) { __p += (fzcanary()) }', { target: 'lodash.template' }), /template/);
  assert.strictEqual(code('parse|str', 'fzcanary()//', 'fzcanary()//'), null);
  assert.strictEqual(code('run|str', 'a";fzcanary()//', 'var x = "a";fzcanary()//"'), null);
  assert.strictEqual(code('new VM|seq', 'run fzcanary()//', 'fzcanary()//', { called: { outside: true } }), null);
  const exec = (input, ran) => aside({ category: 'exec', mode: 'default|multi', hex: hex(input), message: `child_process.exec would run: ${ran}` });
  assert.match(exec('/\0fzcanary', 'fzcanary /'), /name of the program/);
  assert.match(exec('/\0\'&fzcanary\'', '^"&fzcanary^^" /'), /name of the program/);
  assert.strictEqual(exec('&fzcanary', 'git log &fzcanary'), null);
});

test('a line for cmd.exe is read by its own rules, and one for sh by the others', () => {
  const { spawnSync } = require('child_process');
  const asked = (file, args) => {
    const r = spawnSync(process.execPath, ['-e', `
      const { K, install } = require('./lib/probe'); const cp = require('child_process');
      K.run.input = Buffer.from('fzcanary'); install(); require('./lib/detect').install(() => [process.cwd()]); K.armed = true;
      try { cp.spawnSync(${JSON.stringify(file)}, ${JSON.stringify(args)}); } catch (e) {}
      process.stdout.write(K.hits.map((h) => h.cat).join());`], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
    return r.stdout;
  };
  assert.strictEqual(asked('cmd.exe', ['/d', '/s', '/c', '". ^"^&fzcanary^""']), '');
  assert.strictEqual(asked('cmd.exe', ['/d', '/s', '/c', '"echo a & fzcanary"']), 'cmd');
  assert.strictEqual(asked('sh', ['-c', 'echo "$(fzcanary)"']), 'exec');
  assert.strictEqual(asked('sh', ['-c', 'echo "$1"', 'sh', '; fzcanary']), '');
  assert.strictEqual(asked('git', ['-c', '; fzcanary']), '');
});

const ROOT = path.join(__dirname, '..');
const SOURCES = ['fuzz.js', ...fs.readdirSync(path.join(ROOT, 'lib')).filter((f) => f.endsWith('.js')).map((f) => `lib/${f}`)];

test('what was not tried goes to the report, without the paths of the disk', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-gaps-'));
  const said = ["not opened: some/x.js (Cannot find package 'y' imported from /home/some one/app/no), some/z.js (it acts)", "not opened: a (Cannot find module 'C:\\Users\\Some One\\a.js')"].map(report.unplaced);
  assert.deepStrictEqual(said, ["not opened: some/x.js (Cannot find package 'y' imported from <path>), some/z.js (it acts)", "not opened: a (Cannot find module '<path>')"]);
  fs.writeFileSync(path.join(dir, 'gaps.json'), JSON.stringify(said));
  assert.match(fs.readFileSync(report.write(dir), 'utf8'), /## What was not tried\n\n- not opened: some\/x\.js/);
  fs.rmSync(dir, { recursive: true });
});

test('nothing a package asks of fs is written, whatever functions this Node has', { timeout: 60000 }, () => {
  const r = require('child_process').spawnSync(process.execPath, ['-e', `
    const { setTimeout } = globalThis;
    const fs = require('fs'), path = require('path'), { rmSync } = fs;
    const box = fs.mkdtempSync(path.join(require('os').tmpdir(), 'fz-box-'));
    const keep = path.join(box, 'keep'), spare = path.join(box, 'spare');
    fs.writeFileSync(keep, 'keep');
    fs.mkdirSync(spare);
    const { writeFileSync } = fs;
    fs.madeUpSync = (p) => writeFileSync(p, 'x');
    fs.madeUp = (p, cb) => { writeFileSync(p, 'x'); setImmediate(cb); };
    fs.promises.madeUp = async (p) => writeFileSync(p, 'x');
    const { K, install } = require('./lib/probe');
    install();
    require('./lib/detect').install(() => [box]);
    process.on('uncaughtException', () => {});
    const seen = () => { K.armed = false; const s = fs.readdirSync(box).map((f) => { const t = fs.statSync(path.join(box, f)); return [f, t.size, t.mode, t.isFile() && t.mtimeMs].join(); }).sort().join(' '); K.armed = true; return s; };
    (async () => {
      const was = seen(), wrote = [];
      for (const [where, o] of [['fs', fs], ['fs.promises', fs.promises]]) for (const name of Object.keys(o)) {
        if (typeof o[name] !== 'function' || /watch/i.test(name)) continue;
        const to = path.join(box, 'new');
        for (const args of [[to], [to, 'text'], [keep], [keep, to], [keep, 'text'], [spare], [spare, { recursive: true }], [to, 'w'], [keep, 0o444], [keep, 1, 1], [{ dest: to, sync: true }]]) {
          try {
            const x = /^[A-Z]/.test(name) ? new o[name](...args) : o[name](...args, ...(where === 'fs' && !/Sync$/.test(name) ? [() => {}] : []));
            if (x && x.on) x.on('error', () => {});
            if (x && x.then) await Promise.race([x.catch(() => {}), new Promise((ok) => setTimeout(ok, 50))]);
            if (x && typeof x.write === 'function') x.write('hello');
          } catch (e) {}
        }
        await new Promise((ok) => setTimeout(ok, 5));
        if (seen() !== was) { wrote.push(where + '.' + name); break; }
      }
      require('v8').writeHeapSnapshot(path.join(box, 'heap'));
      process.report.writeReport(path.join(box, 'report'));
      if (seen() !== was) wrote.push('a snapshot');
      K.armed = false;
      rmSync(box, { recursive: true, force: true });
      process._rawDebug('wrote: ' + (wrote.join() || 'nothing'));
      process.exit();
    })();`], { cwd: ROOT, encoding: 'utf8' });
  assert.match(r.stderr, /^wrote: nothing$/m, r.stderr);
});

test('no two workers write down what they run in the same file', () => {
  const threads = require('worker_threads');
  const { Worker } = threads, at = require.resolve('../lib/runner'), was = require.cache[at], given = [];
  threads.Worker = class extends require('events') { constructor(file, o) { super(); given.push(o.workerData.journal); setImmediate(() => this.emit('message', { ready: true })); } };
  delete require.cache[at];
  try {
    const { Runner } = require('../lib/runner');
    const r = new Runner({ maxLen: 64, mem: 128, journal: 'run' }, null, () => true);
    r.make();
    r.make();
  } finally { threads.Worker = Worker; if (was) require.cache[at] = was; else delete require.cache[at]; }
  assert.strictEqual(new Set(given).size, 2, String(given));
});

test('the source writes nowhere but the output folder, and opens no socket', () => {
  const { parse, walk } = require('../lib/instrument');
  const WRITES = /^(writeFile|appendFile|mkdir|mkdtemp|rm|rmdir|unlink|rename|copyFile|cp|symlink|link|truncate|ftruncate|chmod|chown|utimes|open|createWriteStream)(Sync)?$/;
  const NETWORK = new Set(['net', 'http', 'https', 'http2', 'tls', 'dgram', 'dns', 'cluster', 'undici', 'ws']);
  const known = {
    'fuzz.js': ["path.join(this.o.out, 'changed.json')", "path.join(this.o.out, 'reach.json')", "path.join(o.out, 'gaps.json')", "path.join(this.o.out, 'status.txt')", "path.join(this.o.out, 'throws.log')", "path.join(this.o.out, 'findings.log')", "path.join(this.o.out, '.fatal-modes')",
      'dir', "path.join(dir, 'input.bin')", "path.join(dir, 'min.bin')", "path.join(dir, 'info.json')", "path.join(dir, this.o.auto ? 'repro.mjs' : 'repro.js')", "path.join(dir, `repro-${as.replace(/[^\\w.-]+/g, '_')}.mjs`)", "path.join(dir, 'repro-chain.mjs')",
      'file', "path.join(o.out, 'findings')", "path.join(o.out, 'calls.json')", 'path.join(this.o.out, files.FOLDER)', 'path.dirname(out)', 'out'],
    'lib/check.js': ['copy', 'input', 'x', "path.join(dir, 'test.mjs')", "path.join(dir, 'info.json')"],
    'lib/corpus.js': ['d', 'path.join(d, hash)'],
    'lib/deps.js': ["path.join(out, 'report.md')", "path.join(out, 'report.sarif')", 'out'],
    'lib/files.js': ['dir', 'file', 'old'],
    'lib/report.js': ['file', "path.join(dir, 'report.sarif')"],
    'lib/runner.js': ['journal'],
    'lib/worker.js': ['opt.journal'],
  };
  const parts = {
    'lib/auto.js': { net: ['Server'] }, 'lib/guards.js': { net: ['isIP', 'isIPv4', 'isIPv6'] }, 'lib/semantic.js': { net: ['isIP', 'isIPv4', 'isIPv6'] },
    'lib/web.js': { http: ['METHODS', 'IncomingMessage', 'ServerResponse'] },
  };
  for (const file of SOURCES) {
    const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
    const ast = parse(src);
    const bound = new Map();
    const text = (n) => src.slice(n.start, n.end);
    const asks = (n) => n && n.type === 'CallExpression' && n.callee.name === 'require' && n.arguments[0] && NETWORK.has(String(n.arguments[0].value).replace(/^node:/, '').split('/')[0]) ? String(n.arguments[0].value).replace(/^node:/, '') : null;
    walk(ast, (n, parent) => {
      const name = asks(n);
      if (!name || file === 'lib/detect.js') return;
      assert.ok(parts[file] && parts[file][name], `${file} loads ${name}`);
      assert.ok(parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier', `${file} uses ${name} in a way this test cannot follow`);
      bound.set(parent.id.name, name);
    }, null, null);
    walk(ast, (n, parent, key) => {
      if (n.type === 'Identifier' && bound.has(n.name) && !(parent.type === 'VariableDeclarator' && key === 'id') && !(parent.type === 'MemberExpression' && key === 'property' && !parent.computed)) {
        assert.ok(parent.type === 'MemberExpression' && !parent.computed && parts[file][bound.get(n.name)].includes(parent.property.name), `${file} takes ${text(parent).slice(0, 80)}`);
      }
      if (n.type !== 'CallExpression' && n.type !== 'NewExpression') return;
      const c = n.callee;
      const called = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && !c.computed ? c.property.name : '';
      assert.ok(!/^(fetch|WebSocket|EventSource|XMLHttpRequest)$/.test(called), `${file} calls ${text(n).slice(0, 80)}`);
      if (file === 'lib/detect.js') assert.ok(!/^(net|dns|Socket)$/.test(c.type === 'MemberExpression' ? text(c.object) : ''), `${file} calls ${text(n).slice(0, 80)}`);
      const plain = c.type === 'Identifier' && !/^(writeFile|appendFile|openSync|mkdir|rmSync|unlink)/.test(called);
      if (WRITES.test(called) && !plain) assert.ok((known[file] || []).includes(n.arguments[0] ? text(n.arguments[0]) : ''), `${file} writes: ${text(n).slice(0, 120)}`);
    }, null, null);
  }
});

test('no long dash and no comment gets into the source', () => {
  const acorn = require('../lib/vendor/acorn');
  for (const file of [...SOURCES, 'test/unit.test.js', 'test/run.test.js']) {
    const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.ok(!src.includes(String.fromCharCode(0x2014)), file);
    acorn.parse(src, { ecmaVersion: 'latest', allowHashBang: true, allowReturnOutsideFunction: true, onComment: (b, t, from) => { if (from) assert.fail(`${file}: ${t.slice(0, 60)}`); } });
  }
});

test('a comparison glued to the word before it stays code', () => {
  const { plain, inst } = both('const f=(s)=>{switch(s){case"a":return"a"===s;default:return typeof"x"===s}};return [f("a"),f("b")].join()');
  assert.strictEqual(inst, plain);
});

test('SARIF gives a counted loop and an endless one the CWE that report.md gives them', () => {
  const f = (message) => ({ id: 'x', category: 'hang', signature: 'hang @ a.js:1', message, reproduces: 'clean' });
  const { runs: [{ tool, results }] } = report.sarif([f('a loop that does not end'), f('a loop that counts to 4294967295, a uint32 big-endian the input sets at byte 0')]);
  const cwe = new Map(tool.driver.rules.map((r) => [r.id, r.properties.tags[1]]));
  assert.deepStrictEqual(results.map((r) => cwe.get(r.ruleId)), ['CWE-835', 'CWE-1284']);
});

test('every entry of a package is listed, and what is left out says why', () => {
  const { subpaths, commands, locate } = require('../lib/packages');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-entries-'));
  try {
    for (const f of ['index.js', 'lib/a.js', 'lib/b.js', 'lib/hidden.js', 'lib/register.js', 'cli.js']) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), ''); }
    const pkg = { name: '@x/y', bin: './cli.js', exports: { '.': './index.js', './a': { import: './lib/a.js' }, './lib/*': './lib/*.js', './lib/hidden': null, './style.css': './style.css', './package.json': './package.json' } };
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
    const { open, shut } = subpaths(dir, pkg);
    assert.deepStrictEqual(open.map((s) => s.at).sort(), ['/a', '/lib/b']);
    assert.deepStrictEqual(shut.map((s) => s.at), ['/lib/register']);
    assert.deepStrictEqual(commands(dir, pkg).map((c) => [c.name, c.at]), [['y', 'cli.js']]);
    assert.ok(locate(dir).entry.endsWith('index.js'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the arguments of a tool are made from its schema', () => {
  const { sample, isProgram } = require('../lib/programs');
  const schema = { type: 'object', properties: { repo: { type: 'string' }, n: { type: 'integer', minimum: 3 }, how: { enum: ['x', 'y'] }, url: { type: 'string', format: 'uri' }, tags: { type: 'array', items: { $ref: '#/$defs/T' } }, maybe: { anyOf: [{ type: 'null' }, { type: 'boolean' }] } }, $defs: { T: { type: 'string' } } };
  assert.deepStrictEqual(sample(schema, 'w'), { repo: 'w', n: 3, how: 'x', url: 'http://w/', tags: ['w'], maybe: true });
  assert.ok(isProgram('bin tool|args') && isProgram('bin tool stdio>git_log|json') && !isProgram('binary|args') && !isProgram('new bin|args'));
});

test('the check of a repro lets it reach its own port and nothing else', () => {
  const { spawn } = require('child_process');
  const http = require('http');
  const outside = http.createServer((q, r) => r.end('outside'));
  return new Promise((ok) => outside.listen(0, '127.0.0.1', ok)).then(() => new Promise((ok) => {
    const { port } = outside.address();
    const child = spawn(process.execPath, ['-e', `
      const { K, install } = require('./lib/probe'); K.run.input = Buffer.from('x'); install(); require('./lib/detect').install(() => [process.cwd()], true); K.armed = true;
      const http = require('http');
      const get = (port) => new Promise((ok) => http.get({ host: '127.0.0.1', port }, (r) => { let s = ''; r.on('data', (d) => { s += d; }).on('end', () => ok(s)); }).on('error', (e) => ok(e.message)));
      const s = http.createServer((q, r) => r.end('own')).listen(80, '0.0.0.0', async () => {
        const a = s.address();
        process.stdout.write([a.address, await get(a.port), await get(${port})].join()); process.exit();
      });`], { cwd: ROOT });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => ok(out));
  })).then((out) => {
    outside.close();
    assert.strictEqual(out, '127.0.0.1,own,network blocked by the fuzzer');
  });
});

test('two versions that answer with another date, pattern, error, map or set do not agree', () => {
  const { digest, difference } = require('../lib/alike');
  const pairs = [[new Date(1), new Date(2)], [/a/, /b/], [new Error('a'), new Error('b')], [new Map([[1, 2]]), new Map([[1, 3]])], [new Set([1]), new Set([2])]];
  for (const [a, b] of pairs) {
    assert.ok(difference(a, b, 0), `${a} against ${b}`);
    assert.strictEqual(difference(a, structuredClone(a), 0), null, String(a));
    assert.notStrictEqual(digest(a), digest(b));
  }
  assert.strictEqual(difference(new Error('one reader says it so'), new Error('another so'), 0, true), null);
  const shared = { x: 1 };
  assert.strictEqual(digest([shared, shared]), digest([{ x: 1 }, { x: 1 }]));
  shared.me = shared;
  assert.match(digest(shared), /cycle/);
});

test('a file that may not be opened for writing says so the way open does', async () => {
  const { spawnSync } = require('child_process');
  const r = spawnSync(process.execPath, ['-e', `
    const { K, install } = require('./lib/probe'); K.run.input = Buffer.from('x'); install(); require('./lib/detect').install(() => [process.cwd()]); K.armed = true;
    const fs = require('fs');
    const told = [];
    try { fs.openSync('no.txt', 'w'); } catch (e) { told.push('sync ' + e.code); }
    try { fs.open('no.txt', 'w', (e) => told.push('back ' + e.code)); fs.promises.open('no.txt', 'w').catch((e) => told.push('promise ' + e.code)); } catch (e) { told.push('threw'); }
    setTimeout(() => { process.stdout.write(told.sort().join()); process.exit(); }, 50);`], { cwd: ROOT, encoding: 'utf8' });
  assert.strictEqual(r.stdout, 'back EPERM,promise EPERM,sync EPERM', r.stderr);
  assert.ok(!fs.existsSync(path.join(ROOT, 'no.txt')));
});

test('a dictionary keeps characters outside the basic plane', () => {
  const { parseDict } = require('../lib/dict');
  const read = (s) => Buffer.from(parseDict(s)[0]).toString('hex');
  const smile = Buffer.from('\u{1f600}').toString('hex');
  assert.strictEqual(read('"\u{1f600}"'), smile);
  assert.strictEqual(read('"\\ud83d\\ude00"'), smile);
  assert.strictEqual(read('"\\u{1f600}"'), smile);
  assert.strictEqual(read('"a\\x00\\xff\\n\\"\\\\\\0"'), '6100ff0a225c00');
});

test('what cannot be put back is told once and then taken as it is', () => {
  const snap = oracle.snapshot();
  Object.defineProperty(globalThis, 'fzStuck', { value: 1 });
  Object.defineProperty(Boolean.prototype, 'fzStuck', { value: 1 });
  const seen = oracle.diff(snap);
  assert.strictEqual(seen.length, 2);
  oracle.restore(snap, seen);
  assert.strictEqual(oracle.diff(snap).length, 2);
  oracle.restore(snap, seen, true);
  assert.deepStrictEqual(oracle.diff(snap), []);
  Boolean.prototype.fzLoose = 1;
  oracle.restore(snap, oracle.diff(snap), true);
  assert.ok(!('fzLoose' in Boolean.prototype));
});

test('a frame is read from a folder with parentheses or spaces, and its path stays out of the report', () => {
  const stack = ['Error: x', '    at inner (C:\\Users\\Ann Lee\\b (1)\\index.js:1:32)', '    at C:\\Users\\Ann Lee\\b (1)\\index.js:2:3', '    at Object.f [as g] (/home/ann lee/a (b)/i.js:3:1)', '    at async file:///C:/a%20(1)/x.mjs:4:1', '    at eval (eval at foo (/home/a/i.js:3:1), <anonymous>:1:1)', '    at f (node:fs:3:4)'].join('\n');
  assert.deepStrictEqual(oracle.parseFrames(stack).map((f) => [f.fn, path.win32.basename(f.file), f.line]), [['inner', 'index.js', 1], ['', 'index.js', 2], ['f', 'i.js', 3], ['', 'x.mjs', 4]]);
  assert.doesNotMatch(report.tidy(stack, []), /ann/i);
  assert.match(report.tidy(stack, []), /at inner \(<\.\.\.>\/index\.js:1:32\)/);
  assert.strictEqual(report.tidy(`cannot open ${path.join(os.homedir(), 'x', 'y.txt')}`, []), `cannot open ~${path.sep}x${path.sep}y.txt`);
});

test('an optional chain still stops short, and a spread is left alone', () => {
  const body = 'const o = undefined, m = { b: /a/ }; return [o?.b.test("a"), o?.b().c.match(/a/), m?.b.test("a"), (m?.b).test("b")];';
  const { plain, inst } = both(body);
  assert.deepStrictEqual(inst, plain);
  const spread = both('const r = ["b", "return a + b"]; return [Function("a", ...r)(1, 2), new Function("a", ...r)(3, 4)];');
  assert.deepStrictEqual(spread.inst, spread.plain);
});

test('the scanner says what it could not read and goes on', { skip: process.platform === 'win32' && 'a link needs rights there' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-scan-'));
  try {
    fs.symlinkSync('nowhere.js', path.join(dir, 'dead.js'));
    fs.writeFileSync(path.join(dir, 'ok.js'), 'exports.a = (x) => eval(x + 1);');
    const r = await require('../lib/scan').run(dir);
    assert.deepStrictEqual(r.hits.map((h) => h.kind), ['code']);
    assert.match(r.skipped.join(), /dead\.js: ENOENT/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the bytes a finding needs are told from the ones that are only there', () => {
  const { neighbors, others, parts, filled } = require('../lib/cause');
  const { matters } = require('../lib/report');
  const told = (text, bad) => {
    const bytes = new Uint8Array(Buffer.from(text));
    const runs = [];
    const go = (list) => { for (const { bytes, at, cut } of list) runs.push({ at, cut, kind: bad(Buffer.from(bytes)) ? 'fail' : 'pass' }); };
    go(neighbors(bytes));
    go(others(bytes, runs));
    const list = parts(bytes, runs);
    const rng = require('../lib/rng').makeRng(1);
    const together = Array.from({ length: 8 }, () => filled(bytes, list, rng)).every((b) => bad(Buffer.from(b)));
    return matters({ hex: Buffer.from(bytes).toString('hex'), matters: { list, together } });
  };
  assert.strictEqual(told('%{abc}', (b) => b.length === 6 && b[0] === 37 && b[1] === 123 && b[5] === 125), '"%{" (bytes 0-1), "}" (byte 5) as it is; bytes 2-4 can be anything');
  assert.strictEqual(told('abcd', (b) => b.length === 4), 'only its length: any 4 bytes do the same');
  assert.strictEqual(told('ab', (b) => b.toString() === 'ab'), 'every byte: none of the 2 can be another');
  assert.strictEqual(told('xAB', (b) => b.length === 3 && b[0] === 120 && (b[1] === 65 || b[2] === 66)), '"x" (byte 0) as it is; bytes 1-2 can be anything, though not all of them at once');
  assert.strictEqual(told('!' + 'a'.repeat(99), (b) => b.length === 100 && b[0] === 33), '"!" (byte 0) as it is; bytes 1-99 can be anything');
  assert.strictEqual(matters({ hex: '00' }), null);
});

test('code nothing got to is told by the door that shuts it', () => {
  const { instrument, Table } = require('../lib/instrument');
  const { shut } = require('../lib/reach');
  const src = "exports.f = (s) => {\n  if (s === 'key') {\n    for (const c of s) if (c) g(c);\n  }\n  try { s.x(); } catch (e) { s = 1; }\n  return s || 2;\n};\nfunction g(c) { return c ? 1 : 0; }\n";
  const table = new Table();
  instrument(src, 'a.js', table);
  const { starts } = table.files[0];
  const by = (ran) => shut(src, starts, (i) => ran(src.slice(starts[i])));
  const none = by(() => false);
  assert.deepStrictEqual([none.called, none.functions, none.list.map((x) => x.text)], [0, 2, ['exports.f', 'g']]);
  const some = by((rest) => rest.startsWith('{\n  if') || rest === '\n  try { s.x(); } catch' || rest.startsWith('\n  try'));
  assert.strictEqual(some.called, 1);
  assert.deepStrictEqual(some.list.map((x) => [x.line, x.kind, x.text]), [[2, 'branch', "if (s === 'key')"], [5, 'catch', 'catch (e)'], [6, 'value', 's || this'], [8, 'function', 'g']]);
  assert.strictEqual(some.list[0].blocks, 4);
  assert.deepStrictEqual(by(() => true).list, []);
});

test('which of the calls that failed was handled', () => {
  const faults = require('../lib/faults');
  const { EventEmitter } = require('events');
  assert.strictEqual(faults.outcome({ how: 'settled', errors: [], back: 0 }), null);
  assert.strictEqual(faults.outcome({ how: 'called', errors: [], back: 2 }), 'twice');
  assert.strictEqual(faults.outcome({ how: 'open', errors: [], back: 0 }), 'never');
  assert.strictEqual(faults.outcome({ how: 'open', errors: [new Error('x')], back: 0 }), 'escapes');
  assert.ok(faults.holds({ child: new EventEmitter() }) && !faults.holds({ child: 1 }) && !faults.holds(null));
  const at = (name, line) => ({ name, stack: `Error\n    at f (a.js:${line}:1)` });
  assert.deepStrictEqual(faults.worth([at('fs.stat', 1), at('fs.stat', 1), at('fs.stat', 2), at('fs.open', 2)], 3), [0, 2, 3]);
});

test('an answer that changes when another one comes last, and a write that fails without a word', () => {
  const faults = require('../lib/faults');
  const told = (...a) => ({ told: a, calls: [{ name: 'fs.writeFile' }] });
  const gave = (v) => ({ promised: true, gave: v, calls: [{ name: 'fs.writeFile' }] });
  assert.strictEqual(faults.moved(told(null, [1, 2]), told(null, [1, 2])), null);
  assert.strictEqual(faults.moved(told(null, [1, 2]), told(null, [2, 1])), 'order');
  assert.strictEqual(faults.moved(gave([1, 2]), gave([2, 2])), 'other');
  assert.strictEqual(faults.moved(gave(1), { ...gave(), refused: { e: new Error('x') } }), 'other');
  assert.ok(faults.unheard(gave(3), gave(3), 0, 'saveNote'));
  assert.ok(faults.unheard(told(null), told(undefined), 0, 'store') === false);
  assert.ok(faults.unheard(told(null), told(null), 0, 'notes.store'));
  assert.ok(!faults.unheard(gave(3), gave(3), 0, 'compile'));
  assert.ok(!faults.unheard(gave(3), gave(4), 0, 'saveNote'));
  assert.ok(!faults.unheard(told(new Error('x')), told(new Error('x')), 0, 'saveNote'));
  assert.ok(!faults.unheard(gave(3), { ...gave(3), calls: [{ name: 'fs.writeFile' }, { name: 'fs.appendFile' }] }, 0, 'saveNote'));
});

test('a callback handed in another place is not one that is forgotten', async () => {
  const { never } = require('../lib/ending');
  const { K } = require('../lib/probe');
  const run = (b) => { const calls = K.calls = []; K.back = b[0]; if (b[1]) setImmediate(() => calls.push(null)); };
  const good = async (seat) => (await never(run, Buffer.from([2, 0]), [1, 2, 3].map((x) => Buffer.from([seat, x])), 1000, () => {})).good;
  assert.strictEqual(await good(2), 3);
  assert.strictEqual(await good(3), 0);
});

test('a call that ends late is told from one that never does', async () => {
  const { watch, never } = require('../lib/ending');
  const later = globalThis.setTimeout;
  const how = async (f) => (await watch(f, Buffer.from('ab'), 1000, () => {})).how;
  assert.strictEqual(await how(() => new Promise(() => {})), 'open');
  assert.strictEqual(await how(() => new Promise((ok) => { later(ok, 250).unref(); })), 'settled');
  assert.strictEqual(await how(() => new Promise((ok) => { fs.stat('.', ok); })), 'settled');
  assert.strictEqual(await how(() => new Promise(() => { const t = setInterval(() => {}, 20); later(() => clearInterval(t), 1200); })), 'busy');
  assert.strictEqual(await how(() => 1), 'returned');
  const others = ['a', 'b', 'c'].map((s) => Buffer.from(s));
  const waits = await never(() => new Promise(() => {}), Buffer.from('ab'), others, 1000, () => {});
  assert.strictEqual(waits.good, 0);
  const forgets = await never((b) => new Promise((ok) => { if (b.length < 2) ok(); }), Buffer.from('ab'), others, 1000, () => {});
  assert.deepStrictEqual(forgets, { promised: true, good: 3 });
});

test('a file made for a call keeps its own name and content, and its repro gets it ready made', () => {
  const files = require('../lib/files');
  const { K } = require('../lib/probe');
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-files-'));
  const was = { files: K.files, feed: K.feed };
  try {
    files.keep(out, 1);
    const [a, b] = ['one', 'two'].map((s) => K.feed(Buffer.from(s), '.json'));
    assert.notStrictEqual(a, b);
    assert.deepStrictEqual([a, b].map((f) => fs.readFileSync(f, 'utf8')), ['one', 'two']);
    assert.strictEqual(K.feed(Buffer.from('one'), '.json'), a);
    for (let i = 0; i < 100; i++) K.feed(Buffer.from([i]), '');
    assert.ok(fs.readdirSync(path.join(out, files.FOLDER)).length <= 32);
    assert.ok(files.ours(a) && files.ours(require('url').pathToFileURL(a).href) && !files.ours(path.join(out, 'other')));
  } finally {
    Object.assign(K, was);
    fs.rmSync(out, { recursive: true, force: true });
  }
  assert.deepStrictEqual(files.kinds(["x === '.yml' || /\\.toml$/.test(f)", "'.yml', '.js'"], ['a.json', 'b.png']), ['.yml', '.toml', '.json']);
  const { lines } = files.script('.yml');
  const made = [];
  const body = files.ready(["const bytes = Buffer.from('6869', 'hex');", ...lines, 'f(file);', ''].join('\n'), (name, bytes) => { made.push([name, String(bytes)]); return `/x/${name}`; });
  assert.deepStrictEqual(made, [['.check-0.yml', 'hi']]);
  assert.strictEqual(body, "const bytes = Buffer.from('6869', 'hex');\nconst file = \"/x/.check-0.yml\";\nf(file);\n");
});
