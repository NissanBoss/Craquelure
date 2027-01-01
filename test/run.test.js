'use strict';
const run = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const report = require('../lib/report');

const FUZZ = path.join(__dirname, '..', 'fuzz.js');
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'fz-'));
run.after(() => fs.rmSync(base, { recursive: true, force: true }));

const TIMED = [
  'a worker that takes the whole process down',
  'what only shows when the calls come in some order',
  'memory that was never written, and a regex that backtracks',
  'without instrumentation, --auto still finds what to call',
  'functions that do not do what their name says',
  'laws it keeps, the twin that drifts',
  'a loop that fills the heap is a finding',
  'an endless loop that calls helpers',
];
const only = process.env.FUZZ_TESTS;
function test(name, opts, fn) {
  const timed = TIMED.some((t) => name.startsWith(t));
  const skip = only === 'steady' && timed ? 'its outcome depends on how fast the machine is; CI runs it in a step of its own'
    : only === 'timed' && !timed ? 'not one of the tests that depend on speed' : opts.skip;
  return run(name, { ...opts, skip }, fn);
}

function pkg(name, src) {
  const dir = path.join(base, name);
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version: '1.0.0', main: 'index.js' }));
  fs.writeFileSync(path.join(dir, 'index.js'), src);
  return dir;
}

let said = '';
function fuzz(args, out) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const r = spawnSync(process.execPath, [FUZZ, ...args, '-j', '2', '--seed', '1', '-o', out], { env, encoding: 'utf8', timeout: 180000 });
  said = `${r.stdout || ''}${r.stderr || ''}`.slice(-3000);
  if (r.error) throw r.error;
  if (r.status !== 0) throw Object.assign(new Error(`exit ${r.status}${r.signal ? ` (${r.signal})` : ''}\n${said}`), { status: r.status });
  const dir = path.join(out, 'findings');
  return fs.existsSync(dir) ? fs.readdirSync(dir).map((d) => d.replace(/-[^-]*$/, '')) : [];
}

function finds(args, out, cats, seconds = 90) {
  const found = new Set(fuzz([...args, '--time', String(seconds), '--until', cats.join(',')], path.join(base, out)));
  for (const cat of cats) assert.ok(found.has(cat), `${cat} in ${[...found]}\n${said}`);
}

test('every planted bug of the example is found', { timeout: 200000 }, () => {
  finds([path.join(__dirname, '..', 'targets', 'example.js')], 'example', ['pollution', 'memory', 'stack', 'hang', 'async', 'invariant'], 150);
});

test('a careful parser gives no findings', { timeout: 100000 }, () => {
  const dir = pkg('clean', `
    exports.parse = function (s) {
      if (typeof s !== 'string') throw new TypeError('expected a string');
      const out = Object.create(null);
      for (const line of s.split('\\n')) {
        const i = line.indexOf('=');
        if (i < 0) throw new SyntaxError('no = in line');
        out[line.slice(0, i)] = line.slice(i + 1);
      }
      return out;
    };`);
  const out = path.join(base, 'clean-out');
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '10', '--ci'], out), [], said);
  const sarif = JSON.parse(fs.readFileSync(path.join(out, 'report.sarif'), 'utf8'));
  assert.deepStrictEqual(sarif.runs[0].results, []);
});

test('a class that only builds with its declared options, and a build that fails on a new finding', { timeout: 100000 }, () => {
  const dir = pkg('rows', `
    const SEPS = { csv: ',', tsv: '\\t', psv: '|' };
    class Rows {
      constructor(o) {
        if (!o || !SEPS[o.format]) throw new TypeError('unknown format');
        this.sep = SEPS[o.format];
      }
      parse(text) {
        text = String(text);
        if (this.sep === '\\t' && text.includes('\\t"')) {
          let i = text.indexOf('\\t"') + 2;
          while (text[i] !== '"') i++;
        }
        return text.split('\\n').map((l) => l.split(this.sep));
      }
    }
    exports.Rows = Rows;`);
  fs.writeFileSync(path.join(dir, 'index.d.ts'), `
    export interface RowOptions { format: 'csv' | 'tsv' | 'psv'; header?: boolean }
    export declare class Rows { constructor(options: RowOptions); parse(text: string): string[][]; }`);
  const out = path.join(base, 'rows-out');
  assert.throws(() => fuzz(['--auto', dir, '--ci', '--time', '40', '--until', 'hang'], out), (e) => e.status === 1);
  const sarif = JSON.parse(fs.readFileSync(path.join(out, 'report.sarif'), 'utf8'));
  const hang = sarif.runs[0].results.find((r) => r.ruleId === 'hang');
  assert.ok(hang);
  assert.strictEqual(hang.locations[0].physicalLocation.artifactLocation.uri, 'index.js');
  const dirOf = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('hang-'));
  assert.match(JSON.parse(fs.readFileSync(path.join(out, 'findings', dirOf, 'info.json'), 'utf8')).mode, /^Rows\(\{"format":"tsv"/);
});

const BOXES = (limit) => `
    const box = (type, inner) => { const b = Buffer.alloc(8); b.writeUInt32BE(8 + inner.length); b.write(type, 4, 'latin1'); return Buffer.concat([b, inner]); };
    function list(b, at, end, depth) {
      const out = [];
      while (at + 8 <= end) {
        const size = b.readUInt32BE(at), type = b.toString('latin1', at + 4, at + 8);
        if (size < 8 || at + size > end) throw new RangeError('box overruns its parent');
        out.push(open(b, type, at, size, depth));
        at += size;
      }
      return out;
    }
    function open(b, type, at, size, depth) {
      if (type !== 'list') return type;
      ${limit ? "if (depth > 64) throw new RangeError('boxes nested too deep');" : ''}
      return list(b, at + 8, at + size, depth + 1);
    }
    module.exports = {
      coverage: __filename,
      seeds() { return [box('list', Buffer.concat([box('head', Buffer.from('abcd')), box('list', Buffer.concat([box('item', Buffer.alloc(4)), box('item', Buffer.alloc(2))])), box('tail', Buffer.alloc(0))]))]; },
      run(b) { return list(Buffer.from(b), 0, b.length, 0); },
    };`;

test('boxes nested inside themselves until the stack is gone, and the same parser with a depth limit', { timeout: 200000 }, () => {
  const deep = path.join(base, 'boxes.js');
  fs.writeFileSync(deep, BOXES(false));
  finds([deep], 'boxes-out', ['stack'], 60);
  const id = fs.readdirSync(path.join(base, 'boxes-out', 'findings')).find((d) => d.startsWith('stack-'));
  assert.match(JSON.parse(fs.readFileSync(path.join(base, 'boxes-out', 'findings', id, 'info.json'), 'utf8')).message, /nesting the length-prefixed block/);
  const capped = path.join(base, 'capped.js');
  fs.writeFileSync(capped, BOXES(true));
  assert.ok(!fuzz([capped, '--time', '15'], path.join(base, 'capped-out')).includes('stack'), said);
});

const DEMUX = (cap) => `
    class Chunk extends ArrayBuffer { constructor(n) { super(n); this.start = 0; } }
    class Demuxer {
      constructor() { this.parts = []; this.next = 0; this.sum = 0; }
      append(chunk) {
        if (!(chunk instanceof ArrayBuffer) || chunk.start !== this.next) throw new Error('chunks must come in order, each with its start');
        this.parts.push(new Uint8Array(chunk));
        this.next += chunk.byteLength;
      }
      flush() {
        const all = Buffer.concat(this.parts);
        if (all.length < 8 || all.toString('latin1', 0, 4) !== 'moov') return;
        const n = ${cap ? 'Math.min(all.readUInt32BE(4), 4096)' : 'all.readUInt32BE(4)'};
        for (let i = 0; i < n; i++) this.sum += i & 1;
      }
      getSum() { return this.sum; }
    }
    exports.Chunk = Chunk;
    exports.createDemuxer = () => new Demuxer();`;
const DEMUX_TYPES = `
export declare class Chunk extends ArrayBuffer { start: number; constructor(byteLength: number); }
export declare class Demuxer { append(chunk: Chunk): void; flush(): void; getSum(): number; }
export declare function createDemuxer(): Demuxer;
`;

test('--auto builds the object, feeds it the bytes the way its types say, and closes it', { timeout: 200000 }, () => {
  const typed = (name, cap) => {
    const dir = pkg(name, DEMUX(cap));
    fs.writeFileSync(path.join(dir, 'index.d.ts'), DEMUX_TYPES);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version: '1.0.0', main: 'index.js', types: 'index.d.ts' }));
    return dir;
  };
  const out = path.join(base, 'demux-out');
  finds(['--auto', typed('demux', false)], 'demux-out', ['hang']);
  const id = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('hang-'));
  const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', id, 'info.json'), 'utf8'));
  assert.match(info.mode, /#append>flush>getSum\|(feed|chunks)$/, said);
  assert.match(fs.readFileSync(path.join(out, 'findings', id, 'repro.mjs'), 'utf8'), /v\["start"\]/);
  assert.ok(!fuzz(['--auto', typed('demuxcap', true), '--time', '15'], path.join(base, 'demuxcap-out')).includes('hang'), said);
});

test('an endless loop that calls helpers with loops of their own is one finding', { timeout: 100000 }, () => {
  const dir = pkg('spin', `
    const sum = (s, n) => { let t = 0; for (let j = 0; j < n; j++) t += s.charCodeAt(j % s.length) | 0; return t; };
    const mix = (s) => { let t = 0; for (let j = 0; j < 48; j++) t ^= (t << 1) + j; return t; };
    exports.parse = (s) => {
      if (typeof s !== 'string' || s[0] !== '#') return 0;
      let i = 1, t = 0;
      while (i < s.length) {
        t += sum(s, 40 + (i & 7)) + mix(s);
        if (s[i] === '~') continue;
        i++;
      }
      return t;
    };`);
  const out = path.join(base, 'spin-out');
  fuzz(['--auto', dir, '--time', '25'], out);
  const hangs = fs.readdirSync(path.join(out, 'findings')).filter((d) => d.startsWith('hang-'));
  assert.equal(hangs.length, 1, said);
  assert.match(JSON.parse(fs.readFileSync(path.join(out, 'findings', hangs[0], 'info.json'), 'utf8')).signature, /^hang @ index\.js:7$/);
});

test('a loop that fills the heap is a finding, not a dead process', { timeout: 100000 }, () => {
  const dir = pkg('heapy', `
    exports.decode = (b) => {
      const buf = Buffer.from(b);
      if (buf.length < 8 || buf.toString('latin1', 0, 4) !== 'LIST') throw new Error('not a list');
      const n = buf.readUInt32BE(4);
      const items = [];
      for (let i = 0; i < n; i++) items.push({ index: i, name: 'item' + i, tags: [i, i + 1] });
      return items.length;
    };`);
  const out = path.join(base, 'heapy-out');
  finds(['--auto', dir, '--mem', '128'], 'heapy-out', ['memory']);
  const id = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('memory-'));
  assert.match(JSON.parse(fs.readFileSync(path.join(out, 'findings', id, 'info.json'), 'utf8')).message, /^a loop grows the heap by \d+ MB/, said);
});

test('a constant no input holds, reached by getting closer', { timeout: 100000 }, () => {
  const file = path.join(base, 'closer.js');
  fs.writeFileSync(file, `
    module.exports = {
      coverage: __filename,
      seeds() { return ['12345678']; },
      run(b) {
        if (b.length < 4) return 0;
        const n = (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
        if (((n ^ 0x5bd1e995) >>> 0) === 0x50f6d97a) { let i = 0; while (i >= 0) i++; }
        return n;
      },
    };`);
  finds([file], 'closer-out', ['hang'], 60);
});

test('objects built and called the way their declarations say', { timeout: 200000 }, () => {
  const dir = pkg('store', `
    class Store {
      constructor() { this.items = new Map(); this.byTag = new Map(); }
      add(item) {
        if (!item || typeof item.id !== 'number' || !Array.isArray(item.tags)) throw new TypeError('bad item');
        this.items.set(item.id, item);
        for (const t of item.tags) { if (!this.byTag.has(t)) this.byTag.set(t, []); this.byTag.get(t).push(item.id); }
        return this;
      }
      remove(id) { if (!this.items.has(id)) return false; this.items.delete(id); return true; }
      query(q) {
        if (!q || typeof q.tag !== 'string' || typeof q.limit !== 'number') throw new TypeError('bad query');
        if (q.limit < 2) return [];
        const ids = this.byTag.get(q.tag) || [];
        const out = [];
        let i = 0;
        while (out.length < q.limit && i < ids.length) { const it = this.items.get(ids[i]); if (it) { out.push(it); i++; } }
        return out;
      }
    }
    exports.Store = Store;`);
  fs.writeFileSync(path.join(dir, 'index.d.ts'), `
    export declare class Store {
      constructor();
      add(item: { id: number; tags: string[] }): this;
      remove(id: number): boolean;
      query(q: { tag: string; limit: number }): object[];
    }`);
  finds(['--auto', dir], 'store-out', ['hang'], 90);
  const at = fs.readdirSync(path.join(base, 'store-out', 'findings')).find((d) => d.startsWith('hang-'));
  assert.match(JSON.parse(fs.readFileSync(path.join(base, 'store-out', 'findings', at, 'info.json'), 'utf8')).mode, /^new Store\|seq$/);
});

test('without instrumentation, --auto still finds what to call', { timeout: 100000 }, () => {
  const dir = pkg('plain', `exports.parse = (s) => { s = String(s); if (s.startsWith('(')) { let i = 0; while (s[i] !== ')') i++; } return s.length; };`);
  finds(['--auto', dir, '--no-inst'], 'plain-out', ['hang'], 30);
});

test('from a test runner: a new finding fails, a clean package passes', { timeout: 200000 }, async () => {
  const { fuzz: run } = require('..');
  const bad = pkg('api-bad', `exports.parse = (s) => { s = String(s); if (s.startsWith('(')) { let i = 0; while (s[i] !== ')') i++; } return s.length; };`);
  await assert.rejects(run({ auto: bad }, { time: 30, seed: 1, out: path.join(base, 'api-bad-out'), args: ['--until', 'hang'] }), (e) => e.fresh.length >= 1 && /\[hang\]/.test(e.message));
  const good = pkg('api-good', `exports.parse = (s) => String(s).split(',').length;`);
  const r = await run({ auto: good }, { time: 5, seed: 1, out: path.join(base, 'api-good-out') });
  assert.deepStrictEqual(r.fresh, []);
});

const WRAPPER = `
  const { exec, execFile, spawn } = require('child_process');
  const fs = require('fs');`;

test('a shell command built from input, launched from a callback', { timeout: 100000 }, () => {
  const mark = path.join(base, 'ran').replace(/\\/g, '/');
  const dir = pkg('late', `${WRAPPER}
    module.exports = function convert(name, cb) {
      fs.stat(name, () => exec('node -e "require(\\'fs\\').writeFileSync(\\'${mark}\\',\\'\\')" ' + name, cb));
    };`);
  assert.ok(fuzz(['--auto', dir, '--time', '10'], path.join(base, 'late-out')).includes('exec'));
  assert.ok(!fs.existsSync(mark), 'the command must never run');
});

test('what a callback does late is blamed on the input that started it', { timeout: 100000 }, () => {
  const dir = pkg('owed', `${WRAPPER}
    exports.size = (text) => String(text).length;
    exports.convert = (name, cb) => { fs.stat(String(name), () => exec('convert ' + name, () => cb())); };
    exports.upper = (text) => String(text).toUpperCase();
    exports.run = (command, cb) => { fs.stat('.', () => exec(command, () => cb())); };`);
  finds(['--auto', dir], 'owed-out', ['exec', 'cmd'], 40);
  const found = path.join(base, 'owed-out', 'findings');
  for (const id of fs.readdirSync(found).filter((d) => /^(exec|cmd)-/.test(d))) {
    const info = JSON.parse(fs.readFileSync(path.join(found, id, 'info.json'), 'utf8'));
    assert.match(info.mode, /^convert\|/, id);
    assert.strictEqual(info.reproduces, 'clean', id);
    assert.deepStrictEqual(info.script, { shows: 'yes' }, `${id}\n${said}`);
  }
});

test('work that Node does not show is waited for: something packed, a key derived, a file read whole', { timeout: 200000 }, () => {
  const made = (name, before, start) => {
    const dir = pkg(name, `
      ${before}
      const kinds = { a: { size: 1 }, b: { size: 2 } };
      exports.parse = (text, options, done) => {
        if (typeof done !== 'function') throw new TypeError('done must be a function');
        ${start}, () => done(null, text[0] === '#' ? kinds[text[1]].size : 0));
      };`);
    fs.writeFileSync(path.join(dir, 'big.txt'), Buffer.alloc(1 << 20, 32));
    return dir;
  };
  for (const [name, before, start] of [
    ['packed', "const { deflate } = require('zlib');", "deflate(Buffer.alloc(1 << 20, 'some text')"],
    ['derived', "const { pbkdf2 } = require('crypto');", "pbkdf2('some text', 'salt', 5000, 32, 'sha256'"],
    ['whole', "const fs = require('fs'), big = require('path').join(__dirname, 'big.txt');", 'fs.readFile(big'],
  ]) {
    finds(['--auto', made(name, before, start)], `${name}-out`, ['async'], 20);
    shown(`${name}-out`, ['async']);
  }
});

test('an error that comes after the input that caused it is not put on the one that follows', { timeout: 100000 }, () => {
  const dir = pkg('tardy-job', `
    const { pbkdf2 } = require('crypto');
    exports.parse = (text, done) => {
      if (typeof done !== 'function') throw new TypeError('done must be a function');
      if (!/^[#[{]/.test(text)) return done(null, text.length);
      pbkdf2('some text', 'salt', 1200000, 32, 'sha256', () => done(null, { a: 1 }[text[1]].size));
    };`);
  finds(['--auto', dir], 'tardy-job-out', ['async'], 60);
  for (const f of read('tardy-job-out')) assert.ok(f.category === 'async' && f.reproduces !== 'no', `${f.id}\n${said}`);
});

test('a repro of a parser that goes as deep as its input overflows the stack too', { timeout: 100000 }, () => {
  const dir = pkg('steps', `
    const into = (s, i) => (s[i] === '[' ? into(s, i + 1) : i);
    exports.parse = (text) => { text = String(text); if (text.slice(0, 2) !== 'v1') throw new Error('unknown version'); return into(text, 2); };`);
  finds(['--auto', dir], 'steps-out', ['stack'], 60);
  shown('steps-out', ['stack']);
});

test('the same wrapper done well is silent', { timeout: 100000 }, () => {
  const dir = pkg('safe', `${WRAPPER}
    module.exports = function convert(name, cb) { execFile('convert', ['--', name], cb); };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '10'], path.join(base, 'safe-out')), [], said);
});

test('a function that takes a path or a command may use it', { timeout: 100000 }, () => {
  const dir = pkg('honest', `${WRAPPER}
    exports.read = (file) => { try { return fs.readFileSync(file, 'utf8'); } catch (e) { return ''; } };
    exports.run = (command, callback) => exec(command, () => callback());`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '10'], path.join(base, 'honest-out')), [], said);
});

test('a function that takes the path of a file gets one with the input in it', { timeout: 300000 }, () => {
  const conf = pkg('settings', `
    const fs = require('fs'), path = require('path');
    const merge = (a, b) => {
      for (const k in b) {
        if (b[k] && typeof b[k] === 'object') { if (!a[k]) a[k] = {}; merge(a[k], b[k]); } else a[k] = b[k];
      }
      return a;
    };
    exports.load = (file) => {
      if (path.extname(file) !== '.json') throw new Error('unknown kind of file');
      return merge({}, JSON.parse(fs.readFileSync(file, 'utf8')));
    };`);
  finds(['--auto', conf, '--mode', 'load'], 'settings-out', ['pollution'], 60);
  shown('settings-out', ['pollution']);
  assert.ok(!fs.existsSync(path.join(base, 'settings-out', '.files')));
  const image = pkg('image', `
    const fs = require('fs');
    exports.read = (file, options, cb) => {
      fs.readFile(file, options.encoding || 'latin1', (e, s) => {
        if (e) return cb(e);
        if (s.slice(0, 3) !== 'IMG') return cb(new Error('not an image'));
        let i = 3;
        while (i < s.length) i += s.charCodeAt(i);
        cb(null, i);
      });
    };`);
  finds(['--auto', image], 'image-out', ['hang'], 60);
  shown('image-out', ['hang']);
  assert.ok(!fs.readdirSync(path.join(base, 'image-out', 'findings')).some((d) => d.startsWith('async')), said);
  const nested = pkg('nested', `
    const fs = require('fs').promises;
    exports.Reader = class Reader {
      constructor() { this.depth = 0; }
      async loadFile(file) {
        const b = await fs.readFile(file);
        const into = (i) => (b[i] === 40 ? into(i + 1) : b[i] === 41 ? into(i - 1) : i);
        return into(0);
      }
    };`);
  finds(['--auto', nested], 'nested-out', ['stack'], 60);
  shown('nested-out', ['stack']);
});

test('a function that asks a server for something gets the input as its answer', { timeout: 300000 }, () => {
  const client = pkg('client', `
    const http = require('http'), https = require('https');
    exports.each = (url, cb) => {
      http.get(url, (res) => { res.on('data', (d) => cb(null, JSON.parse(d))); }).on('error', cb);
    };
    exports.whole = (url) => new Promise((ok, no) => {
      http.get(url, (res) => {
        let s = '';
        res.on('data', (d) => { s += d; }).on('end', () => { try { ok(JSON.parse(s)); } catch (e) { no(e); } });
      }).on('error', no);
    });
    exports.pages = (url) => new Promise((ok, no) => {
      https.get(url, (res) => {
        res.resume();
        res.on('error', no);
        let i = 0;
        if (res.headers['x-count']) while (i !== Number(res.headers['x-count'])) i++;
        ok(i);
      }).on('error', no);
    });
    const merge = (a, b) => {
      for (const k in b) {
        if (b[k] && typeof b[k] === 'object') { if (!a[k]) a[k] = {}; merge(a[k], b[k]); } else a[k] = b[k];
      }
      return a;
    };
    exports.settings = async (name) => merge({}, await (await fetch('https://api.example.com/' + name)).json());`);
  finds(['--auto', client], 'client-out', ['async', 'never', 'hang', 'pollution'], 90);
  shown('client-out', ['async', 'never', 'hang', 'pollution']);
});

test('a client that checks what the server says is silent', { timeout: 100000 }, () => {
  const dir = pkg('polite', `
    const http = require('http');
    exports.text = (url, cb) => {
      if (!/^http:\\/\\/localhost(\\/|$)/.test(url)) return void setImmediate(cb, new Error('not ours'));
      let over = false;
      const end = (e, v) => { if (!over) { over = true; cb(e, v); } };
      http.get(url, (res) => {
        const parts = [];
        res.on('data', (d) => parts.push(d)).on('error', end).on('end', () => {
          if (res.statusCode !== 200) return end(new Error('status ' + res.statusCode));
          let v;
          try { v = JSON.parse(Buffer.concat(parts).toString()); } catch (e) { return end(e); }
          end(null, v);
        });
      }).on('error', end);
    };
    exports.fetched = async (id) => {
      const r = await fetch('https://api.example.com/' + encodeURIComponent(String(id)));
      if (!r.ok) throw new Error('status ' + r.status);
      return r.json();
    };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '15'], path.join(base, 'polite-out')), [], said);
  assert.match(said, /text\|reply2/);
  assert.match(said, /fetched\|reply/);
});

test('a call that is cancelled ends once, tells the caller and leaves nothing on the signal', { timeout: 300000 }, () => {
  const dir = pkg('naps', `
    const later = (f) => setTimeout(f, 1);
    exports.nap = (text, { signal } = {}) => new Promise((ok, no) => {
      const t = later(() => ok(String(text).length));
      if (signal) signal.addEventListener('abort', () => { clearTimeout(t); no(signal.reason); });
    });
    exports.lost = (text, options = {}) => new Promise((ok) => {
      const t = later(() => { options.signal?.removeEventListener('abort', off); ok(String(text).trim()); });
      const off = () => clearTimeout(t);
      options.signal?.addEventListener('abort', off);
    });
    exports.loud = async (text, opts = {}) => {
      const { signal } = opts;
      new Promise((ok, no) => { if (signal) signal.addEventListener('abort', () => no(signal.reason), { once: true }); });
      await new Promise(later);
      return String(text).toUpperCase();
    };`);
  fuzz(['--auto', dir, '--time', '40', '--jobs', '2'], path.join(base, 'naps-out'));
  const found = report.load(path.join(base, 'naps-out')).filter((f) => f.category === 'cancel');
  assert.deepStrictEqual(found.map((f) => f.signature).sort(), [
    'cancel lost (after): the call never ends', 'cancel lost (before): it answers as if nobody had cancelled',
    'cancel loud (after): the error escapes the caller', 'cancel loud (before): it answers as if nobody had cancelled', 'cancel loud (kept): a listener stays on the signal',
    'cancel nap (before): it answers as if nobody had cancelled', 'cancel nap (kept): a listener stays on the signal',
  ], said);
  shown('naps-out', ['cancel']);
});

test('calls that heed the signal, or hand it to Node, are silent', { timeout: 100000 }, () => {
  const dir = pkg('heeds', `
    const { setTimeout: sleep } = require('timers/promises');
    exports.split = (text, opts = {}) => new Promise((ok, no) => {
      const { signal } = opts;
      if (signal && signal.aborted) return no(signal.reason);
      const off = () => { clearTimeout(t); no(signal.reason); };
      const t = setTimeout(() => { if (signal) signal.removeEventListener('abort', off); ok(String(text).split(',')); }, 1);
      if (signal) signal.addEventListener('abort', off, { once: true });
    });
    exports.wait = (text, { signal } = {}) => sleep(1, String(text).length, { signal });
    exports.asks = async (id, { signal } = {}) => (await fetch('https://api.example.com/' + encodeURIComponent(String(id)), { signal })).status;`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '20'], path.join(base, 'heeds-out')), [], said);
});

test('functions that read, cache, stat and copy the file they are given are silent', { timeout: 100000 }, () => {
  const dir = pkg('reader', `
    const fs = require('fs');
    const seen = new Map();
    exports.load = async (file) => {
      if (!seen.has(file)) seen.set(file, JSON.parse(await fs.promises.readFile(file, 'utf8')));
      return seen.get(file);
    };
    exports.loadSync = (file, reviver) => JSON.parse(fs.readFileSync(file, 'utf8'), reviver);
    exports.size = (file, cb) => fs.stat(file, (e, s) => cb(e, s && s.size));
    exports.lines = (file, each, cb) => fs.readFile(file, 'utf8', (e, s) => { if (e) return cb(e); s.split('\\n').forEach(each); cb(null); });
    exports.backup = (file, cb) => fs.readFile(file, (e, b) => {
      if (e) return cb(e);
      fs.writeFile(file + '.tmp', b, (e2) => (e2 ? cb(e2) : fs.rename(file + '.tmp', file + '.bak', cb)));
    });`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '20'], path.join(base, 'reader-out')), [], said);
});

const HEAD = (body) => `
  const fs = require('fs');
  exports.head = (file) => {
    const fd = fs.openSync(file, 'r');
    ${body}
  };
  exports.sum = async (file) => {
    const h = await fs.promises.open(file);
    const b = await h.read(Buffer.alloc(16), 0, 16, 0);
    if (b.bytesRead < 3) throw new Error('empty');
    await h.close();
    return b.bytesRead;
  };
  exports.kind = (file, cb) => {
    fs.open(file, 'r', (e, fd) => {
      if (e) return cb(e);
      fs.read(fd, Buffer.alloc(4), 0, 4, 0, (e2, n, b) => {
        if (e2) return cb(e2);
        fs.close(fd, () => cb(null, b.toString('hex')));
      });
    });
  };`;

test('a file that stays open when the call fails, returns early or cannot read it', { timeout: 200000 }, () => {
  const dir = pkg('open', HEAD(`
    const b = Buffer.alloc(8);
    if (fs.readSync(fd, b, 0, 8, 0) > 4 && b[0] === 35) return null;
    fs.closeSync(fd);
    return b.toString('latin1');`));
  finds(['--auto', dir], 'open-out', ['handle', 'fault'], 40);
  const list = report.load(path.join(base, 'open-out'));
  assert.deepStrictEqual(list.map((f) => f.signature).sort(), ['fault fs.read @ index.js:21: a file it opened stays open', 'handle @ index.js:12 < sum', 'handle @ index.js:4 < head'], said);
  assert.ok(list.every((f) => f.script.shows === 'yes'), JSON.stringify(list.map((f) => f.script)));
});

test('files that close a moment later, or that the caller is given to close, are silent', { timeout: 200000 }, () => {
  const dir = pkg('shut', `
    const fs = require('fs');
    exports.lines = (file, cb) => {
      let s = '';
      const from = fs.createReadStream(file);
      from.on('error', cb).on('data', (d) => { s += d; if (s[0] === '#') { from.destroy(); cb(new Error('a comment')); } }).on('end', () => cb(null, s.split('\\n').length));
    };
    exports.open = (file) => { const fd = fs.openSync(file, 'r'); return { fd, close: () => fs.closeSync(fd) }; };
    exports.stream = (file) => fs.createReadStream(file);
    exports.entries = (file, options, callback) => {
      if (!callback) callback = (e) => { if (e) throw e; };
      fs.open(file, 'r', (e, fd) => { if (e) callback(e); else fs.close(fd, () => callback(null, 1)); });
    };
    exports.number = (file) => fs.openSync(file, 'r');
    exports.Log = class Log {
      load(file) { this.fd = fs.openSync(file, 'r'); if (fs.readFileSync(this.fd, 'latin1')[0] === '#') throw new Error('a comment'); }
      close() { fs.closeSync(this.fd); }
    };
    let shared;
    exports.first = (file) => { if (!shared) shared = fs.openSync(file, 'r'); return fs.fstatSync(shared).size; };
    exports.head = async (file) => {
      const h = await fs.promises.open(file);
      try { const b = await h.read(Buffer.alloc(16), 0, 16, 0); if (b.bytesRead < 3) throw new Error('empty'); return b.bytesRead; } finally { setImmediate(() => h.close()); }
    };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '25'], path.join(base, 'shut-out')), [], said);
});

test('killing its own child, and touching a file it only reads', { timeout: 100000 }, () => {
  const file = path.join(base, 'kept.txt');
  fs.writeFileSync(file, 'x');
  fs.chmodSync(file, 0o644);
  const before = fs.statSync(file);
  const dir = pkg('kills', `${WRAPPER}
    const inspector = require('inspector');
    const FILE = ${JSON.stringify(file)};
    exports.convert = (s) => {
      const child = spawn('convert', ['-', 'out.png']);
      const t = setTimeout(() => process.kill(-child.pid, 'SIGKILL'), 1);
      if (String(s).length > 3) { clearTimeout(t); process.kill(-child.pid); }
      return String(s).length;
    };
    exports.touch = (s) => {
      const fd = fs.openSync(FILE, 'r');
      try { fs.fchmodSync(fd, 0o444); } finally { fs.closeSync(fd); }
      return fs.promises.open(FILE, 'r').then(async (h) => { await h.chmod(0o400); await h.close(); return String(s).length; });
    };
    exports.debug = (s) => { if (String(s).length > 2) inspector.open(0); return String(s).length; };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '10'], path.join(base, 'kills-out')), [], said);
  const after = fs.statSync(file);
  assert.strictEqual(after.mode, before.mode);
  assert.strictEqual(require('inspector').url(), undefined);
});

test('a bug that needs pieces of three samples at once', { timeout: 200000 }, () => {
  const dir = pkg('conf', `
    exports.parse = (s) => {
      const out = {};
      let sec = null;
      for (const line of String(s).split('\\n')) {
        let m;
        if ((m = /^\\[(\\w+)\\]$/.exec(line))) { sec = out[m[1]] = {}; continue; }
        if (!sec) throw new Error('no section');
        if ((m = /^(\\w+) = (.*)$/.exec(line))) sec[m[1]] = JSON.parse(m[2]);
        else if (line) throw new Error('bad line');
      }
      for (const k in out) {
        const v = out[k];
        if (v.mode === 'fast' && Array.isArray(v.size) && v.size.some(Array.isArray) && typeof v.name === 'string' && v.name.length > 3) { const i = 0; while (v.size[i] !== undefined) {} }
      }
      return out;
    };`);
  const samples = path.join(dir, 'test', 'fixtures');
  fs.mkdirSync(samples, { recursive: true });
  fs.writeFileSync(path.join(samples, 'a.conf'), '[x]\nmode = "fast"\nlimit = 3\n');
  fs.writeFileSync(path.join(samples, 'b.conf'), '[y]\nsize = [1, [2]]\n');
  fs.writeFileSync(path.join(samples, 'c.conf'), '[z]\nname = "abcdef"\ndebug = true\n');
  finds(['--auto', dir], 'conf-out', ['hang'], 150);
});

test('options, paths, code and patterns from the input', { timeout: 200000 }, () => {
  const dir = pkg('sinks', `${WRAPPER}
    const path = require('path');
    exports.ping = (host, cb) => { spawn('ping', [host]); cb(); };
    exports.extract = (name) => fs.writeFileSync(path.join(__dirname, 'out', name), 'x');
    exports.compile = (text) => new Function('o', 'return "' + text + '"');
    exports.find = (word) => new RegExp('^' + word);`);
  finds(['--auto', dir], 'sinks-out', ['arg', 'path', 'code', 'regexp']);
  assert.deepStrictEqual(fs.readdirSync(base).sort().filter((x) => x.includes('canary')), []);
  const found = path.join(base, 'sinks-out', 'findings');
  for (const id of fs.readdirSync(found).filter((d) => /^(arg|path|code)-/.test(d))) {
    const info = JSON.parse(fs.readFileSync(path.join(found, id, 'info.json'), 'utf8'));
    assert.deepStrictEqual(info.script, { shows: 'yes' }, `${id}\n${said}`);
  }
});

test('memory that was never written, and a regex that backtracks', { timeout: 100000 }, () => {
  const dir = pkg('mem', `
    exports.pad = (b) => { const o = Buffer.allocUnsafe(64); Buffer.from(b).copy(o); return { o }; };
    exports.trim = (s) => s.replace(/\\s+$/, '');`);
  finds(['--auto', dir], 'mem-out', ['uninit', 'complexity']);
});

test('a loop that counts to a number the input sets says where the number is', { timeout: 100000 }, () => {
  const dir = pkg('counted', `
    exports.decode = (b) => {
      const buf = Buffer.from(b);
      if (buf.length < 8 || buf.toString('latin1', 0, 4) !== 'BOX1') throw new Error('not a box');
      const n = buf.readUInt32BE(4);
      let sum = 0;
      for (let i = 0; i < n; i++) sum += i & 7;
      return sum;
    };`);
  const out = path.join(base, 'counted-out');
  const corpus = path.join(base, 'counted-in');
  fs.mkdirSync(corpus);
  fs.writeFileSync(path.join(corpus, 'long'), 'BOX1BOX1BOX1');
  finds(['--auto', dir, '--corpus', corpus], 'counted-out', ['hang']);
  const id = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('hang-'));
  const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', id, 'info.json'), 'utf8'));
  assert.match(info.message, /^a loop that counts to \d+, a uint32 big-endian the input sets at byte (0 or )?4$/, said);
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /Loop count taken from the input/);
});

const CLIMB = `
    const own = (o, k) => o != null && Object.prototype.hasOwnProperty.call(o, k);
    const scope = { up: (s) => String(s).toUpperCase() };
    const step = (o, k) => { if (k === '__proto__' || (STRICT && !own(o, k))) throw new Error('no such name: ' + k); return o == null ? undefined : o[k]; };
    exports.evaluate = (expr) => {
      const m = /^([\\w.]+)\\("([^"]*)"\\)(\\(\\))?$/.exec(String(expr));
      if (!m) throw new SyntaxError('expected name("text")');
      let self, f = scope;
      for (const k of m[1].split('.')) { self = f; f = step(f, k); }
      if (typeof f !== 'function') throw new TypeError('not a function');
      const v = f.call(self, m[2]);
      return m[3] ? v() : v;
    };
    exports.render = (t) => String(t).replace(/\\{\\{([\\w.]+)\\}\\}/g, (x, p) => {
      const start = own(scope, p.split('.')[0]) || STRICT ? scope : globalThis;
      return String(p.split('.').reduce((o, k) => o == null ? '' : o[k], start) ?? '');
    });
    const scratch = Buffer.alloc(256);
    exports.frame = (s) => {
      const b = Buffer.from(String(s));
      if (b.length > 200) throw new RangeError('too long');
      if (STRICT) scratch.fill(0);
      b.copy(scratch);
      return Buffer.from(scratch.subarray(0, Math.max(24, b.length)));
    };`;

test('a sandbox the input climbs out of, a variable it reads, and bytes left from the last call', { timeout: 200000 }, () => {
  const dir = pkg('climb', `const STRICT = false;${CLIMB}`);
  finds(['--auto', dir], 'climb-out', ['code', 'env', 'leftover']);
});

test('the same three done carefully are silent', { timeout: 100000 }, () => {
  const dir = pkg('climb-safe', `const STRICT = true;${CLIMB}`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '20'], path.join(base, 'climb-safe-out')), [], said);
});

test('a new key on Object and a slow climb are kept apart from the real thing', { timeout: 200000 }, () => {
  const dir = pkg('mild', `
    exports.merge = function merge(a, b) {
      if (!b || typeof b !== 'object') return a;
      for (const k of Object.keys(b)) {
        if (k === '__proto__' || k === 'prototype') continue;
        if (b[k] && typeof b[k] === 'object') { if (a[k] === null || (typeof a[k] !== 'object' && typeof a[k] !== 'function')) a[k] = {}; merge(a[k], b[k]); }
        else a[k] = b[k];
      }
      return a;
    };
    exports.pairs = (s) => { let n = 0; for (let i = 0; i < s.length; i += 32) for (let j = 0; j < i; j += 32) n++; return n; };`);
  const out = path.join(base, 'mild-out');
  const found = fuzz(['--auto', dir, '--time', '40'], out);
  assert.ok(found.includes('static'), found.join(','));
  assert.ok(!found.includes('complexity'), found.join(','));
  for (const id of fs.readdirSync(path.join(out, 'findings')).filter((x) => x.startsWith('pollution-'))) {
    const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', id, 'info.json'), 'utf8'));
    assert.match(info.message, /changed|removed|\.prototype/, info.message);
  }
});

test('methods that need their object, defaults that hide arguments, an API left in a global', { timeout: 200000 }, () => {
  const dir = pkg('reach', `
    const rules = {};
    for (let i = 0; i < 120; i++) rules['r' + i] = { parse: (s) => String(s).length };
    exports.rules = rules;
    exports.store = { path: {}, setPath(ns, v) { let node = this.path; for (const k of String(ns).split('.')) { node[k] = node[k] || {}; node = node[k]; } node.value = v; } };
    exports.put = (obj = {}, key = '', value) => { const ks = String(key).split('.'); let o = obj; while (ks.length > 1) { const k = ks.shift(); o = o[k] = o[k] || {}; } if (value) o[ks[0]] = value; return obj; };
    globalThis.legacy = { run(s) { if (String(s).includes('zz')) for (;;) {} return 1; } };`);
  const out = path.join(base, 'reach-out');
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const log = execFileSync(process.execPath, [FUZZ, '--auto', dir, '--time', '45', '-j', '2', '--seed', '1', '-o', out, '--until', 'pollution,hang'], { env, encoding: 'utf8', stdio: 'pipe', timeout: 180000 });
  const modes = /^modes\s+(.*)$/m.exec(log)[1];
  for (const m of ['store.setPath|', 'put|args', 'legacy.run|']) assert.ok(modes.includes(m), `${m} in ${modes}`);
  const found = fs.readdirSync(path.join(out, 'findings')).map((d) => d.replace(/-[^-]*$/, ''));
  assert.ok(found.includes('pollution') && found.includes('hang'), found.join(','));
});

test('a repro without a fuzzer shows the bug', { timeout: 100000 }, () => {
  const out = path.join(base, 'example');
  const dir = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('pollution'));
  const file = path.join(out, 'findings', dir, 'repro.js');
  assert.match(execFileSync(process.execPath, [file], { encoding: 'utf8' }), /^polluted: /m);

  const other = path.join(path.dirname(file), 'other.js');
  const record = (type, value) => [type, value.length & 255, value.length >> 8, ...value];
  const shows = (text, ...more) => {
    const hex = Buffer.from([...Buffer.from('TLV1'), ...record(1, [...Buffer.from(text)]), ...more]).toString('hex');
    fs.writeFileSync(other, fs.readFileSync(file, 'utf8').replace(/Buffer\.from\('[0-9a-f]+', 'hex'\)/, `Buffer.from('${hex}', 'hex')`));
    return spawnSync(process.execPath, [other], { encoding: 'utf8' }).stdout;
  };
  assert.match(shows('__proto__.toString=1', ...record(3, [255, 255])), /^polluted: Object\.prototype\["toString"\] = 1\nthen it threw: Maximum call stack/);
  for (const key of ['value', 'encoding', 'return']) assert.match(shows(`__proto__.${key}=1`), new RegExp(`^polluted: Object\\.prototype\\["${key}"\\] = 1$`, 'm'));
  assert.doesNotMatch(shows('a.b=1'), /polluted/);
  fs.rmSync(other);
});

test('the repro of a compiled package calls its default export', { timeout: 150000 }, () => {
  const dir = path.join(base, 'node_modules', 'babelish');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'babelish', version: '1.0.0', main: 'index.js' }));
  fs.writeFileSync(path.join(dir, 'index.js'), `
    Object.defineProperty(exports, '__esModule', { value: true });
    exports.default = function set(o, p, v) { const ks = String(p).split('.'); let x = o; while (ks.length > 1) { const k = ks.shift(); x = x[k] = x[k] || {}; } x[ks[0]] = v; return o; };
    exports.version = () => '1.0.0';`);
  const out = path.join(base, 'babelish-out');
  assert.ok(fuzz(['--auto', dir, '--time', '30', '--until', 'pollution'], out).includes('pollution'));
  const id = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('pollution'));
  assert.match(execFileSync(process.execPath, [path.join(out, 'findings', id, 'repro.mjs')], { encoding: 'utf8' }), /polluted: /);
});

test('nothing reaches the network', { timeout: 100000 }, async () => {
  const dgram = require('dgram');
  const net = require('net');
  let got = 0;
  const udp = dgram.createSocket('udp4');
  udp.on('message', () => got++);
  await new Promise((ok) => udp.bind(0, '127.0.0.1', ok));
  const tcp = net.createServer((s) => { got++; s.destroy(); });
  await new Promise((ok) => tcp.listen(0, '127.0.0.1', ok));
  const dir = pkg('wire', `
    const dgram = require('dgram'), net = require('net'), dns = require('dns');
    exports.wake = (s, cb) => { const u = dgram.createSocket('udp4'); u.send(Buffer.from(s), ${udp.address().port}, '127.0.0.1', () => { u.close(); cb && cb(); }); return { s }; };
    exports.dial = (s) => { const c = net.connect(${tcp.address().port}, '127.0.0.1'); c.on('error', () => {}); return { s }; };
    exports.look = (s, cb) => { dns.lookup(s, () => cb && cb()); return { s }; };`);
  const found = await new Promise((ok, no) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    require('child_process').execFile(process.execPath, [FUZZ, '--auto', dir, '--time', '8', '-j', '2', '--seed', '1', '-o', path.join(base, 'wire-out')], { env }, (e, text) => e ? no(e) : ok(text));
  });
  udp.close();
  tcp.close();
  assert.strictEqual(got, 0);
  assert.match(found, /ssrf: dns\.lookup/);
});

test('memory kept, state shared, process ended, quoting for the wrong shell', { timeout: 200000 }, () => {
  const dir = pkg('habits', `${WRAPPER}
    const seen = [];
    const re = /^[a-z]+=/g;
    exports.keep = (s) => { seen.push(s + '!'); return { n: s.length }; };
    exports.field = (s) => ({ ok: re.test(s) });
    exports.load = (s) => { if (s.includes('fatal')) process.exit(1); return { s }; };
    exports.show = (s, cb) => exec("type '" + s.replace(/['"]/g, '') + "'", cb);`);
  finds(['--auto', dir], 'habits-out', ['leak', 'state', 'exit', 'cmd']);
});

test('memory kept is seen when every input it takes is short', { timeout: 100000 }, () => {
  const file = path.join(base, 'short.js');
  fs.writeFileSync(file, `const seen = [];
    module.exports = {
      modes: ['keep'],
      coverage: __filename,
      seeds: () => [[...Buffer.from('abc')]],
      run(bytes) {
        const text = Buffer.from(bytes).toString('latin1');
        if (!/^(abc)+$/.test(text)) throw new Error('not kept');
        seen.push(text + '!');
      },
    };`);
  finds([file], 'short-out', ['leak'], 60);
});

test('honest caches, counters and clocks are not leaks or state', { timeout: 100000 }, () => {
  const dir = pkg('tidy', `
    const cache = new Map();
    let id = 0;
    exports.memo = (s) => {
      if (cache.has(s)) return cache.get(s);
      if (cache.size >= 50) cache.delete(cache.keys().next().value);
      const v = { upper: s.toUpperCase() };
      cache.set(s, v);
      return v;
    };
    exports.tag = (s) => ({ id: ++id, at: Date.now(), r: Math.random(), s });
    const seen = new Map();
    exports.remember = (s) => {
      if (!seen.has(s)) { if (seen.size >= 20000) seen.clear(); seen.set(s, { s, parts: s.split(''), pad: new Array(64).fill(0) }); }
      return seen.get(s).s.length;
    };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '25'], path.join(base, 'tidy-out')), [], said);
});

test('memory that stops growing after some thousand calls is not a leak', { timeout: 100000 }, () => {
  const dir = pkg('warms', `
    const last = [];
    let at = 0;
    exports.parse = (s) => {
      last[at++ % 4500] = { length: s.length, more: new Array(32).fill(at) };
      return s.length;
    };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '25'], path.join(base, 'warms-out')), [], said);
});

const node26win = process.platform === 'win32' && Number(process.versions.node.split('.')[0]) >= 26;
test('a worker that takes the whole process down is outlived, and the second one is kept', { timeout: 200000, skip: node26win && 'Node 26 on Windows CI kills the whole process before any worker can write down its input' }, () => {
  const dir = pkg('boom', `
    exports.parse = (s) => {
      s = String(s);
      if (s.length > 3 && s[0] === '#' && s[1] === '!') {
        let t = 'x'.repeat(1 << 20);
        const keep = [];
        for (;;) { keep.push(t + keep.length); t = t + t.slice(0, 1 << 22); }
      }
      return s.split(',').length;
    };`);
  const out = path.join(base, 'boom-out');
  assert.ok(fuzz(['--auto', dir, '--time', '60'], out).includes('oom'), said);
  const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('oom-')), 'info.json'), 'utf8'));
  assert.ok(['fatal', 'clean'].includes(info.reproduces), info.reproduces);
  assert.match(Buffer.from(info.hex, 'hex').toString(), /^(\[?")?#!/);
  assert.ok(fs.existsSync(path.join(out, 'report.md')));
});

test('the input that killed the process the last time is kept, and fails the build', { timeout: 60000 }, () => {
  const dir = pkg('dead-pkg', "throw new Error('it dies while it loads');");
  const out = path.join(base, 'dead');
  const last = (more) => {
    fs.rmSync(out, { recursive: true, force: true });
    fs.mkdirSync(out);
    const head = Buffer.from([1, 0, 9, 0, 4, 0, 0, 0]);
    fs.writeFileSync(path.join(out, '.running-0'), Buffer.concat([head, Buffer.from('parse|str#!ab')]));
    return spawnSync(process.execPath, [FUZZ, '--auto', dir, '--time', '3', '-o', out, ...more], { env: { ...process.env, FUZZ_NO_RELAUNCH: '1', FUZZ_LIVES: '3', FUZZ_DEATH: 'oom', FUZZ_LAST: '1' }, encoding: 'utf8' });
  };
  const r = last([]);
  assert.strictEqual(r.status, 0, r.stderr);
  const [f] = report.load(out);
  assert.deepStrictEqual([f.category, f.reproduces, f.mode, f.hex], ['oom', 'fatal', 'parse|str', Buffer.from('#!ab').toString('hex')]);
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /oom \(whole process\)/);
  assert.strictEqual(last(['--ci']).status, 1);
});

test('a decoder that forgets half a message', { timeout: 100000 }, () => {
  const file = path.join(base, 'split.js');
  fs.writeFileSync(file, `
    const lines = (parts) => { const out = []; for (const p of parts) for (const l of Buffer.from(p).toString().split('\\n')) if (l) out.push(l); return out; };
    module.exports = { coverage: __filename, seeds: () => ['ab\\ncd\\n'], run: (b) => ({ lines: lines([b]) }), split: (parts) => ({ lines: lines(parts) }) };`);
  assert.ok(fuzz([file, '--time', '8'], path.join(base, 'split-out')).includes('chunk'));
});

test('a fix made for one input is not a fix', { timeout: 100000 }, () => {
  const src = (guard) => `exports.parse = (s) => { const o = {}; for (const part of s.split('&')) { const [k, v] = part.split('='); const [a, b] = k.split('.'); ${guard} if (b === undefined) o[a] = v; else { o[a] = o[a] || {}; o[a][b] = v; } } return o; };`;
  const dir = pkg('fixed', src(''));
  const out = path.join(base, 'fixed-out');
  assert.ok(fuzz(['--auto', dir, '--time', '15'], out).includes('pollution'));
  const again = () => { try { return execFileSync(process.execPath, [FUZZ, '--auto', dir, '--recheck', out, '--seed', '1'], { encoding: 'utf8', stdio: 'pipe' }); } catch (e) { return e.stdout; } };
  assert.match(again(), /OPEN .*pollution/);
  fs.writeFileSync(path.join(dir, 'index.js'), src(`if (a === '__proto__' || a === 'constructor' || b === '__proto__') continue;`));
  assert.match(again(), /0 of \d+ still open/);
});

test('a mode that lets nothing in proves nothing', { timeout: 100000 }, () => {
  const file = path.join(base, 'shut.js');
  const out = path.join(base, 'shut-out');
  const write = (guard) => fs.writeFileSync(file, `
    module.exports = { coverage: __filename, seeds: () => ['a=1', 'b=2', 'cc=dd'], run(b) {
      ${guard}
      const o = {}; const [k, v] = Buffer.from(b).toString().split('='); if (b[0] === 0x5a) throw new Error('empty');
      if (k.length > 2 && b[1] === 0x3d) return o; o[k] = v; if (k === 'a') for (;;) { if (v === 'x') break; }
      return o; } };`);
  write('');
  assert.ok(fuzz([file, '--time', '10'], out).includes('hang'));
  const again = () => { try { return execFileSync(process.execPath, [FUZZ, file, '--recheck', out, '--seed', '1'], { encoding: 'utf8', stdio: 'pipe' }); } catch (e) { return e.stdout; } };
  write(`if (b.length >= 0) throw new Error('not supported');`);
  assert.match(again(), /shut .*\n.*not supported/);
  write(`if (b[0] === 0x61) throw new Error('not supported');`);
  assert.match(again(), /gone .*hang/);
});

test('work that a call leaves behind does not take the thread', { timeout: 100000 }, () => {
  const file = path.join(base, 'behind.js');
  fs.writeFileSync(file, `
    let left = 0;
    const again = () => { left++; setImmediate(again); };
    module.exports = { coverage: __filename, seeds: () => ['abcdef'], run(b) {
      if (b[0] === 0x7a && !left) again();
      if (b[1] === 0x7a && b[2] === 0x7a) for (;;);
      return new Promise((ok) => setImmediate(ok));
    }, check() { if (left > 6000) throw new Error('still going'); } };`);
  const out = path.join(base, 'behind-out');
  assert.deepStrictEqual(fuzz([file, '--time', '12'], out), ['hang']);
  const [id] = fs.readdirSync(path.join(out, 'findings'));
  const min = fs.readFileSync(path.join(out, 'findings', id, 'min.bin'));
  assert.strictEqual(min.subarray(1, 3).toString(), 'zz');
});

test('what only shows when the calls come in some order', { timeout: 200000 }, () => {
  const dir = pkg('lives', `
    class Store { set(k, v) { this.items.push(k + '=' + v); return this; } list() { return this.items; } }
    Store.prototype.items = [];
    class Feed {
      constructor() { this.buf = ''; this.last = null; this.length = 0; this.open = true; }
      push(s) { while (!this.open) if (this.buf === s) break; this.buf += s; this.length += s.length; this.last = s; return this.length; }
      take() { this.length -= 4; const x = this.buf.slice(0, 4); this.buf = this.buf.slice(4); return x; }
      peek() { return this.last; }
      reset() { this.buf = ''; this.length = 0; this.open = true; }
      end() { this.open = false; return this.buf; }
    }
    exports.Store = Store; exports.createFeed = () => new Feed();`);
  finds(['--auto', dir], 'lives-out', ['shared', 'stale', 'counter', 'hang']);
  const found = fs.readdirSync(path.join(base, 'lives-out', 'findings'));
  const program = fs.readFileSync(path.join(base, 'lives-out', 'findings', found.find((x) => x.startsWith('shared')), 'repro.mjs'), 'utf8');
  assert.match(program, /call\("set".*\ncall\("list"\)/);
});

test('objects that are fine in any order', { timeout: 100000 }, () => {
  const dir = pkg('fine', `
    const { Transform } = require('stream');
    const known = new Map();
    class Table {
      constructor() { this.m = new Map(); }
      get size() { return this.m.size; }
      set(k, v) { known.set(String(k).slice(0, 1), 1); this.m.set(String(k), v); return this; }
      get(k) { return this.m.get(String(k)); }
      delete(k) { return this.m.delete(String(k)); }
      save(file, cb) { require('fs').writeFile(file, [...this.m.keys()].join(), cb); }
      clear() { this.m.clear(); }
      list() { return [...this.m]; }
    }
    class Upper extends Transform { _transform(c, e, cb) { cb(null, String(c).toUpperCase()); } rest() { return this.read(); } name() { return 'upper'; } }
    class Queue {
      constructor() { this.q = []; this.pending = 0; }
      async add(x) { this.pending++; try { await null; this.q.push(x); return this.q.length; } finally { this.pending--; } }
      next() { return this.q.shift(); }
    }
    module.exports = { Table, Upper, Queue, createQueue: () => new Queue() };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '25'], path.join(base, 'fine-out')), [], said);
});

test('a payload that has to be encoded to get there', { timeout: 300000 }, () => {
  const cookie = pkg('cookie', `
    const cp = require('child_process');
    exports.restore = (cookie) => { const o = JSON.parse(Buffer.from(String(cookie), 'base64').toString()); cp.exec('id ' + o.c.d); return 1; };`);
  finds(['--auto', cookie], 'cookie-out', ['exec'], 40);
  const load = pkg('byid', `
    const fs = require('fs');
    exports.load = (id) => { if (!/^v1:[0-9a-f]+$/.test(id)) throw new Error('bad id'); return fs.readFileSync(__dirname + '/' + Buffer.from(id.slice(3), 'hex') + '.txt'); };`);
  finds(['--auto', load], 'byid-out', ['path'], 40);
  const job = pkg('job', `
    const cp = require('child_process');
    exports.run = (s) => { if (!s.startsWith('job:')) return 0; cp.execSync('echo ' + s.slice(4).split('').reverse().join('').toUpperCase()); return 1; };`);
  finds(['--auto', job], 'job-out', ['exec'], 40);
});

test('decoded and then quoted as it should be', { timeout: 100000 }, () => {
  const dir = pkg('quoted', `
    const cp = require('child_process');
    const fs = require('fs');
    const path = require('path');
    const plain = (s) => Buffer.from(String(s), 'base64').toString();
    exports.who = (cookie) => { cp.execFile('id', ['--', plain(cookie)]); return 1; };
    exports.greet = (id) => { const n = Buffer.from(String(id), 'hex').toString(); if (!/^\w+$/.test(n)) throw new Error('bad name'); cp.exec('echo ' + n); return n.length; };
    exports.load = (id) => { const full = path.resolve('files', './' + path.basename(plain(id))); return fs.existsSync(full); };
    exports.evaluate = (t) => new Function('return ' + JSON.stringify(decodeURIComponent(t)))();`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '20'], path.join(base, 'quoted-out')), [], said);
});

test('what setup() patches stays patched', { timeout: 100000 }, () => {
  const file = path.join(base, 'patched.js');
  fs.writeFileSync(file, `
    module.exports = { coverage: __filename, seeds: () => ['a', 'bb'],
      setup() { const f = Array.prototype.filter; Array.prototype.filter = function (...a) { if (this.length === 4321) throw Object.assign(new Error('known one'), { mine: true }); return f.apply(this, a); }; },
      known: (e) => !!e.mine,
      run(b) { new Array(4321).filter(Boolean); for (;;); } };`);
  assert.deepStrictEqual(fuzz([file, '--time', '5'], path.join(base, 'patched-out')), [], said);
});

test('a missing dependency is stood in for', { timeout: 200000 }, () => {
  const dir = pkg('wrap', `${WRAPPER}
    const _ = require('underscore'), db = require('mysql').createConnection({});
    exports.user = (name, cb) => db.query("SELECT * FROM u WHERE n = '" + name + "'", cb);
    exports.safe = (name, cb) => db.query('SELECT * FROM u WHERE n = ?', [name], cb);
    exports.run = (name, opts, cb) => { opts = _.extend({}, opts); exec('convert ' + name, cb); };
    exports.spin = (s) => { while (_.size(s) !== 3 && s) { if (s.length > 1e9) break; } };
    exports.blow = (s) => _.size(s) === 3 ? 0 : exports.blow(s + 'x');`);
  const out = path.join(base, 'wrap-out');
  const found = fuzz(['--auto', dir, '--time', '15'], out);
  for (const cat of ['sql', 'exec']) assert.ok(found.includes(cat), `${cat} in ${found}`);
  for (const cat of ['hang', 'slow', 'stack', 'memory']) assert.ok(!found.includes(cat), `${cat} in ${found}`);
  assert.ok(!fs.readdirSync(path.join(out, 'findings')).some((d) => fs.readFileSync(path.join(out, 'findings', d, 'info.json'), 'utf8').includes('safe|')));
});

test('an optional dependency stays missing', { timeout: 100000 }, () => {
  const dir = pkg('optional', `let fast = null; try { fast = require('native-fast'); } catch (e) {}
    exports.parse = (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); return { fast: !!fast, n: s.length }; };`);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'optional', version: '1.0.0', optionalDependencies: { 'native-fast': '1' } }));
  const text = execFileSync(process.execPath, [FUZZ, '--auto', dir, '--time', '3', '-o', path.join(base, 'optional-out')], { encoding: 'utf8' });
  assert.ok(!/^missing/m.test(text), text);
});

test('results shared, calls mixed up, output blown up, callbacks twice', { timeout: 200000 }, () => {
  const dir = pkg('multi', `
    const scratch = Buffer.alloc(32);
    exports.pack = (s) => { Buffer.from(String(s)).copy(scratch, 0, 0, 32); return scratch; };
    let cur = null;
    exports.lookup = async (s) => { cur = s; await new Promise((r) => setImmediate(r)); return { got: cur }; };
    exports.expand = (s) => { let o = s; for (let i = 0; i < 12 && s.includes('&'); i++) o = o + o + o + o; return o; };
    exports.unmask = (b) => { if (!Buffer.isBuffer(b)) throw new TypeError('expected a buffer'); for (let i = 0; i < b.length; i++) b[i] ^= 0x55; return b.length; };
    exports.load = (s, done) => { try { JSON.parse(s); done(null, 1); if (s.length > 2) throw new Error('late'); } catch (e) { done(e); } };`);
  finds(['--auto', dir], 'multi-out', ['alias', 'race', 'bomb', 'mutates', 'twice']);
});

test('functions that do not do what their name says', { timeout: 200000 }, () => {
  const dir = pkg('guard', `
    exports.escapeRegExp = (s) => s.replace(/[.*+?^\${}()|]/g, (m) => String.fromCharCode(92) + m);
    exports.isEmail = (s) => /^[a-z]+@[a-z.]+$/m.test(s);
    exports.isPrivateIp = (s) => /^(127|10)\\./.test(s);
    exports.cookieSerialize = (s) => 'a=' + s;
    exports.createToken = (s) => s.slice(0, 2) + Math.random().toString(36).slice(2);`);
  finds(['--auto', dir], 'guard-out', ['escape', 'bypass', 'host', 'crlf', 'random']);
});

test('a function next to a busier one is started on a text its own pattern accepts', { timeout: 60000 }, () => {
  const dir = pkg('valid', `
    exports.escapeRegExp = (s) => s.replace(/[.*+?^\${}()|]/g, (m) => String.fromCharCode(92) + m);
    exports.isSlug = (s) => /^[a-z]{3}-\\d{5}-[a-z]{3}$/m.test(s);
    exports.unit = (s) => { if (/^\\d+(px|em)!$/.test(s)) for (;;); return s.length; };`);
  const found = fuzz(['--auto', dir, '--runs', '1'], path.join(base, 'valid-out'));
  assert.ok(found.includes('bypass') && found.includes('hang'), said);
});

test('the same functions done well are silent', { timeout: 100000 }, () => {
  const dir = pkg('sound', `
    const crypto = require('crypto');
    const str = (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); return s; };
    exports.escapeRegExp = (s) => str(s).replace(/[\\\\^$.*+?()[\\]{}|]/g, '\\\\$&');
    exports.escapeHtml = (s) => str(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    exports.shellEscape = (s) => "'" + str(s).replace(/'/g, "'\\\\''") + "'";
    exports.isEmail = (s) => /^[a-z]+@[a-z.]+$/.test(str(s));
    exports.isPrivateIp = (s) => { let h; try { h = new URL('http://' + (str(s).includes(':') ? '[' + s + ']' : s) + '/').hostname; } catch (e) { return false; } return /^(127|10)\\./.test(h) || /^\\[(::1\\]|::ffff:(7f|a)[0-9a-f]{2}:)/.test(h); };
    exports.createToken = (s) => str(s).slice(0, 2) + crypto.randomBytes(8).toString('hex');
    exports.pack = (s) => Buffer.from(str(s));
    exports.lookup = async (s) => { str(s); await new Promise((r) => setImmediate(r)); return { got: s }; };
    const defaults = { a: 1 };
    exports.options = (s) => ({ ...defaults, s: str(s) });`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '20'], path.join(base, 'sound-out')), [], said);
});

test('a middleware gets requests', { timeout: 200000 }, () => {
  const dir = pkg('web', `${WRAPPER}
    const path = require('path');
    module.exports = (root) => (req, res, next) => {
      const u = new URL(req.url, 'http://x');
      if (!req.url.endsWith('/') && req.url.startsWith('//')) { res.statusCode = 302; res.setHeader('Location', req.url + '/'); return res.end(); }
      if (u.searchParams.get('q')) { res.setHeader('Content-Type', 'text/html'); return res.end('<p>' + u.searchParams.get('q')); }
      fs.readFile(path.join(root || '.', decodeURIComponent(req.url)), (e, b) => { if (e) return next(); res.end(b); });
    };`);
  finds(['--auto', dir], 'web-out', ['redirect', 'xss', 'path']);
});

test('temporary names, constant IVs and options anyone can pollute', { timeout: 200000 }, () => {
  const dir = pkg('keeps', `${WRAPPER}
    const os = require('os'), path = require('path'), crypto = require('crypto');
    exports.spill = (s) => { fs.writeFileSync(path.join(os.tmpdir(), 'spill.txt'), s + '!'); };
    exports.seal = (s) => { const c = crypto.createCipheriv('aes-128-cbc', Buffer.alloc(16, 1), Buffer.alloc(16)); return c.update(s, 'utf8', 'hex') + c.final('hex'); };
    exports.tool = (s, options) => { options = options || {}; exec((options.binary || 'tool') + ' --version', () => {}); };`);
  finds(['--auto', dir], 'keeps-out', ['tmp', 'iv', 'gadget']);
  assert.ok(!fs.existsSync(path.join(os.tmpdir(), 'spill.txt')));
  assert.ok(Object.keys({}).length === 0);
});

test('another version answers something else', { timeout: 100000 }, () => {
  const a = pkg('newer', "exports.parse = (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); return { s: s.trim() }; };");
  const b = pkg('older', "exports.parse = (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); if (s.includes('&')) throw new SyntaxError('bad'); return { s: s.trim() }; };");
  finds(['--auto', a, '--against', b], 'against-out', ['diff']);
  assert.deepStrictEqual(fuzz(['--auto', a, '--against', a, '--time', '6'], path.join(base, 'itself-out')), [], said);
});

test('three packages read one format, and the one alone is named', { timeout: 100000 }, () => {
  const parser = (twice, join) => `exports.parse = (s) => {
    if (typeof s !== 'string') throw new TypeError('expected a string');
    const out = Object.create(null);
    const lines = s.split('\\n');
    for (let n = 0; n < lines.length; n++) {
      let line = lines[n];
      ${join ? "while (line.endsWith('\\\\') && n + 1 < lines.length) line = line.slice(0, -1) + lines[++n];" : ''}
      if (line.includes('\\\\')) throw new SyntaxError('stray backslash');
      const i = line.indexOf('=');
      if (i < 1) continue;
      const k = line.slice(0, i);
      ${twice ? 'if (k in out) continue;' : ''}
      out[k] = line.slice(i + 1);
    }
    return out;
  };`;
  const a = pkg('war-a', parser(false, false)), b = pkg('war-b', parser(false, false));
  finds(['--auto', a, '--against', b, '--against', pkg('war-c', parser(true, false))], 'war-out', ['diff']);
  assert.match(fs.readFileSync(path.join(base, 'war-out', 'findings.log'), 'utf8'), /war-c alone/);
  finds(['--auto', a, '--against', b, '--against', pkg('war-d', parser(false, true))], 'war-join-out', ['diff']);
  assert.match(fs.readFileSync(path.join(base, 'war-join-out', 'findings.log'), 'utf8'), /only war-d accepts it/);
});

test('a codec learned from its own encoder, and a value it writes wrong', { timeout: 200000 }, () => {
  const codec = (bad) => pkg(bad ? 'codec-bad' : 'codec-good', `
    const put = (v, out) => {
      if (typeof v === 'number' && Number.isInteger(v) && v >= -(2 ** 31) && v < 2 ** ${bad ? 32 : 31}) { const b = Buffer.alloc(5); b[0] = 1; b.writeInt32BE(v | 0, 1); out.push(b); }
      else if (typeof v === 'number') { const b = Buffer.alloc(9); b[0] = 2; b.writeDoubleBE(v, 1); out.push(b); }
      else if (typeof v === 'string') { const s = Buffer.from(v); out.push(Buffer.from([3, s.length >> 8, s.length & 255]), s); }
      else if (Array.isArray(v) && v.length < 256) { out.push(Buffer.from([4, v.length])); for (const x of v) put(x, out); }
      else throw new TypeError('cannot encode that');
    };
    exports.encode = (v) => { const out = []; put(v, out); return Buffer.concat(out); };
    exports.decode = (buf) => {
      if (!Buffer.isBuffer(buf)) throw new TypeError('expected a buffer');
      let p = 0;
      const need = (n) => { if (p + n > buf.length) throw new RangeError('truncated'); };
      const read = (depth) => {
        if (depth > 20) throw new RangeError('too deep');
        need(1);
        const t = buf[p++];
        if (t === 1) { need(4); p += 4; return buf.readInt32BE(p - 4); }
        if (t === 2) { need(8); p += 8; const x = buf.readDoubleBE(p - 8); return Object.is(x, -0) ? 0 : x; }
        if (t === 3) { need(2); const n = buf.readUInt16BE(p); p += 2; need(n); p += n; return buf.toString('utf8', p - n, p); }
        if (t === 4) { need(1); const n = buf[p++]; const a = []; for (let i = 0; i < n; i++) a.push(read(depth + 1)); return a; }
        throw new SyntaxError('unknown type');
      };
      const v = read(0);
      if (p !== buf.length) throw new SyntaxError('trailing bytes');
      return v;
    };`);
  finds(['--auto', codec(true)], 'codec-bad-out', ['roundtrip'], 120);
  assert.deepStrictEqual(fuzz(['--auto', codec(false), '--time', '20'], path.join(base, 'codec-good-out')), [], said);
});

test('options it reads, and calls its own tests make', { timeout: 200000 }, () => {
  const merge = pkg('reads-merge', `
    exports.merge = function merge(target, source, options) {
      options = options || {};
      if (!target || typeof target !== 'object' || !source || typeof source !== 'object') throw new TypeError('merge wants two objects');
      for (const key of Object.keys(source)) {
        if (key === '__proto__' && !options.keepProto) continue;
        const v = source[key];
        if (options.deep && v && typeof v === 'object') {
          if (!target[key] || typeof target[key] !== 'object') target[key] = {};
          merge(target[key], v, options);
        } else target[key] = v;
      }
      return target;
    };`);
  finds(['--auto', merge], 'reads-merge-out', ['pollution'], 120);
  const tmpl = pkg('calls-tmpl', `
    exports.render = function render(template, data, opts) {
      if (typeof template !== 'string') throw new TypeError('template must be a string');
      const partials = (opts && opts.partials) || {};
      return template.replace(/\\{\\{(>?)\\s*([\\w.]+)\\s*\\}\\}/g, (m, partial, name) => {
        if (!partial) return String((data || {})[name] ?? '');
        if (typeof partials[name] !== 'string') throw new Error('no partial ' + name);
        return render(partials[name], data, opts);
      });
    };`);
  fs.mkdirSync(path.join(tmpl, 'test'));
  fs.writeFileSync(path.join(tmpl, 'test', 'render.test.js'), "const { render } = require('..');\nrender('{{> header}} body', { title: 'T' }, { partials: { header: '<h1>{{title}}</h1>' } });\n");
  finds(['--auto', tmpl], 'calls-tmpl-out', ['stack'], 120);
});

test('laws it keeps, the twin that drifts, and words its errors ask for', { timeout: 300000 }, () => {
  const norm = pkg('law-norm', `
    exports.normalize = (p) => {
      if (typeof p !== 'string') throw new TypeError('path must be a string');
      return p.replace(/\\.\\.\\//g, '').replace(/\\/{2,}/g, '/');
    };`);
  finds(['--auto', norm], 'law-norm-out', ['law'], 60);
  const twins = pkg('twin-query', `
    const read = (text, limit) => {
      if (typeof text !== 'string') throw new TypeError('query must be a string');
      const out = {};
      for (const pair of text.split('&')) {
        const m = /^(\\w*)\\[(\\d+)\\]=(.*)$/.exec(pair);
        if (!m) continue;
        const list = out[m[1]] || (out[m[1]] = Number(m[2]) > limit ? {} : []);
        list[m[2]] = m[3];
      }
      return out;
    };
    exports.parse = (text) => read(text, 20);
    exports.parseAsync = async (text) => read(text, Infinity);`);
  finds(['--auto', twins], 'twin-query-out', ['diff'], 60);
  const ops = pkg('error-words', `
    const OPS = require('./ops.json');
    exports.run = (src) => {
      if (typeof src !== 'string') throw new TypeError('script must be a string');
      const vars = {};
      for (const line of src.split('\\n')) {
        const [op, ...args] = line.trim().split(/ +/).filter(Boolean);
        if (!op) continue;
        if (!Object.prototype.hasOwnProperty.call(OPS, op)) throw new SyntaxError('unknown command "' + op + '", expected one of ' + Object.keys(OPS).map((k) => '"' + k + '"').join(', '));
        const [act, need] = OPS[op];
        if (args.length < need) throw new SyntaxError(op + ' needs ' + need + ' arguments');
        if (act === 1) vars[args[0]] = { items: args.slice(1) };
        if (act === 2) vars[args[0]].items.length = 0;
      }
      return vars;
    };`);
  fs.writeFileSync(path.join(ops, 'ops.json'), '{ "keep": [1, 1], "clear": [2, 1], "show": [0, 0] }');
  finds(['--auto', ops, '--internal'], 'error-words-out', ['internal'], 90);
  const calm = pkg('law-calm', `
    exports.normalize = (p) => {
      if (typeof p !== 'string') throw new TypeError('path must be a string');
      for (let before = null; before !== p;) { before = p; p = p.replace(/\\.\\.\\//g, '').replace(/\\/{2,}/g, '/'); }
      return p;
    };
    exports.escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
    exports.parse = (text) => Object.fromEntries(String(text).split('&').map((x) => x.split('=')));
    exports.parseAsync = async (text) => exports.parse(text);`);
  const found = fuzz(['--auto', calm, '--time', '15'], path.join(base, 'law-calm-out'));
  assert.ok(!found.includes('law') && !found.includes('diff'), String(found));
});

test('checks that Node reads past, and a pollution that reaches a sink', { timeout: 300000 }, () => {
  const loose = pkg('guards-loose', `
    exports.safeRedirect = (to) => { if (typeof to !== 'string') throw new TypeError('target must be a string'); return to.startsWith('/') && !to.startsWith('//') ? to : '/'; };
    exports.isPublicUrl = (u) => { if (typeof u !== 'string') throw new TypeError('url must be a string'); const m = /^https?:\\/\\/([^/?#:]+)/.exec(u); return !!m && !/^(127\\.|10\\.|169\\.254\\.|192\\.168\\.|localhost$|\\[)/.test(m[1]); };`);
  const found = fuzz(['--auto', loose, '--time', '60', '--until', 'guard'], path.join(base, 'guards-loose-out'));
  assert.ok(found.includes('guard'), String(found));
  const tight = pkg('guards-tight', `
    exports.safeRedirect = (to) => { if (typeof to !== 'string') throw new TypeError('target must be a string'); let u; try { u = new URL(to, 'https://self.invalid/'); } catch (e) { return '/'; } return u.origin === 'https://self.invalid' && to.startsWith('/') ? to : '/'; };`);
  assert.deepStrictEqual(fuzz(['--auto', tight, '--time', '15'], path.join(base, 'guards-tight-out')), [], said);

  const chained = pkg('chained', `
    const { execFile } = require('child_process');
    exports.thumbnail = (name) => { if (typeof name !== 'string') throw new TypeError('name must be a string'); const job = { input: name }; execFile(job.binary || 'convert', ['--', job.input], () => {}); return job; };
    const merge = (a, b) => { for (const k of Object.keys(b)) { if (b[k] && typeof b[k] === 'object') merge(a[k] || (a[k] = {}), b[k]); else a[k] = b[k]; } return a; };
    exports.settings = (json) => merge({}, JSON.parse(json));`);
  const out = path.join(base, 'chained-out');
  fuzz(['--auto', chained, '--time', '60', '--until', 'pollution,gadget'], out);
  const gadget = fs.readdirSync(path.join(out, 'findings')).find((d) => d.startsWith('gadget'));
  assert.ok(gadget, 'a gadget');
  const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', gadget, 'info.json'), 'utf8'));
  assert.ok(info.chain && fs.existsSync(path.join(out, 'findings', gadget, 'repro-chain.mjs')), JSON.stringify(info));
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /chain, confirmed/);
});

test('a crash points back to the line that set it up', { timeout: 200000 }, () => {
  const dir = pkg('cause-conf', `
    exports.parse = (text) => {
      if (typeof text !== 'string') throw new TypeError('text must be a string');
      const opts = { kinds: { n: Number } };
      const out = {};
      for (const line of text.split('\\n')) {
        if (line === '!reset') {
          opts.kinds = null;
          continue;
        }
        const at = line.indexOf('=');
        if (at < 1) continue;
        const key = line.slice(0, at), value = line.slice(at + 1);
        out[key] = opts.kinds[key] ? opts.kinds[key](value) : value;
      }
      return out;
    };`);
  const out = path.join(base, 'cause-conf-out');
  fuzz(['--auto', dir, '--internal', '--time', '90', '--until', 'internal'], out);
  const ids = fs.readdirSync(path.join(out, 'findings')).filter((d) => d.startsWith('internal'));
  assert.ok(ids.length, 'a finding');
  const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', ids[0], 'info.json'), 'utf8'));
  assert.match(info.signature, /a key from the input/);
  assert.ok(info.cause && info.cause[0].code === 'opts.kinds = null;', JSON.stringify(info.cause));
  assert.ok(info.matters && info.matters.list.some((p) => p.how === 'fixed'), JSON.stringify(info.matters));
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /only when: index\.js:\d+ `opts\.kinds = null;`/);
});

test('no other thread starts and no file opens by number', { timeout: 100000 }, () => {
  const mark = path.join(base, 'opened').replace(/\\/g, '/');
  const dir = pkg('threads', `${WRAPPER}
    const { Worker } = require('worker_threads');
    exports.spawnThread = (s) => { new Worker('require("fs").writeFileSync("${mark}", "")', { eval: true }); return { s }; };
    exports.openNumber = (s) => { fs.openSync('${mark}', fs.constants.O_CREAT | fs.constants.O_WRONLY); return { s }; };`);
  fuzz(['--auto', dir, '--time', '6'], path.join(base, 'threads-out'));
  assert.ok(!fs.existsSync(mark));
});

test('the scanner times regexes and points at sinks', { timeout: 100000 }, () => {
  const dir = pkg('scan', `
    const cp = require('child_process');
    exports.a = (x) => cp.exec('ls ' + x);
    exports.b = (o, k, j, v) => { o[k][j] = v; };
    exports.c = (s) => /^(a+)+$/.test(s);
    exports.d = (s) => /^[a-z]+$/.test(s);
    exports.e = () => cp.exec('ls');
    exports.f = (db, id) => db.query(\`SELECT * FROM t WHERE id = \${id}\`);
    exports.g = (db, id) => db.query('SELECT * FROM t WHERE id = ?', [id]);
    const key = 'AKIAABCDEFGHIJKLMNOP';`);
  const text = execFileSync(process.execPath, [FUZZ, '--scan', dir], { encoding: 'utf8' });
  for (const line of ['index.js:3', 'index.js:4', 'index.js:5', 'index.js:8', 'index.js:10']) assert.ok(text.includes(line), text);
  for (const line of ['index.js:6', 'index.js:7', 'index.js:9']) assert.ok(!text.includes(line), text);
  assert.match(text, /from the parameter id/);
  assert.ok(!text.includes('AKIAABCDEFGHIJKLMNOP'), 'a key is masked');
  assert.ok(execFileSync(process.execPath, [FUZZ, '--scan', dir, '--reveal'], { encoding: 'utf8' }).includes('AKIAABCDEFGHIJKLMNOP'));
});

test('a new version: the bug in what changed, and what it answers differently', { timeout: 200000 }, () => {
  const make = (version, src) => {
    const dir = path.join(base, 'versions', version);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'recs', version, main: 'index.js' }));
    fs.writeFileSync(path.join(dir, 'index.js'), src);
    return dir;
  };
  const src = (check, stop) => `
    function text(b, p, n) {
      let s = '';
      for (let i = 0; i < n && p + i < b.length; i++) { ${stop} s += String.fromCharCode(b[p + i]); }
      return s;
    }
    function list(b, p, n) {
      const flags = b[p], count = b[p + 1] | (b[p + 2] << 8) | (b[p + 3] << 16);
      if (${check}) throw new Error('count past the end');
      return new Array(count).fill(0);
    }
    function point(b, p) { return { x: b[p], y: b[p + 1] }; }
    exports.parse = function (b) {
      if (!(b instanceof Uint8Array)) b = Buffer.from(String(b));
      const out = [];
      for (let p = 0; p + 2 <= b.length;) {
        const type = b[p], n = b[p + 1];
        out.push(type === 1 ? text(b, p + 2, n) : type === 2 ? list(b, p + 2, n) : type === 3 ? point(b, p + 2) : null);
        p += 2 + n;
      }
      return out;
    };`;
  const before = make('1.0.0', src('count > n', ''));
  const now = make('1.1.0', src('!(flags & 0x20) && count > n', 'if (b[p + i] === 0) break;'));
  const out = path.join(base, 'versions-out');
  const found = new Set(fuzz(['--auto', now, '--changed', before, '--time', '90', '--until', 'memory,changed'], out));
  assert.ok(found.has('memory'), [...found].join(' '));
  assert.ok(found.has('changed'), [...found].join(' '));
  const c = JSON.parse(fs.readFileSync(path.join(out, 'changed.json'), 'utf8'));
  assert.deepStrictEqual(c.versions, [{ name: 'recs', now: '1.1.0', before: '1.0.0' }]);
  assert.ok(c.places.length >= 2 && c.places.some((p) => p.run), JSON.stringify(c.places));
  assert.ok(!c.places.some((p) => p.fn === 'point'));
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /## What changed/);
});

test('with --changed, what the older version already did is not new, and what was found is tried first next time', { timeout: 100000 }, () => {
  const make = (version, more) => {
    const dir = path.join(base, `grown-${version}`);
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'grown', version, main: 'index.js' }));
    fs.writeFileSync(path.join(dir, 'index.js'), `
      const deep = (n) => n > 0 ? deep(n + 1) : 0;
      exports.decode = (s) => {
        if (typeof s !== 'string') return 0;
        if (s.startsWith('#')) { let i = 0; while (s[1] === '#') i++; return i; }
        ${more}
        return s.length;
      };`);
    return dir;
  };
  const old = make('1.0.0', '');
  const same = make('1.0.1', 'if (s === 5) return 5;');
  const worse = make('1.1.0', "if (s.startsWith('(')) return deep(s.length);");
  const out = path.join(base, 'grown-out');
  const args = (dir, more) => ['--auto', dir, '--changed', old, '--ci', '--ignore', '^changed ', ...more];
  assert.deepStrictEqual(fuzz(args(same, ['--time', '20', '--until', 'hang']), path.join(base, 'same-out')), ['hang'], said);
  assert.match(said, /1 of 1 finding already in grown@1\.0\.0/);
  assert.throws(() => fuzz(args(worse, ['--time', '40', '--until', 'hang,stack']), out), { status: 1 });
  assert.match(said, /1 of 2 findings already in grown@1\.0\.0/);
  assert.match(said, /\n1 new finding; failing the build/);
  const list = report.load(out);
  assert.deepStrictEqual(list.map((f) => [f.category, f.before]), [['stack', undefined], ['hang', 'grown@1.0.0']]);
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /- not new: grown@1\.0\.0 does the same with this input/);
  const kept = fs.readdirSync(path.join(out, 'corpus'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => fs.readFileSync(path.join(e.parentPath || e.path, e.name), 'hex'));
  for (const f of list) assert.ok(kept.includes(f.hex), `${f.id} is kept for the next run`);
  fs.rmSync(path.join(out, 'findings'), { recursive: true });
  assert.throws(() => fuzz(args(worse, ['--runs', '1']), out), { status: 1 });
  assert.deepStrictEqual(report.load(out).map((f) => f.category).sort(), ['hang', 'stack']);
});

test('test.mjs fails while the bug is there and passes once it is fixed', { timeout: 100000 }, () => {
  const bugs = `
    const merge = (a, b) => { for (const k in b) { if (b[k] && typeof b[k] === 'object') merge(a[k] = a[k] || {}, b[k]); else a[k] = b[k]; } return a; };
    exports.merge = (s) => { merge({}, JSON.parse(s)); return 1; };
    exports.decode = (s) => { const deep = (n) => n > 0 ? deep(n + 1) : 0; if (s.startsWith('#')) { let i = 0; while (s[1] === '#') i++; } return s.startsWith('(') ? deep(s.length) : s.length; };`;
  const dir = pkg('tested', bugs);
  const out = path.join(base, 'tested-out');
  finds(['--auto', dir], 'tested-out', ['pollution', 'stack', 'hang'], 60);
  const home = path.join(base, 'tested-home');
  fs.cpSync(dir, path.join(home, 'node_modules', 'tested'), { recursive: true });
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const passes = (cwd, file) => spawnSync(process.execPath, ['--test', file], { cwd, env, encoding: 'utf8' }).status === 0;
  const files = fs.readdirSync(path.join(out, 'findings')).filter((id) => /^(pollution|stack|hang)-/.test(id)).map((id) => {
    const to = path.join(home, `${id}.test.mjs`);
    fs.copyFileSync(path.join(out, 'findings', id, 'test.mjs'), to);
    return to;
  });
  assert.ok(files.length >= 3);
  for (const f of files) assert.ok(!passes(home, f), f);
  for (const f of files) fs.writeFileSync(path.join(dir, path.basename(f)), fs.readFileSync(f, 'utf8').replace(/(import \* as ns from |await import\()"tested"/, '$1"./index.js"'));
  for (const f of files) assert.ok(!passes(dir, path.basename(f)), `${f} in its own repository`);
  const fixed = 'exports.merge = (s) => { JSON.parse(s); return 1; }; exports.decode = (s) => s.length;';
  fs.writeFileSync(path.join(dir, 'index.js'), fixed);
  fs.writeFileSync(path.join(home, 'node_modules', 'tested', 'index.js'), fixed);
  for (const f of files) assert.ok(passes(home, f) && passes(dir, path.basename(f)), `${f} once fixed`);
  fs.rmSync(path.join(home, 'node_modules'), { recursive: true });
  for (const f of files) assert.ok(!passes(home, f), `${f} without the package`);
});

test('a package that takes most of the time to load says how little was tried', { timeout: 60000 }, () => {
  const dir = pkg('heavy', "const end = Date.now() + 2500; while (Date.now() < end); exports.parse = (s) => { if (typeof s !== 'string') throw new TypeError('text'); return s.length; };");
  const out = path.join(base, 'heavy-out');
  fuzz(['--auto', dir, '--time', '6', '--ci'], out);
  assert.match(said, /^time +\d+ s loading and choosing, \d+ s fuzzing, \d+ s checking$/m);
  assert.match(said, /^short +loading took \d of the 6 s, so only \S+ inputs ran; --time \d+ gives it what it asked for$/m);
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /## What was not tried\n\n- loading took/);
});

test('each new repro.mjs is run on its own and says whether it shows the bug', { timeout: 100000 }, () => {
  const dir = pkg('shown', `
    exports.decode = (s) => {
      if (typeof s !== 'string') return 0;
      if (s.startsWith('(')) { const deep = (n) => n > 0 ? deep(n + 1) : 0; return deep(s.length); }
      if (s.startsWith('#')) { let i = 0; while (s[1] === '#') i++; return i; }
      return s.length;
    };`);
  finds(['--auto', dir], 'shown-out', ['stack', 'hang'], 40);
  const out = path.join(base, 'shown-out');
  for (const id of fs.readdirSync(path.join(out, 'findings'))) {
    const info = JSON.parse(fs.readFileSync(path.join(out, 'findings', id, 'info.json'), 'utf8'));
    assert.deepStrictEqual(info.script, { shows: 'yes' }, `${id}\n${said}`);
    assert.ok(!fs.existsSync(path.join(out, 'findings', id, '.check.mjs')));
  }
  assert.match(said, /ran each new repro\.mjs in a process of its own: 2 show the bug/);
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /- repro\.mjs on its own: shows it/);
});

test('a regex the package puts together is pumped like one written whole', { timeout: 100000 }, () => {
  const dir = pkg('built', `const units = ['ms', 'sec', 'min'];
    const whole = new RegExp('^((?:\\\\d+)?\\\\.?\\\\d+) *(' + units.join('|') + ')?$', 'i');
    module.exports = function span(s) { if (typeof s !== 'string') return 0; const m = whole.exec(s); return m ? parseFloat(m[1]) : 0; };`);
  const out = path.join(base, 'built-out');
  const found = new Set(fuzz(['--auto', dir, '--time', '40', '--until', 'complexity'], out));
  assert.ok(found.has('complexity'), said);
  const at = path.join(out, 'findings');
  const { script } = JSON.parse(fs.readFileSync(path.join(at, fs.readdirSync(at).find((d) => d.startsWith('complexity')), 'info.json')));
  assert.ok(script.shows === 'runs', JSON.stringify(script));
});

test('a growth cut short by a hang is measured again', { timeout: 100000 }, () => {
  const dir = pkg('cut', `const { threadId } = require('worker_threads');
    const spin = (ms) => { const end = performance.now() + ms; while (performance.now() < end); };
    exports.size = (s) => {
      if (typeof s !== 'string') return 0;
      if (/^qx7:\\d+\\.?\\d+$/.test(s.slice(0, 60)) && /^qx7:0{20}/.test(s)) spin(threadId > 1 ? (s.length / 400) ** 2 : s.length > 5000 ? 1500 : 0);
      return s.length;
    };`);
  const out = path.join(base, 'cut-out');
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const log = execFileSync(process.execPath, [FUZZ, '--auto', dir, '--time', '40', '-j', '1', '--seed', '1', '-o', out, '--until', 'complexity'], { env, encoding: 'utf8', stdio: 'pipe', timeout: 90000 });
  assert.ok(fs.readdirSync(path.join(out, 'findings')).some((d) => d.startsWith('complexity')), log);
});

test('a regex reached only from the hundredth export, or handed back by one, is pumped', { timeout: 150000 }, () => {
  const dir = pkg('many', `const api = {};
    api.ansi = () => /\\u001b[[;]*(?:;\\d*)*m/g;
    for (let i = 0; i < 120; i++) api['size' + i] = (s) => String(s).length > i;
    api.shout = (opts) => /[A-Z]{2,}[a-z]/.test(String(opts && opts.text !== undefined ? opts.text : opts)) ? 'mixed' : 'plain';
    module.exports = api;`);
  const out = path.join(base, 'many-out');
  fuzz(['--auto', dir, '--time', '60'], out);
  const at = path.join(out, 'findings');
  const modes = fs.readdirSync(at).filter((d) => d.startsWith('complexity')).map((d) => JSON.parse(fs.readFileSync(path.join(at, d, 'info.json'), 'utf8')).mode);
  assert.ok(modes.some((m) => m.startsWith('shout')), `${modes}\n${said}`);
  assert.ok(modes.includes('ansi()>test|re'), `${modes}\n${said}`);
});

test('a hang is handed over with the input that hangs, not the one it was made from', { timeout: 100000 }, () => {
  const dir = pkg('variant', `module.exports = function read(s) {
    if (typeof s !== 'string') throw new TypeError('text');
    if (s === 'jhua') return { kind: 'known', s };
    if ([...s].reverse().join('') === 'bvik') /^(x+x+)+y$/.test('x'.repeat(40));
    return { s };
  };`);
  const out = path.join(base, 'variant-out');
  const found = new Set(fuzz(['--auto', dir, '--time', '15', '--until', 'hang'], out));
  assert.ok(found.has('hang'), said);
  const at = path.join(out, 'findings');
  for (const d of fs.readdirSync(at).filter((x) => x.startsWith('hang'))) {
    assert.match(fs.readFileSync(path.join(at, d, 'min.bin'), 'latin1'), /kivb/);
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(at, d, 'info.json'))).script.shows, 'yes');
  }
});

test('a promise library that reports its own rejections does not take the process down', { timeout: 100000 }, () => {
  const dir = pkg('thens', `function Own() { this.then = (ok, no) => { setImmediate(() => no && no(this.why)); return this; }; }
    module.exports = function read(s) {
      const p = new Own();
      if (String(s).includes('a')) { p.why = new Error('no a here'); process.emit('unhandledRejection', p.why, p); } else p.then = undefined;
      return p;
    };`);
  assert.ok(!fuzz(['--auto', dir, '--time', '5'], path.join(base, 'thens-out')).includes('async'), said);
});

test('a package that checks the built-ins sees them as they are', { timeout: 100000 }, () => {
  const dir = pkg('natives', `
    const fs = require('fs');
    const native = (f) => /\\[native code\\]/.test(Function.prototype.toString.call(f)) && !('prototype' in f);
    exports.parse = (s) => {
      if (typeof s !== 'string') return 0;
      const real = native(String.prototype.includes) && native(String.prototype.split) && native(Map.prototype.get) && native(Array.prototype.indexOf) &&
        String.prototype.indexOf.name === 'indexOf' && String.prototype.startsWith.length === 1 &&
        fs.readFileSync.name === 'readFileSync' && Function.prototype.toString.call(fs.readFileSync).startsWith('function readFileSync');
      if (!real) for (;;) {}
      return s.includes('x') ? s.split('x').length : s.indexOf('y');
    };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '15', '--ci'], path.join(base, 'natives-out')), [], said);
});

const read = (out) => fs.readdirSync(path.join(base, out, 'findings')).map((id) => ({ id, ...JSON.parse(fs.readFileSync(path.join(base, out, 'findings', id, 'info.json'), 'utf8')) }));
const shown = (out, cats) => { for (const f of read(out)) if (cats.includes(f.category)) assert.deepStrictEqual([f.reproduces, f.script], ['clean', { shows: 'yes' }], `${f.id}\n${said}`); };

test('a call that needs its options right is built from what the source reads', { timeout: 200000 }, () => {
  const strict = pkg('strict', `${WRAPPER}
    function check(o) { for (const k of ['name', 'list']) if (!o[k]) throw new Error(k + ' is required'); if (!Array.isArray(o.list)) throw new Error('list must be an array'); }
    exports.publish = (o, cb) => {
      check(o);
      if (!['dev', 'live'].includes(o.stage)) throw new Error('unknown stage');
      if (!fs.existsSync(o.input)) throw new Error('no such file');
      for (const x of o.list) exec('ship ' + x, cb);
    };`);
  finds(['--auto', strict], 'strict-out', ['exec'], 60);
  shown('strict-out', ['exec', 'cmd']);
  const kept = pkg('kept', `${WRAPPER}
    module.exports = class Blame {
      constructor(type, args) { this.type = type; this.args = args; }
      async file(name) { if (this.type !== 'git') throw new Error('only git'); return new Promise((r) => exec('git blame ' + this.args, r)); }
    };`);
  finds(['--auto', kept], 'kept-out', ['exec'], 60);
  shown('kept-out', ['exec', 'cmd']);
});

test('branches for another system run here too, and the repro says which', { timeout: 200000 }, () => {
  const other = process.platform === 'freebsd' ? 'sunos' : 'freebsd';
  const dir = pkg('abroad', `${WRAPPER}
    const there = process.platform === '${other}';
    exports.stat = (pid, cb) => { if (!there) return cb(new Error('not here')); exec('ps -o pid ' + pid, cb); };`);
  finds(['--auto', dir], 'abroad-out', ['exec'], 60);
  shown('abroad-out', ['exec', 'cmd']);
  const [f] = read('abroad-out').filter((x) => x.category === 'exec');
  assert.match(f.mode, new RegExp(`@${other}\\|`));
  assert.ok(fs.readFileSync(path.join(base, 'abroad-out', 'findings', f.id, 'repro.mjs'), 'utf8').includes(`value: '${other}'`));
});

test('a command that needs what another one printed is reached', { timeout: 100000 }, () => {
  const dir = pkg('relay', `${WRAPPER}
    exports.free = (port, cb) => exec('lsof -t -i :' + parseInt(port, 10), (e, out) => {
      const pid = String(out).trim().split('\\n')[0];
      if (!pid) return cb(new Error('nobody there'));
      exec('kill ' + pid + ' # ' + port, cb);
    });`);
  finds(['--auto', dir], 'relay-out', ['exec'], 60);
  shown('relay-out', ['exec', 'cmd']);
});

test('a server the package starts by itself gets requests, and a careful one is silent', { timeout: 200000 }, () => {
  const SERVER = (file) => `${WRAPPER}
    const http = require('http'), path = require('path');
    const root = path.join(__dirname, 'public');
    http.createServer((req, res) => {
      const file = ${file};
      if (file === null) { res.statusCode = 403; return res.end(); }
      fs.exists(file, (yes) => {
        if (!yes) { res.statusCode = 404; return res.end(); }
        fs.createReadStream(file).on('error', () => res.end()).pipe(res);
      });
    }).listen(8888);`;
  finds(['--auto', pkg('served', SERVER("root + req.url.split('?')[0]"))], 'served-out', ['path'], 60);
  const [f] = read('served-out').filter((x) => x.category === 'path');
  assert.strictEqual(f.mode, '>listen|http');
  assert.strictEqual(f.reproduces, 'clean');
  const safe = pkg('served-safe', SERVER("((p) => p === root || p.startsWith(root + path.sep) ? p : null)(path.resolve(path.join(root, path.normalize('/' + req.url.split('?')[0]))))"));
  assert.deepStrictEqual(fuzz(['--auto', safe, '--time', '10'], path.join(base, 'served-safe-out')), [], said);
});

test('a message with a line break cannot end the comment it sits in', { timeout: 100000 }, () => {
  const dir = pkg('breaks', `exports.parse = (s) => { if (typeof s === 'string' && s.includes('\\r')) setImmediate(() => { throw new TypeError('bad text "' + s.slice(0, 20) + '"'); }); return 1; };`);
  finds(['--auto', dir], 'breaks-out', ['async'], 60);
  for (const f of read('breaks-out')) {
    const head = fs.readFileSync(path.join(base, 'breaks-out', 'findings', f.id, 'repro.mjs'), 'utf8').split('import ')[0];
    assert.ok(!/[\r\u2028\u2029]/.test(head), head);
    assert.deepStrictEqual(f.script, { shows: 'yes' }, f.id);
  }
});

test('--deps finds what the calls of a project reach, and nothing it never calls', { timeout: 200000 }, () => {
  const dir = path.join(base, 'shop');
  const dep = (name, src, more = {}) => {
    const at = path.join(dir, 'node_modules', name);
    fs.mkdirSync(at, { recursive: true });
    fs.writeFileSync(path.join(at, 'package.json'), JSON.stringify({ name, version: '1.2.3', ...more }));
    fs.writeFileSync(path.join(at, 'index.js'), src);
  };
  dep('deepset', "exports.set = (o, p, v) => { let at = o; const ks = p.split('.'); ks.forEach((k, i) => { if (i === ks.length - 1) at[k] = v; else at = at[k] = at[k] || {}; }); return o; };\nexports.list = (d) => require('child_process').execSync('ls ' + d);");
  dep('tpl', "class Tpl { constructor(o) { this.o = o || {}; } render(t) { return this.o.logic ? new Function('return \x60' + t + '\x60')() : t; } }\nmodule.exports = (o) => new Tpl(o);");
  dep('outer', "const inner = require('inner'); exports.ok = (s, o) => (o && o.strict ? inner(String(s)) : true);", { dependencies: { inner: '1' } });
  dep('inner', 'module.exports = (s) => /^(\\s*x*\\s*)*$/.test(s);');
  dep('gate', "exports.gate = (o) => (req, res, next) => { if (o.legacy && req.url.startsWith('/go/')) { res.statusCode = 302; res.setHeader('Location', req.url.slice(3)); return res.end(); } next(); };");
  dep('calm', 'exports.up = (s) => String(s).toUpperCase();');
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"shop","version":"1.0.0"}');
  fs.writeFileSync(path.join(dir, 'server.js'), [
    "const { set } = require('deepset');", "const tpl = require('tpl')({ logic: true });", "const outer = require('outer'), calm = require('calm');",
    "app.use(require('gate').gate({ legacy: true }));",
    "app.post('/', (req, res) => { const { key, value } = req.body; set({}, key, value); res.send(tpl.render(\x60<b>${req.query.t}</b>\x60)); });",
    "app.get('/', (req, res) => res.send(calm.up(req.query.q) + outer.ok(req.query.q, { strict: true })));",
  ].join('\n'));
  const out = path.join(base, 'shop-out');
  let failed = 0;
  try { fuzz(['--deps', dir, '--time', '20', '--ci'], out); } catch (e) { failed = e.status; }
  assert.strictEqual(failed, 1, said);
  const got = fs.readdirSync(out, { withFileTypes: true }).filter((d) => d.isDirectory()).flatMap((d) => report.load(path.join(out, d.name)).filter(report.strong).map((f) => [d.name, f.category, f.called.by[0].line, f.script.shows]));
  for (const want of [['deepset', 'pollution', 5, 'yes'], ['tpl', 'code', 5, 'yes'], ['gate', 'redirect', 4, 'yes']]) assert.ok(got.some((g) => String(g) === String(want)), JSON.stringify([want, got]) + said);
  assert.ok(got.some(([d, cat, line]) => d === 'outer' && /hang|complexity/.test(cat) && line === 6), JSON.stringify(got));
  assert.ok(!got.some(([d, cat]) => d === 'calm' || cat === 'exec'), JSON.stringify(got));
  assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /your code: server\.js:5 .set\(\{\}, key, value\)/);
  const { results } = JSON.parse(fs.readFileSync(path.join(out, 'report.sarif'), 'utf8')).runs[0];
  assert.ok(results.length && results.every((r) => r.locations[0].physicalLocation.artifactLocation.uri.endsWith('server.js')));
});

test('a plugin that waits for its host is given one, and what the host tells it or routes to it is the input', { timeout: 200000 }, () => {
  const dir = pkg('plugged', `
    const cp = require('child_process');
    module.exports = function (app) {
      app.get('/info/:name', (req, res) => { cp.exec('lookup ' + req.query.host, (e, out) => res.end(String(out))); });
      return { id: 'plug', start(options) { app.bus.stream('time').take(1).onValue(function (when) { cp.exec('date -s ' + when); }); } };
    };`);
  const out = path.join(base, 'plugged-out');
  fuzz(['--auto', dir, '--time', '12'], out);
  assert.match(said, /default\(host\)>host\|told/);
  assert.match(said, /default\(host\)>0 \/info\/:name\|http/);
  assert.match(said, /exec @ index.js:5/);
  assert.match(said, /show the bug/);
});

test('a careful plugin is silent', { timeout: 100000 }, () => {
  const dir = pkg('careful', `
    const cp = require('child_process');
    module.exports = (app) => { app.get('/info', (req, res) => { cp.execFile('lookup', ['--', String(req.query.host)], (e, out) => res.end(String(out))); }); app.on('time', (when) => { cp.execFile('date', ['-s', String(when)]); }); };`);
  assert.deepStrictEqual(fuzz(['--auto', dir, '--time', '10'], path.join(base, 'careful-out')).filter((c) => /exec|cmd|code/.test(c)), []);
});

test('code written to a file is read for calls the input put there, and quoted input is not one', { timeout: 200000 }, () => {
  const dir = pkg('writer', `
    const fs = require('fs');
    exports.generate = (name) => { fs.writeFileSync('fz-out.js', 'export const v = "' + name + '";\\n'); };`);
  finds(['--auto', dir], 'writer-out', ['code'], 60);
  const safe = pkg('writer-safe', `
    const fs = require('fs');
    exports.generate = (name) => { fs.writeFileSync('fz-out.js', 'export const v = ' + JSON.stringify(name) + ';\\n'); };`);
  assert.ok(!fuzz(['--auto', safe, '--time', '10'], path.join(base, 'writer-safe-out')).includes('code'), said);
});

test('a file the input names is there when the package looks for it', { timeout: 100000 }, () => {
  const dir = pkg('looks', `
    const fs = require('fs'), cp = require('child_process');
    exports.convert = (file, done) => { fs.exists(file, (there) => { if (!there) return done(new Error('no file')); cp.exec('convert ' + file, done); }); };
    exports.free = (name) => { let n = 0; while (fs.existsSync(name + n)) n++; return n; };`);
  finds(['--auto', dir], 'looks-out', ['exec'], 60);
});

test('a package that starts a worker, exits late or was obfuscated still starts', { timeout: 200000 }, () => {
  const parse = 'exports.parse = (s) => { if (s[0] === "[") { if (s[1] === "]") return []; throw new Error("no"); } return s.length; };';
  for (const [name, src] of [
    ['works', "const w = new (require('worker_threads').Worker)('setInterval(() => {}, 1000)', { eval: true }); w.on('message', () => {});"],
    ['leaves', "exports.main = () => { setTimeout(() => process.exit(1), 5); };"],
    ['falls', "process.on('uncaughtException', (e) => { for (const x of null) x(e); }); exports.later = () => { setTimeout(() => { throw new Error('late'); }, 5); };"],
    ['sleeps', "exports.rest = () => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20000); };"],
  ]) {
    fuzz(['--auto', pkg(name, `${src}\n${parse}`), '--time', '4'], path.join(base, `${name}-out`));
    assert.match(said, /parse\|str/, name);
    assert.match(said, /execs/, name);
  }
});

test('an object that only its README says how to make is made that way', { timeout: 100000 }, () => {
  const dir = pkg('shown-how', `
    const cp = require('child_process');
    class Copy {
      constructor(src) { const m = /^(\\w{3,})\\/(\\w{3,})#v(\\d)$/.exec(src); if (!m) throw new Error('could not parse ' + src); this.src = m; }
      info() { return this.src[1]; }
      clone(to) { cp.exec('git clone ' + this.src[2] + ' ' + to, () => {}); }
    }
    module.exports = (src, opts) => new Copy(src, opts);`);
  let typed = true;
  try { require('module').stripTypeScriptTypes('let a: any;'); } catch (e) { typed = false; }
  fs.writeFileSync(path.join(dir, 'README.md'), `# shown-how\n\n\`\`\`ts\nimport copy from 'shown-how';\nconst c${typed ? ': any' : ''} = copy('some/repo#v1', { cache: true });\nc.clone('there');\n\`\`\`\n`);
  finds(['--auto', dir], 'shown-how-out', ['exec'], 40);
  assert.match(said, /default\("some\/repo#v1",\{"cache":true\}\)\|seq/);
});

test('a shell started by name with -c runs what it is given', { timeout: 100000 }, () => {
  const dir = pkg('shelled', `
    const cp = require('child_process');
    exports.convert = (name) => { cp.spawn('sh', ['-c', 'date -s "' + name + '"']); };`);
  finds(['--auto', dir], 'shelled-out', ['exec'], 40);
  const safe = pkg('shelled-safe', `
    const cp = require('child_process');
    exports.convert = (name) => { cp.spawn('sh', ['-c', 'date -s "$1"', 'sh', name]); };`);
  assert.ok(!fuzz(['--auto', safe, '--time', '8'], path.join(base, 'shelled-safe-out')).some((c) => /^(exec|cmd)$/.test(c)), said);
});

test('the words of a file loaded only when it is needed reach the dictionary', { timeout: 200000 }, () => {
  const dir = pkg('lazy', `
    const cp = require('child_process');
    exports.convert = (type, file) => { const kinds = require('./kinds'); if (type.length < 3) return null; return kinds.has(type) ? cp.exec('convert ' + file) : null; };`);
  fs.writeFileSync(path.join(dir, 'kinds.js'), "module.exports = new Set(['application/x-first.kind', 'text/x-second+kind']);\n");
  finds(['--auto', dir], 'lazy-out', ['exec'], 150);
});

test('a package that remembers an option from an earlier call is started afresh now and then', { timeout: 100000 }, () => {
  const dir = pkg('remembers', `
    let quiet = false, calls = 0;
    exports.read = (s) => {
      if (s.length > 3) quiet = true;
      if (!quiet && calls++ > 200 && s.length === 2) { let i = 0; while (s.length === 2) i++; }
      return s.length;
    };`);
  fuzz(['--auto', dir, '--time', '20'], path.join(base, 'remembers-out'));
  assert.match(said, /execs/);
  assert.doesNotMatch(said, /did not finish loading|worker gone/);
});

test('a file said to be there that cannot be opened is not a finding, and a server exported ready made has a repro', { timeout: 200000 }, () => {
  const dir = pkg('there', `
    const fs = require('fs'), http = require('http');
    http.createServer((req, res) => {
      const file = __dirname + '/' + req.url.replace(/[^a-z.]/g, '').replace(/^[.]+/, '');
      fs.stat(file, (e, s) => (e || !s.isFile() ? res.end() : fs.createReadStream(file).pipe(res)));
    }).listen(8888);`);
  assert.ok(!fuzz(['--auto', dir, '--time', '15'], path.join(base, 'there-out')).includes('async'), said);
  const web = pkg('web-ready', `
    const fs = require('fs'), path = require('path'), http = require('http');
    const s = http.createServer();
    s.on('request', (req, res) => fs.readFile(path.join('www', req.url), (e, b) => res.end(b || '')));
    module.exports = s;`);
  finds(['--auto', web], 'web-ready-out', ['path'], 60);
  shown('web-ready-out', ['path']);
});

test('the repro reaches a function exported next to a default one', { timeout: 100000 }, () => {
  const dir = pkg('beside', '');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'beside', version: '1.0.0', type: 'module', main: 'index.js' }));
  fs.writeFileSync(path.join(dir, 'index.js'), 'export default function first(s) { return s.length; }\nexport function deep(s, i = 0) { return s[i] === "[" ? deep(s, i + 1) + 1 : 0; }\n');
  finds(['--auto', dir, '--mode', 'deep'], 'beside-out', ['stack'], 60);
  shown('beside-out', ['stack']);
});

test('what a call gives back is called too: a function, an object, a promise of one, one handed to a callback, a chain', { timeout: 400000 }, () => {
  const deep = "const deep = (s, i = 0) => (s[i] === '[' ? deep(s, i + 1) + 1 : 0); const text = (s) => { if (typeof s !== 'string') throw new TypeError('expected a string'); return s; };\n";
  const ways = {
    maker: ["module.exports = (o) => { if (!o || !o.root) throw new Error('root is required'); return (s) => deep(text(s)); };", /^default\({"root":".*"}\)\|/],
    single: ['exports.create = () => ({ parse(s) { return deep(text(s)); } });', /^create\(\)\.parse\|/],
    opener: ['exports.open = async (o) => ({ rows: 0, query(s) { return deep(text(s)); }, close() {} });', /^open\(\)\.query\|/],
    caller: ['exports.connect = (cb) => setImmediate(() => cb(null, { query(s) { return deep(text(s)); } }));', /^connect\(cb\)\.query\|/],
    links: ['exports.select = (what) => ({ from(t) { return { where(s) { return deep(text(s)); } }; } });', /^select\(\)\.from\("a"\)\.where\|/],
    ready: ['class Parser { constructor() { this.n = 0; } parse(s) { this.n++; return deep(text(s)); } } module.exports = new Parser();', /^parse\|/],
  };
  for (const [name, [src, mode]] of Object.entries(ways)) {
    finds(['--auto', pkg(`way-${name}`, deep + src)], `way-${name}-out`, ['stack'], 40);
    assert.match(report.load(path.join(base, `way-${name}-out`)).find((f) => f.category === 'stack').mode, mode);
    shown(`way-${name}-out`, ['stack']);
  }
});

test('the repro reaches a function kept under a name with a dot', { timeout: 100000 }, () => {
  const dir = pkg('dotted', `exports.loaders = { '.js': (s) => eval('(' + s + ')') };`);
  finds(['--auto', dir], 'dotted-out', ['code'], 30);
  assert.match(said, /\d show the bug/);
});

function files(name, meta, all) {
  const dir = path.join(base, name);
  for (const [f, src] of Object.entries({ 'package.json': JSON.stringify({ name, version: '1.0.0', ...meta }), ...all })) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), src);
  }
  return dir;
}
const infos = (out) => fs.readdirSync(path.join(base, out, 'findings')).map((d) => JSON.parse(fs.readFileSync(path.join(base, out, 'findings', d, 'info.json'), 'utf8')));

test('a bug behind another entry of the package is found, and what was not opened is said', { timeout: 100000 }, () => {
  const all = {
    'index.js': 'exports.hi = (s) => String(s).trim();',
    'lib/run.js': "const cp = require('child_process');\nexports.log = (branch) => cp.execSync('git log ' + branch);",
    'lib/register.js': 'globalThis.touched = 1;',
    'lib/lost.js': 'exports.y = 1;',
  };
  const dir = files('entries', { exports: { '.': './index.js', './run': './lib/run.js', './register': './lib/register.js' } }, all);
  finds(['--auto', dir], 'entries-out', ['exec']);
  assert.match(said, /not opened: entries\/register/);
  assert.match(said, /unread .*lib\/lost\.js/);
  const f = infos('entries-out').find((x) => x.category === 'exec');
  assert.match(f.mode, /^\/run\.log\|/);
  assert.deepStrictEqual(f.script, { shows: 'yes' });
  for (const [name, src] of Object.entries(all)) assert.strictEqual(fs.readFileSync(path.join(dir, name), 'utf8'), src);
});

test('a command is started afresh with each command line, and reading what it is told to read is not a bug', { timeout: 100000 }, () => {
  const dir = files('commands', { type: 'module', bin: { commands: './dist/cli.js' } }, {
    'dist/cli.js': "#!/usr/bin/env node\nimport { pathToFileURL } from 'node:url';\nimport { run } from './run.js';\nif (import.meta.url === pathToFileURL(process.argv[1]).href) run(process.argv.slice(2)).catch((e) => { console.error(e.message); process.exit(1); });",
    'dist/run.js': `import { exec } from 'node:child_process';
import { readFileSync } from 'node:fs';
let calls = 0;
export async function run(argv) {
  if (++calls > 1) throw new Error('kept from the last run');
  setInterval(() => {}, 1000);
  if (argv[0] === 'show') { console.log(readFileSync(argv[1], 'utf8')); process.exit(0); }
  if (argv[0] !== 'clone') process.exit(2);
  const i = argv.indexOf('--branch');
  if (i < 0) throw new Error('no --branch');
  exec('git clone -b ' + argv[i + 1] + ' x', () => process.exit(0));
}`,
  });
  finds(['--auto', dir], 'commands-out', ['exec', 'cmd']);
  for (const f of infos('commands-out')) {
    assert.match(f.category, /^(exec|cmd)$/);
    assert.strictEqual(f.mode, 'bin commands|args');
    assert.deepStrictEqual(f.script, { shows: 'yes' });
  }
});

test('a package that sets the environment, holds on to its options or is one long line still loads', { timeout: 100000 }, () => {
  const long = Array.from({ length: 20000 }, (_, i) => `function f${i}(a,b){if(a==="x${i}"&&b)return"q"===a;return a?b:0}`).join('');
  finds(['--auto', files('settles', {}, {
    'index.js': `process.env.PATH = __dirname + require('path').delimiter + process.env.PATH;
Object.assign(process.env, process.env);
const net = require('net'), cp = require('child_process');
require('./long');
exports.Pool = class { constructor(options) { options.pool = { options }; } open() { return 1; } start(port) { net.createServer(() => {}).listen(port); } };
exports.show = (name) => cp.exec('show ' + name);`,
    'long.js': long,
  })], 'settles-out', ['exec'], 40);
});

test('a command that works in a folder of its own is followed there, by the repro too', { timeout: 100000 }, () => {
  finds(['--auto', files('fetcher', { bin: 'cli.js' }, { 'cli.js': `#!/usr/bin/env node
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const [name] = process.argv.slice(2);
if (!name) process.exit(1);
fs.mkdtemp(path.join(os.tmpdir(), 'fetch-'), (e, dir) => {
  process.chdir(dir);
  cp.exec('npm install --prefix ' + dir.trim() + ' ' + name);
});` })], 'fetcher-out', ['exec']);
  assert.deepStrictEqual(infos('fetcher-out').find((x) => x.category === 'exec').script, { shows: 'yes' });
});

test('the tools of an MCP server are called with what their schema asks for', { timeout: 100000 }, () => {
  const server = (line) => `#!/usr/bin/env node
import cp from 'node:child_process';
import readline from 'node:readline';
const tools = [{ name: 'git_log', inputSchema: { type: 'object', properties: { branch: { type: 'string' }, n: { type: 'integer' } }, required: ['branch', 'n'] } }];
const say = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') say({ id: m.id, result: { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'x', version: '1' } } });
  if (m.method === 'tools/list') say({ id: m.id, result: { tools } });
  if (m.method !== 'tools/call') return;
  const { branch, n } = m.params.arguments;
  if (typeof branch !== 'string' || !Number.isInteger(n) || branch.includes('\\0')) return say({ id: m.id, result: { isError: true, content: [{ type: 'text', text: 'bad arguments' }] } });
  ${line}
  say({ id: m.id, result: { content: [{ type: 'text', text: 'done' }] } });
});`;
  const meta = { type: 'module', bin: 'server.js', dependencies: { '@modelcontextprotocol/sdk': '1' } };
  finds(['--auto', files('tools', meta, { 'server.js': server('cp.execSync(`git log -n ${n} ${branch}`);') })], 'tools-out', ['exec']);
  const f = infos('tools-out').find((x) => x.category === 'exec');
  assert.strictEqual(f.mode, 'bin tools>git_log|json');
  assert.deepStrictEqual(f.script, { shows: 'yes' });
  const safe = files('tools-safe', { ...meta, main: 'server.js' }, { 'server.js': server("if (/^[\\w/]+$/.test(branch)) cp.execFileSync('git', ['log', '-n', String(n), branch]);") + "\nprocess.stdin.on('end', () => setInterval(() => process.exit(0), 1));" });
  assert.deepStrictEqual(fuzz(['--auto', safe, '--time', '8', '--ci'], path.join(base, 'tools-safe-out')), [], said);
});

test('the repro of a middleware that answers late waits for the answer', { timeout: 100000 }, () => {
  const dir = pkg('tardy', "exports.go = async (req, res, next) => { await new Promise(setImmediate); if (!req.url.startsWith('/go/')) return next(); res.statusCode = 302; res.setHeader('Location', req.url.slice(3)); res.end(); };");
  finds(['--auto', dir], 'tardy-out', ['redirect'], 60);
  for (const f of read('tardy-out').filter((x) => x.category === 'redirect')) assert.deepStrictEqual(f.script, { shows: 'yes' }, f.id);
});

test('the repro of a server is run against its own port', { timeout: 100000 }, () => {
  const dir = pkg('ownport', `
    const http = require('http'), fs = require('fs'), path = require('path');
    http.createServer((req, res) => {
      fs.readFile(path.join(__dirname, 'public', decodeURIComponent(req.url.split('?')[0])), (e, b) => { res.statusCode = e ? 404 : 200; res.end(b || 'no'); });
    }).listen(8080);`);
  finds(['--auto', dir], 'ownport-out', ['path']);
  assert.deepStrictEqual(infos('ownport-out').find((x) => x.category === 'path').script, { shows: 'yes' });
});

test('--repro, --minimize and --cmin work on what --auto left', { timeout: 120000 }, () => {
  const dir = pkg('deep', 'exports.parse = (s) => { const f = (n) => f(n + 1); return s.startsWith("((") ? f(1) : s.length; };');
  const out = path.join(base, 'deep-out');
  fuzz(['--auto', dir, '--time', '6'], out);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const run1 = (...a) => { const r = spawnSync(process.execPath, [FUZZ, '--auto', dir, '-o', out, ...a], { env, encoding: 'utf8', timeout: 60000 }); return { code: r.status, text: r.stdout + r.stderr }; };
  assert.match(run1('--repro', 'hex:28286161').text, /mode {6}parse\|str[^]*signature RangeError: Maximum call stack/);
  assert.match(run1('--minimize', 'hex:28286161').text, /4 -> 2 bytes/);
  assert.match(run1('--cmin').text, /\d+ inputs -> [1-9]/);
  const odd = run1('--repro', 'hex:28', '--mode', 'nope');
  assert.strictEqual(odd.code, 2);
  assert.match(odd.text, /there is no mode nope; these are: parse\|str/);
});

test('an option that cannot be read is said so', { timeout: 30000 }, () => {
  const bad = (...a) => { const r = spawnSync(process.execPath, [FUZZ, 'x.js', ...a], { env: { ...process.env, FUZZ_NO_RELAUNCH: '1' }, encoding: 'utf8' }); return [r.status, r.stderr.split('\n')[0].slice(0, 39)]; };
  assert.deepStrictEqual(bad('--until', 'stack,stak'), [2, '--until: there is no category stak; the']);
  assert.deepStrictEqual(bad('--ignore', '('), [2, '--ignore: Invalid regular expression: /']);
});

test('nothing goes on running when whoever started it is gone', { timeout: 60000, skip: process.platform === 'win32' && 'the system ends the children there' }, async () => {
  const dir = pkg('orphan', 'exports.parse = (s) => s.length;');
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
  for (const sig of ['SIGTERM', 'SIGKILL']) {
    const out = path.join(base, `orphan-${sig}`);
    const p = require('child_process').spawn(process.execPath, [FUZZ, '--auto', dir, '--time', '50', '-o', out], { env, stdio: 'ignore' });
    const mine = () => spawnSync('ps', ['-Ao', 'pid,args'], { encoding: 'utf8' }).stdout.split('\n').filter((l) => l.includes(out));
    for (let i = 0; i < 40 && !fs.existsSync(path.join(out, 'corpus')); i++) await wait(250);
    assert.strictEqual(mine().length, 2, mine().join('\n'));
    p.kill(sig);
    for (let i = 0; i < 40 && mine().length; i++) await wait(250);
    assert.deepStrictEqual(mine(), [], sig);
  }
});

test('--recheck takes a cache that keeps one entry for each input as the end of a leak', { timeout: 120000 }, () => {
  const src = (keep) => `const kept = ${keep ? '[]' : 'new Map()'}; exports.parse = (s) => { const v = { s, more: new Array(64).fill(s.length) }; ${keep ? 'kept.push(v)' : 'if (kept.size < 1e6) kept.set(s, v)'}; return s.length; };`;
  const dir = pkg('cached', src(true));
  const out = path.join(base, 'cached-out');
  finds(['--auto', dir], 'cached-out', ['leak'], 60);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.FUZZ_NO_RELAUNCH;
  const again = () => spawnSync(process.execPath, [FUZZ, '--auto', dir, '--recheck', out], { env, encoding: 'utf8', timeout: 60000 }).stdout;
  assert.match(again(), /OPEN {2}leak/);
  fs.writeFileSync(path.join(dir, 'index.js'), src(false));
  assert.match(again(), /gone {2}leak/);
});

test('a promise, a callback and an answer that never come are findings, and a wait on purpose is not', { timeout: 160000 }, () => {
  const src = `
    exports.block = (s) => new Promise((ok, no) => {
      if (!s.startsWith('{')) return no(new Error('no block'));
      let depth = 0;
      for (let i = 0; i < s.length; i++) { if (s[i] === '{') depth++; if (s[i] === '}' && !--depth) return ok(s.slice(0, i + 1)); }
    });
    exports.load = function (text, cb) { setTimeout(() => { if (text.length <= 40) cb(null, text.length); }, 1); };
    exports.wait = (s) => new Promise(() => {});
    exports.later = (s) => new Promise((ok) => setTimeout(ok, s.length > 4 ? 300 : 1, s).unref());
    exports.each = (s, f) => { for (const c of s.split(',').filter(Boolean)) f(c); };`;
  const out = path.join(base, 'unended');
  fuzz(['--auto', pkg('unended-pkg', src), '--time', '40'], out);
  const found = report.load(out).filter((f) => f.category === 'never');
  assert.deepStrictEqual(found.map((f) => f.signature).sort(), ['never (block)', 'never (load)'], said);
  for (const f of found) assert.strictEqual(f.script.shows, 'yes', JSON.stringify(f.script));
  assert.ok(found.every((f) => f.test));
  const script = path.join(out, 'findings', found.find((f) => f.mode.startsWith('block')).id, 'test.mjs');
  assert.ok(!passes('unended-pkg', src, script));
  assert.ok(passes('unended-pkg', src.replace(/(ok\(s\.slice\(0, i \+ 1\)\); \})/, "$1\n      no(new Error('it is not closed'));"), script));
  const web = path.join(base, 'unanswered');
  finds(['--auto', pkg('unanswered-pkg', "module.exports = (req, res) => { if (req.method === 'POST') { let n = 0; req.on('data', (d) => { n += d.length; }).on('end', () => { if (n > 3) res.end('ok'); }); return; } res.end('ok'); };")], 'unanswered', ['never'], 30);
  assert.strictEqual(report.load(web).find((f) => f.category === 'never').script.shows, 'yes', said);
});

function passes(name, src, script) {
  const dir = path.join(fs.mkdtempSync(path.join(base, 'fixed-')), 'node_modules', name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version: '1.0.0', main: 'index.js' }));
  fs.writeFileSync(path.join(dir, 'index.js'), src);
  const at = path.join(dir, '..', '..', 'test.mjs');
  fs.copyFileSync(script, at);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, ['--test', at], { cwd: path.dirname(at), env, encoding: 'utf8', timeout: 60000 }).status === 0;
}

test('a file or a program that fails is a finding when nobody hears of it, and not when the caller is told', { timeout: 120000 }, () => {
  const src = `
    const fs = require('fs'), cp = require('child_process');
    exports.sizeOf = (name, cb) => { fs.readFile(__filename, (e, d) => { cb(null, d.length + name.length); }); };
    exports.keep = (text) => new Promise((ok, no) => { fs.writeFile(__dirname + '/kept.txt', text, (e) => { if (!e) ok(text.length); }); });
    exports.list = (name, cb) => { fs.readdir(__dirname, (e, l) => { if (e) cb(e); cb(null, (l || []).length); }); };
    exports.version = (name) => new Promise((ok) => { cp.spawn('tool', ['--version']).on('close', () => ok(name)); });
    exports.streamed = (text) => new Promise((ok) => { fs.createWriteStream(__dirname + '/out.txt').end(text, () => ok(text.length)); });
    exports.read = (name, cb) => { fs.readFile(__filename, (e, d) => { if (e) return cb(e); cb(null, d.length); }); };
    exports.save = (text) => fs.promises.writeFile(__dirname + '/kept.txt', text).then(() => text.length);
    exports.start = (name) => Promise.resolve({ child: cp.spawn('tool'), name });
    exports.count = (name) => new Promise((ok, no) => { let n = 0; fs.createReadStream(__filename).on('data', (d) => { n += d.length; }).on('error', no).on('end', () => ok(n)); });
    exports.retry = async (name) => { for (let i = 0; ; i++) { try { return (await fs.promises.readFile(__filename)).length; } catch (e) { if (i > 3) throw e; await new Promise((r) => setTimeout(r, 20)); } } };`;
  const out = path.join(base, 'faulty');
  fuzz(['--auto', pkg('faulty-pkg', src), '--time', '20'], out);
  const all = report.load(out);
  const found = all.filter((f) => f.category === 'fault');
  assert.deepStrictEqual(found.map((f) => f.signature.replace(/ @ index\.js:\d+ < (exports\.)?/, ' in ')).sort(), [
    'fault child_process.spawn in version: the error escapes the caller',
    'fault fs.createWriteStream in streamed: the error escapes the caller',
    'fault fs.readFile in sizeOf: the error escapes the caller',
    'fault fs.readdir in list: the callback runs twice',
    'fault fs.writeFile in keep: the call never ends',
  ], said);
  for (const f of found) assert.strictEqual(f.script.shows, 'yes', JSON.stringify(f.script));
  assert.ok(!all.some((f) => f.signature === 'never (read)'), said);
  const script = path.join(out, 'findings', found.find((f) => /keep/.test(f.signature)).id, 'test.mjs');
  assert.ok(!passes('faulty-pkg', src, script));
  assert.ok(passes('faulty-pkg', src.replace('if (!e) ok', 'if (e) no(e); else ok'), script));
});

test('an answer that depends on which file is read first is a finding, and so is a save that fails and says it went well', { timeout: 120000 }, () => {
  const src = `
    const fs = require('fs'), path = require('path');
    const both = [__filename, path.join(__dirname, 'package.json')], note = path.join(__dirname, 'note.txt');
    exports.sizes = (name, cb) => { const out = []; for (const f of both) fs.readFile(f, (e, d) => { if (e) return cb(e); out.push(d.length); if (out.length === 2) cb(null, out); }); };
    exports.newest = async (name) => { const seen = {}; await Promise.all(both.map(async (f) => { await fs.promises.stat(f); seen.last = path.basename(f); })); return seen; };
    exports.inPlace = async (name) => (await Promise.all(both.map((f) => fs.promises.stat(f)))).map((s) => s.size);
    exports.inTurn = async (name) => { const out = []; for (const f of both) out.push((await fs.promises.stat(f)).size); return out; };
    exports.saveNote = (text) => new Promise((ok) => { fs.writeFile(note, text, () => ok(text.length)); });
    exports.storeNote = (text, cb) => { fs.writeFile(note, text, () => cb(null, true)); };
    exports.saveSure = (text) => fs.promises.writeFile(note, text).then(() => text.length);
    exports.saveAsk = (text) => new Promise((ok) => { fs.writeFile(note, text, (e) => ok({ saved: !e })); });`;
  const out = path.join(base, 'ordered');
  fuzz(['--auto', pkg('ordered-pkg', src), '--time', '25'], out);
  const found = report.load(out).filter((f) => f.category === 'fault' || f.category === 'timing');
  assert.deepStrictEqual(found.map((f) => f.signature.replace(/ @ index\.js:\d+ < (exports\.)?/, ' in ')).sort(), [
    'fault fs.writeFile in saveNote: the caller hears that it went well',
    'fault fs.writeFile in storeNote: the caller hears that it went well',
    'timing fs.promises.stat in newest: the answer is another',
    'timing fs.readFile in sizes: its items come in another order',
  ], said);
  for (const f of found) assert.strictEqual(f.script.shows, 'yes', JSON.stringify(f.script));
  const at = (name) => path.join(out, 'findings', found.find((f) => f.signature.includes(name)).id, 'test.mjs');
  assert.ok(!passes('ordered-pkg', src, at('sizes')));
  assert.ok(passes('ordered-pkg', src.replace('for (const f of both) fs', 'both.forEach((f, i) => fs').replace('out.push(d.length); if (out.length === 2) cb(null, out); });', 'out[i] = d.length; if (out[0] && out[1]) cb(null, out); }));'), at('sizes')));
  assert.ok(!passes('ordered-pkg', src, at('saveNote')));
  assert.ok(passes('ordered-pkg', src.replace('new Promise((ok) => { fs.writeFile(note, text, () => ok(', 'new Promise((ok, no) => { fs.writeFile(note, text, (e) => e ? no(e) : ok('), at('saveNote')));
});

test('one function can be fuzzed alone, and a name or a folder that is not there is said so', { timeout: 60000 }, () => {
  const dir = pkg('alone-pkg', "exports.read = (s) => { if (s[0] === 'x') throw new TypeError(String(s)); return s.length; }; exports.other = (s) => s.split(',').length;");
  const run1 = (...a) => { const r = spawnSync(process.execPath, [FUZZ, ...a, '--time', '3', '-o', path.join(base, 'alone')], { env: { ...process.env, FUZZ_NO_RELAUNCH: '1' }, encoding: 'utf8', timeout: 60000 }); return { code: r.status, text: r.stdout + r.stderr }; };
  const alone = /^modes +(.*)$/m.exec(run1('--auto', dir, '--mode', 'read').text)[1].split(', ');
  assert.ok(alone.length > 0 && alone.every((m) => m.startsWith('read|')), alone.join());
  assert.match(run1('--auto', dir, '--mode', 'other|str').text, /^modes +other\|str$/m);
  const odd = run1('--auto', dir, '--mode', 'nope');
  assert.deepStrictEqual([odd.code, odd.text.trim()], [1, 'there is no mode nope; these are: read, other']);
  assert.match(run1(path.join(__dirname, '../targets/example.js'), '--mode', 'nope').text, /^there is no mode nope; these are: /);
  const lost = run1('--auto', dir, '--corpus', path.join(base, 'not-here'));
  assert.strictEqual(lost.code, 2);
  assert.match(lost.text, /^--corpus .*not-here: there is no such directory$/m);
});

test('what no input got to is said, with the door that shuts it', { timeout: 60000 }, () => {
  const out = path.join(base, 'shut');
  fuzz(['--auto', pkg('shut-pkg', `
    const crypto = require('crypto');
    function inside(s) { let n = 0; for (const c of s) { if (c === 'a') n++; else n--; } return n; }
    exports.open = (s) => (crypto.createHash('sha256').update(String(s)).digest('hex') === 'never' ? inside(s) : 1);
    exports.plain = (s) => { if (typeof s === 'string') return s.length; return 0; };`), '--time', '5'], out);
  const r = JSON.parse(fs.readFileSync(path.join(out, 'reach.json'), 'utf8'));
  assert.deepStrictEqual(r.list[0], { where: 'index.js:3', kind: 'function', text: 'inside', blocks: 4 });
  assert.ok(r.ran > 3 && r.ran < r.blocks && r.called === 2 && r.functions === 3, JSON.stringify(r));
  assert.match(said, /shut {2}index\.js:3 {2}`inside` is never called \(4 blocks\)/);
});

test('an answer that comes late now and then is not another answer', { timeout: 60000 }, () => {
  const src = `let n = 0; exports.weigh = (s) => new Promise((ok) => { setTimeout(ok, n++ % 2 ? 160 : 1, String(s).length); });`;
  assert.deepStrictEqual(fuzz(['--auto', pkg('late-pkg', src), '--time', '8'], path.join(base, 'late')), [], said);
});

test('a machine that stalls twice does not make an input slow', { timeout: 100000 }, () => {
  const dir = pkg('stalls', `
    const { threadId } = require('worker_threads');
    exports.parse = (s) => {
      if (typeof s !== 'string') throw new TypeError('text');
      if (s.startsWith('(((') && threadId <= 2) { const end = Date.now() + 1300; while (Date.now() < end); }
      return s.length;
    };`);
  const corpus = path.join(base, 'stalls-in');
  fs.mkdirSync(corpus);
  fs.writeFileSync(path.join(corpus, 'one'), '(((a');
  const r = spawnSync(process.execPath, [FUZZ, '--auto', dir, '--corpus', corpus, '--time', '8', '-j', '1', '-o', path.join(base, 'stalls-out')], { encoding: 'utf8', env: { ...process.env, NODE_TEST_CONTEXT: undefined } });
  assert.match(r.stdout, /findings: none/, r.stdout + r.stderr);
});

test('what looks like a hang at first and then runs out of memory is kept', { timeout: 60000, skip: process.platform === 'win32' && 'there it takes the whole process down' }, () => {
  const src = `exports.parse = (s) => {
    s = String(s);
    if (s.length > 3 && s[0] === '#' && s[1] === '!') return Array.from({ length: 1e9 }, (_, i) => ({ i, s: [i] })).length;
    return s.split(',').length;
  };`;
  const found = fuzz(['--auto', pkg('fills-pkg', src), '--time', '10', '--mem', '128', '--slow', '50', '--timeout', '700'], path.join(base, 'fills'));
  assert.ok(found.includes('oom') || found.includes('hang'), said);
});
