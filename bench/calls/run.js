'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const HEAD = "const { exec, execSync, spawn } = require('child_process'); const fs = require('fs'), path = require('path'), http = require('http'), os = require('os');\n";
const PACKAGES = {
  nested: ['exec', "exports.utils = { vars: { remove: (n, cb) => exec('tool -d \"' + n + '\"', cb) } };"],
  options: ['exec', "exports.publish = (o, cb) => { if (!o.connectString) throw new Error('connectString is required'); if (!o.directory) throw new Error('directory is required'); if (!o.appID) throw new Error('appID is required'); exec('sql ' + o.connectString + ' ' + path.basename(o.directory), cb); };"],
  optlate: ['exec', "module.exports = (o, cb) => { o = Object.assign({ file: '/', precision: 2 }, o); fs.stat('.', () => exec('df -k ' + o.file, cb)); };"],
  deepopt: ['exec', "exports.upload = (args, cb) => { if (args.options && args.options['gcov-root']) exec('find ' + args.options['gcov-root'] + ' -type f', cb); else cb && cb(); };"],
  arrayarg: ['exec', "module.exports = class Arp { constructor(o) { this.o = o || {}; } async ping(range) { if (!Array.isArray(range) || !range.length) throw new Error('range must be an array'); return Promise.all(range.map((ip) => new Promise((r) => exec('ping -c 1 ' + ip, r)))); } };"],
  arrayopt: ['exec', "exports.scan = (o, cb) => { if (!Array.isArray(o.range)) return cb(new Error('Range must be an array of host(s)')); for (const r of o.range) exec('nmap -oX - ' + r, cb); };"],
  ctor: ['exec', "module.exports = class Blamer { constructor(type, args) { this.type = type || 'git'; this.args = args || ''; } async blameByFile(f) { if (this.type !== 'git') throw new Error('bad vcs'); return new Promise((r) => exec('git blame ' + this.args + ' -- x', r)); } };"],
  ctoropt: ['exec', "module.exports = function Mpv(o) { if (!(this instanceof Mpv)) return new Mpv(o); this.o = Object.assign({ binary: null }, o); if (this.o.binary) execSync(this.o.binary + ' --version'); };"],
  ctorpath: ['exec', "exports.PDFImage = class { constructor(p) { this.p = p; } getInfo() { return new Promise((r) => exec('pdfinfo \"' + this.p + '\"', r)); } numberOfPages() { return this.getInfo(); } };"],
  chain: ['exec', "module.exports = function Git() { if (!(this instanceof Git)) return new Git(); this.q = []; }; module.exports.prototype = { add(x) { this.q.push('git add ' + JSON.stringify(x)); return this; }, commit(m) { this.q.push('git commit ' + m); return this; }, run(cb) { exec(this.q.join(' && '), cb); return this; } };"],
  second: ['exec', "module.exports = (dir, name, cb) => { fs.exists(dir, (ok) => { if (!ok) return cb(new Error('no such directory')); exec('ogr2ogr ' + name, cb); }); };"],
  sync: ['exec', "module.exports = (n, cb) => cb(null, true); module.exports.sync = (n) => { try { return !!execSync('command -v ' + n + ' 2>/dev/null'); } catch (e) { return false; } };"],
  enumarg: ['exec', "const by = { port: (v) => 'lsof -i:' + v, pid: (v) => 'ps -p ' + v, name: (v) => 'pgrep ' + JSON.stringify(v).replace(/[^a-z]/g, '') }; module.exports = (kind, value) => new Promise((ok, no) => { if (!by[kind]) return no(new Error('do not support find by \"' + kind + '\"')); exec(by[kind](value), ok); });"],
  platlinux: ['exec', "exports.kill = (p, cb) => { if (process.platform === 'linux') exec('kill -9 ' + p, cb); else cb(new Error('unsupported platform')); };"],
  platwin: ['exec', "exports.kill = (p, cb) => { if (process.platform === 'win32') exec('taskkill /pid ' + p + ';' + p, cb); else cb(new Error('unsupported platform')); };"],
  platbsd: ['exec', "exports.stat = (p, cb) => { const s = os.platform(); if (s === 'freebsd') exec('ps -o pid ' + p, cb); else cb(new Error('only on freebsd')); };"],
  platload: ['exec', "const mac = process.platform === 'darwin'; exports.open = (p, cb) => { if (mac) exec('open ' + p, cb); else cb(new Error('only on a Mac')); };"],
  stage2: ['exec', "exports.killPort = (port, cb) => { exec('lsof -t -i :' + parseInt(port, 10), (e, out) => { const pid = String(out || '').trim().split('\\n')[0]; if (!pid) return cb(new Error('nothing is listening')); exec('kill ' + pid + ' # ' + port, cb); }); };"],
  exists: ['exec', "exports.convert = (o, cb) => { if (!fs.existsSync(o.input)) return cb(new Error('input not found')); exec('convert ' + o.input + ' ' + o.output, cb); };"],
  srvload: ['path', "http.createServer((req, res) => { fs.readFile(path.join(__dirname, 'public', decodeURIComponent(req.url.split('?')[0])), (e, b) => { res.statusCode = e ? 404 : 200; res.end(e ? 'no' : b); }); }).listen(8888);"],
  srvstart: ['path', "exports.start = (o) => { const root = (o && o.root) || process.cwd(); const s = http.createServer((req, res) => { const u = new URL(req.url, 'http://x'); fs.createReadStream(root + unescape(req.url.split('?')[0])).on('error', () => { res.statusCode = 404; res.end(); }).pipe(res); }); s.listen((o && o.port) || 3000); return s; };"],
  srvclass: ['path', "module.exports = class Server { constructor(o) { this.root = (o && o.root) || '.'; } deploy() { this.server = http.createServer(this.handle.bind(this)); this.server.listen(8080); } handle(req, res) { fs.stat(this.root + req.url, (e, st) => { if (e) { res.statusCode = 404; return res.end(); } fs.createReadStream(this.root + req.url).pipe(res); }); } };"],
  srvevent: ['path', "const s = http.createServer(); s.on('request', (req, res) => { const f = path.join('www', req.url); fs.readFile(f, (e, b) => { res.end(b || ''); }); }); module.exports = s;"],
  schema: ['code', "exports.compile = (schema) => { if (!schema || schema.type !== 'object') throw new Error('type must be object'); let src = 'return true'; for (const k of Object.keys(schema.properties || {})) if (schema.properties[k].required) src += ' && d.' + k + ' !== undefined'; return new Function('d', src); };"],
};

const SAME = { exec: ['exec', 'cmd'] };
const opt = (name, or) => { const i = process.argv.indexOf(name); return i < 0 ? or : process.argv[i + 1]; };
const seconds = opt('--time', '20'), seed = opt('--seed', '1'), tool = path.resolve(opt('--tool', path.join(__dirname, '..', '..', 'fuzz.js')));
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'calls-'));

function judge(name, cat) {
  const dir = path.join(base, 'out', name, 'findings');
  const all = fs.existsSync(dir) ? fs.readdirSync(dir).map((d) => JSON.parse(fs.readFileSync(path.join(dir, d, 'info.json'), 'utf8'))) : [];
  const mine = all.filter((f) => (SAME[cat] || [cat]).includes(f.category));
  const best = mine.find((f) => f.reproduces === 'clean') || mine[0];
  const said = !best ? 'missed' : best.reproduces !== 'clean' ? 'does not reproduce' : `found, repro.mjs ${best.script ? best.script.shows === 'yes' ? 'shows it' : best.script.shows : 'not run'}`;
  return { name, ok: !!best && best.reproduces === 'clean', said, mode: best ? best.mode : '' };
}

async function one(name) {
  const [cat, src] = PACKAGES[name];
  const dir = path.join(base, 'packages', name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'index.js'), `${HEAD}${src}\n`);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: `calls-${name}`, version: '1.0.0', main: 'index.js' }));
  await new Promise((done) => spawn(process.execPath, [tool, '--auto', dir, '--time', seconds, '--seed', seed, '--out', path.join(base, 'out', name)], { cwd: base, stdio: 'ignore' }).on('close', done));
  return judge(name, cat);
}

(async () => {
  const left = Object.keys(PACKAGES), done = [];
  await Promise.all(Array.from({ length: 4 }, async () => { while (left.length) done.push(await one(left.shift())); }));
  for (const r of done.sort((a, b) => a.name.localeCompare(b.name))) console.log(`${r.name.padEnd(12)}${r.said}${r.mode ? `  (${r.mode})` : ''}`);
  console.log(`\n${done.filter((r) => r.ok).length} of ${done.length}; everything is in ${base}`);
})();
