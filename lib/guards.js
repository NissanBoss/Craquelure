'use strict';
const net = require('net');
const path = require('path');

const HOME = 'https://app.example/';
const GOOD_URLS = ['https://example.com/a', 'http://example.org/b?c=1'];
const GOOD_HOSTS = ['example.com', '8.8.8.8'];

const last = { text: null, abs: undefined, bare: undefined };
function parsed(s, key, make) {
  if (last.text !== s) {
    last.text = s;
    last.abs = last.bare = undefined;
  }
  if (last[key] === undefined) last[key] = make();
  return last[key];
}

const tryUrl = (s) => { try { return new URL(s); } catch (e) { return null; } };
const absolute = (s) => (s.includes(':') ? parsed(s, 'abs', () => tryUrl(s)) : null);
const bare = (s) => (/^[^/\\?#@\s]{1,253}$/.test(s) ? parsed(s, 'bare', () => tryUrl(`http://${s}/`)) : null);

function v4(h) {
  const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (!m) return net.isIPv4(h) ? h.split('.').map(Number) : null;
  const a = parseInt(m[1], 16), b = parseInt(m[2], 16);
  return [a >> 8, a & 255, b >> 8, b & 255];
}

function place(u) {
  if (!u || !/^(https?|wss?|ftp):$/.test(u.protocol)) return null;
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h === 'localhost' || h.endsWith('.localhost')) return 'loopback';
  const ip = v4(h);
  if (ip) {
    const [a, b] = ip;
    if (a === 127 || ip.every((x) => x === 0)) return 'loopback';
    if (a === 169 && b === 254) return 'link-local';
    if (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128)) return 'private';
    return null;
  }
  if (!net.isIPv6(h)) return null;
  if (h === '::1' || h === '::') return 'loopback';
  if (/^fe[89ab]/.test(h)) return 'link-local';
  if (/^f[cd]/.test(h)) return 'private';
  return null;
}

function scheme(s) {
  const u = absolute(s);
  return u ? u.protocol : null;
}

function elsewhere(s) {
  if (!/[/\\:]/.test(s)) return false;
  let u;
  try { u = new URL(s, HOME); } catch (e) { return false; }
  return /^https?:$/.test(u.protocol) && u.host !== 'app.example';
}

function climbs(s) {
  if (!s.includes('..') || s.includes('\0')) return null;
  const posix = path.posix.join('/srv/root', s);
  if (posix !== '/srv/root' && !posix.startsWith('/srv/root/')) return 'everywhere';
  const win = path.win32.join('C:\\srv\\root', s).toLowerCase();
  if (win !== 'c:\\srv\\root' && !win.startsWith('c:\\srv\\root\\')) return 'on Windows';
  return null;
}

const url = (want) => (s) => place(absolute(s)) === want;
const host = (want) => (s) => place(bare(s)) === want;

const CLASSES = {
  'javascript: URL': { bad: ['javascript:alert(1)', 'javascript:void(0)', 'javascript://x%0Aalert(1)'], good: GOOD_URLS, is: (s) => scheme(s) === 'javascript:' },
  'data: URL': { bad: ['data:text/html,hi', 'data:,x'], good: GOOD_URLS, is: (s) => scheme(s) === 'data:' },
  'file: URL': { bad: ['file:///etc/passwd', 'file://server/share/x'], good: GOOD_URLS, is: (s) => scheme(s) === 'file:' },
  'loopback URL': { bad: ['http://127.0.0.1/', 'http://localhost/', 'http://[::1]/'], good: GOOD_URLS, is: url('loopback') },
  'link-local URL': { bad: ['http://169.254.169.254/', 'http://169.254.1.1/x'], good: GOOD_URLS, is: url('link-local') },
  'private URL': { bad: ['http://10.0.0.1/', 'http://192.168.0.1/', 'http://172.16.0.1/'], good: GOOD_URLS, is: url('private') },
  'loopback host': { bad: ['127.0.0.1', 'localhost', '[::1]'], good: GOOD_HOSTS, is: host('loopback') },
  'link-local host': { bad: ['169.254.169.254', '169.254.1.1'], good: GOOD_HOSTS, is: host('link-local') },
  'private host': { bad: ['10.0.0.1', '192.168.0.1', '172.16.0.1'], good: GOOD_HOSTS, is: host('private') },
  'link to another site': { bad: ['https://evil.example/', 'http://evil.example/x'], good: ['/account', '/a/b?c=1'], is: elsewhere },
  'path out of its directory': { bad: ['../secret', 'a/../../secret'], good: ['docs/a.txt', 'a/b'], is: (s) => !!climbs(s) },
};

const NEEDS = { URL: ['url', 'ip'], host: ['ip'], site: ['url'], directory: ['path'] };
const SEEDS = {
  'javascript: URL': ['JavaScript:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)'],
  'data: URL': ['DATA:,x', ' data:,x'],
  'file: URL': ['FILE:///etc/passwd', 'file:/etc/passwd'],
  'loopback URL': ['http://127.1/', 'http://0x7f.1/', 'http://2130706433/'],
  'link-local URL': ['http://0xa9fea9fe/', 'http://169.254.43518/'],
  'private URL': ['http://10.1/', 'http://0xc0a80001/'],
  'loopback host': ['127.1', '0x7f.1', '2130706433'],
  'link-local host': ['0xa9fea9fe', '169.254.43518'],
  'private host': ['10.1', '0xc0a80001'],
  'link to another site': ['//evil.example/', '/\\evil.example/', '\\\\evil.example/'],
  'path out of its directory': ['..', '..\\secret', '....//secret'],
};

const quiet = (x) => x && !x.err && (x.out === null || x.out === undefined || x.out === false || x.out === '');

function kindOf(cls, good, bad) {
  if (good.some((x) => !x)) return null;
  if (good.every((x) => !x.err && x.out === true) && bad.every((x) => x && !x.err && x.out === false)) return 'bool';
  if (good.every((x) => !x.err && x.out !== false) && bad.every((x) => x && x.err)) return 'throws';
  if (good.every((x, i) => !x.err && x.out === CLASSES[cls].good[i]) && bad.every((x) => x && (quiet(x) || (!x.err && typeof x.out === 'string' && !CLASSES[cls].is(x.out))))) return 'value';
  return null;
}

async function calibrate(ask, over) {
  const out = [];
  for (const [cls, c] of Object.entries(CLASSES)) {
    if (over()) break;
    const good = [];
    for (const s of c.good) good.push(await ask(s));
    if (good.some((x) => !x || x.err || x.out === false)) continue;
    const bad = [];
    for (const s of c.bad) bad.push(await ask(s));
    const kind = kindOf(cls, good, bad);
    if (kind) out.push({ cls, kind });
  }
  return out;
}

function check(g, text, out, site) {
  const c = CLASSES[g.cls];
  if (g.kind === 'bool' && out !== true) return null;
  if (g.kind === 'value' && typeof out !== 'string') return null;
  const value = g.kind === 'value' ? out : text;
  if (typeof value !== 'string' || value.length > 4000 || !c.is(value)) return null;
  if (site && new URL(value, HOME).hostname !== site) return null;
  const show = (s) => JSON.stringify(s.slice(0, 120));
  const said = g.kind !== 'value' ? `accepts ${show(text)}` : value === text ? `lets ${show(text)} through` : `turns ${show(text)} into ${show(value)}`;
  const read = g.cls === 'path out of its directory' ? `path.join() takes out of the directory ${climbs(value)}` : `new URL() reads as a ${g.cls}`;
  return `it stops ${show(c.bad[0])}, but ${said}, which ${read}`;
}

function elsewhereAs(g, text, out) {
  if (g.cls !== 'link to another site') return null;
  const value = g.kind === 'value' ? out : text;
  let host;
  try { host = new URL(value, HOME).hostname; } catch (e) { return null; }
  if (!host || host === 'evil.example') return null;
  const swap = (s) => {
    const at = s.toLowerCase().indexOf(host.toLowerCase());
    return at < 0 ? null : s.slice(0, at) + 'evil.example' + s.slice(at + host.length);
  };
  const plain = text.replace(/[\t\n\r]/g, '').replace(/%[0-9a-f]{2}/gi, (m) => String.fromCharCode(parseInt(m.slice(1), 16)));
  return swap(text) || swap(plain) || false;
}

function needs(list) { return [...new Set(list.flatMap((g) => NEEDS[g.cls.split(' ').pop()] || []))]; }
function seeds(list) { return list.flatMap((g) => [...CLASSES[g.cls].good, ...SEEDS[g.cls]]); }

module.exports = { CLASSES, calibrate, check, elsewhereAs, needs, seeds, climbs, place };
