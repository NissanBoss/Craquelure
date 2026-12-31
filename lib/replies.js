'use strict';
const { AsyncLocalStorage } = require('async_hooks');
const { K } = require('./probe');
const { setImmediate } = globalThis;

const SHAPE = /\|reply([2-9]?)((?:\.tls)?(?:\.raw)?)$/;
const whole = (how) => how.endsWith('.raw');
const address = (how) => `http${how.startsWith('.tls') ? 's' : ''}://localhost/a`;
const MOST = 10;
const served = new AsyncLocalStorage();

const json = '{"a":1,"b":[true,null,"x"],"next":"/b"}';
const head = (status, ...lines) => `HTTP/1.1 ${status}\r\n${lines.map((l) => `${l}\r\n`).join('')}\r\n`;
const RAW = [
  head('200 OK', 'Content-Type: application/json', `Content-Length: ${json.length}`) + json,
  head('200 OK', 'Content-Type: application/json', 'Content-Length: 90') + json,
  head('200 OK', 'Content-Type: text/html; charset=utf-8', 'Set-Cookie: a=b; Path=/; Max-Age=9') + '<html><title>x</title><a href="/b">b</a></html>',
  head('200 OK', 'Transfer-Encoding: chunked', 'Content-Type: text/plain') + '5\r\nhello\r\n0\r\n\r\n',
  head('200 OK', 'Transfer-Encoding: chunked', 'Content-Type: application/json') + 'f\r\n{"a":1,"b":',
  head('200 OK', 'Content-Encoding: gzip', 'Content-Length: 4') + 'x\x1f\x8b\x08',
  head('200 OK', 'Content-Disposition: attachment; filename="a.txt"', 'Content-Length: 1') + 'x',
  head('302 Found', 'Location: /b', 'Content-Length: 0'),
  head('304 Not Modified', 'ETag: "a"'),
  head('401 Unauthorized', 'WWW-Authenticate: Basic realm="a"', 'Content-Length: 0'),
  head('500 Internal Server Error', 'Content-Length: 5', 'Retry-After: 1') + 'error',
  head('204 No Content'),
].map((s) => new Uint8Array(Buffer.from(s, 'latin1')));

const READS = /headers(?:\.get\(|\[|\.)\s*(['"`]?)([a-z][\w-]{1,40})\1/gi;
function headed(sources) {
  const names = new Set(sources.flatMap((s) => [...s.matchAll(READS)].map((m) => m[2].toLowerCase())));
  for (const k of ['get', 'has', 'set', 'append', 'delete', 'foreach', 'entries', 'raw', 'content-length', 'transfer-encoding', 'content-encoding', 'connection']) names.delete(k);
  return [...names].slice(0, 8).map((k) => new Uint8Array(Buffer.from(`${head('200 OK', 'Content-Type: application/json', `${k}: 1`, `Content-Length: ${json.length}`)}${json}`)));
}

function typeOf(bytes) {
  const s = Buffer.from(bytes.subarray(0, 40)).toString('latin1').trimStart();
  return /^[[{"\d]/.test(s) ? 'application/json' : /^</.test(s) ? /^<\?xml/.test(s) ? 'application/xml' : 'text/html' : 'text/plain';
}

const above = (bytes) => head('200 OK', `Content-Type: ${typeOf(bytes)}`, `Content-Length: ${bytes.length}`, 'Connection: close');

function given(bytes, how, call, cut = 0) {
  const top = Buffer.from(whole(how) ? '' : above(bytes));
  return served.run({ bytes: Buffer.concat([top, bytes]), cut: cut && top.length + cut, left: MOST }, () => call(address(how)));
}

function talk(s, { bytes, cut }) {
  const parts = cut ? [bytes.subarray(0, cut), bytes.subarray(cut)] : [bytes];
  let turn = 0;
  const send = () => {
    if (turn !== Infinity) s.end();
    turn = Infinity;
    const part = parts.shift();
    if (part && !s.destroyed) { setImmediate(send); if (part.length) s.push(part); return; }
    K.flying--;
    if (!s.destroyed) s.push(null);
  };
  const soon = (after) => {
    if (turn === Infinity) return;
    const mine = ++turn;
    const wait = (n) => { if (mine === turn) { if (n) setImmediate(wait, n - 1); else send(); } };
    wait(after);
  };
  K.flying++;
  soon(6);
  return () => soon(2);
}

function script(bytes, how) {
  return {
    head: ["import net from 'node:net';", "import tls from 'node:tls';", "import { syncBuiltinESMExports as sync } from 'node:module';"],
    lines: [
      ...(whole(how) ? ['const answer = bytes;'] : [`const answer = Buffer.concat([Buffer.from(${JSON.stringify(above(bytes))}), bytes]);`]),
      'const cut = 0;',
      'const server = net.createServer((s) => {',
      '  const send = () => { if (cut) s.write(answer.subarray(0, cut)); setTimeout(() => s.end(answer.subarray(cut)), cut ? 50 : 0); };',
      '  let t = setTimeout(send, 300);',
      "  s.on('error', () => undefined).on('data', () => { clearTimeout(t); t = setTimeout(send, 30); });",
      '});',
      "await new Promise((ok) => server.listen(0, '127.0.0.1', ok));",
      'server.unref();',
      "const to = { port: server.address().port, host: '127.0.0.1' };",
      '{',
      '  const { connect } = net.Socket.prototype;',
      "  net.Socket.prototype.connect = function (...a) { return connect.call(this, to, a.flat().find((x) => typeof x === 'function')); };",
      '  tls.connect = (...a) => {',
      '    const s = Object.assign(net.connect(to), { encrypted: true, authorized: true });',
      "    const cb = a.find((x) => typeof x === 'function');",
      "    if (cb) s.once('secureConnect', cb);",
      "    return s.once('connect', () => s.emit('secureConnect'));",
      '  };',
      '  sync();',
      '}',
    ],
    url: `'${address(how)}'`,
  };
}

module.exports = { SHAPE, RAW, headed, served, given, talk, script, above };
