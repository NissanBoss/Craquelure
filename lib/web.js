'use strict';
const http = require('http');
const { Duplex } = require('stream');
const { K } = require('./probe');
const { CANARY } = require('./payloads');

const SEEDS = [
  'GET / HTTP/1.1\nHost: fzhost\n\n',
  'GET /a/b.html?x=1&y[z]=2 HTTP/1.1\nHost: fzhost\nCookie: a=b; c=d\nAccept-Encoding: gzip\nRange: bytes=0-1\n\n',
  `GET //${CANARY}/%2e%2e HTTP/1.1\nHost: fzhost\n\n`,
  'GET /package.json/ HTTP/1.1\nHost: fzhost\nIf-None-Match: "x"\n\n',
  `GET /?q=%3C${CANARY}%3E&url=http://${CANARY}/&next=//${CANARY} HTTP/1.1\nHost: fzhost\nReferer: http://${CANARY}/\n\n`,
  `GET /..%2f..%2f${CANARY} HTTP/1.1\nHost: fzhost\n\n`,
  `GET /../../../../../../${CANARY} HTTP/1.1\nHost: fzhost\n\n`,
  'POST /x HTTP/1.1\nHost: fzhost\nContent-Type: application/json\n\n{"a":{"__proto__":{"b":1}}}',
  'POST /x HTTP/1.1\nHost: fzhost\nContent-Type: application/x-www-form-urlencoded\n\na=1&b[c]=2&__proto__[d]=3',
  'POST /x HTTP/1.1\nHost: fzhost\nContent-Type: multipart/form-data; boundary=b\n\n--b\r\nContent-Disposition: form-data; name="f"; filename="../n"\r\n\r\nv\r\n--b--\r\n',
  'OPTIONS /x HTTP/1.1\nHost: fzhost\nOrigin: http://o\nAccess-Control-Request-Method: PUT\nAuthorization: Basic YTpi\nX-Forwarded-For: 1.2.3.4\n\n',
].map((s) => new Uint8Array(Buffer.from(s)));

function parameters(f) {
  const m = /^(?:async\s+)?(?:function\s*\*?\s*[\w$]*\s*|[\w$]+\s*(?=\())?\(?([^)=]*)/.exec(Function.prototype.toString.call(f));
  return m ? m[1].split(',').map((x) => x.trim()) : [];
}

const takesRequest = (f) => typeof f === 'function' && /^_?(req|request|incoming)\d?$/.test(parameters(f)[0] || '') && (f.length === 1 || /^_?(res|response|reply)\d?$/.test(parameters(f)[1] || ''));

function reachable(method, url) {
  if (!url || method === 'CONNECT' || /[^\x21-\x7e]/.test(url)) return false;
  return url[0] === '/' || (url === '*' && method === 'OPTIONS') || /^[a-z]+:\/\//i.test(url);
}

function readRequest(bytes) {
  const raw = Buffer.from(bytes);
  let cut = raw.indexOf('\n\n'), gap = 2;
  const other = raw.indexOf('\r\n\r\n');
  if (other >= 0 && (cut < 0 || other < cut)) { cut = other; gap = 4; }
  const head = raw.subarray(0, cut < 0 ? raw.length : cut).toString('latin1').split(/\r?\n/);
  const [method, url, version, ...extra] = head[0].split(' ');
  const headers = head.slice(1).filter(Boolean).map((l) => (/^([\w!#$%&'*+.^`|~-]+):([^\x00-\x08\x0a-\x1f\x7f]*)$/.exec(l) || ['', '', '']).slice(1).map((x) => x.trim()));
  const all = (name) => headers.filter(([k]) => k.toLowerCase() === name).map(([, v]) => v);
  const body = cut < 0 ? Buffer.alloc(0) : raw.subarray(cut + gap);
  const length = all('content-length');
  if (!http.METHODS.includes(method) || !reachable(method, url) || !/^HTTP\/1\.[01]$/.test(version || '') || extra.length) throw new SyntaxError('not a request');
  if (headers.some(([k]) => !k) || length.length > 1 || !length.every((v) => /^\d{1,18}$/.test(v)) || !all('expect').every((v) => /^100-continue$/i.test(v))) throw new SyntaxError('not a header a server takes');
  if (all('transfer-encoding').length && (length.length || body.length)) throw new SyntaxError('two lengths for one body');
  if (version === 'HTTP/1.1' && all('host').length !== 1) throw new SyntaxError('no single host header');
  return { method, url, headers, body };
}

function call(f, bytes) {
  const r = readRequest(bytes);
  const socket = new Duplex({ read() {}, write(c, e, cb) { cb(); } });
  socket.remoteAddress = '127.0.0.1';
  socket.encrypted = false;
  socket.setTimeout = socket.setNoDelay = socket.setKeepAlive = () => socket;
  const req = new http.IncomingMessage(socket);
  req.method = r.method;
  req.url = req.originalUrl = r.url;
  req.httpVersion = '1.1';
  req.httpVersionMajor = req.httpVersionMinor = 1;
  for (const [k, v] of r.headers) req.rawHeaders.push(k, v);
  req.headers = Object.create(null);
  for (const [k, v] of r.headers) { const n = k.toLowerCase(); if (n !== '__proto__') req.headers[n] = n in req.headers ? `${req.headers[n]}, ${v}` : v; }
  if (r.body.length && !('content-length' in req.headers)) req.headers['content-length'] = String(r.body.length);
  req.push(r.body);
  req.push(null);
  const res = new http.ServerResponse(req);
  res.assignSocket(socket);
  const body = [];
  const keep = (c) => { if (c && typeof c !== 'function') body.push(Buffer.from(c)); };
  const { write, end } = res;
  res.write = function (c, ...a) { keep(c); return write.call(this, c, ...a); };
  res.end = function (c, ...a) { keep(c); return end.call(this, c, ...a); };
  req.get = (n) => req.headers[String(n).toLowerCase()];
  res.locals = {};
  res.status = (c) => { res.statusCode = c; return res; };
  res.set = res.header = (k, v) => { res.setHeader(k, v); return res; };
  res.redirect = (a, b) => { res.statusCode = typeof a === 'number' ? a : 302; res.setHeader('Location', b === undefined ? a : b); res.end(); };
  res.send = (x) => { if (typeof x === 'string' && !res.getHeader('content-type')) res.setHeader('Content-Type', 'text/html'); res.end(typeof x === 'string' || Buffer.isBuffer(x) ? x : JSON.stringify(x)); };
  res.json = (x) => res.send(JSON.stringify(x));

  return new Promise((ok, no) => {
    const done = (passed, err) => {
      if (K.sinks) {
        K.reach('html', 'body', Buffer.concat(body).toString('utf8'));
        const to = res.getHeader('location');
        if (to) K.reach('url', 'location', String(to));
      }
      answer(passed, err);
    };
    const answer = (passed, err) => ok({ passed, error: err ? String(err.message || err) : undefined, status: res.statusCode, headers: { ...res.getHeaders() }, body: Buffer.concat(body).toString('utf8').slice(0, 65536), seen: req.body, query: req.query, cookies: req.cookies, request: r.url });
    res.on('finish', () => done(false));
    try {
      const p = f(req, res, (e) => done(true, e));
      if (p && typeof p.then === 'function') p.then(() => {}, no);
      if (f.length < 2 && p && typeof p.then !== 'function') done(true);
    } catch (e) { no(e); }
  });
}

function leads(to) {
  try { return to.includes(CANARY) && new URL(to, 'http://fzhost/').host.includes(CANARY); } catch (e) { return false; }
}

function judge(out, bytes) {
  if (!out || typeof out !== 'object' || !out.headers) return null;
  const host = /^host:.*fzcanary/im.test(Buffer.from(bytes).toString('latin1'));
  const to = out.headers.location;
  if (out.status >= 300 && out.status < 400 && typeof to === 'string' && !host && leads(to)) return { cat: 'redirect', msg: `sends ${out.request.slice(0, 100)} to ${to.slice(0, 100)}` };
  const type = String(out.headers['content-type'] || 'text/html');
  if (/html|svg|xml/i.test(type) && out.body.includes(`<${CANARY}`) && out.request.includes(CANARY) && !out.request.includes(`<${CANARY}`)) return { cat: 'xss', msg: `${type} with markup from the URL: ${out.body.slice(Math.max(0, out.body.indexOf(`<${CANARY}`) - 40)).slice(0, 120)}` };
  return null;
}

module.exports = { takesRequest, parameters, readRequest, call, leads, judge, SEEDS };
