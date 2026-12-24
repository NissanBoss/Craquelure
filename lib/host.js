'use strict';
const { K, begin } = require('./probe');
const web = require('./web');
const asks = require('./asks');
const sequence = require('./sequence');

const EACH = /^(map|forEach|filter|reduce|reduceRight|some|every|sort|find|findIndex|findLast|flatMap|then|catch|finally|replace|replaceAll)$/;
const FAILS = /^_?(e|err|error)$/;
const VERBS = /^(get|post|put|delete|patch|head|options)$/;
const MAX_ROUTES = 6;

function stand(hear, name = '', depth = 0) {
  const kept = new Map();
  const next = (k) => {
    if (depth > 9) return undefined;
    if (!kept.has(k)) kept.set(k, stand(hear, k, depth + 1));
    return kept.get(k);
  };
  const asked = (args) => {
    if (!EACH.test(name)) {
      for (const a of args) {
        if (typeof a === 'function') hear(a, name, args);
        else if (a && typeof a === 'object') for (const k of Object.keys(a)) if (typeof a[k] === 'function') hear(a[k], name, [a.path || a.url || args[0]]);
      }
    }
    return next(`${name}()`);
  };
  return new Proxy(function () {}, {
    get(t, k) {
      if (k === Symbol.toPrimitive || k === 'toString') return () => '';
      if (k === Symbol.iterator) return function* () {};
      if (k === 'toJSON') return () => null;
      if (k === 'prototype') return t.prototype;
      return k === 'then' ? undefined : k === 'length' ? 0 : typeof k === 'symbol' ? undefined : next(k);
    },
    set(t, k, v) { kept.set(k, v); return true; },
    apply: (t, self, args) => asked(args),
    construct: (t, args) => asked(args) || {},
  });
}

function matches(route, url) {
  const [path, query = ''] = url.split('?');
  const params = {};
  if (route.path !== null) {
    const want = route.path.split('/').filter(Boolean), got = path.split('/').filter(Boolean);
    if (route.verb === 'use' ? got.length < want.length : got.length !== want.length) return null;
    for (let i = 0; i < want.length; i++) {
      if (want[i][0] === ':') { try { params[want[i].slice(1).replace(/\W.*$/, '')] = decodeURIComponent(got[i]); } catch (e) { return null; } }
      else if (want[i] !== '*' && want[i] !== got[i]) return null;
    }
  }
  return { params, query: Object.fromEntries(new URLSearchParams(query)), rest: route.verb === 'use' && route.path ? '/' + url.split('/').slice(route.path.split('/').length).join('/') : url };
}

function formOf(body, type) {
  const s = body.toString('utf8');
  if (/urlencoded/.test(type)) return Object.fromEntries(new URLSearchParams(s));
  try { return JSON.parse(s); } catch (e) { return {}; }
}

function serve(route, bytes) {
  const { method, url, headers, body } = web.readRequest(bytes);
  const at = matches(route, url);
  if (!at || (VERBS.test(route.verb) && method.toLowerCase() !== route.verb)) throw new SyntaxError('not a request for this route');
  const type = (headers.find(([k]) => /^content-type$/i.test(k)) || [])[1] || '';
  return web.call((req, res, next) => {
    req.url = at.rest;
    req.params = at.params;
    req.query = at.query;
    req.body = formOf(body, type);
    const r = route.f(req, res, next);
    if (route.f.length < 2 && !(r && typeof r.then === 'function')) next();
    return r;
  }, bytes);
}

function wantsHost(f, { knows, options }) {
  const [a] = asks.forCall(f, knows);
  if (a && a.props.size) return true;
  if (options) return false;
  const first = web.parameters(f)[0];
  return !first || Function.prototype.toString.call(f).split(/[^\w$]+/).filter((w) => w === first).length === 1;
}

function start(way, hear) {
  const { x, options } = way;
  const host = stand(hear);
  const first = options ? {} : host;
  const r = x.cls ? new x.cls(first, {}) : Reflect.apply(x.fn, x.self, [first, {}]);
  const go = (o) => {
    if (!o || o === host || typeof o !== 'object') return o;
    if (!way.names) way.names = [...new Set([...Object.keys(o), ...sequence.methods(o)])].filter((k) => typeof o[k] === 'function' && o[k].length < 3 && !web.takesRequest(o[k]) && wantsHost(o[k], way)).slice(0, 12);
    for (const k of way.names) { try { const p = o[k](host, {}); if (p && typeof p.then === 'function') p.then(() => {}, () => {}); } catch (e) {} }
    return o;
  };
  return r && typeof r.then === 'function' ? r.then(go) : go(r);
}

function teller(b) {
  const s = Buffer.from(b).toString('utf8');
  let v = s;
  if (/^\s*[[{]/.test(s)) { try { v = JSON.parse(s); } catch (e) {} }
  let calls = 0;
  return function hear(f, name) {
    if (++calls > 20 || web.takesRequest(f)) return;
    const args = FAILS.test(web.parameters(f)[0] || '') ? [null, v] : [v];
    while (args.length < Math.min(f.length, 4)) args.push(stand(hear, '', 6));
    try { const r = f(...args); if (r && typeof r.then === 'function') r.then(() => {}, () => {}); } catch (e) {}
  };
}

const asked = (a, k) => a && a.props.has(k) ? [...a.props.get(k).props.keys()].slice(0, 8) : [];

function seedsOf(route, knows) {
  const [req] = asks.forCall(route.f, knows);
  const path = (route.path || '/').split('/').map((p) => (p[0] === ':' ? 'a' : p)).join('/') || '/';
  const out = [];
  for (const v of ['a', '1', 'fzcanary']) {
    const query = asked(req, 'query').map((k) => `${k}=${v}`).join('&');
    const body = JSON.stringify(Object.fromEntries(asked(req, 'body').map((k) => [k, v])));
    const verb = VERBS.test(route.verb) ? [route.verb.toUpperCase()] : ['GET', 'POST'];
    for (const m of verb) out.push(`${m} ${path}${query ? '?' + query : ''} HTTP/1.1\nHost: fzhost\n${m === 'GET' ? '\n' : `Content-Type: application/json\n\n${body}`}`);
  }
  return [...out.map((s) => new Uint8Array(Buffer.from(s))), ...(route.path === null || route.path === '/' ? web.SEEDS : [])];
}

async function modes(list, knows, ms = 2500) {
  const out = [];
  const until = performance.now() + ms;
  for (const x of list) {
    if (performance.now() > until || out.length >= 24) break;
    const f = x.cls || x.fn;
    if (f.length > 3 || (!x.cls && web.takesRequest(f))) continue;
    for (const options of x.cls || !f.length ? [true] : [false, true]) {
      const routes = [];
      let told = 0;
      const way = { x, options, knows };
      begin(100, new Uint8Array(0));
      try {
        await Promise.race([start(way, (g, name, args) => {
          if (!web.takesRequest(g)) told++;
          else if (routes.length < MAX_ROUTES) routes.push({ f: g, verb: name, path: typeof args[0] === 'string' ? args[0] : null });
        }), new Promise((ok) => setTimeout(ok, 20))]);
      } catch (e) {} finally { K.active = false; K.hits = []; }
      const as = `${x.cls ? 'new ' : ''}${x.name}(${options ? '{}' : 'host'})`;
      routes.forEach((route, i) => out.push({
        name: `${as}>${i} ${(route.path || '/').replace(/[^\w/:.*-]/g, '_')}|http`, web: true, seeds: seedsOf(route, knows), run: (b) => serve(route, b),
      }));
      if (told) out.push({ name: `${as}>host|told`, run: (b) => { const r = start(way, teller(b)); return r && typeof r.then === 'function' ? r.then(() => undefined) : undefined; } });
      if (told || routes.length) break;
    }
  }
  return out;
}

const SHORTHAND = [
  'const lean = (req, res) => {',
  "  res.status = (c) => { res.statusCode = c; return res; };",
  '  res.set = res.header = (k, v) => { res.setHeader(k, v); return res; };',
  '  res.send = (x) => { res.end(typeof x === \'string\' || Buffer.isBuffer(x) ? x : JSON.stringify(x)); };',
  '  res.json = (x) => res.end(JSON.stringify(x));',
  '  req.get = (n) => req.headers[String(n).toLowerCase()];',
  '};',
];

const HOSTED = /^(new )?(.+?)\((host|\{\})\)>(?:host\|told|(\d+) .*\|http)$/;
const hosted = (mode) => HOSTED.test(mode);

function script(mode, head) {
  const how = HOSTED.exec(mode);
  if (!how) return null;
  const [, isNew, name, given, route] = how;
  const out = [...head,
    `const EACH = ${EACH};`, `const FAILS = ${FAILS};`,
    web.parameters.toString(), `const takesRequest = ${web.takesRequest.toString()};`, 'const web = { parameters, takesRequest };',
    stand.toString(),
    'async function start(hear) {', '  const host = stand(hear);', `  const f = pick(${JSON.stringify(name)});`,
    `  const o = await ${isNew ? 'new ' : ''}f(${given}, {});`,
    "  if (!o || o === host || typeof o !== 'object') return;",
    "  const names = new Set(Object.keys(o));",
    '  for (let p = Object.getPrototypeOf(o); p && p !== Object.prototype; p = Object.getPrototypeOf(p)) for (const k of Object.getOwnPropertyNames(p)) names.add(k);',
    "  for (const k of names) if (k !== 'constructor' && typeof o[k] === 'function' && o[k].length < 3 && !takesRequest(o[k])) { try { await o[k](host, {}); } catch (e) { console.log(k, e.message); } }",
    '}'];
  if (route === undefined) return out.concat(teller.toString(), 'await start(teller(bytes));').join('\n') + '\n';
  out.unshift("import http from 'node:http';", "import net from 'node:net';");
  out.push(`const VERBS = ${VERBS};`, matches.toString(), formOf.toString(), ...SHORTHAND, 'const routes = [];',
    "await start((f, verb, args) => { if (takesRequest(f)) routes.push({ f, verb, path: typeof args[0] === 'string' ? args[0] : null }); });",
    `const route = routes[${route}];`,
    'const middleware = (req, res, next) => {', '  const at = matches(route, req.url);', '  if (!at) return next();', '  lean(req, res);',
    "  Object.assign(req, { url: at.rest, params: at.params, query: at.query, body: formOf(Buffer.from(bytes.toString('latin1').split(/\\r?\\n\\r?\\n/).slice(1).join('\\n\\n'), 'latin1'), req.headers['content-type'] || '') });",
    '  return route.f(req, res, next);', '};');
  return out;
}

module.exports = { modes, script, hosted };
