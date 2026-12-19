'use strict';
const zlib = require('zlib');
const { PAYLOADS, CANARY } = require('./payloads');

const MARK = 'zqmk';
const shows = /zqmk/i;
const QUOTED = 'zq"mk';
const survives = /zq[^]{0,8}"[^]{0,4}mk/i;

const each = (s, f) => [...Buffer.from(s)].map(f).join('');
const hex2 = (b) => b.toString(16).padStart(2, '0');

const SOFT = {
  raw: (s) => s,
  json: (s) => JSON.stringify(s).slice(1, -1),
  url: (s) => encodeURIComponent(s).replace(/['()!*~.]/g, (c) => `%${hex2(c.charCodeAt(0))}`),
  html: (s) => s.replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`),
};
const HARD = {
  base64: (s) => Buffer.from(s).toString('base64'),
  base64url: (s) => Buffer.from(s).toString('base64url'),
  hex: (s) => Buffer.from(s).toString('hex'),
  percent: (s) => each(s, (b) => `%${hex2(b)}`),
  twice: (s) => each(s, (b) => `%25${hex2(b)}`),
  unicode: (s) => [...s].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''),
  entity: (s) => each(s, (b) => `&#x${hex2(b)};`),
  reversed: (s) => [...s].reverse().join(''),
};

const KINDS = {
  shell: [...PAYLOADS.shell, ...PAYLOADS.cmd],
  program: [CANARY, `./${CANARY}`],
  option: [`--${CANARY}`, `-${CANARY}`],
  code: PAYLOADS.code,
  path: PAYLOADS.path.filter((x) => x.includes(CANARY)),
  host: PAYLOADS.net,
  pattern: PAYLOADS.regexp,
  sql: PAYLOADS.sql,
  line: [...PAYLOADS.header, ...PAYLOADS.command],
  html: PAYLOADS.html,
  url: PAYLOADS.url,
};

const word = (b) => (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b === 95 || b >= 128;

function pieces(bytes) {
  const out = [];
  for (let i = 0; i < bytes.length; i++) {
    if (!word(bytes[i])) continue;
    let j = i;
    while (j < bytes.length && word(bytes[j])) j++;
    out.push([i, j]);
    i = j;
  }
  const text = Buffer.from(bytes).toString('latin1');
  for (const m of text.matchAll(/[\w+/=.%-]{3,}/g)) {
    const end = m.index + m[0].length;
    if (!out.some(([a, b]) => a === m.index && b === end)) out.push([m.index, end]);
  }
  const empty = [bytes.length];
  for (let i = 0; i < bytes.length && empty.length < 6; i++) if (bytes[i] === 58 || bytes[i] === 61) empty.push(i + 1);
  out.sort((a, b) => (b[1] - b[0]) - (a[1] - a[0]));
  return out.slice(0, 24 - empty.length).concat(empty.map((i) => [i, i]));
}

function put(bytes, [from, to], text) {
  const t = Buffer.from(text), b = Buffer.from(bytes);
  const was = to - from, now = t.length;
  let head = b.subarray(0, from);
  if (was !== now && from > 0) {
    const tag = b[from - 1];
    const swap = (w, prefix) => { head = Buffer.concat([b.subarray(0, from - w), Buffer.from(prefix)]); };
    const n = Buffer.alloc(4);
    if (from >= 4 && b.readUInt32BE(from - 4) === was) { n.writeUInt32BE(now); swap(4, n); }
    else if (from >= 4 && b.readUInt32LE(from - 4) === was) { n.writeUInt32LE(now); swap(4, n); }
    else if (tag === was && now < 256) swap(1, [now]);
    else if (tag === (0x60 | was) && was < 24) swap(1, now < 24 ? [0x60 | now] : [0x78, now]);
    else if (tag === (0xa0 | was) && was < 32) swap(1, now < 32 ? [0xa0 | now] : [0xd9, now]);
  }
  return new Uint8Array(Buffer.concat([head, t, b.subarray(to)]));
}

const readable = (b) => b.length >= 3 && b.every((c) => c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127));

function inside(view) {
  const out = [];
  if (view.bytes.length > 12 && view.bytes[0] === 0x1f && view.bytes[1] === 0x8b) {
    try { out.push({ bytes: zlib.gunzipSync(view.bytes, { maxOutputLength: 4096 }), wrap: (x) => view.wrap(new Uint8Array(zlib.gzipSync(x))) }); } catch (e) {}
  }
  for (const at of pieces(view.bytes)) {
    const s = Buffer.from(view.bytes.slice(at[0], at[1])).toString('latin1');
    for (const [name, like] of [['hex', /^([0-9a-f]{2}){3,}$/i], ['base64', /^[A-Za-z0-9+/]{4,}={0,2}$/], ['base64url', /^[\w-]{4,}$/]]) {
      if (!like.test(s)) continue;
      const bytes = Buffer.from(s, name);
      if (!readable(bytes) || bytes.toString(name).replace(/=+$/, '') !== s.replace(/=+$/, '')) continue;
      out.push({ bytes, wrap: (x) => view.wrap(put(view.bytes, at, Buffer.from(x).toString(name))) });
      break;
    }
    if (/%[0-9a-f]{2}/i.test(s)) {
      let plain = null;
      try { plain = decodeURIComponent(s); } catch (e) { continue; }
      if (pieces(Buffer.from(plain)).length > 1) out.push({ bytes: Buffer.from(plain), wrap: (x) => view.wrap(put(view.bytes, at, SOFT.url(Buffer.from(x).toString()))) });
    }
  }
  return out;
}

const CLOSE = { '(': ')', '[': ']', '{': '}', '${': '}', "'": "'", '"': '"', '`': '`', '//': '\n', '/*': '*/' };

function escapes(src, at) {
  const open = [];
  for (let i = 0; i < at; i++) {
    const top = open[open.length - 1], ch = src[i];
    if (top === '//') { if (ch === '\n') open.pop(); continue; }
    if (top === '/*') { if (src.startsWith('*/', i)) { open.pop(); i++; } continue; }
    if (top === "'" || top === '"') { if (ch === '\\') i++; else if (ch === top || ch === '\n') open.pop(); continue; }
    if (top === '`') {
      if (ch === '\\') i++;
      else if (ch === '`') open.pop();
      else if (src.startsWith('${', i)) { open.push('${'); i++; }
      continue;
    }
    if (src.startsWith('//', i) || src.startsWith('/*', i)) { open.push(src.slice(i, i + 2)); i++; }
    else if ('\'"`([{'.includes(ch)) open.push(ch);
    else if (')]}'.includes(ch)) open.pop();
  }
  const top = open[open.length - 1];
  const close = open.map((o) => CLOSE[o]).reverse().join('');
  const reopen = open.join('');
  const C = CANARY;
  const here = top === "'" || top === '"' ? `${top}+${C}()+${top}` : top === '`' ? '${' + C + '()}' : top === '//' ? `\n${C}()\n//` : top === '/*' ? `*/${C}()/*` : `${C}()`;
  const word = /[\w$.]$/.test(src.slice(0, at).trimEnd()) ? 'a' : '';
  return [...new Set([here, `${word}${close};${C}();${reopen}${word}`, `${word}${close};${C}()//`, `${word}${close};${C}();/*`, `${word}${close}\n${C}()\n${reopen}${word}`])];
}

const name = (f) => `${f.kind}|${f.sink}`;

async function fill(view, run, names, until, plain) {
  const out = [];
  const text = Buffer.from(view.bytes).toString('latin1');
  const at = [];
  for (const m of text.matchAll(/\{(?=["}])/g)) {
    const comma = text[m.index + 1] === '}' ? '' : ',';
    for (const value of [`"${MARK}"`, `{"${MARK}":{}}`, `["${MARK}"]`]) at.push([m.index + 1, m.index + 1, (k) => `"${k}":${value}${comma}`]);
  }
  for (const m of text.matchAll(/:\s*("[^"\\]*"|-?\d+|true|false|null)/g)) at.push([m.index + m[0].length - m[1].length, m.index + m[0].length, (k) => `{"${k}":"${MARK}"}`]);
  for (const k of names) {
    for (const [from, to, write] of at.slice(0, 12)) {
      if (Date.now() > until || out.length > 4) return out;
      const b = put(view.bytes, [from, to], write(k));
      const got = (await run(view.wrap(b))).filter((f) => shows.test(f.text) && !plain.has(`${name(f)}|${f.text}`));
      if (got.length) out.push({ bytes: b, wrap: view.wrap });
    }
  }
  return out;
}

async function follow(input, run, until, names = []) {
  const base = await run(input);
  const plain = new Set(base.map((f) => `${name(f)}|${f.text}`));
  const inputs = new Map(), sinks = new Set();
  const view0 = { bytes: input, wrap: (x) => x };
  const deeper = inside(view0);
  const views = [view0, ...deeper, ...deeper.flatMap(inside)].slice(0, 12);
  if (base.some((f) => f.text.includes('undefined'))) {
    const third = Date.now() + (until - Date.now()) / 3;
    for (const view of views.slice()) views.unshift(...await fill(view, run, names, third, plain));
  }
  for (const view of views) {
    for (const at of pieces(view.bytes)) {
      if (Date.now() > until || inputs.size > 600) break;
      const ask = async (text) => {
        const all = await run(view.wrap(put(view.bytes, at, text)));
        return { all, moved: all.filter((f) => !plain.has(`${name(f)}|${f.text}`)) };
      };
      const { all, moved } = await ask(MARK);
      if (all.length && !moved.length) continue;
      const ways = [];
      const shown = moved.filter((f) => shows.test(f.text));
      if (shown.length) {
        for (const f of Object.values(SOFT)) if ((await ask(f(QUOTED))).moved.some((x) => survives.test(x.text))) ways.push([f, shown]);
        if (!ways.length) ways.push([SOFT.raw, shown], [SOFT.json, shown]);
      }
      for (const f of Object.values(HARD)) {
        if (Date.now() > until) break;
        const got = (await ask(f(MARK))).moved.filter((x) => shows.test(x.text));
        if (got.length) ways.push([f, got]);
      }
      const was = Buffer.from(view.bytes.slice(at[0], at[1])).toString('latin1');
      const add = (text) => { const b = view.wrap(put(view.bytes, at, text)); inputs.set(Buffer.from(b).toString('latin1'), b); };
      for (const [f, list] of ways) {
        for (const x of list) {
          sinks.add(name(x));
          const i = x.kind === 'code' ? x.text.search(shows) : -1;
          if (i >= 0) for (const p of escapes(x.text, i)) add(f(p));
        }
        for (const kind of new Set(list.map((x) => x.kind))) {
          for (const p of KINDS[kind]) {
            add(f(p));
            if (f === SOFT.raw && kind !== 'option' && kind !== 'program') add(was + p);
          }
        }
      }
    }
  }
  return { inputs: [...inputs.values()].slice(0, 600), sinks: [...sinks] };
}

module.exports = { follow, pieces, put, inside, escapes, SOFT, HARD, KINDS };
