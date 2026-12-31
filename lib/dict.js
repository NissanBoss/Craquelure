'use strict';
const fs = require('fs');
const { uintBytes } = require('./mutate');

const BUILTIN = ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty', 'length'];

const ESCAPED = /[^\\]+|\\x([0-9a-fA-F]{2})|((?:\\u[0-9a-fA-F]{4})+)|\\u\{([0-9a-fA-F]{1,6})\}|\\([^])/g;
const CONTROL = { n: 10, r: 13, t: 9, 0: 0 };

function unescape(s) {
  const out = [];
  for (const [plain, byte, units, point, other] of s.matchAll(ESCAPED)) {
    if (byte) out.push(Buffer.from(byte, 'hex'));
    else if (units) out.push(Buffer.from(units.slice(2).split('\\u').map((u) => String.fromCharCode(parseInt(u, 16))).join('')));
    else if (point) out.push(Buffer.from(String.fromCodePoint(Math.min(parseInt(point, 16), 0x10ffff))));
    else if (other) out.push(other in CONTROL ? Buffer.of(CONTROL[other]) : Buffer.from(other));
    else out.push(Buffer.from(plain));
  }
  return new Uint8Array(Buffer.concat(out));
}

function parseDict(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /"((?:\\.|[^"\\])*)"\s*$/.exec(line);
    if (m) out.push(unescape(m[1]));
  }
  return out;
}

function toBytes(t) {
  if (t instanceof Uint8Array) return new Uint8Array(t);
  if (Array.isArray(t)) return Uint8Array.from(t, (x) => x & 255);
  if (typeof t === 'number') return Uint8Array.from(uintBytes(t, t > 0xffff ? 4 : t > 0xff ? 2 : 1, false));
  return new Uint8Array(Buffer.from(String(t), 'utf8'));
}

function fromSource(files, max) {
  const seen = new Map();
  const add = (bytes) => {
    if (!bytes.length || bytes.length > 40) return;
    const k = Buffer.from(bytes).toString('hex');
    const e = seen.get(k);
    if (e) e.n++; else seen.set(k, { bytes, n: 1 });
  };
  for (const file of files) {
    let src;
    try {
      if (fs.statSync(file).size > 16 * 1048576) continue;
      src = fs.readFileSync(file, 'utf8');
    } catch (e) { continue; }
    const str = /(["'])((?:\\.|(?!\1)[^\\\r\n]){2,40})\1/g;
    for (let m; (m = str.exec(src));) {
      const s = m[2];
      if (/\s/.test(s) && s.length > 12) continue;
      if (/^[./]/.test(s) && s.includes('/')) continue;
      add(unescape(s));
    }
    const num = /(?<![\w.])(0x[0-9a-f]{1,8}|\d{2,10})(?![\w.])/gi;
    for (let m; (m = num.exec(src));) {
      const n = Number(m[1]);
      if (!(n >= 2 && n <= 0xffffffff)) continue;
      if (n <= 0xff) add(Uint8Array.of(n));
      else if (n <= 0xffff) { add(Uint8Array.from(uintBytes(n, 2, false))); add(Uint8Array.from(uintBytes(n, 2, true))); }
      else { add(Uint8Array.from(uintBytes(n, 4, false))); add(Uint8Array.from(uintBytes(n, 4, true))); }
    }
  }
  return [...seen.values()].sort((x, y) => y.n - x.n).slice(0, max).map((e) => e.bytes);
}

module.exports = { parseDict, fromSource, toBytes, BUILTIN };
