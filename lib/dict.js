'use strict';
const fs = require('fs');
const { uintBytes } = require('./mutate');

const BUILTIN = ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty', 'length'];

function unescape(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch !== '\\') { out.push(...Buffer.from(ch, 'utf8')); continue; }
    const n = s[++i];
    if (n === 'x') { out.push(parseInt(s.substr(i + 1, 2), 16) & 255); i += 2; }
    else if (n === 'u' && /^[0-9a-f]{4}$/i.test(s.substr(i + 1, 4))) { out.push(...Buffer.from(String.fromCharCode(parseInt(s.substr(i + 1, 4), 16)), 'utf8')); i += 4; }
    else if (n === 'n') out.push(10);
    else if (n === 'r') out.push(13);
    else if (n === 't') out.push(9);
    else if (n === '0') out.push(0);
    else if (n !== undefined) out.push(...Buffer.from(n, 'utf8'));
  }
  return Uint8Array.from(out);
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
