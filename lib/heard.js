'use strict';

const QUOTED = /"([^"\n]{1,24})"|'([^'\n]{1,24})'|`([^`\n]{1,24})`|“([^”\n]{1,24})”/g;
const LISTED = /expect(?:ed|ing)\s+(?:one of\s*:?\s*|either\s+)?([^\s,;:."'`]+(?:(?:,\s*|\s+or\s+)[^\s,;:."'`]+)+)/gi;
const AT = /\b(?:position|offset|index|char(?:acter)?|pos)\s+(\d+)|\bat\s+(\d+)\b(?!\s*:)/i;
const LINE = /\bline\s+(\d+),?\s+col(?:umn)?\s+(\d+)|\((\d+):(\d+)\)|\bat\s+(\d+):(\d+)\b/i;
const WORD = /[\w$-]/;

const told = new Set();
const used = new Map();

function offset(src, msg) {
  const l = LINE.exec(msg);
  if (l) {
    const line = Number(l[1] || l[3] || l[5]), col = Number(l[2] || l[4] || l[6]);
    let at = 0;
    for (let i = 1; i < line && at >= 0; i++) at = src.indexOf('\n', at) + 1 || -1;
    return at < 0 ? [] : [at + col - 1, at + col];
  }
  const a = AT.exec(msg);
  return a ? [Number(a[1] || a[2])] : [];
}

function from(err, bytes) {
  let msg;
  try { msg = String(err && err.message); } catch (e) { return null; }
  if (!msg || msg.length > 600 || told.has(msg)) return null;
  if (told.size > 4000) told.clear();
  told.add(msg);
  const src = Buffer.from(bytes).toString('latin1');
  const fresh = [];
  let found = null;
  const take = (w) => {
    if (!w || /\s/.test(w) || w.length > 24) return;
    if (src.includes(w)) { if (found === null && w.length > 1) found = w; return; }
    if ((used.get(w) || 0) >= 6 || fresh.includes(w)) return;
    fresh.push(w);
  };
  for (const m of msg.matchAll(QUOTED)) take(m[1] || m[2] || m[3] || m[4]);
  for (const m of msg.matchAll(LISTED)) for (const w of m[1].split(/,\s*|\s+or\s+/)) take(w);
  if (!fresh.length) return null;
  const at = offset(src, msg).filter((p) => p >= 0 && p <= src.length);
  const out = [], made = new Set([src]);
  const add = (s) => { if (!made.has(s) && s.length <= 4096) { made.add(s); out.push(new Uint8Array(Buffer.from(s, 'latin1'))); } };
  for (const w of fresh.slice(0, 12)) {
    used.set(w, (used.get(w) || 0) + 1);
    const lw = Buffer.from(w).toString('latin1');
    for (const p of at) {
      let end = p;
      while (end < src.length && WORD.test(src[end])) end++;
      if (end > p) add(src.slice(0, p) + lw + src.slice(end));
      add(src.slice(0, p) + lw + src.slice(p));
    }
    if (found !== null) add(src.replace(found, () => lw));
    if (!at.length && found === null) add(src + lw);
  }
  return { inputs: out.slice(0, 24), words: fresh };
}

module.exports = { from };
