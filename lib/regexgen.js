'use strict';
function parseRegex(src) {
  let i = 0;
  const alt = () => {
    const options = [seq()];
    while (src[i] === '|') { i++; options.push(seq()); }
    return { t: 'alt', options };
  };
  const seq = () => {
    const items = [];
    while (i < src.length && src[i] !== '|' && src[i] !== ')') {
      const a = atom();
      if (!a) continue;
      items.push(quant(a));
    }
    return { t: 'seq', items };
  };
  const quant = (a) => {
    let m;
    const rest = src.slice(i, i + 24);
    if ((m = /^([*+?])\??/.exec(rest))) { i += m[0].length; return { t: 'rep', a, min: m[1] === '+' ? 1 : 0, max: m[1] === '?' ? 1 : Infinity }; }
    if ((m = /^\{(\d+)(,(\d*))?\}\??/.exec(rest))) { i += m[0].length; return { t: 'rep', a, min: +m[1], max: m[2] ? (m[3] ? +m[3] : Infinity) : +m[1] }; }
    return a;
  };
  const atom = () => {
    const ch = src[i++];
    if (ch === '(') {
      let look = false;
      const m = /^\?(?:[:=!]|<[=!]|<[^>]+>|[a-z-]+:)/.exec(src.slice(i));
      if (m) { i += m[0].length; look = /^\?(?:[=!]|<[=!])/.test(m[0]); }
      const a = alt();
      i++;
      return look ? null : { t: 'group', a };
    }
    if (ch === '[') return set();
    if (ch === '.') return { t: 'set', chars: 'a0 x<', holds: (c) => c !== '\n' && c !== '\r' };
    if (ch === '^' || ch === '$') return null;
    if (ch === '\\') return escaped();
    return { t: 'lit', v: ch };
  };
  const CLASSES = { d: '0159', w: 'aZ0_', s: ' \t\n', D: 'a-', W: '-. ', S: 'a0.' };
  const KIND = { d: /\d/, w: /\w/, s: /\s/, D: /\D/, W: /\W/, S: /\S/ };
  const escaped = () => {
    const ch = src[i++];
    if (ch === undefined || ch === 'b' || ch === 'B') return null;
    if (CLASSES[ch]) return { t: 'set', chars: CLASSES[ch], holds: (c) => KIND[ch].test(c) };
    const CTRL = { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v', 0: '\0' };
    if (ch in CTRL) return { t: 'lit', v: CTRL[ch] };
    let m;
    if (ch === 'x' && (m = /^[0-9a-f]{2}/i.exec(src.slice(i)))) { i += 2; return { t: 'lit', v: String.fromCharCode(parseInt(m[0], 16)) }; }
    if (ch === 'u' && (m = /^[0-9a-f]{4}/i.exec(src.slice(i)))) { i += 4; return { t: 'lit', v: String.fromCharCode(parseInt(m[0], 16)) }; }
    if ((ch === 'u' || ch === 'p' || ch === 'P') && src[i] === '{') { i = src.indexOf('}', i) + 1; return { t: 'lit', v: 'a' }; }
    if (/[1-9]/.test(ch) || ch === 'k') return null;
    return { t: 'lit', v: ch };
  };
  const set = () => {
    let neg = false, chars = '';
    const has = new Set(), kinds = [];
    if (src[i] === '^') { neg = true; i++; }
    for (; i < src.length && src[i] !== ']';) {
      let c = src[i++];
      if (c === '\\') { const e = escaped(); if (e && e.holds) kinds.push(e.holds); c = e && e.t === 'lit' ? e.v : e ? e.chars : ''; }
      if (c.length === 1 && src[i] === '-' && src[i + 1] !== ']' && src[i + 1] !== undefined) {
        i++;
        let d = src[i++];
        if (d === '\\') { const e = escaped(); d = e && e.t === 'lit' ? e.v : c; }
        for (let k = c.charCodeAt(0); k <= d.charCodeAt(0) && has.size < 300; k++) has.add(String.fromCharCode(k));
        chars += c + d;
      } else { for (const x of c) has.add(x); chars += c; }
    }
    i++;
    const inside = (c) => has.has(c) || kinds.some((k) => k(c));
    if (!neg) return { t: 'set', chars: chars || 'a', holds: inside };
    const out = [...'a0 -_.<>"\'/\\=;,:\n!'].filter((x) => !inside(x)).join('');
    return { t: 'set', chars: out || 'é', holds: (c) => !inside(c) };
  };
  return alt();
}

function sample(n, r, depth = 0) {
  switch (n.t) {
    case 'alt': return sample(n.options[r.int(n.options.length)], r, depth);
    case 'seq': return n.items.map((x) => sample(x, r, depth)).join('');
    case 'group': return depth > 12 ? '' : sample(n.a, r, depth + 1);
    case 'rep': {
      const k = Math.min(n.max, n.min + r.int(3));
      let s = '';
      for (let i = 0; i < Math.min(k, 40); i++) s += sample(n.a, r, depth + 1);
      return s;
    }
    case 'set': return n.chars[r.int(n.chars.length)];
    default: return n.v;
  }
}

function least(n, depth = 0) {
  switch (n.t) {
    case 'alt': return least(n.options[0], depth);
    case 'seq': return n.items.map((x) => least(x, depth)).join('');
    case 'group': return depth > 12 ? '' : least(n.a, depth + 1);
    case 'rep': return Array.from({ length: Math.min(n.min, 40) }, () => least(n.a, depth + 1)).join('');
    case 'set': return n.chars[0];
    default: return n.v;
  }
}

function generate(source, r, count = 3) {
  let ast;
  try { ast = parseRegex(source); } catch (e) { return []; }
  const out = new Set();
  for (let i = 0; i < count * 3 && out.size < count; i++) {
    const s = sample(ast, r);
    if (s && s.length <= 64) out.add(s);
  }
  return [...out];
}

function literals(n) {
  switch (n.t) {
    case 'alt': return n.options.flatMap(literals);
    case 'seq': return n.items.flatMap(literals);
    case 'group': case 'rep': return literals(n.a);
    case 'lit': return [n.v];
    default: return [];
  }
}

function pumps(source, r) {
  let ast;
  try { ast = parseRegex(source); } catch (e) { return []; }
  const each = [];
  const seen = new Set();
  const visit = (n, before, next) => {
    if (each.length > 30) return before;
    switch (n.t) {
      case 'alt': { for (const o of n.options) visit(o, before, next); return before + sample(n, r); }
      case 'seq': { let b = before; n.items.forEach((x, i) => { b = visit(x, b, n.items.slice(i + 1).flatMap(literals).concat(next)); }); return b; }
      case 'group': return visit(n.a, before, next);
      case 'rep': {
        if (n.max === Infinity) {
          const units = new Set();
          if (n.a.t === 'set') {
            if (n.a.holds) for (const c of [...new Set(next.filter(n.a.holds))].slice(0, 2)) units.add(c);
            for (const c of n.a.chars) units.add(c);
          }
          else units.add(least(n.a));
          for (let k = 0; k < 4; k++) units.add(sample(n.a, r));
          const mine = [];
          for (const u of units) {
            if (!u || seen.has(before + '\0' + u)) continue;
            seen.add(before + '\0' + u);
            mine.push([before, u]);
          }
          if (mine.length) each.push(mine);
        }
        visit(n.a, before, next);
        return before + sample(n, r);
      }
      default: return before + sample(n, r);
    }
  };
  visit(ast, '', []);
  const out = [];
  for (let k = 0; out.length < 60 && each.some((x) => x.length > k); k++) for (const list of each) if (list[k]) out.push(list[k]);
  for (const [, u] of out.slice(0, 20)) out.push(['', u]);
  return out;
}

function stars(source) {
  let k = 0, inSet = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '\\') { i++; continue; }
    if (inSet) { if (c === ']') inSet = false; continue; }
    if (c === '[') inSet = true;
    else if (c === '*' || c === '+' || (c === '{' && /^\{\d+,\}/.test(source.slice(i, i + 12)))) k++;
  }
  return k;
}

function risky(source) {
  const k = stars(source);
  return k >= 2 || (k === 1 && !source.startsWith('^'));
}

function aim(bytes, subject, source, r, json) {
  const text = Buffer.from(bytes).toString('utf8');
  const esc = json ? (x) => JSON.stringify(x).slice(1, -1) : (x) => x;
  subject = esc(subject);
  const whole = json ? text.indexOf(`"${subject}"`) : -1;
  const at = whole >= 0 ? whole + 1 : text.indexOf(subject);
  if (at < 0) return [];
  const before = text.slice(0, at), after = text.slice(at + subject.length);
  const seen = new Set();
  const list = pumps(source, r).filter(([h, u]) => !seen.has(h + '\0' + u) && seen.add(h + '\0' + u)).slice(0, 6);
  return ['!', '\n!', '', '\n\n'].flatMap((tail) => list.map(([head, unit]) => ({ head: Buffer.from(before + esc(head)), unit: Buffer.from(esc(unit)), tail: Buffer.from(esc(tail) + after) })));
}

module.exports = { generate, pumps, parseRegex, risky, stars, aim };
