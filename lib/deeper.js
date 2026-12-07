'use strict';
const { K } = require('./probe');
const oracle = require('./oracles');
const sequence = require('./sequence');

function variants(bytes) {
  const s = Buffer.from(bytes).toString('latin1');
  const shift = (re) => s.replace(re, (w) => /^(true|false|null|__proto__|constructor|prototype)$/.test(w) ? w : w.replace(/[a-yA-Y1-8]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 1)));
  const out = [shift(/[A-Za-z_]+|[1-8]/g), shift(/[1-8]/g), shift(/[A-Za-z_]+/g)];
  const last = Uint8Array.from(bytes);
  if (last.length > 1) last[last.length - 1] ^= 1;
  return [...new Set(out)].filter((x) => x !== s).map((x) => new Uint8Array(Buffer.from(x, 'latin1'))).concat(last.length > 1 ? [last] : []);
}

const view = (x) => ArrayBuffer.isView(x);

async function alias(c, item, r) {
  if (!r.out || typeof r.out !== 'object' || r.ms > 20) return null;
  for (const v of variants(item.bytes)) {
    for (let round = 0; round < 2; round++) {
      const first = await c.once(item.bytes.slice(), item.mode);
      if (first.err || !first.out) return null;
      const a = c.digest(first.out);
      await c.once(item.bytes.slice(), item.mode);
      await c.tick();
      if (c.digest(first.out) !== a) return null;
      const second = await c.once(v.slice(), item.mode);
      if (second.err || !second.out || (second.out === first.out && !view(second.out))) break;
      const b = c.digest(first.out);
      if (b === a) break;
      if (round === 1) return { cat: 'alias', sig: `alias (${item.mode.split('|')[0]})`, msg: `what the first call returned, ${a.slice(0, 100)}, turns into ${b.slice(0, 100)} after a call with hex:${Buffer.from(v).toString('hex').slice(0, 80)}` };
    }
  }
  return null;
}

const KEEP = /^(true|false|null|__proto__|constructor|prototype)$/;
function planted(bytes, word) {
  let k = 0, any = false;
  const s = Buffer.from(bytes).toString('latin1').replace(/[A-Za-z]{4,}/g, (w) => {
    if (KEEP.test(w)) return w;
    any = true;
    return [...w].map(() => word[k++ % word.length]).join('');
  });
  return any ? new Uint8Array(Buffer.from(s, 'latin1')) : null;
}

const WORDS = ['qzjxkvwq', 'xjqzwvkx'];
const hex = (s) => Buffer.from(s, 'latin1').toString('hex');

async function leftover(c, item, r) {
  if (r.out === undefined || r.out === null || r.ms > 20) return null;
  const now = c.digest(r.out);
  const sides = (word) => {
    const same = planted(item.bytes, word);
    const longer = Buffer.concat([Buffer.from(same || item.bytes), Buffer.from(word.repeat(8))]);
    return [same, new Uint8Array(longer)];
  };
  for (let side = 0; side < 2; side++) {
    let first = null;
    for (const word of WORDS) {
      const bits = [...word].map((x, i) => (word + word).slice(i, i + 6));
      if (bits.some((b) => now.includes(b) || now.includes(hex(b)))) return null;
      const m = sides(word)[side];
      if (!m) break;
      await c.once(m.slice(), item.mode);
      const again = await c.once(item.bytes.slice(), item.mode);
      if (again.err || again.hits.length || again.out === undefined) return null;
      const d = c.digest(again.out);
      const got = bits.find((b) => d.includes(b) || d.includes(hex(b)));
      if (!got) { first = null; break; }
      first = first || { m, got };
    }
    if (first) return { cat: 'leftover', sig: `leftover (${item.mode.split('|')[0]})`, msg: `after a call with hex:${Buffer.from(first.m).toString('hex').slice(0, 80)}, the result for this input carries "${first.got}" from that call`, first: Buffer.from(first.m).toString('hex') };
  }
  return null;
}

async function race(c, item, r) {
  if (!r.promised || r.err || r.ms > 50 || K.faked) return null;
  const v = variants(item.bytes)[0];
  if (!v) return null;
  const say = async (b) => { const x = await c.once(b.slice(), item.mode); return x.err ? `throws ${oracle.cheapKey(x.err)}` : c.digest(x.out); };
  const alone = [await say(item.bytes), await say(v)];
  if (alone[0] === alone[1] || alone[0] !== await say(item.bytes) || alone[1] !== await say(v)) return null;
  for (let i = 0; i < 2; i++) {
    const both = await c.together([item.bytes.slice(), v.slice()], item.mode);
    const k = both.findIndex((x, j) => x !== alone[j]);
    if (k < 0) return null;
    if (i === 1) return { cat: 'race', sig: `race (${item.mode.split('|')[0]})`, msg: `alone it gives ${alone[k].slice(0, 120)}, and next to another call ${both[k].slice(0, 120)}` };
  }
  return null;
}

function size(v) {
  let left = 20000, n = 0;
  const seen = new Set();
  const todo = [v];
  while (todo.length && left-- > 0) {
    const x = todo.pop();
    if (typeof x === 'string') { n += x.length; continue; }
    if (!x || typeof x !== 'object' || seen.has(x)) continue;
    seen.add(x);
    if (view(x)) { n += x.byteLength; continue; }
    if (Array.isArray(x)) { n += x.length * 8; todo.push(...x.slice(0, 1000)); continue; }
    for (const k of Object.keys(x).slice(0, 1000)) { const d = Object.getOwnPropertyDescriptor(x, k); if (d && 'value' in d) todo.push(d.value); }
  }
  return n;
}

function bomb(item, r) {
  if (r.err || r.out === undefined || /\|(args|multi|seq)$/.test(item.mode)) return null;
  const n = size(r.out);
  return n > 4e6 && n > item.bytes.length * 2000 ? { cat: 'bomb', sig: `bomb (${item.mode.split('|')[0]})`, msg: `${(n / 1e6).toFixed(0)} MB of result from ${item.bytes.length} bytes of input` } : null;
}

async function mutates(c, item) {
  for (let i = 0; i < 2; i++) {
    const copy = item.bytes.slice();
    const r = await c.once(copy, item.mode);
    if (r.hits.length) return null;
    const at = copy.findIndex((x, j) => x !== item.bytes[j]);
    if (at < 0) return null;
    if (i === 1) return { cat: 'mutates', sig: `mutates (${item.mode.split('|')[0]})`, msg: `byte ${at} of the caller's buffer goes from ${item.bytes[at]} to ${copy[at]}` };
  }
  return null;
}

async function guessable(c, item) {
  const real = Math.random;
  const say = async (n) => {
    if (n !== null) Math.random = () => n;
    try { const x = await c.once(item.bytes.slice(), item.mode); return x.err || typeof x.out !== 'string' || x.out.length < 4 ? null : x.out; }
    finally { Math.random = real; }
  };
  const free = [await say(null), await say(null)];
  if (free.includes(null) || free[0] === free[1]) return null;
  const [a, b, d] = [await say(0.3), await say(0.3), await say(0.7)];
  if (a === null || a !== b || d === null || d === a) return null;
  return { cat: 'random', sig: `random (${item.mode.split('|')[0]})`, msg: `only Math.random makes ${JSON.stringify(free[0].slice(0, 60))} different from ${JSON.stringify(free[1].slice(0, 60))}` };
}

async function fixedIv(c, item, ivs) {
  for (const v of variants(item.bytes)) {
    const x = await c.once(v, item.mode);
    if (x.err || !K.ivs.length) continue;
    const same = K.ivs.find((iv) => ivs.includes(iv));
    if (same) return { cat: 'iv', sig: `iv (${item.mode.split('|')[0]})`, msg: `encrypts different inputs with the same IV: ${same.slice(0, 80)}` };
    return null;
  }
  return null;
}

async function between(c, item, life) {
  const steps = sequence.parse(item.bytes);
  if (!steps.some((s) => s.args.length)) return null;
  const run = (o, list) => c.apart(() => sequence.play(o, list, () => () => {}));
  const tried = async (n, reset) => {
    const word = `zq${item.bytes.length}${n}${reset ? 'r' : 's'}fz`;
    const o = life.make();
    await run(o, sequence.marked(steps, word));
    if (reset && !(await c.apart(() => { o[life.reset](); return true; }))) return null;
    const got = await run(reset ? o : life.make(), steps);
    if (!got) return null;
    const at = got.findIndex((x) => c.digest(x).includes(word));
    return at < 0 ? null : steps[at].name;
  };
  for (const reset of life.reset ? [false, true] : [false]) {
    const cat = reset ? 'stale' : 'shared';
    const a = await tried(1, reset);
    if (a && a === await tried(2, reset)) return { cat, sig: `${cat} (${item.mode.split('|')[0]}): ${a}()`, msg: reset ? `${a}() gives back text from before ${life.reset}()` : `${a}() gives back text that was given to another object` };
  }
  return null;
}

module.exports = { between, alias, leftover, race, bomb, mutates, guessable, fixedIv, variants, size };
