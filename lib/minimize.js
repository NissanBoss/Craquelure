'use strict';
async function minimize(bytes, still, budget, opts = {}) {
  let cur = Array.from(bytes);
  let left = budget;
  const until = Date.now() + (opts.ms || Infinity);
  const holds = async (cand) => {
    if (left > 0 && Date.now() > until) left = 0;
    return (left-- > 0) && !!(await still(Uint8Array.from(cand)));
  };

  let chunk = Math.max(1, cur.length >> 1);
  while (left > 0 && cur.length) {
    let removed = false;
    for (let i = 0; i < cur.length && left > 0;) {
      const cand = cur.slice(0, i).concat(cur.slice(i + chunk));
      if (await holds(cand)) { cur = cand; removed = true; } else i += chunk;
    }
    if (!removed) {
      if (chunk === 1) break;
      chunk >>= 1;
    } else chunk = Math.min(chunk, Math.max(1, cur.length >> 1));
  }

  if (opts.zero !== false && cur.length <= 256) {
    for (let i = 0; i < cur.length && left > 0; i++) {
      if (cur[i] === 0 || (cur[i] >= 0x20 && cur[i] < 0x7f)) continue;
      const cand = cur.slice();
      cand[i] = 0;
      if (await holds(cand)) cur = cand;
    }
  }
  return Uint8Array.from(cur);
}

module.exports = { minimize };
