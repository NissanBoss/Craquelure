'use strict';
function makeRng(seed) {
  let a = 0x9e3779b9, b = 0x243f6a88, c = 0xb7e15162, d = seed >>> 0;
  const next = () => {
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
  for (let i = 0; i < 15; i++) next();
  const rng = () => next();
  rng.int = (n) => Math.floor(next() * n);
  rng.chance = (p) => next() < p;
  rng.pick = (arr) => arr[Math.floor(next() * arr.length)];
  rng.bytes = (n) => { const u = new Uint8Array(n); for (let i = 0; i < n; i++) u[i] = Math.floor(next() * 256); return u; };
  return rng;
}

module.exports = { makeRng };
