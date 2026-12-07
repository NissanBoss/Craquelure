'use strict';
const { FuzzedDataProvider } = require('@jazzer.js/core');
const target = require(process.env.SB_PKG);

const fns = [];
const seen = new Set();
const add = (f, self) => { if (typeof f === 'function' && !seen.has(f)) { seen.add(f); fns.push([f, self]); } };
const walk = (o) => {
  if (!o || (typeof o !== 'object' && typeof o !== 'function')) return;
  for (const k of Object.keys(o)) add(o[k], o);
};
add(target, null);
walk(target);
if (target && target.default) { add(target.default, null); walk(target.default); }

function arg(p) {
  const kind = p.consumeIntegralInRange(0, 3);
  if (kind === 3) return p.consumeIntegralInRange(-1000, 1000);
  const s = p.consumeString(p.consumeIntegralInRange(0, 2048), 'utf-8');
  if (kind === 0) return s;
  try { return JSON.parse(s); } catch (e) { return kind === 1 ? s : {}; }
}

module.exports.fuzz = (data) => {
  if (!fns.length) return;
  const p = new FuzzedDataProvider(data);
  const [f, self] = fns[p.consumeIntegralInRange(0, fns.length - 1)];
  const construct = p.consumeBoolean();
  const args = [];
  for (let n = p.consumeIntegralInRange(1, 3); n > 0; n--) args.push(arg(p));
  try {
    const r = construct ? new f(...args) : f.apply(self, args);
    if (r && typeof r.then === 'function') r.then(() => {}, () => {});
  } catch (e) {
    if (e && e.constructor && e.constructor.name === 'Finding') throw e;
  }
};
