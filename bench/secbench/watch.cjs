'use strict';
const roots = {
  'Object.prototype': Object.prototype, 'Array.prototype': Array.prototype, 'Function.prototype': Function.prototype,
  'String.prototype': String.prototype, 'Number.prototype': Number.prototype, 'Boolean.prototype': Boolean.prototype,
  'RegExp.prototype': RegExp.prototype, 'Date.prototype': Date.prototype, 'Error.prototype': Error.prototype,
  'Promise.prototype': Promise.prototype, 'Map.prototype': Map.prototype, 'Set.prototype': Set.prototype,
};
const snap = (o) => new Map(Reflect.ownKeys(o).map((k) => [k, Object.getOwnPropertyDescriptor(o, k)]));
const before = Object.entries(roots).map(([n, o]) => [n, o, snap(o)]);
const same = (a, b) => a.value === b.value && a.get === b.get && a.set === b.set;
process.on('exit', () => {
  const out = [];
  for (const [n, o, was] of before) {
    const now = snap(o);
    for (const [k, d] of now) if (!was.has(k) || !same(was.get(k), d)) out.push(`${n}[${String(k)}]`);
    for (const k of was.keys()) if (!now.has(k)) out.push(`-${n}[${String(k)}]`);
  }
  if (out.length) process.stdout.write(`\nPROTO-CHANGED ${out.join(' ')}\n`);
});
