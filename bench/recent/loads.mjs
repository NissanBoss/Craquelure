import { createRequire } from 'node:module';
import path from 'node:path';

const [dir, name] = process.argv.slice(2);
const req = createRequire(path.join(path.resolve(dir), 'x.js'));
const called = (m) => {
  const all = new Set();
  const look = (x, depth) => {
    if (typeof x === 'function') all.add(x);
    if (!x || !/^(object|function)$/.test(typeof x) || depth > 1) return;
    for (const k of Object.keys(x)) { try { look(x[k], depth + 1); } catch (e) {} }
  };
  look(m, 0);
  return all.size;
};
let how = 'none', count = 0, why = '';
try { count = called(req(name)); how = 'require'; } catch (e) { why = String(e.code || e.message).split('\n')[0]; }
if (!count) {
  try {
    const { pathToFileURL } = await import('node:url');
    const at = path.join(path.resolve(dir), 'x.mjs');
    count = called(await import(import.meta.resolve ? import.meta.resolve(name, pathToFileURL(at)) : name));
    how = 'import';
  } catch (e) { why = String(e.code || e.message).split('\n')[0]; }
}
process.stdout.write(`\nLOADS ${count ? how : 'no'} ${count} ${count ? '' : why}\n`);
process.exit(0);
