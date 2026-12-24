'use strict';
const fs = require('fs');
const path = require('path');
const uses = require('./uses');
const report = require('./report');
const { locate } = require('./packages');
const { fuzz } = require('./api');

const OURS = new Map([['--deps', 1], ['-o', 1], ['--out', 1], ['-j', 1], ['--jobs', 1], ['--time', 1], ['--ci', 0]]);
function passed(argv) {
  const out = [];
  for (let i = 0; i < argv.length; i++) {
    if (OURS.has(argv[i])) i += OURS.get(argv[i]); else out.push(argv[i]);
  }
  return out;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const took = (s) => (s < 90 ? `${Math.round(s)} s` : `${Math.round(s / 60)} min`);

function plan(found) {
  const by = new Map();
  for (const s of found.sites) {
    if (!by.has(s.dir)) by.set(s.dir, { dir: s.dir, name: s.name, version: '?', sites: [] });
    by.get(s.dir).sites.push(s);
  }
  const out = [...by.values()];
  for (const d of out) {
    try { d.version = JSON.parse(fs.readFileSync(path.join(d.dir, 'package.json'), 'utf8')).version || '?'; } catch (e) {}
    d.outside = d.sites.filter((s) => s.holes.some((h) => h.outside)).length;
    d.open = d.sites.filter((s) => s.holes.length && !s.many).length;
  }
  const twice = (d) => out.some((x) => x !== d && x.name === d.name);
  for (const d of out) d.out = `${d.name}${twice(d) ? `@${d.version}` : ''}`.replace(/[^\w.@-]+/g, '_');
  return out.sort((a, b) => b.outside - a.outside || b.open - a.open || (a.name < b.name ? -1 : 1));
}

function gaps(found, skipped, tried = []) {
  const out = [];
  for (const d of tried) for (const c of d.idle.slice(0, 5)) out.push(`${d.name}: ${c.as} threw on everything it was given, or had no room among the ${d.ran.length} that ran`);
  for (const d of skipped) out.push(`${d.name} ${d.version}: ${d.why}`);
  for (const [name, at] of found.missing) out.push(`${name}: not installed (${at.file}:${at.line})`);
  const called = new Set(found.sites.map((s) => s.name));
  const fixed = [...found.fixed].filter(([name]) => !called.has(name));
  for (const [name, list] of fixed) out.push(`${name}: called only with fixed values (${list[0].file}:${list[0].line}${list.length > 1 ? ` and ${list.length - 1} more` : ''})`);
  for (const s of found.sites) if (s.many) out.push(`${s.name}: ${s.places[0].file}:${s.places[0].line} fills in ${s.holes.length} values in one call, too many to aim at`);
  for (const u of found.unread.slice(0, 20)) out.push(`${u.file}: could not be read (${u.why})`);
  if (found.unread.length > 20) out.push(`${found.unread.length - 20} more files that could not be read`);
  return out;
}

function lines(f) {
  const { by, given, outside } = f.called;
  const [title] = report.KIND[f.category] || [f.category];
  return [`${title} in ${f.dep}`, `${by[0].file}:${by[0].line}  ${by[0].text}`, given.length ? `filled in: ${given.join(', ')}${outside ? ' (from outside)' : ''}` : 'every request goes through it'];
}

function write(out, name, found, tried, skipped, list) {
  const good = list.filter((f) => report.strong(f)), rest = list.filter((f) => !report.strong(f) && !f.reported);
  const body = [`# Dependencies of ${name}, through the calls it makes`, '',
    `${plural(found.files, 'file')} read, ${plural(found.sites.length, 'different call')} to ${plural(tried.length + skipped.length, 'dependency', 'dependencies')}. ${plural(good.length, 'finding')} worth a closer look, ${rest.length} weak or not reproduced. A finding says what the dependency does with the value your code hands it. Whether someone else can choose that value is the part to check by hand.`, ''];
  good.forEach((f, i) => {
    const [title, , , fix] = report.KIND[f.category] || [f.category, '', null, ''];
    body.push(`## ${i + 1}. ${title} in ${f.dep}`, '');
    for (const p of f.called.by.slice(0, 5)) body.push(`- your code: ${p.file}:${p.line} \`${p.text.replace(/`/g, "'")}\``);
    if (f.called.by.length > 5) body.push(`- and ${f.called.by.length - 5} more calls like it`);
    if (f.called.given.length) body.push(`- filled in: ${f.called.given.map((g) => `\`${g.replace(/`/g, "'")}\``).join(', ')}${f.called.outside ? ', which looks like it comes from outside' : ''}`);
    body.push(`- where: ${f.signature}`);
    if (f.message) body.push(`- observed: ${String(f.message).split('\n')[0].slice(0, 300)}`);
    body.push(`- fix in the dependency: ${fix}`, `- reproducer: [${f.at}/findings/${f.id}/repro.mjs](${f.at}/findings/${f.id}/repro.mjs)`, '');
  });
  if (rest.length) body.push('## Weak or not reproduced', '', ...rest.map((f) => `- ${f.dep}, ${f.called.by[0].file}:${f.called.by[0].line}: ${f.signature} ([details](${f.at}/report.md))`), '');
  body.push('## What was tried', '', ...tried.map((d) => `- ${d.name} ${d.version}: ${plural(d.ran.length, 'call')}, ${d.ran.slice(0, 6).map((c) => `${c.by.file}:${c.by.line}`).join(', ')}${d.ran.length > 6 ? ` and ${d.ran.length - 6} more` : ''}`), '');
  const left = gaps(found, skipped, tried);
  if (left.length) body.push('## What was not', '', ...left.map((l) => `- ${l}`), '');
  fs.writeFileSync(path.join(out, 'report.md'), body.join('\n'));
  const from = path.relative(process.cwd(), found.root).replace(/\\/g, '/');
  fs.writeFileSync(path.join(out, 'report.sarif'), JSON.stringify(report.sarif(list, from && !from.startsWith('..') ? `${from}/` : ''), null, 2) + '\n');
}

async function main(o) {
  if (!fs.existsSync(o.deps)) { console.error(`--deps: ${o.deps} does not exist`); return 2; }
  const found = uses.read(o.deps);
  let name = path.basename(found.root);
  try { name = JSON.parse(fs.readFileSync(path.join(found.root, 'package.json'), 'utf8')).name || name; } catch (e) {}
  const out = path.resolve(o.out || path.join('fuzz-out', `${name.replace(/[^\w.-]+/g, '_')}-deps`));
  const all = plan(found);
  if (!all.length) {
    console.log(`${plural(found.files, 'file')} read in ${name}, and no call to an installed dependency has anything to fill in`);
    for (const l of gaps(found, [])) console.log(`  ${l}`);
    return found.missing.size ? 2 : 0;
  }
  fs.mkdirSync(out, { recursive: true });
  const time = o.time || 60, width = Math.min(o.jobs, all.length);
  console.log(`${name}: ${plural(found.files, 'file')} read, ${plural(found.sites.length, 'different call')} to ${plural(all.length, 'dependency', 'dependencies')}\n${time} s for each, ${width} at a time: about ${took((time + 10) * Math.ceil(all.length / width))}\n`);
  const queue = all.slice(), tried = [], skipped = [], list = [];
  let fresh = 0, done = 0;
  await Promise.all(Array.from({ length: width }, async () => {
    while (queue.length) {
      const d = queue.shift();
      const label = () => `[${++done}/${all.length}] ${d.name} ${d.version}`;
      try { locate(d.dir); } catch (e) { d.why = 'no entry point'; skipped.push(d); console.log(`${label()}: not tried, no entry point`); continue; }
      const r = await fuzz({ auto: d.dir }, { time, out: path.join(out, d.out), args: ['--used-by', found.root, ...passed(process.argv.slice(2))] }).catch((e) => e);
      if (!r.findings) {
        d.why = String(r.message).trim().split('\n').filter((l) => l && !/^\s+at /.test(l)).pop().replace(/^Error: /, '').slice(0, 200);
        skipped.push(d);
        console.log(`${label()}: not tried, ${d.why}`);
        continue;
      }
      try { Object.assign(d, JSON.parse(fs.readFileSync(path.join(out, d.out, 'calls.json'), 'utf8'))); } catch (e) { d.ran = d.idle = []; }
      tried.push(d);
      fresh += r.fresh.length;
      const mine = r.findings.filter((f) => f.called).map((f) => ({ ...f, dep: `${d.name} ${d.version}`, at: d.out }));
      list.push(...mine);
      const good = mine.filter(report.strong);
      console.log(`${label()}: ${plural(d.ran.length, 'call')}, ${good.length ? plural(good.length, 'finding') : mine.length ? `${mine.length} weak` : 'nothing'}`);
      for (const f of good) console.log(lines(f).map((l, i) => `${i ? '      ' : '    '}${l}`).join('\n'));
    }
  }));
  const rank = (f) => (f.called.outside ? 0 : 1000) + report.ORDER.indexOf(f.category);
  list.sort((a, b) => rank(a) - rank(b));
  write(out, name, found, tried, skipped, list);
  const left = gaps(found, skipped, tried);
  if (left.length) console.log(`\nnot tried:\n${left.slice(0, 12).map((l) => `  ${l}`).join('\n')}${left.length > 12 ? `\n  and ${left.length - 12} more in the report` : ''}`);
  console.log(`\nsummary in ${path.join(out, 'report.md')}`);
  if (o.ci && fresh) { console.log(`${plural(fresh, 'new finding')}; failing the build`); return 1; }
  return 0;
}

module.exports = { main, passed, plan };
