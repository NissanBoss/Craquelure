'use strict';
const fs = require('fs');
const path = require('path');
const home = process.env.SB_HOME || path.join(require('os').homedir(), 'bench-recent');
const [name = 'ours', confirmed = path.join(home, 'iconfirmed.tsv')] = process.argv.slice(2);
const first = Number(process.env.FIRST || Infinity);
const lines = (f) => fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\n').filter(Boolean) : [];
const replayed = new Map(lines(confirmed).map((l) => { const [, cls, entry, v] = l.split('\t'); return [`${cls}/${entry}`, v !== '-']; }));
const claims = new Map(lines(path.join(home, `results-ours-vuln-${name}.tsv`)).map((l) => { const [cls, entry, hit] = l.split('\t'); return [`${cls}/${entry}`, hit === 'HIT']; }));
const list = lines(path.join(home, 'list.txt')).slice(0, first);
const total = {}, stops = {}, rows = [];
for (const id of list) {
  const cls = id.split('/')[0], dir = path.join(home, 'nm', id);
  if (!claims.has(id) || !fs.existsSync(path.join(dir, 'done'))) continue;
  let row = null, stop = 'gather', taken = false;
  try {
    taken = JSON.parse(fs.readFileSync(path.join(dir, 'artifacts', 'results_gather.json'), 'utf8')).rows.length > 0;
    if (!taken) stop = (/\[(\w+)\]: \w*Error[^\n]*\n[^\n]*Stopping pipeline/.exec(fs.readFileSync(path.join(dir, 'gather.log'), 'utf8')) || [, 'gather'])[1];
  } catch (e) {}
  try { row = JSON.parse(fs.readFileSync(path.join(dir, 'artifacts', 'results.json'), 'utf8')).rows[0]; } catch (e) {}
  if (row && taken) {
    const bad = Object.entries(row.taskResults || {}).find(([, t]) => t.status === 'Abort');
    stop = bad ? bad[0] : 'end';
  }
  const flow = !!row && ((row.taskResults || {}).runInstrumented || {}).status === 'Continue';
  const shown = !!row && Array.isArray(row.exploitResults) && row.exploitResults.length > 0;
  const t = total[cls] = total[cls] || { cases: 0, taken: 0, oursInTaken: 0, oursSays: 0, oursShown: 0, theirsSays: 0, theirsShown: 0, both: 0 };
  t.cases++; t.taken += taken; t.oursInTaken += taken && !!replayed.get(id);
  t.oursSays += claims.get(id); t.oursShown += !!replayed.get(id);
  t.theirsSays += flow; t.theirsShown += shown; t.both += shown && !!replayed.get(id);
  stops[stop] = (stops[stop] || 0) + 1;
  if (claims.get(id) || flow) rows.push([id, claims.get(id) ? replayed.get(id) ? 'shown' : 'says' : '-', shown ? 'shown' : flow ? 'says' : '-'].join('\t'));
}
console.table(total);
console.log('where NodeMedic-FINE ends:', stops);
console.log(rows.join('\n'));
