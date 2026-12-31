'use strict';
const { spawn } = require('child_process');
const path = require('path');
const report = require('./report');

const CLI = path.join(__dirname, '..', 'fuzz.js');

function command(target, o) {
  const auto = target && typeof target === 'object' ? target.auto : null;
  if (!auto && typeof target !== 'string') throw new TypeError('fuzz() wants a harness path, or { auto: <package dir> }');
  const name = auto ? require('./auto').locate(path.resolve(auto)).name : path.basename(target, path.extname(target));
  const out = path.resolve(o.out || path.join('fuzz-out', name.replace(/[^\w.-]+/g, '_')));
  const argv = [CLI, ...(auto ? ['--auto', path.resolve(auto)] : [path.resolve(target)]), '--ci', '--time', String(o.time || 30), '-o', out];
  if (o.jobs) argv.push('-j', String(o.jobs));
  if (o.seed !== undefined) argv.push('--seed', String(o.seed));
  if (o.timeout) argv.push('--timeout', String(o.timeout));
  for (const a of [].concat(o.against || [])) argv.push('--against', path.resolve(a));
  for (const d of [].concat(o.dict || [])) argv.push('--dict', path.resolve(d));
  for (const c of [].concat(o.corpus || [])) argv.push('--corpus', path.resolve(c));
  argv.push(...(o.args || []));
  return { argv, out };
}

function fuzz(target, o = {}) {
  const { argv, out } = command(target, o);
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    delete env.FUZZ_NO_RELAUNCH;
    const child = spawn(process.execPath, argv, { stdio: ['ignore', 'pipe', 'pipe'], env });
    const end = () => child.kill();
    process.once('exit', end);
    let said = '';
    const keep = (b) => { said = (said + b).slice(-20000); if (o.verbose) process.stdout.write(b); };
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', reject);
    child.on('close', (code) => {
      process.removeListener('exit', end);
      const findings = report.load(out);
      const fresh = findings.filter((f) => !f.reported && !f.before && Date.parse(f.foundAt) >= start - 1000);
      if (code === 0) return resolve({ out, findings, fresh });
      if (code === 1 && fresh.length) {
        const e = new Error(`${fresh.length} new finding${fresh.length > 1 ? 's' : ''} in ${out}\n` + fresh.map((f) => `  [${f.category}] ${f.signature}\n    ${path.join(out, 'findings', f.id)}`).join('\n'));
        return reject(Object.assign(e, { out, findings, fresh }));
      }
      reject(Object.assign(new Error(`craquelure exited with ${code}\n${said.trim().split('\n').slice(-20).join('\n')}`), { out, code }));
    });
  });
}

module.exports = { fuzz, command };
