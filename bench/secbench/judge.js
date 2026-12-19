'use strict';
const fs = require('fs');
const path = require('path');
const [out, cls, entry, pkg] = process.argv.slice(2);
const home = process.env.SB_HOME || path.join(require('os').homedir(), 'secbench');
const meta = require(path.join(home, 'SecBench.js', cls, entry, 'package.json'));
const want = { redos: ['hang', 'complexity'], 'prototype-pollution': ['pollution'], 'command-injection': ['exec', 'cmd', 'code'], 'code-injection': ['exec', 'cmd', 'code'], 'path-traversal': ['path'] }[cls];
const [file, line] = String(meta.sink || '').split(':');
const at = `${pkg}/${file}:${line}:`;
const dir = path.join(out, 'findings');
const cats = new Set();
let hit = false, sink = false;
for (const id of fs.existsSync(dir) ? fs.readdirSync(dir) : []) {
  let info;
  try { info = JSON.parse(fs.readFileSync(path.join(dir, id, 'info.json'), 'utf8')); } catch (e) { continue; }
  const cat = id.replace(/-[^-]*$/, '');
  cats.add(cat);
  if (!want.includes(cat)) continue;
  hit = true;
  const text = JSON.stringify(info).replace(/\\\\/g, '/');
  if (file && (text.includes(at) || text.includes(`<${pkg}>/${file}:${line}:`))) sink = true;
}
console.log([cls, entry, hit ? 'HIT' : '-', sink ? 'SINK' : '-', [...cats].join(',') || 'none'].join('\t'));
