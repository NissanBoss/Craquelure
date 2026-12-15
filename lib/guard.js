'use strict';
const fs = require('fs');
const { writeSync } = fs;
const { input, roots } = JSON.parse(process.env.FZ_GUARD);
delete process.env.FZ_GUARD;

const { K, install } = require('./probe');
const detect = require('./detect');

K.run.input = fs.readFileSync(input);
install();
detect.install(() => roots);
K.armed = K.guess = true;

process.on('exit', () => {
  if (K.hits.length) writeSync(2, `\nfz-hits ${JSON.stringify([...new Set(K.hits.map((h) => h.cat))])}\n`);
});
