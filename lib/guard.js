'use strict';
const fs = require('fs');
const { writeSync } = fs;
const every = setInterval;
const { input, roots, loop } = JSON.parse(process.env.FZ_GUARD);
delete process.env.FZ_GUARD;

const { K, install } = require('./probe');
const detect = require('./detect');

K.run.input = fs.readFileSync(input);
install();
detect.install(() => roots, loop);
K.armed = K.guess = true;

let said = 0;
const tell = () => {
  if (K.hits.length > said) writeSync(2, `\nfz-hits ${JSON.stringify([...new Set(K.hits.map((h) => h.cat))])}\n`);
  said = K.hits.length;
};
every(tell, 200).unref();
process.on('exit', tell);
