'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const home = process.env.SB_HOME || path.join(os.homedir(), 'secbench');
const h = require(path.join(home, 'jz', 'harness.js'));
try { h.fuzz(fs.readFileSync(process.argv[2])); } catch (e) { console.log('threw', e && e.message); }
