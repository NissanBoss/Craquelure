'use strict';
const inspector = require('inspector');
const path = require('path');
const { Worker } = require('worker_threads');
const limit = Number(process.env.SLOW_MS || 1000);
const s = new inspector.Session();
s.connect();
let sid = null, n = 10;
const urls = new Map();
const send = (method) => s.post('NodeWorker.sendMessageToWorker', { sessionId: sid, message: JSON.stringify({ id: n++, method, params: {} }) });
s.on('NodeWorker.attachedToWorker', (ev) => { sid = ev.params.sessionId; send('Debugger.enable'); });
s.on('NodeWorker.receivedMessageFromWorker', (ev) => {
  const msg = JSON.parse(ev.params.message);
  if (msg.method === 'Debugger.scriptParsed') urls.set(msg.params.scriptId, msg.params.url);
  if (msg.method !== 'Debugger.paused') return;
  const frames = msg.params.callFrames.slice(0, 12).map((f) => `${f.url || urls.get(f.location.scriptId) || '?'}:${f.location.lineNumber + 1}:${f.location.columnNumber + 1} ${f.functionName || ''}`);
  process.stdout.write(`\nSLOW ${frames.join(' < ')}\n`, () => process.kill(process.pid, 'SIGKILL'));
});
s.post('NodeWorker.enable', { waitForDebuggerOnStart: false }, () => {
  const w = new Worker(path.resolve(process.argv[2]), { argv: process.argv.slice(3), stdout: true });
  w.stdout.resume();
  w.on('error', () => {});
  const t = setTimeout(() => { if (sid) send('Debugger.pause'); }, limit);
  w.on('exit', () => { clearTimeout(t); process.stdout.write('\nFAST\n'); process.exit(0); });
});
