'use strict';
const { Worker } = require('worker_threads');
const inspector = require('inspector');
const fs = require('fs');
const path = require('path');
const { toPath } = require('./filter');

const WORKER = path.join(__dirname, 'worker.js');

class Hub {
  constructor() {
    this.sessions = new Map();
    this.waiters = new Map();
    this.asked = new Map();
    this.s = null;
    try {
      const s = new inspector.Session();
      s.connect();
      s.on('NodeWorker.attachedToWorker', (ev) => this.sessions.set(Number(ev.params.workerInfo.workerId), ev.params.sessionId));
      s.on('NodeWorker.detachedFromWorker', (ev) => {
        for (const [t, sid] of this.sessions) if (sid === ev.params.sessionId) this.sessions.delete(t);
      });
      s.on('NodeWorker.receivedMessageFromWorker', (ev) => {
        const w = this.waiters.get(ev.params.sessionId);
        if (!w) return;
        let msg;
        try { msg = JSON.parse(ev.params.message); } catch (e) { return; }
        if (msg.method === 'Debugger.scriptParsed') w.urls.set(msg.params.scriptId, msg.params.url);
        else if (msg.method === 'Debugger.paused') {
          w(msg.params.callFrames.map((f) => ({ ...f, url: f.url || w.urls.get(f.location.scriptId) || '' })));
        }
      });
      s.post('NodeWorker.enable', { waitForDebuggerOnStart: false });
      this.s = s;
    } catch (e) { this.s = null; }
  }

  send(sid, id, method, params) {
    this.s.post('NodeWorker.sendMessageToWorker', { sessionId: sid, message: JSON.stringify({ id, method, params: params || {} }) });
  }

  where(threadId, ms) {
    const sid = this.s && this.sessions.get(threadId);
    if (!sid) return Promise.resolve(null);
    return new Promise((resolve) => {
      const done = (callFrames) => {
        clearTimeout(t);
        this.waiters.delete(sid);
        try { this.send(sid, 3, 'Debugger.disable'); } catch (e) {}
        resolve(callFrames);
      };
      const t = setTimeout(() => done(null), ms);
      done.urls = new Map();
      this.waiters.set(sid, done);
      try { this.send(sid, 1, 'Debugger.enable'); this.send(sid, 2, 'Debugger.pause'); } catch (e) { done(null); }
    });
  }
}

function hangInfo(callFrames, accept, mode) {
  const ours = (callFrames || []).filter((f) => accept(f.url));
  if (!ours.length) {
    const where = callFrames && callFrames.length ? 'outside the target' : 'stack not captured';
    return { sig: `hang (${mode})`, stack: `hang, ${where}` };
  }
  const lines = callFrames.map((f) => `    at ${f.functionName || '<anonymous>'} (${toPath(f.url) || f.url || '?'}:${f.location.lineNumber + 1}:${f.location.columnNumber + 1})`);
  const top = ours.slice(0, 3).map((f) => `${path.basename(toPath(f.url))}:${f.location.lineNumber + 1}`);
  return { sig: `hang @ ${[...new Set(top)].join(' < ')}`, stack: 'hang\n' + lines.join('\n') };
}

function gone(w) {
  let t;
  return Promise.race([w.terminate().catch(() => {}), new Promise((ok) => { t = setTimeout(ok, 150); })]).finally(() => clearTimeout(t));
}

class Runner {
  constructor(opts, hub, accept) {
    this.opts = opts;
    this.hub = hub;
    this.accept = accept;
    this.warm = [];
    this.w = null;
    this.pending = null;
    this.seq = 0;
    this.spawns = 0;
    this.made = 0;
    this.info = {};
    this.beat = null;
    this.spare = null;
    this.closed = false;
    this.tired = false;
  }

  async boot() {
    this.spawns++;
    const ready = this.spare;
    this.spare = null;
    const x = await (ready || this.make());
    if (this.spawns > 1 && !this.closed) { this.spare = this.make(); this.spare.catch(() => {}); }
    this.w = x.w;
    this.beat = x.beat;
    this.info = x.info;
    this.sent = { words: false, entries: 0, learned: 0 };
    this.cur = x.cur;
    if (x.gone) { this.w = null; throw x.gone; }
  }

  make() {
    const o = this.opts;
    const beat = new Int32Array(new SharedArrayBuffer(16));
    const cur = new Uint8Array(new SharedArrayBuffer(Math.max(64, o.maxLen)));
    const journal = o.journal && `${o.journal}-${++this.made}`;
    const w = new Worker(WORKER, {
      workerData: {
        target: o.target, auto: o.auto, stubs: o.stubs, against: o.against, used: o.used, changed: o.changed, changedMap: o.changedMap, autoModes: o.autoModes, only: o.only, kin: o.kin, early: o.early, time: o.time, cover: o.cover, journal, out: o.out, instrument: o.instrument, beat: beat.buffer, cur: cur.buffer,
        cov: o.cov, perf: o.perf, slowMs: o.slow, softMs: o.soft, memWarnMb: o.memWarn, memCapMb: o.memWarn * 2, heapMb: o.mem, verbose: o.verbose,
      },
      resourceLimits: { maxOldGenerationSizeMb: o.mem, maxYoungGenerationSizeMb: Math.max(16, Math.min(64, o.mem >> 3)), stackSizeMb: 1.15 },
    });
    return new Promise((resolve, reject) => {
      let booted = false;
      const x = { w, beat, cur, info: null, gone: null };
      const slow = setTimeout(async () => {
        const frames = this.hub ? await this.hub.where(w.threadId, 800) : null;
        const top = (frames || []).slice(0, 8).map((f) => `${f.functionName || '<anonymous>'} (${path.basename(toPath(f.url) || f.url || '?')}:${f.location.lineNumber + 1})`);
        reject(new Error(`the target did not finish loading in 40 s; it was in ${top.join(' < ') || 'native code'}`));
        await gone(w);
      }, 40000);
      slow.unref();
      w.on('message', (m) => {
        if (m.ready || m.fatal) clearTimeout(slow);
        if (m.ready) { booted = true; x.info = m; resolve(x); return; }
        if (m.fatal) { reject(new Error('target failed to load in the worker:\n' + m.fatal)); return; }
        if (m.more) { if (this.opts.onMore) this.opts.onMore(m.more); return; }
        if (m.leftover) { if (this.opts.onLeftover) this.opts.onLeftover(m.leftover); return; }
        const p = this.pending;
        if (w !== this.w || !p || m.id !== p.id) return;
        if (m.part) { p.parts.push(m.part); return; }
        if (m.tired) this.tired = true;
        if (m.batch) m.batch = p.parts;
        this.pending = null;
        clearInterval(p.timer);
        p.resolve(m);
      });
      const left = (err, code) => {
        clearTimeout(slow);
        if (!booted) { reject(err || new Error(`worker exited with code ${code} while starting`)); return; }
        x.gone = err || new Error(`worker exited with code ${code} while idle`);
        this.died(w, err, code);
      };
      w.on('error', (e) => left(e));
      w.on('exit', (code) => { if (journal) fs.rmSync(journal, { force: true }); left(null, code); });
    });
  }

  died(w, err, code) {
    if (this.w !== w) return;
    this.w = null;
    const p = this.pending;
    if (!p) return;
    this.pending = null;
    clearInterval(p.timer);
    const last = this.last(p);
    if (err && err.code === 'ERR_WORKER_OUT_OF_MEMORY') {
      p.resolve({ id: p.id, ...last, cat: 'oom', sig: 'oom', msg: `worker heap exhausted (limit ${this.opts.mem} MB)` });
    } else {
      const what = err ? String(err.message).split('\n')[0].slice(0, 100) : `exit code ${code}`;
      p.resolve({ id: p.id, ...last, cat: 'crash', sig: 'crash: ' + what.replace(/\d+/g, '#'), msg: what, stack: err && err.stack });
    }
  }

  last(p) {
    const n = Atomics.load(this.beat, 3);
    return { at: Atomics.load(this.beat, 0), stubbed: Atomics.load(this.beat, 2) === 1, parts: p.parts, running: n >= 0 ? this.cur.slice(0, n) : null };
  }

  async spawn() {
    await this.boot();
    for (const it of this.warm) {
      await this.send({ id: 0, bytes: it.bytes, mode: it.mode }, Math.max(5000, this.opts.timeout * 3), false);
      if (!this.w) { await this.boot(); break; }
    }
    if (this.w) await this.send({ id: 0, type: 'baseline' }, 10000, false);
  }

  async ensure() {
    if (this.tired) { this.tired = false; await this.restart(); }
    if (!this.w) await this.spawn();
  }

  async restart() {
    const w = this.w;
    this.w = null;
    if (w) await gone(w);
    await this.spawn();
  }

  async settled() { if (this.spare) await this.spare.catch(() => {}); }

  send(msg, timeout, where, modeAt) {
    return new Promise((resolve) => {
      const w = this.w;
      if (!w) { resolve({ cat: 'crash', sig: 'crash: worker gone' }); return; }
      const id = msg.id = ++this.seq;
      let seen = -1, since = Date.now();
      const timer = setInterval(async () => {
        const now = Atomics.load(this.beat, 1);
        if (now !== seen) { seen = now; since = Date.now(); return; }
        if (Date.now() - since < timeout) return;
        clearInterval(timer);
        if (!this.pending || this.pending.id !== id) return;
        const last = this.last(this.pending);
        this.pending = null;
        this.w = null;
        const mode = modeAt ? modeAt(last.at) : msg.mode;
        const n = this.hub ? this.hub.asked.get(mode) || 0 : 0;
        const frames = where && this.hub ? await this.hub.where(w.threadId, n < 3 ? 800 : 200) : null;
        if (where && this.hub) this.hub.asked.set(mode, n + 1);
        await gone(w);
        resolve({ id, ...last, cat: 'hang', ms: timeout, ...hangInfo(frames, this.accept, mode) });
      }, Math.max(10, Math.min(100, timeout / 10)));
      this.pending = { id, resolve, timer, parts: [] };
      w.postMessage(msg);
    });
  }

  async run(item, o = {}) {
    await this.ensure();
    return this.send({
      bytes: item.bytes, mode: item.mode,
      want: o.want || null, collect: !!o.collect, inspect: o.inspect !== false,
      limit: (o.timeout || this.opts.timeout) * 0.8, quick: !!o.quick,
    }, o.timeout || this.opts.timeout, o.where !== false);
  }

  async batch(items, corpus, mut, seed) {
    await this.ensure();
    const msg = { type: 'batch', items: items.map((x) => x.hash ? x.i : { bytes: x.bytes, mode: x.mode }) };
    if (corpus) {
      const { sent } = this;
      msg.make = { seed, cum: mut.cum, maxLen: mut.maxLen, words: sent.words ? null : { user: mut.user, auto: mut.auto, examples: mut.examples },
        entries: corpus.entries.slice(sent.entries).map((e) => ({ bytes: e.bytes, mode: e.mode })), learned: mut.seen.slice(sent.learned) };
      this.sent = { words: true, entries: corpus.entries.length, learned: mut.seen.length };
    }
    return this.send(msg, this.opts.soft * 1.5, true, (i) => items[Math.min(items.length - 1, Math.max(0, i | 0))].mode);
  }

  async cause(item, cat, sig) {
    await this.ensure();
    const r = await this.send({ type: 'cause', bytes: item.bytes, mode: item.mode, cat, sig }, this.opts.timeout * 3 + 4000, false);
    return { why: r.cause || null, needs: r.needs || null };
  }

  async compares(item, known) {
    await this.ensure();
    const r = await this.send({ type: 'compares', bytes: item.bytes, mode: item.mode, known }, this.opts.timeout * 3, false);
    return { pairs: r.pairs || [], rx: r.rx || [], reached: r.reached || [], inputs: r.inputs || [], asked: r.asked || [] };
  }

  async follow(item) {
    await this.ensure();
    const r = await this.send({ type: 'follow', bytes: item.bytes, mode: item.mode }, this.opts.timeout * 3, false);
    return { inputs: r.inputs || [], sinks: r.sinks || [] };
  }

  async trim(item, want, budget) {
    await this.ensure();
    return this.send({ type: 'trim', bytes: item.bytes, mode: item.mode, want, budget }, this.opts.soft * 1.5, false);
  }

  async leak(lists, mode) {
    await this.ensure();
    return this.send({ type: 'leak', lists, mode }, this.opts.soft * 4, false);
  }

  async gadgets(items, names) {
    await this.ensure();
    return this.send({ type: 'gadgets', items: items.map((x) => ({ bytes: x.bytes, mode: x.mode })), names }, this.opts.soft * 4, false);
  }

  async chain(pollute, gadget) {
    await this.ensure();
    return this.send({ type: 'chain', pollute, gadget }, this.opts.soft * 4, false);
  }

  async reach(been) {
    await this.ensure();
    return (await this.send({ type: 'reach', been }, this.opts.timeout + 8000, false)).reach || null;
  }

  async faults(items, only) {
    await this.ensure();
    return this.send({ type: 'faults', items: items.map((x) => ({ bytes: x.bytes, mode: x.mode })), only }, this.opts.soft * 4, false);
  }

  async measure(inputs, mode, stop, profile) {
    await this.ensure();
    return this.send({ type: 'measure', inputs, mode, stop, profile: !!profile, limit: this.opts.timeout * 0.8 }, this.opts.timeout, true);
  }

  async close() {
    const w = this.w;
    this.w = null;
    this.closed = true;
    if (this.spare) await this.spare.then((x) => gone(x.w)).catch(() => {});
    if (w) await gone(w);
  }
}

module.exports = { Runner, Hub };
