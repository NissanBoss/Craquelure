'use strict';
const { isPromise, isProxy } = require('util').types;
const { K, begin } = require('./probe');
const { methods } = require('./sequence');
const { takesRequest } = require('./web');
const { setTimeout, setImmediate } = globalThis;

const MOST = 24, DEEP = 3, EACH = 8, LOOK_MS = 1500, WAIT_MS = 30;
const ENDS = /^(on|once|off|emit|write|end|close|destroy|exit|quit|kill|stop|listen|remove|delete|unlink|rm|clone|then|catch|finally|next|return|throw)$/i;
const NAME = /^([\w$][\w$./-]*?)((?:\((?:[^()"]|"(?:[^"\\]|\\.)*")*\)|\.[\w$]+)*)\|(str|json|args|multi)$/;
const STEP = /\(((?:[^()"]|"(?:[^"\\]|\\.)*")*)\)|\.([\w$]+)/g;
const LATE = Symbol('late');

const spelled = ({ key, args, back }) => (key ? `.${key}` : `(${[JSON.stringify(args).slice(1, -1), back ? 'cb' : ''].filter(Boolean).join(',')})`);
const nameOf = (x) => x.name + x.steps.map(spelled).join('');
const native = (f) => /\{\s*\[native code\]\s*\}$/.test(Function.prototype.toString.call(f));
const isClass = (f) => /^class\b/.test(Function.prototype.toString.call(f));

function stepsOf(text) {
  return [...text.matchAll(STEP)].map(([, inside, key]) => {
    if (key) return { key };
    const back = /(^|,)cb$/.test(inside);
    return { args: JSON.parse(`[${back ? inside.replace(/,?cb$/, '') : inside}]`), back };
  });
}

function walk(v, self, steps) {
  for (const [i, s] of steps.entries()) {
    if (s.key) { self = v; v = v[s.key]; continue; }
    const args = structuredClone(s.args);
    const out = s.back ? new Promise((ok, no) => Reflect.apply(v, self, [...args, (e, x) => (e ? no(e) : ok({ x }))])) : Reflect.apply(v, self, args);
    if (isPromise(out)) return out.then((x) => walk(s.back ? x.x : x, undefined, steps.slice(i + 1)));
    v = out;
    self = undefined;
  }
  return { fn: v, self };
}

const call = ({ fn, self }) => {
  const f = (...a) => Reflect.apply(fn, self, a);
  Object.defineProperty(f, 'length', { value: fn.length });
  return f;
};

function run(x, shape, b) {
  const at = walk(x.fn, x.self, x.steps);
  return isPromise(at) ? at.then((y) => shape(call(y), b)) : shape(call(at), b);
}

function within(v, been) {
  if (!v || isProxy(v) || been.has(v)) return [];
  if (typeof v === 'function') return native(v) || isClass(v) || takesRequest(v) ? [] : [{ fn: v, steps: [] }];
  if (typeof v !== 'object' || Array.isArray(v) || ArrayBuffer.isView(v)) return [];
  return methods(v).filter((k) => !ENDS.test(k) && !takesRequest(v[k]) && !native(v[k])).slice(0, EACH).map((key) => ({ fn: v[key], steps: [{ key }] }));
}

async function given(x, step) {
  begin(100, new Uint8Array(0));
  let t;
  try {
    const at = walk(x.fn, x.self, [...x.steps, step]);
    if (!isPromise(at)) return at;
    const y = await Promise.race([at, new Promise((ok) => { t = setTimeout(ok, WAIT_MS, LATE); })]);
    return y === LATE ? {} : y;
  } catch (e) { return {}; } finally { clearTimeout(t); K.active = false; K.hits = []; }
}

async function grow(found, { told, takesBack, wanted, been }) {
  const out = [], until = performance.now() + LOOK_MS;
  const queue = found.filter((x) => x.fn.length <= 3).map((x) => ({ ...x, steps: [], deep: 0 }));
  for (let x; (x = queue.shift()) && out.length < MOST && performance.now() < until;) {
    const back = takesBack(x.fn);
    const tries = (x.deep ? [['a'], []] : [[], [{}], ...told(x.fn), ['a']]).filter((a) => !/[|#>()]/.test(JSON.stringify(a)));
    for (const args of tries) {
      const step = { args, back };
      const more = within((await given(x, step)).fn, been).map((y) => ({ name: x.name, fn: x.fn, self: x.self, steps: [...x.steps, step, ...y.steps], last: y.fn, deep: x.deep + 1 })).filter((y) => wanted(nameOf(y)));
      if (!more.length) continue;
      out.push(...more);
      if (x.deep + 1 < DEEP) queue.push(...more.filter((y) => y.last.length <= 2));
      break;
    }
  }
  return out.slice(0, MOST).map((x) => ({ ...x, name: nameOf(x) }));
}

function script(mode, plain) {
  const m = NAME.exec(mode);
  if (!m || !m[2].includes('(')) return null;
  const steps = stepsOf(m[2]);
  const last = steps[steps.length - 1];
  let made = `pick(${JSON.stringify(m[1])})`;
  for (const s of last.key ? steps.slice(0, -1) : steps) {
    const args = JSON.stringify(s.args || []).slice(1, -1);
    made = s.key ? `${made}.${s.key}` : s.back ? `(await new Promise((ok, no) => ${made}(${args}${args && ', '}(e, v) => (e ? no(e) : ok({ v }))))).v` : `(await ready(${made}(${args}))).v`;
  }
  const lines = last.key ? [`const from = ${made};`, `const made = from.${last.key}.bind(from);`] : [`const made = ${made};`];
  if (/\bready\(/.test(made)) lines.unshift('const ready = async (v) => ({ v: v instanceof Promise ? await v : v });');
  return plain(`default|${m[3]}`).replace(/\bpick\("default"\)/g, 'made').replace(/^const bytes = /m, () => `${lines.join('\n')}\nconst bytes = `);
}

module.exports = { grow, run, script };
