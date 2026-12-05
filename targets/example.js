'use strict';

function setPath(obj, text) {
  const [where, value] = text.split('=');
  const keys = where.split('.');
  let cur = obj;
  for (const k of keys.slice(0, -1)) cur = cur[k] = cur[k] || {};
  cur[keys[keys.length - 1]] = value;
}

function nest(n) { return n ? 1 + nest(n - 1) : 0; }

function decode(buf) {
  if (Buffer.from(buf.subarray(0, 4)).toString('latin1') !== 'TLV1') throw new Error('bad magic');
  const out = { props: {}, sizes: [], depth: 0, read: 4 };
  let p = 4;
  while (p < buf.length) {
    if (p + 3 > buf.length) throw new RangeError('truncated header');
    const type = buf[p];
    const len = buf[p + 1] | (buf[p + 2] << 8);
    if (p + 3 + len > buf.length) throw new RangeError('truncated value');
    const v = buf.subarray(p + 3, p + 3 + len);
    let step = 3 + len;
    switch (type) {
      case 1:
        setPath(out.props, Buffer.from(v).toString('utf8'));
        break;
      case 2: {
        if (len < 4) throw new RangeError('short count');
        const n = v[0] | (v[1] << 8) | (v[2] << 16) | (v[3] * 0x1000000);
        out.sizes.push(new Float64Array(n).length);
        break;
      }
      case 3:
        if (len < 2) throw new RangeError('short depth');
        out.depth = nest(v[0] | (v[1] << 8));
        break;
      case 4: {
        let i = 0;
        while (i < len) i += v[0];
        break;
      }
      case 5:
        if (len > 200) step += 1;
        break;
      case 6:
        if (v[0] === 0x21) Promise.reject(new Error('late validation failed'));
        break;
      default:
        throw new Error('unknown record type ' + type);
    }
    p += step;
  }
  out.read = p;
  return out;
}

const rec = (type, value) => [type, value.length & 255, value.length >> 8, ...value];
const magic = [...Buffer.from('TLV1')];

module.exports = {
  modes: ['decode'],
  coverage: __filename,
  dict: ['TLV1', '=', '.'],

  seeds() {
    return [
      [...magic, ...rec(1, [...Buffer.from('a.b=c')])],
      [...magic, ...rec(2, [3, 0, 0, 0]), ...rec(3, [2, 0])],
      [...magic, ...rec(4, [1, 0, 0]), ...rec(5, [0, 0]), ...rec(6, [0])],
    ];
  },

  run(bytes) { return decode(bytes); },

  check(out, bytes) {
    if (out.read !== bytes.length) throw new Error(`decoder read ${out.read} of ${bytes.length} bytes`);
  },

  repro(hex) {
    return `// node repro.js\nconst target = require(${JSON.stringify(__filename)});\n` +
      `const bytes = Buffer.from('${hex}', 'hex');\n` +
      `const out = target.run(bytes);\ntarget.check(out, bytes);\nconsole.log('decoded without error:', out);\n`;
  },
};
