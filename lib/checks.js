'use strict';

function noScript(html) {
  const tags = /<([a-z][^\s/>]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
  for (let m; (m = tags.exec(html));) {
    const name = m[1].toLowerCase();
    if (name === 'script') throw new Error('script element in sanitized output');
    const attrs = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    for (let a; (a = attrs.exec(m[2]));) {
      const key = a[1].toLowerCase();
      const raw = a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : a[4] || '';
      if (/^on[a-z]{3,}$/.test(key)) throw new Error('event handler attribute in sanitized output');
      if (!/^(href|src|action|formaction|data|xlink:href)$/.test(key)) continue;
      const value = unentity(raw).replace(/[\u0000- ]/g, '').toLowerCase();
      if (value.startsWith('javascript:') || value.startsWith('vbscript:')) throw new Error('script URL in sanitized output');
    }
  }
}

function unentity(s) {
  return s.replace(/&#x([0-9a-f]+);?/gi, (m, h) => point(parseInt(h, 16), m))
    .replace(/&#(\d+);?/g, (m, d) => point(Number(d), m))
    .replace(/&colon;/gi, ':').replace(/&tab;/gi, '\t').replace(/&newline;/gi, '\n');
}

function point(n, as) { return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : as; }

function inside(p) {
  const parts = String(p).split(/[\\/]+/);
  if (/^([a-z]:)?[\\/]/i.test(p)) throw new Error('absolute path in the result');
  let depth = 0;
  for (const x of parts) {
    depth += x === '..' ? -1 : x === '.' || x === '' ? 0 : 1;
    if (depth < 0) throw new Error('path escapes its directory');
  }
}

module.exports = { noScript, inside };
