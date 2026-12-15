'use strict';

const DEEP = 400;
const TOKEN = /[ \t\n\r]*(?:([[\]{}:,])|("[^"\\\x00-\x1f]*(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\x00-\x1f]*)*")|(-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null))/y;

function deep(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 91 || c === 123) { if (++n > DEEP) return true; }
    else if (c === 93 || c === 125) n--;
  }
  return false;
}

function mistake(s) {
  const open = [];
  let want = 'value', at = 0;
  const closed = () => { want = open.length ? 'more' : 'end'; };
  while (at < s.length) {
    TOKEN.lastIndex = at;
    const m = TOKEN.exec(s);
    if (!m) return /^[ \t\n\r]*$/.test(s.slice(at)) && want === 'end' ? -1 : at;
    const [all, mark, text] = m;
    const inside = open[open.length - 1];
    if (mark === '[' || mark === '{') {
      if (want !== 'value' && want !== 'item') return at;
      open.push(mark);
      want = mark === '[' ? 'item' : 'first';
    } else if (mark === ']') {
      if (inside !== '[' || (want !== 'item' && want !== 'more')) return at;
      open.pop();
      closed();
    } else if (mark === '}') {
      if (inside !== '{' || (want !== 'first' && want !== 'more')) return at;
      open.pop();
      closed();
    } else if (mark === ',') {
      if (want !== 'more') return at;
      want = inside === '[' ? 'value' : 'key';
    } else if (mark === ':') {
      if (want !== 'colon') return at;
      want = 'value';
    } else if (text && (want === 'first' || want === 'key')) want = 'colon';
    else if (want === 'value' || want === 'item') closed();
    else return at;
    at += all.length;
  }
  return want === 'end' ? -1 : s.length;
}

module.exports = { deep, mistake };
