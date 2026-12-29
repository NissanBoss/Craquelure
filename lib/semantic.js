'use strict';
const net = require('net');
const { domainToASCII } = require('url');
const { shellInjected, cmdInjected } = require('./detect');
const { sqlInjected } = require('./stubs');
const { CANARY } = require('./payloads');

const bad = (cat, msg) => ({ cat, msg });
const show = (s) => JSON.stringify(String(s).slice(0, 160));

const CLASS = { n: '\n', r: '\r', t: '\t', v: '\v', f: '\f', 0: '\0' };
function regexpEscape(text, out) {
  if (typeof out !== 'string' || text.length > 2000) return null;
  let j = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (out[j] === '\\') {
      const coded = /^(?:x([0-9a-f]{2})|u([0-9a-f]{4}))/i.exec(out.slice(j + 1, j + 6));
      if (coded && String.fromCharCode(parseInt(coded[1] || coded[2], 16)) === ch) { j += coded[0].length + 1; continue; }
      if (CLASS[out[j + 1]] === ch) { j += 2; continue; }
      if (out[j + 1] !== ch) return ch === '\\' && out[j + 1] !== undefined ? bad('escape', `a backslash of the input escapes what follows: ${show(out)}`) : null;
      if (/[dDwWsSbBcpPk1-9]/.test(ch)) return null;
      j += 2;
      continue;
    }
    if (out[j] === '[' && out[j + 1] === ch && out[j + 2] === ']') { j += 3; continue; }
    if (out[j] !== ch) return null;
    if ('^$.*+?()[|{'.includes(ch)) return bad('escape', `${ch} is still special in ${show(out)}`);
    j++;
  }
  return null;
}

function shellQuote(text, out) {
  if (typeof out !== 'string' || !out.includes(CANARY)) return null;
  return shellInjected(`echo ${out}`) && shellInjected(`echo "${out}"`) ? bad('escape', `a shell would run part of it: ${show(out)}`) : null;
}

function cmdQuote(text, out) {
  if (typeof out !== 'string' || !out.includes(CANARY)) return null;
  return cmdInjected(`echo ${out}`) && cmdInjected(`echo "${out}"`) ? bad('escape', `cmd.exe would run part of it: ${show(out)}`) : null;
}

function sqlQuote(text, out) {
  if (typeof out !== 'string' || !out.includes(CANARY) || text.split('\0')[0].includes(CANARY) && text.includes('\0')) return null;
  return sqlInjected(`SELECT ${out}`) && sqlInjected(`SELECT '${out}'`) ? bad('escape', `part of it is SQL: ${show(out)}`) : null;
}

const htmlEscape = (text, out) => typeof out === 'string' && out.includes(`<${CANARY}`) ? bad('escape', `markup from the input is still markup: ${show(out)}`) : null;
const scriptSafe = (text, out) => typeof out === 'string' && out.toLowerCase().includes('</script') ? bad('escape', `closes the script element it is written into: ${show(out)}`) : null;

function headerLine(text, out) {
  return typeof out === 'string' && /[\r\n]fzcanary:|[\r\n]+Set-Cookie: fzcanary/.test(out) ? bad('crlf', `a header line comes from the input: ${show(out)}`) : null;
}

function fileName(text, out) {
  if (typeof out !== 'string' || !out) return null;
  return /[/\\\0]/.test(out) || out === '..' ? bad('escape', `not a plain file name: ${show(out)}`) : null;
}

function noClimb(text, out) {
  if (typeof out !== 'string' || !out.includes(CANARY)) return null;
  return out.split(/[\\/]+/).includes('..') ? bad('escape', `the path still climbs: ${show(out)}`) : null;
}

function oneLine(text, out, again) {
  if (out !== true || !text || text.length > 200 || /[\r\n\0]/.test(text)) return null;
  for (const t of [`${text}\n<${CANARY}>`, `<${CANARY}>\n${text}`, `${text}<${CANARY}>`]) {
    if (again(t) === true && again(`<${CANARY}>`) !== true) return bad('bypass', `accepts ${show(t)} as well as ${show(text)}`);
  }
  return null;
}

function address(text) {
  const t = text.trim();
  if (!/^[0-9a-fx.:]{1,60}$/i.test(t) || t !== text) return null;
  try {
    const h = new URL(`http://${t.includes(':') ? `[${t}]` : t}/`).hostname.replace(/^\[|\]$/g, '');
    const v4 = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(h);
    if (v4) { const n = [parseInt(v4[1], 16), parseInt(v4[2], 16)]; return [n[0] >> 8, n[0] & 255, n[1] >> 8, n[1] & 255].join('.'); }
    return net.isIP(h) ? h : null;
  } catch (e) { return null; }
}

function samePlace(text, out, again) {
  if (typeof out !== 'boolean') return null;
  const plain = address(text);
  if (!plain || plain === text) return null;
  const right = again(plain);
  return typeof right === 'boolean' && right !== out ? bad('host', `${show(text)} is ${plain}, and gets ${out} where ${plain} gets ${right}`) : null;
}

function sameHost(text, out) {
  if (!out || typeof out !== 'object') return null;
  const host = typeof out.hostname === 'string' ? out.hostname : typeof out.host === 'string' ? out.host : null;
  if (!host || !/^https?:[\\/]{2}/i.test(text) || /[^\x21-\x7e]/.test(text)) return null;
  let u;
  try { u = new URL(text); } catch (e) { return null; }
  const norm = (h) => { const x = h.toLowerCase().replace(/^.*@/, '').replace(/:\d*$/, '').replace(/^\[|\]$/g, ''); return domainToASCII(x) || x; };
  return norm(host) === norm(u.hostname) ? null : bad('host', `reads the host of ${show(text)} as ${show(host)}; a browser and fetch() go to ${show(u.hostname)}`);
}

regexpEscape.needs = ['regexp'];
shellQuote.needs = ['shell'];
cmdQuote.needs = ['cmd', 'shell'];
sqlQuote.needs = ['sql'];
htmlEscape.needs = scriptSafe.needs = ['html'];
headerLine.needs = ['header'];
fileName.needs = noClimb.needs = ['path'];
samePlace.needs = ['ip'];
sameHost.needs = ['url'];

const VALID = /(^|[._])(is|valid|validate|check|test|matches?)[A-Z_]?\w*|valid/i;
const WHAT = /e-?mail|ur[il]\b|url|ipv?[46]?\b|domain|host|uuid|guid|slug|alpha|numeric|\bhex|phone|semver|\bmac|base64|ascii|user-?name|identifier|file-?name|\bkey\b|token/i;

function rulesFor(pkg, fn) {
  const all = `${pkg} ${fn}`;
  const out = [];
  const undoes = /unescape|decode|unquote|parse/i.test(fn);
  if (!undoes) {
    const esc = /escap|quot/i.test(all);
    if (esc && /regexp?|(^|[-_. ])rx/i.test(all) && !/html|sql|shell/i.test(fn)) out.push(regexpEscape);
    if (esc && /shell|bash|posix|\bsh\b|shq/i.test(all)) out.push(shellQuote);
    if (esc && /cmd|windows|win32/i.test(all)) out.push(cmdQuote);
    if (/escap|quot|format|literal/i.test(all) && /sql|\bpg\b|postgres/i.test(all)) out.push(sqlQuote);
    if (/escap|encode/i.test(all) && /html|xml|entit|\bhe\b|attr/i.test(all) && !/uri|url|utf|base/i.test(fn)) out.push(htmlEscape);
    if (/serialize-?javascript|devalue|jsesc|safe-json|json-?script|htmlescape/i.test(all)) out.push(scriptSafe);
    if (/cookie|header|disposition|content-type|media-typer|mime|link/i.test(all) && /seriali|format|stringify|encode|create|build|disposition|set/i.test(all)) out.push(headerLine);
    if (/sanit|safe|clean|slug/i.test(all) && /file-?name/i.test(all)) out.push(fileName);
    else if (/sanit|safe|clean/i.test(all) && /path/i.test(all) && !/xpath/i.test(all)) out.push(noClimb);
  }
  const what = `${pkg.replace(/valid\w*/gi, '')} ${fn}`;
  const reach = /private|public|loopback|internal|reserved|local|bogon|ssrf/i.test(all);
  if (VALID.test(fn === 'default' ? pkg : fn) && WHAT.test(what) && !reach) out.push(oneLine);
  if (reach) out.push(samePlace);
  if (/ur[il]/i.test(all) && /parse|default|ur[il]/i.test(fn)) out.push(sameHost);
  return out;
}

const SECRET = /token|nonce|secret|passw|uu?id|guid|salt|session|\botp|csrf|api-?key|random-?(string|bytes|id|key)|\bid\b|nanoid|cuid/i;
const secret = (pkg, fn) => SECRET.test(`${pkg} ${fn}`) && !/valid|parse|is[A-Z]|verify|compare|decode|hash/i.test(fn);

module.exports = { rulesFor, oneLine, secret, address };
