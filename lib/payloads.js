'use strict';
const CANARY = 'fzcanary';
const C = CANARY;

const PAYLOADS = {
  shell: [`;${C};`, `|${C}`, `&&${C}&&`, `\n${C}\n`, `$(${C})`, '`' + C + '`', `';${C};'`, `";${C};"`, `"$(${C})"`, `\\";${C};`, `--${C}`, `-${C}`],
  code: [`${C}()`, `";${C}();"`, `';${C}();'`, `"+${C}()+"`, `'+${C}()+'`, '${' + C + '()}', `*/${C}()/*`, `);${C}();(`, `");${C}();("`, `]+${C}()+[`, `};${C}();{`, `\\';${C}()//`, `a,${C}(),a`, `a;${C}();a`, `a;${C}()//`, `function(){};${C}();//}`, `function(){});${C}();//(){}`, `"});${C}();//`, `'});${C}();//`, '`;' + C + '();`'],
  path: [`../${C}`, `../../../../${C}`, `..\\..\\${C}`, `/${C}`, `C:\\${C}`, `a/../../../${C}`, `..%2f..%2f${C}`, `....//....//${C}`, '../', '..\\'],
  net: [`http://${C}/`, `//${C}/`, `http://a@${C}/`, C],
  regexp: [`(${C}+)+`],
  cmd: [`&${C}&`, `"&${C}&"`, `'&${C}&'`, `\\"&${C}&`, `^"&${C}&`],
  yaml: [`!!js/function 'function(){${C}()}'`, `!!js/undefined ''`, `&a [x]`, `*a`, `<<: *a`, `!!python/object`],
  xml: [`<!DOCTYPE a [<!ENTITY b "cc"><!ENTITY d "&b;&b;&b;">]>`, '&b;', '&d;', `<!ENTITY e SYSTEM "file:///${C}">`, `<!ENTITY e SYSTEM "http://${C}/">`, '&e;', '<![CDATA[', ']]>'],
  sandbox: [`constructor.constructor("${C}()")()`, `this.constructor.constructor("${C}()")()`, `[].constructor.constructor("${C}()")()`, `"".constructor.constructor("${C}()")()`, `a.constructor.constructor('${C}()')()`, `toString.constructor("${C}()")()`, `a["constructor"]["constructor"]("${C}()")()`, `__proto__.constructor.constructor("${C}()")()`, '{{constructor.constructor("' + C + '()")()}}', '${constructor.constructor("' + C + '()")()}', `constructor.constructor`, `.constructor`, `["constructor"]`, `call`, `apply`, `bind`],
  env: ['${FZSECRET}', '$FZSECRET', '%FZSECRET%', '$env:FZSECRET', 'process.env.FZSECRET', 'env.FZSECRET', 'process.env', 'FZSECRET', '{{process.env.FZSECRET}}', 'globalThis.process.env.FZSECRET', 'this.process.env.FZSECRET', 'constructor.constructor("return process")().env.FZSECRET'],
  serial: [`_$$ND_FUNC$$_function(){${C}()}()`, `{"$$func":"${C}()"}`, `{"rce":"_$$ND_FUNC$$_function(){${C}()}()"}`],
  protoBytes: [
    [0x69, ...Buffer.from('__proto__'), 0xa1, 0x61, 0x66, 0x01], [0xa9, ...Buffer.from('__proto__'), 0x81, 0xa1, 0x66, 0x01],
    [...Buffer.from('9:__proto__d1:fi1ee')], [0x03, ...Buffer.from('__proto__'), 0, 0x0c, 0, 0, 0, 0x10, 0x66, 0, 1, 0, 0, 0, 0],
    [9, ...Buffer.from('__proto__')], [9, 0, 0, 0, ...Buffer.from('__proto__')], [0, 0, 0, 9, ...Buffer.from('__proto__')], [0, 9, ...Buffer.from('__proto__')],
  ],
  sql: [`' OR ${C}--`, `'; ${C}; --`, `\\'; ${C}; --`, `" OR ${C}--`, `1 OR ${C}`, `1; ${C}`, '`; ' + C + ';'],
  html: [`<${C}>`, `"><${C}>`, `'><${C}>`, `%3C${C}%3E`, `</script><${C}>`, `&lt;${C}&gt;`],
  header: [`\r\n${C}: 1`, `\n${C}: 1`, `%0d%0a${C}:1`, `x\r\nSet-Cookie: ${C}=1`],
  url: [`//${C}`, `//${C}/..`, `/\\${C}`, `http://a\\@${C}/`, `http://a@${C}/`, `http://${C}#@a/`, `http://a:80@${C}:81/`, `http://a\t@${C}/`, `https:${C}`, `http:///${C}`, `http://a;@${C}/`],
  ip: ['127.0.0.1', '10.0.0.1', '0x7f.1', '0177.0.0.1', '127.1', '2130706433', '0x7f000001', '::ffff:127.0.0.1', '::ffff:7f00:1', '::1', '000:0:0000::01', '012.1.2.3', '0', '192.168.1', '[::1]'],
  command: [`\r\n${C}\r\n`, `\n${C}\n`],
  proto: ['__proto__', 'constructor', 'prototype', '__proto__.fz', '__proto__[fz]', 'constructor.prototype.fz', 'constructor[prototype][fz]', '["__proto__"]', '{"__proto__":{"fz":1}}', '{"constructor":{"prototype":{"fz":1}}}'],
};

const GENERATOR = /(write|output|append)File/i;
const SCRIPT = /\.[cm]?[jt]sx?['"`]|export (const|type|interface|default|function) |module\.exports = /;

const EVALUATOR = /\beval\s*\(|\bFunction\s*\(|['"](?:node:)?vm['"]|evaluat|sandbox|interpret|formula|jsonpath|template/i;

function payloads(sources) {
  const text = sources.join('\n');
  const out = [...PAYLOADS.proto, ...PAYLOADS.protoBytes];
  if (/child_process/.test(text)) out.push(...PAYLOADS.shell, ...PAYLOADS.cmd);
  if (/!!js|tag:yaml|YAML/.test(text)) out.push(...PAYLOADS.yaml);
  if (/DOCTYPE|ENTITY/.test(text)) out.push(...PAYLOADS.xml);
  if (/serializ/i.test(text) && /\beval\s*\(|\bFunction\s*\(|\bvm\b/.test(text)) out.push(...PAYLOADS.serial);
  if (/\beval\s*\(|\bFunction\s*\(|['"](?:node:)?vm['"]/.test(text) || (GENERATOR.test(text) && SCRIPT.test(text))) out.push(...PAYLOADS.code);
  if (EVALUATOR.test(text)) out.push(...PAYLOADS.sandbox, ...PAYLOADS.env);
  else if (/process\.env|interpolat|expand_?env|envsubst|['"][^'"\n]*\$\{?[A-Z][A-Z0-9_]+\}?/.test(text)) out.push(...PAYLOADS.env);
  if (/['"](?:node:)?fs(?:\/promises)?['"]|graceful-fs|fs-extra/.test(text)) out.push(...PAYLOADS.path);
  if (/['"](?:node:)?(?:https?|net|tls|dns|dgram)['"]|\bfetch\s*\(/.test(text)) out.push(...PAYLOADS.net);
  if (/\bRegExp\s*\(/.test(text)) out.push(...PAYLOADS.regexp);
  if (/\bSELECT\b|\bINSERT\b|sqlstring|\.query\s*\(|['"](?:mysql2?|pg|sqlite3|better-sqlite3|mssql)['"]/i.test(text)) out.push(...PAYLOADS.sql);
  if (/html|&lt;|&amp;|<\/|escape/i.test(text)) out.push(...PAYLOADS.html);
  if (/cookie|header|content-(type|disposition)|set-cookie/i.test(text)) out.push(...PAYLOADS.header);
  if (/https?:|hostname|\burl\b/i.test(text)) out.push(...PAYLOADS.url);
  if (/\b(?:ipv?[46]?|127\.0|192\.168|loopback|cidr|subnet)\b/i.test(text)) out.push(...PAYLOADS.ip);
  if (/['"](?:node:)?(?:net|tls)['"]/.test(text)) out.push(...PAYLOADS.command);
  return out;
}

module.exports = { CANARY, PAYLOADS, payloads };
