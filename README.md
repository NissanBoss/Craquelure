# Craquelure

A coverage-guided fuzzer for JavaScript libraries, built to audit them and hand
the maintainer a ten-line reproducer.

If you are going to audit an npm package by fuzzing it, this is the best choice
there is. It finds by itself what to call, so there is no harness to write; it
looks for the bugs that throw nothing; and what it hands you is a short script
that shows the bug without the fuzzer. With no harness written by hand, on the
public
[SecBench.js](https://github.com/cristianstaicu/SecBench.js) benchmark it
confirms 184 published prototype pollution and ReDoS vulnerabilities to the 53
of [Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js), the only
other maintained coverage-guided fuzzer for Node, and 227 command injection,
code injection and path traversal ones to 3. On 36 published injections from
2023 and 2024 that it had never been tried on, it finds 8, and
[NodeMedic-FINE](https://github.com/NodeMedicAnalysis/NodeMedic-FINE), the
research tool made for that class, finds 5. How all that was measured, and what
the others find and this does not, is under Measured.

It also works from the other end. Point it at your own project, and it fuzzes
your dependencies through the calls your code makes to them, with the options
you pass, and says which line of yours reaches each bug:

```
npx craquelure --deps . -j 4
```

On 160 published vulnerabilities that this tool missed when given only the
package, knowing the call finds 59; the same version without it finds 10.

Craquelure is the web of fine cracks in the varnish of an old painting: from a
few steps away the picture looks perfect, up close the cracks tell a restorer
where it is under strain. The bugs this tool looks for are like that.

## Why

In a JS decoder, throwing on garbage bytes is the correct behaviour. The bugs
that actually get reported are different: a loop that stops consuming input, a
length field that reserves gigabytes, recursion driven by the input, a
`__proto__` key that lands on `Object.prototype`, a `uint16` field that leaves
the decoder as a string. Almost none of them throw, so a fuzzer that only
watches for exceptions never sees them.

There are other fuzzers for Node.
[Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) is the
serious one: libFuzzer underneath and injection detectors, but it needs a
harness written by hand, a native binary, and by default it is looking for
exceptions and stops at the first one. Here an exception is noise, the session
goes on after each finding, and the bugs that count are the ones that throw
nothing. On [SecBench.js](https://github.com/cristianstaicu/SecBench.js), a
public set of published npm vulnerabilities, it confirms 184 prototype
pollution and ReDoS cases against 53 for Jazzer.js given a generic harness, and
227 injection and path traversal cases against 3 (see Measured). [jsfuzz](https://github.com/fuzzitdev/jsfuzz) is archived.
[fast-check](https://github.com/dubzzz/fast-check) is excellent at properties
you write yourself; this tool finds the properties the package already keeps
and checks those. [eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security)
judges regexes by their shape; here they are timed, and only the ones that
really blow up are reported. Research tools go deeper on one class each:
[NodeMedic-FINE](https://www.cs.cmu.edu/~csd-phd-blog/2024/nodemedic-fine) on
injection with exploit synthesis,
[Bullseye](https://www.ndss-symposium.org/wp-content/uploads/2026-s211-paper.pdf)
on prototype pollution at the scale of the registry,
[GHunter](https://www.usenix.org/conference/usenixsecurity24/presentation/cornelissen)
on gadgets inside Node itself. For a project's dependencies,
[npm audit](https://docs.npmjs.com/cli/commands/npm-audit) lists the published
advisories, and tools such as [reachable](https://github.com/Meru143/reachable)
or [SōjiTantei](https://arxiv.org/html/2109.08931) cut that list down to the
ones the code can reach. They need the bug to be known already; `--deps` looks
for the ones nobody has reported, through the same calls. Several of their ideas are here, credited below,
in one tool you can point at a package folder with no harness.

## How it works

```
npx craquelure --deps . -j 4
npx craquelure --auto ./node_modules/some-package -j 4
npx craquelure --scan ./node_modules/some-package
npx craquelure targets/example.js --time 60
```

`--deps` is for a project and `--auto` for one package.

`--auto` needs no harness: it loads the package, tries what it exports, works
out whether each function wants text, bytes, JSON, several arguments or an HTTP
request, and fuzzes all of them at once. It is for knowing within a minute
whether there is anything there. `--scan` reads the code without running it and
says whether what reaches a dangerous function comes from a parameter. Keys it
finds in the source are masked; `--reveal` prints them whole.
`targets/example.js` is a toy decoder with seven planted bugs: it checks that
everything works and serves as a template.

**Your calls.** A package can export three hundred functions, and a project use
two of them, with options that open branches no default call reaches. `--deps`
reads the project's source (`.js`, `.mjs`, `.cjs`, `.ts`, and JSX and what
Node cannot strip when the project has `typescript` installed) and follows each
import to the calls made on it: through a destructuring, a `const`, a field set
in a constructor, or an object built once and used later. Each call becomes a
template. What the code fixes stays as it is written, options and constructor
included, and what it does not know until it runs is a gap for the fuzzer:

```
const md = markdown({ html: true, linkify: true });
app.post('/preview', (req, res) => res.send(md.render(`# ${req.body.title}`)));

  md = markdown({ html: true, linkify: true })
  md.render(`# ${given[0]}`)        given[0] is req.body.title
```

A gap inside a string is always text; one that takes any value also gets JSON.
When a call hands over `req` itself, or gives back a middleware, as
`bodyParser.json({ limit: '1mb' })` does, whole requests go through it. The
dependencies of each dependency are watched too, so a slow regex two packages
down shows up at the call of yours that reaches it. Each finding names the file
and line of your code, what it fills in and whether that looks like it comes
from outside, and the `repro.mjs` makes that same call. In `report.sarif` the
alert sits on your line, not inside `node_modules`. The same call in several
places is fuzzed once and lists them all.

Each dependency with something to fill in gets `--time` seconds (60 by
default) and `-j` is how many are fuzzed at once; the first lines say how long
it will take. The report ends with what was not tried and why: packages not
installed, calls that only pass fixed values, files that could not be read.
For a single dependency, `--auto ./node_modules/some-package --used-by .`.

**Every entry of the package.** The bug is often not behind the main file. Each
subpath in `exports` is opened too, patterns such as `./features/*` included,
and its functions get modes of their own: `/run.log|str` is `log` from
`some-package/run`, and the `repro.mjs` imports it from there. Up to 40 are
opened, and those that say by name that they act when loaded (`./register`,
`./polyfill`) are left alone. The first lines of the session say what was not
opened and why, and how many files of the package nothing loaded. One of those
can be given by itself: `--auto ./node_modules/some-package/lib/file.js`.

**Commands and MCP servers.** What a package puts in `bin` is run as a program,
in the same worker and with the same cut-offs. A command starts afresh for each
input, its own modules loaded again, with the input as its arguments:
`bin some-tool|args`. The first ones come from the flags and subcommands in its
source and the command lines in its README. A server that speaks
[MCP](https://modelcontextprotocol.io) over standard input is started once,
asked for its tools, and each tool becomes a mode, called with arguments built
from its schema: `bin some-server>git_log|json`. The fuzzers for MCP we know of
([mcp-fuzzer](https://pypi.org/project/mcp-fuzzer/),
[mcpfuzz](https://github.com/8endit/mcpfuzz)) talk to a running server from
outside; here the server's code is instrumented, so an input that reaches a new
branch is kept, and a shell command it builds is caught without being run. For a
command only injection and pollution count: whoever types the arguments may
read any file, name any host and wait as long as they like.

**Coverage.** The target's code is instrumented as it loads: a counter per
branch, with the operands of every comparison and the size of every allocation
in view. The parser is [acorn](https://github.com/acornjs/acorn), copied into
`lib/vendor` with its MIT license; it is the only third-party code, and nothing
is installed. Only text is inserted, never a line break, so stack lines are the
original ones. With `--no-inst`, V8's own coverage is used. An input that
reaches a new branch, or one already seen an order of magnitude more often,
enters the corpus, trimmed to the shortest input that keeps what was new.

**The format, from its own encoder.** If the package ships the way back next to
the way in (`encode` and `decode`, `pack` and `unpack`, `serialize`,
`stringify`, `dump`, `compress`...), `--auto` builds values at the edge of every
type and size (2^31, 2^53, strings of 23 and 24 bytes, `NaN`, bigints, `Map`,
nested things) and writes them with it. Those are the seeds: bytes that are well
formed all the way down, which mutating from text samples almost never
produces. Every input the decoder accepts is written and read again; if it does
not come back the same, it is a `roundtrip`. A value the encoder writes wrong
rarely opens a new branch, so looking only at new inputs is not enough.

**Its type declarations.** Most packages ship `.d.ts` files, and they say what
each function and constructor expects. `--auto` reads them (functions, classes,
interfaces, type aliases, unions of literals, intersections) and uses them three
ways. A class whose constructor throws without the right options is built with
them, and with up to three different shapes, one mode each:
`Rows({"format":"tsv"})#parse` next to `Rows({"format":"csv"})#parse`. A
function whose parameters are typed gets argument lists built from those types
as seeds. Every option name and every literal value (`'strict' | 'loose'`) goes
into the dictionary. Using types to drive a JS fuzzer is the idea of
[TypeNFuzz](https://dl.acm.org/doi/10.1145/3765760); here it is a reader of the
declaration files, not a type checker.

**The options it reads and the calls in its tests.** An option such as
`options.keepProto` is not written in any string of the package, so the
dictionary does not have it and mutation does not find it. When an input enters
the corpus, it is run once more with the objects the function receives wrapped
in a `Proxy` that notes every property it reads and does not find. Each one
comes back as a new input, with `true`, `1`, a string and an object, and one
more carries all the ones learned for that object together, because bugs often
need two options at once. This is the idea of NodeMedic-FINE. The calls in the
package's tests and in the JS examples of its README, such as
`render(tpl, data, { partials: {...} })`, are also read with the parser, and
their literal arguments become seeds for that function, as Bullseye does. A
constructor or a factory that throws on anything else is called the way the
README calls it: `degit('user/repo')` gives the object whose methods are then
fuzzed.

**What a call needs to get past the first check.** A function that wants
`{ connectString, directory, appID }` throws on everything else, so the line
with the bug never runs. `--auto` reads the source of each function and works
out what it asks of each parameter: the properties it reads (also through a
helper, a destructuring, an `Object.assign` or a list of required names), what
it treats as a list, what it compares with fixed words, what it calls, and which
argument has to be a path that exists. From that it writes argument lists that
get through, and following the data puts the payloads in. Classes get a `|life`
mode: the input is the constructor's arguments and then the calls, so a value
kept by the constructor and used three methods later is in reach.

**Branches for another system.** `if (process.platform === 'darwin')` is dead
code on every machine that is not a Mac. When the source names other platforms,
the package is loaded again as if it were on each one, and what does something
different there gets a mode of its own, `open@darwin|args`. The repro sets the
same platform before it imports the package.

**What a call gives back.** Many packages export one function and keep the rest
behind it: `create().parse(text)`, `(await open()).query(text)`,
`select().from('a').where(text)`, or a function that returns the function that
does the work. `--auto` makes that first call with nothing, with an empty
object, with what the source and the tests say it takes and with a short text,
and looks at what comes back: returned, promised or handed to a callback. Its
functions become modes, named by the way to them, such as `create().parse|str`,
and the `repro.mjs` takes the same way. An object that is exported ready made
has the methods of its class tried too. These modes come on top of the usual
ones and are tried last, so they take no place from them, and in a package that
already has plenty only those that reach new code stay.

**Files with the input in them.** A `loadConfig(path)` given random text only
says that the file does not exist. When a parameter is a path that gets read,
the input goes in the file instead: the worker writes it in a folder of its own
inside the session's, with the extension the source looks for (`.json`,
`.yaml`...), and passes the path. The mode is `loadConfig|file`, or
`loadConfig|file.json` when the extension matters, and the `repro.mjs` writes
the same file in a temporary folder and removes it at the end. The package can
read that file, not write over it, and loading it as a module is refused.

**The answer of a server.** A client is fuzzed from the wrong side if only its
address changes: what comes from outside is what the server says. When a
function connects to the address it is given, the connection is answered inside
the worker, with a socket that goes nowhere, and the input is that answer:
`get|reply` is the body and `get|reply.raw` the whole HTTP response, status line
and headers included; `.tls` marks a client that only takes `https`. The first
answers are an ordinary JSON, a body shorter than its `Content-Length`, broken
chunks, gzip that is not, a redirect, a 304, a 401, and one for each header the
code reads. An answer also comes cut in two, and if the client then returns
something else it is a `chunk`. The `repro.mjs` starts a server on `127.0.0.1`
that says those same bytes.

**Servers it starts by itself.** Many packages are a server, not a function:
they call `listen` when they load or in a `start()`. No port is opened, the
server is kept, and the requests go straight to it.

**Plugins that wait for a host.** A plugin exports `(app) => { ... }` and does
nothing until something calls it with an application that has routes and
events. `--auto` hands it one: an object that answers any property and any
call, and keeps the functions it is given. If one takes a request
(`app.get('/info/:name', (req, res) => ...)`), requests to that route become
the input, with the query and body fields its code reads already in them. If
one waits for a value (`app.bus.stream('time').onValue((when) => ...)`), the
value is the input. The same is done with what a factory returns, so a plugin
with a `start()` or a `configureServer(server)` is started too. The `repro.mjs`
carries the stand-in host, in a few lines, and for a route it opens a real
server. A finding made this way is worth what the host passes on: if only the
developer can write that value, it is not a bug.

**Code that writes code.** A generator turns a document into a `.js` or `.ts`
file, and what runs is the file, later. Every script the package writes is
parsed (with its types taken off when Node can do it), and it is a `code`
finding if a call that came inside the input is a call in the file too. Text
that stays in its quotes is not. Functions with an argument named `input`,
`spec` or `schema` also start from a small OpenAPI document.

**Files loaded when they are needed.** Many packages only read half their files
the first time something asks for them. Those are instrumented like the rest,
and their words go into the dictionary when they load.

**A fresh start now and then.** Some packages remember: an option given in one
call stays for all the later ones, and from then on they behave as if everyone
had asked for it. Every 8 seconds, or 30 times what the package takes to load
if that is longer, the worker starts again from nothing and goes on with the
same corpus, so one odd call early on does not decide the rest of the run.

**The laws it already keeps.** Many bugs break nothing: the function returns
something plausible and no detector fires. But almost every package keeps laws
nobody wrote down. What normalizes, sanitizes or cleans (`normalize`,
`sanitize`, `slugify`, `trim`...) should leave its own output alone, and what
takes an object should not answer differently depending on the order of its
keys. At start-up `--auto` tests each law with the seeds and about two hundred
edge values, and adopts it only if it holds in nine cases out of ten with at
least three different answers: `escapeHtml` does not leave its output alone and
is never adopted, and a function that always answers the same does not count
either. Adopted laws are shown in the header (`keeps normalize|str twice`) and
every accepted input is checked against them. Breaking one is a `law`, with a
`repro.mjs` and a `repro-then.mjs` to see both calls. That is how `....//`
turns out to become `../` under a single-pass removal of `../`, with no
knowledge of paths, or how headers with `C` and `c` keep whichever comes last.
Inferring invariants from what a program does is the idea of
[Daikon](https://plse.cs.washington.edu/daikon/); here they are laws between
two calls, and what breaks them is the finding.

**The package against itself.** Many packages ship the same function twice:
`parse` and `parseAsync`, `read` and `readSync`, the plain function and a
class method. They are written separately and drift apart over time. `--auto`
pairs them by name (without `Sync`, `Async`, `Promise` or `promises.`), checks
on the seeds that they really answer the same, and from then on every input is
read by both, as with `--against` but without another package. A disagreement
is a `diff` naming each one, with a `repro-<function>.mjs`.

**What its errors ask for.** A parser that rejects something almost always says
what it expected: `unknown command "x", expected one of "fetch", "store"`, or
`Expected ',' or '}' at position 9`. If those words are not written in the code
(they come from a JSON file, or from a table built at load time), the
dictionary does not have them. Every new message is read: what is quoted and
was not in the input is what it expected, and the position, or line and
column, says where. Each word is written at that spot, over what was there and
in front of it, and goes into the dictionary.

**Comparisons.** If the code compares `7` with `513` and there is a `7` in the
input, `513` is written over it, in every plausible encoding, and so are `512`
and `514` for the checks that want one past it. That is how magic numbers that
are in no dictionary fall. When the value compared is not in the input at all
(it was XORed, offset or summed on the way), the input that gets closer to the
constant than any before it, in matching bits or in distance, also enters the
corpus, one step at a time, until the check passes. That is libFuzzer's value
profile, kept to `===`, `==` and `switch`, where the closest values are worth
something; a `<` in every loop would only add noise.

**The shape of the samples.** Without knowing anything about the format, each
sample is split into what nearly every text format has: lines recognised by how
they start (`#EXT-X-KEY:`, `[server]`, `port =`), what sits between brackets,
braces, quotes or tags, and the value after a key. Then one piece is swapped for
another of the same kind, a new one is put next to it, or a line from another
sample is inserted. That produces combinations no sample had and the parser
still reads. It learns from every sample read without error, including the ones
that opened no new coverage.

**Following the data.** When something from the input reaches a dangerous
function, it asks which bytes they were and what was done to them on the way:
each piece is replaced by a marker, as is and in base64, hex, URL encoding
(once and twice), entities, escapes or reversed, and it looks where the marker
comes out. Then the attack is put exactly there and in that form, even inside a
JSON inside a base64. If the function receives an `undefined`, the property
names the code reads are tried until the missing one is found. Reaching one of
these functions counts as progress even without a new branch. The usual
detectors decide whether it is a bug.

**What changed.** With `--changed` and the previous version of the package, the
fuzzer compares the two line by line in the files it instruments and aims at
what differs. An input that runs changed code is picked eight times more often;
one that enters the function around it, four times, and its callers less each
step up, found by name. Inputs that run changed code also go through the old
version, loaded next to it in the same worker, and if the answers differ there
is a `changed` that says how: the new one accepts what the old one rejected, or
returns another number. At the end it says which changed places ran and which
never did, and which files changed without the target ever loading them. A
change nobody ran is not an audited change.

**Detectors.** Every run ends in one of these categories:

| category    | what it is |
|-------------|------------|
| `exec`      | input text in the command position of a shell, also one started by name (`spawn('sh', ['-c', ...])`) |
| `cmd`       | the same with the quoting of `cmd.exe`, which is not POSIX quoting |
| `sql`       | input text outside the quotes of a query |
| `code`      | input text that would be evaluated as code (`eval`, `Function` however it is reached, `vm`, `require`, `import()`), or a call of its own in a script the package writes |
| `env`       | the result carries the value of an environment variable the input named |
| `arg`       | the input becomes an option of the program being launched |
| `path`      | a path that leaves the root |
| `ssrf`      | a connection to a host the input chooses |
| `crlf`      | a line of a header or protocol comes from the input |
| `redirect`, `xss` | a middleware sends the user elsewhere, or returns as HTML what came in the URL |
| `escape`    | an escaping or sanitizing function (regex, shell, SQL, HTML, file names) that does not do it |
| `bypass`    | a validator that also accepts another line, or anything after it |
| `host`      | reads an IP or host differently from whatever connects to it later |
| `guard`     | a filter that stops the obvious and lets through something `new URL()` or `path.join()` read as just as dangerous |
| `regexp`    | the input is compiled as a pattern |
| `pollution` | changes `Object.prototype`, `Array.prototype` and friends, or replaces a method of `Object`, `JSON`, `Math`... |
| `static`    | only adds a new key to `Object`, `Array` and friends (through `constructor`): weak, it breaks nothing |
| `proto`     | the returned object inherits from one that came in the input |
| `uninit`    | the result carries unwritten `allocUnsafe` memory |
| `leftover`  | the result carries bytes of the call before: a scratch buffer reused without clearing |
| `complexity`| the cost grows faster than the length and would pass a second at 100 KB; measured by doubling it, with the exponent and the line |
| `growth`    | the same, but under a second at 100 KB: weak |
| `hang`      | a loop that does not end, or one that counts to a number the input sets, with the line of the loop itself |
| `memory`    | an allocation above `--mem-warn`, stopped before it happens, or a loop that grows the heap past most of `--mem`, with the number in the input it counts to |
| `leak`      | memory never released with the same input repeated, measured after collection, round after round |
| `exit`      | the input makes the library end the process |
| `bomb`      | a few dozen bytes that turn into megabytes |
| `alias`     | what one call returned changes with the next: a shared buffer |
| `race`      | two concurrent calls get mixed up |
| `shared`    | what was given to one object is returned by another |
| `stale`     | what was there before a `reset()` or `clear()` comes back |
| `counter`   | a negative `length` or `size`, or one that is not a number |
| `twice`     | the callback is called with an error and then again |
| `never`     | a promise that never settles, a callback that never comes or a request nobody answers, with nothing left running that could do it, while other inputs do end |
| `fault`     | one file or program it asks for fails, and the error escapes the caller, the call never ends or the callback runs twice, or a save fails and the caller hears that it went well: weak |
| `timing`    | the answer changes, never comes or comes twice when one file or program answers after the others: weak |
| `cancel`    | the signal of an `AbortController` is not heeded: the call answers as if nobody had cancelled, never ends or lets the error escape, or it ends and leaves a listener on the signal: weak |
| `handle`    | a file the call opened is still open when it has ended |
| `random`    | a token or id that depends only on `Math.random` |
| `iv`        | encrypts different inputs with the same IV |
| `tmp`       | writes to a fixed name in the temp folder |
| `gadget`    | a property read from `Object.prototype` that ends in a sink; with a `pollution` in the same session, the whole chain is tried |
| `mutates`   | writes into the buffer it was given |
| `oom`       | the worker goes over its heap limit (`--mem`), or a single allocation takes the whole process down |
| `stack`     | `Maximum call stack size exceeded` |
| `async`     | an error escapes through a timer or a promise without `catch` |
| `invariant` | the target's `check()` rejects the result |
| `diff`      | another implementation (`reference()`, `--against`, or its twin in the same package) reads something else |
| `law`       | breaks a law the package keeps everywhere else: leaving its output alone, or not depending on key order |
| `changed`   | with `--changed`, the previous version answers differently to an input that runs changed code |
| `roundtrip` | cannot read what it writes itself (`encode()`, or the pair `--auto` finds) |
| `chunk`     | the result depends on where the input is split (`split()`) |
| `state`     | one call changes the result of the next (a global `/g` regex, for example) |
| `alloc`, `global`, `slow`, `internal` | weak on their own; the report says so |
| `throw`     | a normal exception: counted and written to `throws.log` |

The injection detectors do not guess. The dictionary carries a canary wrapped
in the usual breakouts, and there is a finding only if the canary ends up where
it would run. Properly quoted, it is nothing. Processes, writes and the network
(TCP, UDP, DNS, opening ports and `\\other-machine\...` paths) are cut off in
the worker from the moment the target loads, including what is launched late
from a callback. So is what looks like them: changing permissions or times of a
file opened for reading, opening the debugger port or signalling other
processes.

The hooks look like what they replace: same name, same length, same source
from `Function.prototype.toString`, no `prototype` where the built-in has none.
A package that checks its built-ins before trusting them used to see the hooks
and freeze, and that freeze was reported as its bug. After every message the
worker also checks that none of its own hooks were left in place; if one was, it
is put back and named, and nothing is blamed on the package.

A command that is cut off still has to answer something, or a package that finds
a process with `lsof` and then kills it stops after the first half. Depending on
the input, it answers nothing, a number, or a small table, and a finding that
needed that answer says which one it was. In the same way, a path with the
canary that leaves the root is said to exist when it is asked about, because a
server that checks first and opens later has the same bug; what counts is still
the opening.

`Function` is watched however it is reached, not only where the package writes
it: an expression evaluator that lets `constructor.constructor("...")` through
hands the input to the same constructor, and so does a `vm` context whose
sandbox object comes from outside. For leaks there are two plants. The worker
sets `FZSECRET` to a random value, and a result or error that carries it is
an `env`, unless the function also gives it to plain `${FZSECRET}`: then
expanding variables is what it is for. And after an input, the same input is
run once more with its words swapped for others, and again plain: if the plain
result brings back the swapped words, they came from the call before.

The ones that go by name (`escape`, `bypass`, `host`, `random`) come from what
the function promises: `escapeRegExp` has to give a pattern that matches its
input, and `isPrivate` has to answer the same to `127.0.0.1` and to `0x7f.1`.
If the name promises nothing, it is not checked.

**What Node's parsers read.** Those go by name; `guard` goes by what the
function does. At start-up every function that takes text is given good and bad
examples of each class: `javascript:alert(1)`, `http://127.0.0.1/`,
`http://169.254.169.254/`, `https://evil.example/` where a path is expected,
`../secret`. If it accepts the good ones and stops the bad ones (returning
`false`, throwing or returning something else), it is kept as a filter for that
class. From then on, what it lets through is read with `new URL()` or
`path.join()`, which is what the code after it will use, and if they read it as
that class it is a finding: `\0javascript:`, `http://0x7f.1`, `/\e`, `..`. For
a redirect the host is also swapped for another and the question asked again,
because allowing your own domain is not a bug. The dictionary has the usual
tricks, and mutation looks for the ones that are not there.

**Gadgets.** A pollution only matters if something later reads the polluted
property and uses it. Getters are put on `Object.prototype` for the property
names that appear in the package's code, corpus inputs are run, and the ones
read without existing are noted. Those get a distinct marker, eight at a time,
to see which sink each one ends in, and the one that arrives is confirmed with
a real value for that sink. If the same session has a pollution, its input is
rewritten to write that name with that value, and both run in a clean worker:
if the canary arrives, the report says `chain, confirmed` and leaves
`repro-chain.mjs`. GHunter looks for similar gadgets inside Node with a
modified V8; here they are looked for in the library being audited, without
touching the engine, and joined to the pollution that triggers them.

**Sequences.** From each class, and from each `createSomething()`, `--auto`
makes a `|seq` mode: the input is a program, one call per line (`push hello`,
`end`, `set a<tab>{"b":1}`), played in full on a fresh object even when a call
fails. That is where order-dependent bugs show up: use after close, reading more
than there is, calling it from its own callback. When the declarations say what
each method takes, or what interface a factory returns, the first programs call
every method with arguments of those types (`add {"id":1,"tags":["a",""]}`,
`remove 1`), so an object that rejects anything else gets past its first check. `shared` and `stale` do not
look inside: they put in a made-up word and ask whether someone who should not
returns it.

**Protocols.** Many parsers are not a function you call with bytes: you build
an object, hand it the data through one method and close it. When a method is
declared to take bytes, `--auto` makes a `|feed` mode that does exactly that:
it builds the object, wraps the input in the type the declaration asks for (an
`ArrayBuffer` subclass, with the fields the class declares, such as a
`start: number`), calls the closing method (`flush`, `end`...) and then the
getters that need no argument and did not throw on an empty object, so what was
parsed is also read and written back. The mode is named after the protocol, e.g.
`new Demuxer#append>flush>getTracks|feed`, and the repro does the same steps.
When the type has a position field (`start`, `offset`), a `|chunks` mode
also hands the input over in three pieces, each with its position, the way a
stream delivers it. On a real media parser this took `--auto` from the 3,000
edges of its helper classes to more than 8,000 in its format code, and found on
its own the loops and allocations sized by the file that a hand-written target
had found before.

**Missing dependencies.** With `--auto`, if the package needs another that is
not installed, a stand-in is put in its place and named. What it answers is
made up, so in runs that touch it only injection and pollution count. Optional
ones are left out, and databases are always replaced so the queries can be
read. `--no-stubs` turns this off.

**Confirmation.** A new finding is repeated first in the same worker and then
in a fresh one. If it only reproduces warm (a recursion right at the stack
limit depends on the JIT) it is marked `warm`; if it does not reproduce, `no`.
Only the ones that reproduce clean are minimized.

**What happens late.** A wrapper that checks a file and then builds a command
launches it from a callback, when the fuzzer is already several inputs ahead.
Each run carries its own async context, so a sink reached late is charged to
the input that started it, and compared with that input, not with whichever one
was running at the time.

**Calls that never end.** An input that ends early and leaves a promise
pending throws nothing, uses no CPU and prints nothing: the request just hangs
until somebody restarts the server. A timer cannot tell it from a slow answer,
so none decides here. While the call is open, the worker follows what Node still
has alive through `async_hooks`: timers, sockets, files, anything that could
wake it up. When nothing is left and the promise is still pending, it can no
longer end, and that is a fact, not a timeout. It is only a finding if other
inputs do end in the same function, because a `waitFor()` that waits is doing
its job. The same goes for a callback and for a middleware that neither answers
nor calls `next`.
[PromiseKeeper](https://people.ece.ubc.ca/~saba/dl/promisekeeper.pdf) draws the
promises of a program from its own tests and marks the ones left pending; here
the fuzzer looks for the input that leaves them so.

**When the disk is full.** The code that handles a failure is the code nobody
runs. For inputs that end well, the worker notes each file and program the call
asks for through a callback, a promise or a stream, and runs the input again
once for each, making that one fail as it would outside: a folder without
permission, a full disk, a program that is not installed. The caller has to hear
of it once. If the error escapes to the process, the call never ends or the
callback runs twice, it is a `fault`, and its `repro.mjs` makes the same call
fail with a few lines anyone can read, against the real package. So is a
`saveNote()` that answers just as it does when all goes well after a write that
failed: whoever called it believes the note is there. That one asks for more
before it speaks: the name has to promise that something is kept, and nothing
else may have been written afterwards, which would be a second try.
[FIFUZZ](https://www-users.cse.umn.edu/~kjlu/papers/fifuzz.pdf) and
[FuzzERR](https://machiry.github.io/files/fuzzerr.pdf) do this to C programs
and libraries, where the failure is a value the caller forgets to check; here it
is an error with nobody listening. A synchronous call that fails throws, and
that is already an answer, so those are left alone.

**When one answer comes last.** A function that reads two files at once works on
the laptop because the disk answers in the usual order, and one day it does not:
the sizes go to the wrong names, or `done` is called before the slow one is in.
For inputs with two or more answers pending at the same time, the worker gives
them in the order they were asked for, then runs the input again holding back one
of them each time, so that it comes after the rest. If the result is another, the
call never ends or an error escapes, it is a `timing` finding. Before that, the
same order has to give the same result twice, and once more with every answer
equally late, so a function that measures time or gives up after a while is not
taken for one that depends on the order. The `repro.mjs` prints both answers.
[Node.fz](https://www3.cs.stonybrook.edu/~dongyoon/papers/EUROSYS-17-NodeFz.pdf)
shuffles the events of a whole program with a patched Node, and
[NodeRacer](https://users-cs.au.dk/~amoeller/papers/noderacer/paper.pdf) works out
from a run which ones can swap; both start from a test that already makes the calls. Here
the fuzzer makes them, with plain Node, and says which answer it was.

**When the caller gives up.** A function that takes a `signal` promises that it
can be cancelled, and hardly any test cancels it. When a parameter or an option
of the function is a signal, inputs that end well are run again three ways: with
a signal that was already aborted, with one aborted right after the call starts,
and with one that nobody touches. The call has to end, once, and tell the
caller. If it never does, the error escapes, or it does all the work and answers
as if nothing had been said, it is a `cancel` finding. The third way looks at
what is left: a listener still on the signal after the call is over keeps the
request in memory for as long as the signal lives, and in a server that signal
is often the one of the whole process. It has to grow three times in a row with
the same signal to count, and only listeners put there by the package do: those
of Node's own `fetch` or `fs` are not its business. Handing the signal on to
Node is a good answer, and is silent.

**Files left open.** A process may hold a limited number of files open, and one
forgotten each time a document is malformed takes a server down in an afternoon.
The worker notes each file a call opens and looks at which are still open when
it has ended, with an error or without one. It is a `handle` finding if it
happens three times in a row, the file is not part of what the call returned,
and either other inputs do close it or the call ended in an error. The same is
looked at when `fault` makes a file fail, which is where a `close` is most often
missing: a `read` that fails between the two.

**The script itself.** Repeating the input in a worker proves the bug, not the
`repro.mjs` a maintainer will run. So at the end of a session each new
`repro.mjs` is run once in a `node` process of its own, with the import pointed
at the package that was fuzzed, and `info.json` and the report say what it did:
shows it (the hang outlives its time, the stack overflows, the same error comes
out, the prototype is written, the input reaches the command or the path), runs
to the end and has to be read, or does not show it, and why. That process has
the same blocks as the worker, so a `repro.mjs` that proves a command injection
never launches the command, and Node's permission model is on behind them. One
that starts a server only reaches its own port on `127.0.0.1`.

**An OOM that takes the process down.** A worker's heap limit stops what grows
little by little, but a single huge allocation (a string that doubles) makes V8
stop the whole process. The fuzzer starts again where it was, and from then on
each worker writes to disk the input it is running. The next time, that input
is kept as an `oom` with `reproduces: fatal`, without running it again. After
three restarts it stops and writes the report, with the input that did it the last
time; with `--ci` that fails the build like any other finding. Node 26 catches
more of these inside the worker, and then it is a plain `oom`.
Before it gets there, every loop looks at the heap now and then: one that has
grown it by more than half of `--mem` in a single run is stopped and kept as a
`memory` finding ("a loop grows the heap by 300 MB while it counts to
15658734, a uint32 big-endian the input sets at byte 132"), so the worker
lives. If a mode still takes the whole process down, it is set aside for the
rest of the session and the others go on.

**One loop, one finding.** When a loop that does not end calls helpers with
loops of their own, the fuzzer used to stop in whichever helper it was in, and
the same bug came out three or four times. Now it keeps sampling the stack for
a few milliseconds and signs the hang with the deepest frame all the samples
share: the loop that does not end.

**Leaks.** A round with one input, or with 120 variants repeated the same way
every round, has to leave memory behind, and again in a fresh worker. Then it
looks for a single input that, repeated, keeps leaving it. If there is none, it
is not a `leak`: a cache keeps a copy of each distinct input and stops growing
once it has seen them all. With toy packages, a bounded cache was reported as a
`leak` in 3 of 3 seeds before this check and in 0 of 3 after it; a real leak is
still found in 3 of 3. That input is then measured a second time in the same
worker, already warm: the HTTP client of Node 22 keeps memory for its first two
thousand calls or so and then stops, and a correct client was blamed for it.

**What gets no outside input.** A hang, a cost or an allocation in an encoder
(`encode`, `stringify`, `pack`...) or in a debugging aid (`comment`, `inspect`,
`diagnose`...) is marked weak in the report and goes last: to get there, the
program has to pass it that value, sending bytes is not enough.

**Where it is decided.** The stack says where it blows up, not where it was
decided. If `opts.kinds[key]` blows up because an earlier command left
`opts.kinds = null`, the line to fix is not on the stack. So once minimized,
each finding is repeated with its neighbours: each byte deleted or changed to a
few values, and some cuts. If no neighbour still fails when a byte is touched,
that byte is needed, and the branches the failure takes and none of those
neighbours take are what that byte decides. They are ordered by first byte; if
there are none, the Ochiai score of the whole batch is used. Lines next to a
stack line do not count, because they are already visible. It comes out as
`cause` in `info.json` and `only when` in `report.md`, and findings whose first
line matches are grouped under the first one.
[AURORA](https://www.usenix.org/conference/usenixsecurity20/presentation/blazytko)
does something similar for binaries, with predicates on registers and an
exploration that takes hours; here the neighbours of the minimum are enough,
and it takes three seconds at most. Also, if the message names a key that comes
from the input (`reading 'B'`) and not from the code (`.push`), the signature
replaces it with `a key from the input`: before, a single read of `null` gave
one finding per key.

**What matters in the input.** A minimized input still does not say which of its
bytes make the bug and which are only there to fill. The same neighbours answer
it: a byte that no other value can replace has to be as it is, and one that any
value can is free. The free ones are then filled at random all at once, eight
times, and the report says whether they are free together or only one by one:

```
- input: "%{abc}" (6 bytes)
- what matters in it: "%{" (bytes 0-1), "}" (byte 5) as it is; bytes 2-4 can be anything
```

The idea is from [Hypothesis](https://github.com/HypothesisWorks/hypothesis/issues/3411),
which marks the arguments of a failing example that could be any other.

**What was not reached.** "No findings" is worth what was run. At the end the
session says how many blocks and named functions of the package some input got
to, and which doors stayed shut, ordered by how much code is behind each: the
condition that was never true, the function nobody called, the `catch` nothing
threw into.

```
reached 88 of 112 blocks (78%) and 9 of 11 named functions
  shut  lib/read.js:41  `if (header.version === 3)` never goes in (17 blocks)
```

It is the list to read before writing a target or adding a seed: one input that
gets through a door, given with `--corpus`, opens it for the fuzzer too, and
`--mode read` spends the whole session on that function. The
idea is from [Fuzz Introspector](https://github.com/ossf/fuzz-introspector), which
does it for C and C++ projects with the call graph.

**Output**, in `fuzz-out/<target>/`:

```
report.md      draft, worst first and grouped by cause: CWE, starting CVSS, fix
report.sarif   the same findings for GitHub code scanning
findings/<category>-<hash>/
  min.bin      minimized input
  input.bin    original input
  info.json    signature, message, stack, place in the original source, mode, whether it reproduces, seed, where it is decided, which bytes matter
  repro.mjs    standalone script for the maintainer
  test.mjs     a node:test that fails until the bug is fixed, when it shows from outside
findings.log   one line per unique finding
throws.log     one line per distinct exception
changed.json   with --changed: each changed place and whether it ran
gaps.json      what was not tried and why; the report says it too
reach.json     how much of the code ran, and the doors that stayed shut
corpus/<mode>/ the corpus and the input of each finding; the next run starts with them
status.txt     status, count per category and which mutation operators work
```

Neither the report nor the reproducers contain paths from your disk.

Each new `repro.mjs` is run in a process of its own, and the report says whether
it shows the bug. One that starts a server is checked too: that process can
listen on `127.0.0.1` and connect to the ports it opened itself, and to nothing
else.

**A test for each finding.** When the script shows the bug and the bug can be
seen from outside (a hang, an overflowed stack, an exhausted heap, an error
nobody caught, a written prototype, a secret in the result, a call that never
ends), the folder also has
a `test.mjs`. It fails while the package does that and passes once it is fixed,
needs nothing from here, and a package that does not load fails it instead of
passing for a fixed one. Copy it into the tests of a project that uses the
package, or into the package's own, changing the import where it says.
Injections and paths have none: seeing them takes the blocks this tool puts in
front of `child_process` and `fs`, and a test without them would launch the
command.

**What was not tried.** `--time` covers loading the package, choosing what to
call and fuzzing; the check of the scripts comes after and takes fifteen seconds
at most for each batch of four. The last lines say where the time went. A
package so slow to load that most of it went there is said to be hardly tried,
with the `--time` that would have been enough, and that goes at the end of
`report.md` with the entries that did not open and the files nothing loaded:
"no findings" after a hundred inputs is not a clean bill.

**Already reported** findings go in `reported.txt`, in the folder you run it from, one line
per bug with the package, the category and a piece of the signature or stack:
`some-package | hang | decodeAll | reported upstream`. They still show up, but
marked and at the end of the report: finding it again does not make it new.

**When they say it is fixed**, `--recheck` runs the findings of a session again
against whatever version is there now. The ones that no longer show up are
searched for around the original input, because many fixes are made for the
exact input of the report. If the new version no longer lets anything in
through that mode, it says `shut`, not `gone`: it was not really tested.

Findings are grouped by the failing line and the functions that lead to it. A
recursion counts as one wherever it enters, and a hang counts one per loop,
whoever calls it: what the loop lacks is a bound, and it is the same for all.
When the loop compares against a large number, the message gives it and where
the input holds it: `a loop that counts to 268435456, a uint32 big-endian the
input sets at byte 72` is a count field read from a file and never checked
against the bytes that follow, and the report files it as CWE-1284 instead of
an endless loop. Before, the same finding said only `a loop that does not
end`, on a line of the bundle, and was easy to walk past. When the package
ships a source map, each finding also gives its place in the original source
(`source` in `info.json`, `in the source` in `report.md`). With
`sourceMaps: true` the stacks themselves are shown in the original sources.

With `--auto`, a finding that comes in only through a name the package README
never mentions goes to the end of the report, marked as possibly internal. On
one media parser, 17 of 22 findings came in through a low-level stream class
that no program hands a file it was given, and the ones worth a closer look
went from 12 to 1. A package with no README, or one that names none of the
entry points, is left as it was.

What a function is for is set apart the same way, with the reason written next
to it: `run(code)` running the code it was given, a template engine running
its template, or a launcher starting the program named in its argument. The
input really does run, so it is shown, but it is only a bug if the caller lets
a stranger write that argument, or if the package promises a sandbox and this
gets out of it. With `--deps`, when your code fills that argument from outside,
it stays with the ones to look at.

**Mutations.** Bytes, special integers and floats, blocks, crossovers between
inputs, varints and length fields, including one that changes the content and
the length that covers it at once. For text formats: words, numbers, lines and
bracketed spans, and the content of what is in base64 or hex. Each operator is
weighted by the coverage it has found on this target. The dictionary joins the
target's tokens, AFL files (`--dict`), the strings in the code, operands seen
at run time, the names and literals of its type declarations, and strings
generated from the package's regexes. Separately, a piece of an input is
repeated until the cost shows: that is where `stack` and `complexity` come
from. Every regex gets its own pieces, also the ones the package puts together
with `new RegExp(...)`, and after a `.*` the first piece to try is the separator
that comes next, because that is what makes it start again.

Pieces made from a regex are worth little if they never reach it. So every
`.test`, `.exec`, `.match`, `.replace`, `.split` and `.search` in the package
is watched, and when one of them gets a piece of the input (the whole text, a
header inside a JSON request, the second argument) the attack built from that
regex is put exactly where that piece was, escaped if it sits inside a JSON
string. A regex counts as worth trying when it has two unbounded repeats, or
one with no `^` before it, which is what makes the engine start again at every
position. The repeated piece is chosen to overlap with what follows: in
`[;]*(?:;\d*)*` it is `;`, which both repeats can take, not a character only
one of them wants. These attacks take turns, so one function with forty regexes
does not hold up the rest.

Picking functions by coverage leaves out the long tail of a big package:
lodash exports more than 300 functions, and the slow regex sits behind
`lowerCase`. Every export is now called a few times while modes are chosen,
past the first 80 too, and a function whose input reaches a regex no chosen
mode reaches gets a mode of its own, up to 20 more, the most repeats first. A
function that hands back a regex, like `ansiRegex()`, gets a mode that tests
the input against it. A known hang or
allocation is cut off at once, so an easy bug does not eat the session.

Repeating a piece cannot reach the recursion of a binary container format: each
level needs its own correct length, and so does every box around it. So the
fuzzer also looks in its corpus for length-prefixed blocks that hold a chain of
others ending exactly where they end (4 or 2 bytes, either byte order, length
counting its own header or not, a tag of up to 8 bytes after it), which in an
MP4 finds `moov`, `trak`, `mdia` and the rest without being told what an MP4
is. It then nests one of them inside itself thousands of times, up to
`--deep-len`, with every length fixed, and the parents' too. On a planted box
parser with no depth limit the old version found nothing in a minute with three
seeds; this one finds the recursion in a second, and the same parser with a
limit of 64 stays silent. A `memory` finding also says when the size it asked
for is a number in the input, as a hang does, and when what crossed the limit
is many small allocations it says so instead of naming the last one.

**Other modes.**

```
npx craquelure targets/example.js --repro fuzz-out/example/findings/hang-1a2b3c4d/min.bin
npx craquelure targets/example.js --repro hex:ff0180 --mode decode
npx craquelure targets/example.js --minimize crash.bin
npx craquelure targets/example.js --cmin
npx craquelure targets/example.js --recheck fuzz-out/example
npx craquelure --auto ./node_modules/cbor-x --against ./node_modules/cbor --against ./node_modules/cborg
npx craquelure --auto ./my-package --changed ./my-package-1.2.0
npx craquelure --report fuzz-out/example
npm test
```

**Several libraries of the same format.** `--against` makes every input also be
read by another package, and can be given more than once. Where they do not
read the same thing there is a finding. Bugs no detector sees live there,
because neither library fails: if the one that checks the signature reads
`admin: false` and the one that applies permissions reads `admin: true`, that
gets through. The others are instrumented like the target, so their branches
also guide, and an input that splits who agrees with whom in a new way enters
the corpus even without a new branch. It also compares when the target rejects
the input: only one accepting it is half the cases. With three or more, it
names the one that reads differently from the rest (`kv-c alone: another
string`), and each finding has a `repro-<package>.mjs` for each of the others.
What only changes how a value is held counts as the same reading: a `Buffer`
and a `Uint8Array` with the same bytes, a `Map` and an object, a `bigint` and
the exact number, or a tag (`{tag, value}`) that one leaves unresolved and the
other resolves. It also works with another version of the same package. Guiding
by who disagrees is the idea of [NEZHA](https://github.com/nezha-dt/nezha),
which does it on libFuzzer for C binaries; here it is for JS, with nothing to
compile, and the odd one out is named.

`--changed` compares with the previous version but only where code changed,
aims there, and also works with a hand-written target. The old version can be
its folder, a folder that has it installed, or an unpacked npm tarball.
`--until exec,path` stops as soon as there is one finding of each. `--cmin`
writes to `corpus-min/` the smallest corpus with the same coverage. It never
touches the original.

**In CI.** `--ci` fuzzes for `--time` seconds (60 if not given) and exits with
1 when there is a finding that is not in `reported.txt`. With `--auto` and
`--changed OLD` too, each finding is repeated on the older version, and one that
does the same there is marked and does not fail the build. The corpus lives in
the output folder, with the input of each finding, so caching it makes each run
start where the last one stopped and try first what broke before.
The action does all of that, and sends `report.sarif` to code scanning with each
finding on its line. In a pull request it takes the commit the change goes into
as the older version, so what fails the build is what the change brings, not
what was already there:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: npm ci
  - uses: NissanBoss/craquelure@v0
    with:
      time: 120
```

`package` is the folder to fuzz (`.` by default), `deps` a project whose
dependencies to fuzz instead, `target` a harness file, `args` any other option, and `node-version` sets Node up first when the
runner has one older than 22. `base` is the older version for pull requests:
give it a folder when the package has to be built before it loads, since the
commit alone does not have the build, or `none` to count every finding. With
`deps` or `target` every finding counts.

**From a test runner.** The package exports `fuzz()`, which runs a session in a
child process and rejects with the new findings, so a fuzz run is one more test
in `node:test`, Jest or Mocha, and it fails the same way:

```js
const test = require('node:test');
const { fuzz } = require('craquelure');

test('the decoder', () => fuzz('fuzz/decoder.js', { time: 30 }));
test('the whole package', () => fuzz({ auto: '.' }, { time: 30 }));
```

It resolves with `{ out, findings, fresh }`; the error it rejects with carries
the same fields and names the folder of each finding.

### Writing a target

A target is a CommonJS module or an `.mjs` file. Only `run` is required. A
`require()` of the folder of a package that only declares `exports` works, even
though Node alone will not open it by path.

```js
module.exports = {
  modes: ['decode', 'patch'],        // separate sinks; each input carries its own
  coverage: (file) => file.includes('/my-lib/'), // which files count
  sourceMaps: true,                  // stacks in the original sources
  dict: ['MAGIC', [0xff, 0x00]],     // tokens for the mutations
  setup() {},                        // once per worker: load the package here
  seeds() { return [{ mode: 'decode', bytes: validInput }]; },
  generate(rng) { return { mode, bytes }; }, // valid inputs from an encoder
  run(bytes, mode) { return decode(bytes); },
  check(result, bytes, mode) {},     // throw to report an `invariant`
  reference(bytes, mode) {},         // another implementation, for `diff`
  encode(result, mode) {},           // the way back, for `roundtrip`
  split(parts, mode) {},             // the same input in pieces, for `chunk`
  root: '/base',                     // where a path must not leave
  known(err) { return false; },      // true hides a bug that is already known
  repro(hex, mode) { return '...'; }, // the code of repro.mjs
};
```

Load the package in `setup()` and not at the top of the file: only what loads
after instrumentation is on gets instrumented. `lib/checks.js` has two ready
checks: `noScript` (a sanitizer that lets active HTML through) and `inside` (a
path that has to stay inside a folder).

### Measured

These figures come from 0.8.0 and the versions before it, and they are not
measured again for each release: that takes hours of runs and reading the
reports one by one. 0.9.0 reaches more of each package (every entry, its
commands, its MCP servers) and 0.10.0 goes further into it (the files it reads,
the answers it gets from a server, what its calls give back), so they should do
clearly better than what follows. That is what to expect, not something
measured.

The public one first.
[SecBench.js](https://github.com/cristianstaicu/SecBench.js) (ICSE 2023)
collects published vulnerabilities in npm packages, each with the vulnerable
version, the line of the bug and, for most, the fixed version. Its prototype
pollution and ReDoS cases were run, 289 vulnerable versions that still install
and 191 fixed ones, against
[Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) 4.0.0: one
process each, 60 seconds per package, seed 1, on Linux. Jazzer has no mode
that finds what to call, so it got a generic harness written for this test,
which calls every exported function with text, JSON or numbers; its own
prototype pollution detector was checked first on a planted package. A report
only counts if its input, replayed later in a plain `node` with nothing of
either tool loaded, changes a built-in prototype, or keeps the package busy
for a second or more at up to 100 KB.

- Prototype pollution: 120 of 192 here, 44 with Jazzer. Of the reports each
  tool made on these versions, 2 did not replay here and 2 with Jazzer.
- ReDoS: 64 of 97 here (0.6.0, see below), 9 with Jazzer. Stopped on the
  exact line the advisory names: 29 here, 2 with Jazzer.
- On the fixed versions, 40 reports here and 14 with Jazzer still replay: fixes
  that left a way around (`constructor.prototype` where only `__proto__` was
  blocked) or another slow path in the same package.
- On the fixed versions, 2 reports here and 3 with Jazzer do not replay.
- Jazzer found two that this tool missed, both in `decal`, which an earlier run
  with the same settings did find: with one seed each, a few cases come and go
  between runs on either side.

The ReDoS cases were run once more for 0.6.0, alone, after the change
described under Mutations (the attack goes where the input reaches the regex).
Same rules, same 60 seconds and seed; Jazzer was not run again, since nothing
on its side changed. The run above, before that change, had 43 and 20. Now 24
cases are found that were not, and 3 that were are not (markdown-it, platform
and slug; with one seed a few come and go). On the fixed versions 25 reports
replay against 16 before, and 3 do not; like the injection ones below, they are
being looked at before anything is named. Of the 33 still missed, 3 cannot be
found by any tool that loads the package, because the slow regex is copied
into the advisory's own test, and in ramda the regex only runs on engines
whose `String.prototype.trim` is incomplete, which Node no longer is. Others
need megabytes (the rule here stops at 100 KB) or a deep path such as
`axios/lib/utils` that no entry point exports.

Two things were changed after a first run of this test and before the one
above. A new key on `Object` or `Array` that replaces nothing, and quadratic
growth too mild to reach a second at 100 KB, used to be reported as pollution
and ReDoS; they are now the weak categories `static` and `growth`, still shown,
not counted. And reproducers that called the wrong function were fixed
(a method without its object, a default export compiled by Babel). Every
number above is from the second run, with Jazzer's reports judged by the same
replay.

The injection and path cases were measured the same way: 96 command injection,
40 code injection and 169 path traversal versions that still install, and 36,
20 and 16 fixed ones. These packages run shell commands and start servers, so
every case ran in a network of its own with nothing but loopback, without the
host's drives, and capped at 1 GB. A report counts if its input, replayed in a
plain `node` with a separate watcher, puts the mark of either tool where it
does harm: a name in code that compiles (not inside a string or a comment), the
start of a shell command (not an argument), or a path outside both the working
folder and the package.

- Command injection: 66 of 96 here, 59 of them in the file the advisory names;
  1 with Jazzer. Jazzer reported 48. In every one of the 40 whose input
  replays, its mark does reach a shell command, but as an argument
  (`ls jaz_zer`), which only proves the input reaches the command. Counted by
  what each tool reports, Jazzer has 48 and this tool 70.
- Code injection: 19 of 40 here, 14 in the named file; 2 with Jazzer, which
  reported 9.
- Path traversal: 142 of 169 here, 101 in the named file; none with Jazzer,
  which reported 1. Most of these packages are file servers, and a generic
  harness that calls exported functions never sends them a request.
- Reports that did not replay: 16 here on the vulnerable versions, 55 with
  Jazzer.
- On the fixed versions, 14 reports here still replay and 3 do not; Jazzer made
  9 and none replays. The 14 are being looked at one by one and are not named
  here until their maintainers have heard of them.

For comparison, 0.4.0 on the same cases confirms 65
(62 in the named file), 16 (10) and 10 (3). Path traversal is the jump. 0.4.0
handed a server requests no real server lets through, a method like `T`, a
path without the leading `/`, HTTP/1.1 without `Host`, and 136 of its 146 path
reports did not replay from a socket. It now builds only requests
that Node's own parser accepts, checked against a real server line by line. The
small drop on the named file in command injection, 62 to 59, is within what one
seed moves.

Three things changed during this test. The first try ran both tools without
the network sandbox; a package opened a browser tab on the host and 38 of
Jazzer's path cases failed because another case held port 8888, so all of
Jazzer's path cases were run again isolated. Jazzer's command and code cases
were not, and nothing in them depends on the network. And the watcher first
blocked loopback too, which threw away every report that talks to its own
server; it now lets loopback through, for both tools.

What knowing the call is worth was measured on the cases still missed: the 160
prototype pollution, ReDoS, command and code injection versions with no
confirmed report in the runs above. For each one, a script turns the
advisory's own test into a small client: the call stays as it is and the
attack in it is replaced by a field of a request. Both runs are the same version
of this tool, 30 seconds per case, one process, seed 1, isolated, judged by the
same replays:

| | cases | with the client's call | package only |
|---|---|---|---|
| Prototype pollution | 72 | 37 | 6 |
| ReDoS | 33 | 9 | 1 |
| Command injection | 31 | 8 | 1 |
| Code injection | 24 | 5 | 2 |
| Total | 160 | 59 | 10 |

This does not go into the totals at the top, because it is a different question:
the client says which function the bug is in and with what options, never what
input triggers it. That is what a project that uses the package that way
already knows. Three found with the package alone were missed with the call, and
in 22 cases the client has nothing to fill in that the reader understands (the
advisory's test writes the attack in a file, or calls a method of a string).
Five more reports with the call did not replay and are not counted.
The cases already found were not run again this way, nor the fixed versions,
nor Jazzer. The clients are made from tests, so they are simpler than real
projects.

On real code, the reader went through 369 installed packages taken as if each
were a project: 6,561 files, 1,258 different calls to their dependencies, no
crash and no template that does not compile. 17 files could not be read, 11 of
them TypeScript whose compiler was not installed.

SecBench.js is also the set this tool has been improved against, several
versions in a row, so it plays at home there. For 0.8.0 it was taken out of it,
to two sets of npm advisories for command and code injection whose packages are
not in SecBench.js, against NodeMedic-FINE, which follows the data from the
exported functions and then builds an exploit. Same rules as above: 60 seconds,
one process, seed 1, no network, and a replay in a plain `node`. On top of that,
every hit of either tool was read next to its advisory, because running what it
is given is what a template engine does, and that is not the bug.

- **2023 and 2024, never seen.** All 48 advisories that fit were listed and
  installed by a script and left alone until this version was finished. 37 load
  as a library, 36 without a repeat. Here 8, 5 with NodeMedic-FINE. Counting only
  the function the advisory names, 5 and 4; the rest reach the same line through
  another one. NodeMedic-FINE found one that is missed here, `is-http2`. One more
  was reported here on the right line, but its reproducer could not find a
  function kept under the name `.js`; that is fixed, and it is not counted.
- **2025 and 2026.** 148 advisories, 98 load, 95 without repeats. This is the set
  0.8.0 was improved on: 9 here, up from 8 with 0.7.0, and none with
  NodeMedic-FINE, run while measuring 0.7.0.

So on recent packages most published injections still get away, from this tool
and from the other. NodeMedic-FINE stops early on many packages (no main file it
can load, no dangerous call it knows, code it takes for a browser's), so in the
first set it got past that point in 15 of the 37. The lists, the scripts and the
verdict of each case are in [`bench/recent`](bench/recent).

A harness written by hand for each package would help Jazzer; these numbers are
what each tool does with no more than the package. The scripts are in
[`bench/secbench`](bench/secbench), to run it again.

Outside the benchmark, an earlier version found bugs in
[`@colyseus/schema`](https://github.com/colyseus/schema) that were reported to
the maintainer and led to `InputDecoder` rejecting malformed input in
[5.0.51](https://github.com/colyseus/schema/releases/tag/5.0.51).
In [mp4box.js](https://github.com/gpac/mp4box.js), small crafted files make
five of its box parsers allocate gigabytes or overflow the stack, reported in
[#599](https://github.com/gpac/mp4box.js/issues/599). They were first found
with a target written by hand; this version, given only the package
(`--auto`), finds four of the five on its own: the loops sized by the file in
`stsz` and `trun`, the item allocation and the container recursion.

The rest come from planted bugs, in toy packages or copies of real ones, with
two workers and three seeds unless said otherwise.

On the same decoder (cbor-js 0.1.0), 20 or 30 seconds: the earlier version made
about 1,700 executions per second and gave 26 findings, 25 of them worthless
`alloc`. This one makes 33,000 to 57,000 and gives 3, two of them confirmed by
hand without instrumentation. On `example.js`, from 4 of 7 bugs to all 7.

`--changed`, with bugs planted in a copy of cbor-x 1.6.9, each in a single
changed function, one minute at most. A hang in tag 5 behind two conditions:
without `--changed`, 290,000 to 1.2 million executions (median 970,000); with
it, 165,000 to 445,000 (median 171,000), plus the `changed` for what tag 5 now
returns. An allocation in tag 27 behind three conditions: without it, no seed
reaches that line; with it, two of three in one batch and three of three in
another. In a toy format where the bug is easy, just as fast, plus the check the
new version dropped (`only the new one accepts it`), and nothing for the change
that changes nothing. Grouping hangs by loop left the tag 5 hang at one per
session; it used to be 2 to 7.

`--against`, with three parsers of a config format that are copies of each
other except for one planted difference, one minute. A repeated key the third
one reads the other way round: median 6,400 executions before, 2,600 now. A
branch that only exists in the other library (hand-rolled surrogates in
`\u{...}`): before, none of three in 5 million executions; now, three of three
between 17,000 and 100,000, also with a single library next to it. A line the
target rejects and another accepts: before, impossible; now, three of three
before 11,000. With nothing planted, zero findings. The cost: with three
packages, 1.8 million executions per minute instead of 5. Against two real
parsers, Node's `url.parse` and its `URL`, four disagreements of 2 to 5 bytes in
45 seconds, such as `d:a`, which one reads as a host and the other as a path.

Encoder seeds, with a toy binary codec (types, varint lengths, lists and maps),
one minute. An unchecked allocation two lists deep: median 63,000 to 78,000
executions before, 20,000 now. Integers from 2^31 written as int32: never
before; three of three between 35,000 and 108,000 now. The same codec fixed
gives no `roundtrip`, and it costs going from 6 to about 5 million executions
per minute.

Learned options and test calls, two toy packages, one minute. A `merge` that
pollutes `Object.prototype` only with `deep` and `keepProto` set together:
before, none of three in 8 million executions; now, five of five between 14,000
and 156,000. A `render` that recurses forever on a partial that names itself,
with a test that uses `partials`: none of three before, three of three now
between 47,000 and 369,000.

Laws, twins and errors, toy packages, one minute. A `normalize` that removes
`../` in a single pass: none of three in 45 million executions before; six of
six between 170,000 and 4 million now. Headers that keep the last of `C` and
`c`: none of three before, six of six between 34,000 and 480,000 now. A
`parseAsync` that forgot the index bound of `parse`: none of three before, six
of six between 9,000 and 43,000 now. An interpreter whose commands only exist in
a JSON file: before it never got past the first check (34 branches); now it
reaches 155 to 194, and the bug of two chained commands shows up in three of
eight minutes, against none. With the same functions fixed, no `law` or `diff`;
a first attempt did give one, because reordering keys turned `1e999` into
`null`, and now both calls go through the same rewrite. The twin costs half the
speed in its mode (500,000 against 960,000 per minute); laws, between nothing
and 40%.

Where it is decided, two toy packages with planted bugs, one minute. No planted
line ever shows up on the stack or in the signature. In a command format where
`!reset` leaves `opts.kinds = null` and something blows up later: every finding
of that bug gives the line of the `null` first, in all three seeds. The
signature used to give 60 to 70 findings per session, one per key; now it gives
4, and the report groups them in 2 causes, both real (from 1,428 lines to 78).
In a decoder with three planted bugs, 12 of 13 findings that are not stack
overflows give the planted line first. Stack overflows do worse: the planted
line is in the top three in half the sessions, and once nothing comes out.

`guard`, with a package of four badly made filters (a `sanitizeUrl` that strips
tabs but not `\0`, an `isPublicUrl` with a regex, a `safeRedirect` that only
checks `//` and a `cleanPath` that removes `../` once), 45 seconds. The earlier
version found one, `cleanPath`, by its name. This one finds all four in all
three seeds, nearly all in the first second and the last before 30. The same
filters built on `new URL()` give nothing in three sessions. A first attempt did
give one: it assumed which domain was its own and flagged `//self.invalid` in a
`safeRedirect` that allows it on purpose. It costs speed on one-line
functions: 11 million executions instead of 21.

Gadgets, with a package of three in names that do not look like options
(`job.binary` to `execFile`, `scope.prelude` to `new Function`,
`target.upstream` to `http.get`) and a `merge` that pollutes. Before, none of
the three; now all three in all three seeds, between 1,800 and 6,300
executions, with the three chains confirmed. A first attempt lost two:
cleaning the prototypes after each input also removed its own getters. The same
package with `Object.hasOwn` gives nothing in two sessions, and speed does not
drop.

Types, with a class whose constructor only accepts
`{ format: 'csv' | 'tsv' | 'psv' }` and a hang planted in the `tsv` path, 30
seconds: never before (the class could not be built), three of three now.

Getting closer, with four constants that are never in the input (a 32-bit value
XORed with another, a number offset by 1,234, a range 40 wide, a 16-bit rolling
sum), one worker, one minute: 6 of 12 before, the range and the sum only; 11 of
12 now. The cost per input on a JSON tokenizer full of `===` is 3%, and the
branches reached in 30 seconds are the same.

Sandboxes and leaks, four packages with planted bugs and their careful twins,
30 seconds, one worker, three seeds: an evaluator that blocks `__proto__` but
not `constructor`, a calculator on `vm.Script` that blocks `require` and
`process` by word, a template that looks up names it lacks in `globalThis`,
and an encoder that pads short messages from a buffer it never clears. Before,
none of twelve; now twelve of twelve. The evaluator also gives the
`process.env` it reaches that way, and the calculator a `Function` reached
from its sandbox object, which is how `vm` is escaped. The four careful twins
(own properties only, digits only, no fallback, a cleared buffer) give nothing.
A first attempt missed the encoder: the swapped call had the same length as the
plain one, which overwrote every byte of it. The swapped call now also comes
longer.

Objects with declarations, a `Store` whose `query` spins on an id that was
removed and a queue whose `retry` never ends with negative retries, one worker,
one minute: none of six before, five of six now, between 6 and 14 seconds.

Twenty-four packages with one planted bug each, one per way that the injection
and path cases of SecBench.js have to be called (options with required fields,
lists, constructors that keep their arguments, other platforms, servers that
start by themselves), one worker, 20 seconds: 4 of 24 with 0.3.1, 24 of 24 now.
They are in `bench/calls`. They are planted and the tool was improved while
looking at them, so this says those ways are covered; how many of the published
bugs it finds is the SecBench.js measurement above.

Against [Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) 4.0.0
in `--sync` mode, one process each, same seeds. On a JSON tokenizer, 30
seconds: Jazzer runs 400,000 to 423,000 inputs and its corpus reaches 484 to
531 branches; this one runs 710,000 to 862,000 and reaches 749 to 764. Branches
are counted by replaying both corpora through this tool's instrumentation. On
the four constants above, one minute: Jazzer by default finds 6 of 12; with
`-use_value_profile=1` it finds 12 of 12 between 0 and 11 seconds, and so does
this one between 3 and 5, most of it start-up. A first run had one seed stuck
at 138,000 inputs: it was not the target but the mutator, which rescanned deeply
nested JSON from the start of the line on every mutation.

Tested in CI on Linux and Windows with Node 22, 24 and 26, and on macOS with Node 22 and 26. Eight tests whose outcome depends on how fast the machine is (a hang, a heap filling up, a process that dies) run in a step of their own that warns instead of failing the build; `FUZZ_TESTS=steady` or `timed` picks one group locally.

## What it does not cover

- **Native code.** It does not see inside C++ addons or WebAssembly. That is
  what libFuzzer and AFL++ with ASan are for.
- **Formats with a checksum or encryption.** A CRC is not guessed by mutation,
  and getting closer does not help with a hash, where one bit in changes half
  the bits out. It needs a target with `generate()`, or one that recomputes it
  in `run`.
- **What `--auto` cannot know.** It follows a protocol only when the
  declarations say a method takes bytes: build, feed, close. A handshake
  before the data or a callback that must be set first still needs a target.
  What a call needs is read from the source one function at a time: a value
  checked against something computed, or a field read through a name built at
  run time, is not seen. Another platform is only `process.platform`,
  `os.platform()` and `os.type()`: paths, line endings and the file system are
  still those of this machine. It does not install dependencies: it replaces them. A function that receives a
  path opening it is not a bug, so what the input gives whole does not count;
  if there was a bug there, it gets away. And it does not know which arguments
  an attacker controls: an `arg` in an option meant for the developer is
  nothing. The reader decides that.
- **What a call gives back is followed for three calls.** And with few arguments:
  an object that needs a live connection or a particular configuration is not
  made. Up to eight of these modes are kept on top of the usual ones, they get
  the input as text, JSON or arguments and not as a file, a server's answer or a
  signal, and they are not looked for on the branches of another system.
- **Files and answers go to the first argument.** A function that wants the path
  or the address somewhere else, needs other arguments to be right as well or
  takes a callback in the middle gets neither. Nor do streams the function
  returns, and with `--deps` your calls are made as you wrote them. The server
  speaks once per connection and does not listen: a protocol where each side
  waits for the other (a database, HTTP/2, a WebSocket after its handshake) needs
  a target.
- **Cancelling is tried on functions that name it.** The signal has to be a
  parameter or an option called `signal` or `abortSignal` of an exported
  function; methods of a class, and functions that take another function and
  cannot do without it, are not tried. It is aborted before the call or right
  after it, not at each point in between.
- **Entries nobody names.** Files that neither the main entry nor `exports`
  reach are counted at the start, not tried. Declarations are read for the main
  entry only, and subpaths compete for a limited number of modes; `--mode` gives
  one that was left out the session for itself.
- **Commands and servers that need something first.** A server that asks for a
  key, an argument or a login before it answers is reported as closed, with what
  it said; environment variables you set are passed on. Only tools are called,
  not prompts or resources, and only over standard input, not HTTP. A command
  that takes more than a quarter of a second to start is left out, one that asks
  questions on the terminal gets none answered, and what `commander` or `yargs`
  keep is reset, but not what another dependency keeps between runs. Commands
  written as ES modules need Node 22.15 or later.
- **The host a plugin gets is a stand-in.** It answers everything and refuses
  nothing. A plugin that checks its host, waits for a value it computes from it,
  or needs two events in the right order stays idle. Methods are only called
  with the host if their code reads something from that argument, or if the
  factory already has the host and the method ignores what it is given, so a
  plugin that hands the host on untouched can be missed.
- **Generated code is read, not run.** A call of the input's own in a written
  `.js` or `.ts` file is found; a file in another language, or one the package
  sends to a bundler without writing it, is not looked at. The OpenAPI document
  the generators start from is small: what only appears with a rare part of the
  format is left to mutation.
- **Types are read, not checked.** The `.d.ts` files are parsed by a reader
  that knows functions, classes, interfaces, aliases, unions, intersections,
  arrays and records. Overloads keep the first signature, generics and
  conditional or mapped types become "anything", and a package without
  declarations gets nothing from this. Only what the types say is tried for a
  constructor: an object that needs a live connection still has no mode.
- **The shape of a binary format.** Splitting into pieces only works for text;
  in binary, the same bytes mean something else every time. And the shape is
  guessed, not read from a grammar: a format where indentation matters, or
  whose closers are not brackets, is split badly.
- **Transformations with no way back.** Following the data knows a few
  encodings and up to three layers of them. What is encrypted, signed or hashed
  on the way is not recognised, nor a string spread over several places of the
  input. And it only looks at inputs up to 4 KB.
- **It is not a sandbox.** The cut-offs are replaced Node functions, made so an
  honest library launches and writes nothing. A malicious package gets around
  them, reads go through, and whatever it does at load time happens. For that,
  a virtual machine.
- **Stand-ins are not the library.** A finding made with them has to be
  repeated with the real ones installed; the report says so. And what depends
  on their answers never runs.
- **What has no name.** `escape` and friends do not know what a function called
  `f` does. And a middleware is tested alone, without the ones that would run
  before it.
- **Fake processes.** Commands are not launched, so what the library does with
  their real output is not tested.
- **One-byte leaks.** `leak` needs at least fifty-odd bytes per call growing
  round after round with the same input. An unbounded cache that keeps every
  distinct input is not a `leak`; if the session runs long enough, it ends as an
  `oom`. Libraries that launch processes or open connections are not checked:
  what waits for something that does not exist waits forever.
- **Not new is the same input doing the same kind of thing.** A finding is taken
  for old when the older version ends in the same category with that input, not
  when it is the same line. A change that makes an old bug easier to reach does
  not show as new, and if the older version does not load, everything counts as
  new and the run says so.
- **Changes are compared by line.** A build that renames every variable, or is
  minified, changes from top to bottom, and aiming at everything is aiming at
  nothing; then give it the sources. Callers are found by name, so a function
  reached through a table (`handlers[tag](...)`) has no callers, and a repeated
  name brings in too much. Only the packages of instrumented files are looked
  at: what changed in a dependency is not seen.
- **Libraries are compared by what they return.** Functions are paired by
  name, or by being the only one of that shape in the other package; if neither
  holds, that package does not read that input. A tag that one resolves and the
  other does not is taken as agreement without looking inside, so if the one
  that resolves it gets it wrong, it does not show. Other ways of holding the
  same thing that are not in that list (a date against a number) come out as a
  difference: grouped in one finding per kind, but it needs a look. Two out of
  three agreeing does not make them right. And every extra package is one more
  execution per input.
- **Options are learned from what is read.** What the code checks with
  `Object.keys` or copies whole without looking inside leaves no trace. From
  tests, only arguments written literally help: a variable or the result of
  another call stays `null`, and a test written in TypeScript is not read.
- **The encoder is paired by name.** If the way back is not named like the way
  in with the word swapped (`decodeFoo` and `encodeFoo`), there are no seeds and
  no `roundtrip`. In `--auto` it does not count that the encoder rejects what its
  decoder returned, nor that `-0` comes back as `0`: that is almost always on
  purpose. A format that loses on purpose (JSON with `1e400`, which comes back
  as `null`) does show up, and someone has to decide whether it matters.
- **Laws are hypotheses.** They are adopted from what the package does with the
  seeds, not from what it promises. A function that keeps the law almost always
  and breaks it on purpose in a rare case shows up as a `law`, and someone has
  to decide. There are two and no more: leaving its output alone, only for names
  that normalize or sanitize (escaping or decoding twice changes the text on
  purpose), and not depending on key order. Each law is one more execution per
  accepted input, and testing them at start-up also costs: in a package with
  functions that hang or overflow the stack, 16% fewer executions in 15
  seconds, even when none is adopted. After the second stall that mode is no
  longer tested.
- **Twins are paired by name.** Two functions that do the same with names that
  do not look alike are not compared, and each twin is one more execution per
  input: half the speed in that mode.
- **Errors only teach if they talk.** A message with no quotes and no position
  (`bad input`) gives nothing. What was already in the input is not taken as
  expected, so a message that repeats it whole does not help either.
- **Where it is decided is a branch, not a value.** If what decides the bug is a
  number that goes through without changing branch (an index out of range, a
  depth), the neighbours cannot tell it apart and what is left is the stack or a
  nearby line. It says where, not why, only with instrumentation, and with the
  bytes that matter costs up to four seconds per finding.
- **What never ends is told by what is left.** A call that leaves a timer or a
  socket open for good looks alive and is not a `never`. Neither is one that no
  input makes end, because it may be waiting on purpose, nor a sequence of calls,
  where what is missing may be the call that closes it.
- **Failures come one at a time.** `fault` fails up to six calls of each input,
  each with one error, the most likely one, and only with `--auto`. A package
  that handles `ENOENT` but not `EACCES` shows up; one that only breaks when two
  fail together does not. The network is always cut off, so its failures are part
  of every run. An error swallowed in silence is only reported when a save says it
  went well: a cache that cannot be written is often left at that on purpose.
  Synchronous calls, commands and long sequences are not tried.
- **Answers change places one at a time.** `timing` holds back files and programs,
  not timers, streams or the network, and one answer in each run, so a bug that
  needs two of them to swap at once stays hidden. A list that comes in the order
  the answers came is reported as such, and for a folder walker that may be
  what its documentation says.
- **A door is not a bug.** What was not reached counts the blocks of the files that
  were instrumented; what nothing loaded is listed apart, in what was not tried.
  Code that ran is not code that was tested well.
- **A filter is recognised from a few examples.** If it does not stop
  `javascript:alert(1)` or does not accept `https://example.com/a`, it is not
  taken as a filter and not looked at. There are only classes with a reader in
  Node (URLs, hosts and paths); HTML or SQL filters still go by name.
- **Gadgets are text.** One that needs an object or `true` (`shell: true`) only
  shows up if one of four blind values hits, and the chain is only tried with
  pollutions written as JSON or as `a[b]=c`.
- **Injection is shown, not exploited.** The canary reaching the sink is the
  proof; a working exploit with a real payload is left to the reader, and only
  pollution with its gadget is chained end to end.
- **`--recheck` does not prove a fix.** It says it did not find the way in a few
  thousand variants. `complexity` and `leak` are only repeated.
- **Node 26 under load.** On Windows with a busy machine, stopping a worker in
  the middle of a long run sometimes brings Node 26 down with
  `v8::Context::Exit() Cannot exit non-entered context`. That is Node, not the
  target: the session starts again where it was, says so, and no finding comes
  of it. Node 24 under the same load does not.
- **The OOM that takes the process down.** The first one leaves no input, only
  the restart: writing each input to disk costs half the executions on a
  trivial function, and is only switched on afterwards. The kept input is not
  minimized, and with several workers the one another worker was running may
  show up too.
- **What gets outside input is decided by name.** An encoder not named like one
  counts as attack surface, and a function called `dumpFrom` that reads bytes is
  taken for an encoder.
- **A project is read, not run.** `--deps` follows names inside one file. A
  dependency wrapped in a module of yours is fuzzed from the wrapper, not from
  each place that calls it, so what the wrapper checks first is not known, and
  neither is what your code checks before the call: a finding says what the
  dependency does with the value, and whether a bad one can get there is for you
  to look at. A framework that hands your handlers to its own router is fuzzed
  only where you call it with data. Reassigned variables are gaps, objects your
  code changes after building them are taken as first written, and callbacks are
  replaced by an empty one. Calls with more than six gaps are listed, not tried,
  and each dependency keeps the 24 calls that reach the most, the ones with
  outside input first. Tests, build output and folders such as `docs` are
  skipped.
- **Minutes, not a registry.** Each session audits one package, or the
  dependencies of one project; sweeping the whole registry, as Bullseye does, is
  not what it is for.
- **`uninit`, `proto`, `env` and `leftover`.** They only see what comes back in
  the result, not what goes to a log or a socket. `env` only knows the one
  variable it set, and only when the input names it; `leftover` only looks one
  call back.
- **Time.** `complexity` is the only thing that depends on the clock. It asks
  for two matching stretches and is repeated clean, but on a heavily loaded
  machine it can miss cases.
- **The first calls.** `--auto` tries a few fixed inputs to choose what to call.
  If one of those already hangs the package inside a regex, the session stops
  with the function it was in and looks no further.
- **The scanner gives leads, not bugs**, except regexes, which are measured. A
  slow regex that never receives outside input is not a bug either.
- **One bug hides the ones behind it.** Known hangs and allocations are cut off
  early, and whatever came after them in that input is not seen. Fix it, or hide
  it with `known()`, and run again.
- **State between inputs.** Each input starts with fresh objects, but the
  target's module lives as long as the worker. A bug that depends on a cache
  filled by earlier inputs shows up as `warm`.

## Philosophy

- **A bug is what the maintainer has to fix, not what throws.** That is why
  normal exceptions are not reported and pollution, which throws nothing, is.
- **A finding that does not reproduce clean is not finished.** It is confirmed
  in a fresh worker, and it says so when it could not be.
- **The reproducer is part of the finding.** Minimal, standalone, and with the
  check that makes the bug visible, ready to paste into the report.
- **A gap is not a pass.** What was not tried, not reached or could not be read is
  said next to what was found.
- **A hang has a line.** The loop stops on its own and says where; if it is
  inside a regex or engine code, the worker is paused through the inspector
  before it is killed.
- **Nothing it tests actually happens.** No commands, no writes, no
  connections. A function of `fs` this tool does not know is refused, so one that
  a newer Node adds writes nothing either. The one exception is the check of a
  reproducer that starts a server, which talks to itself on `127.0.0.1`.
- **No dependencies and nothing to compile.** What the runtime already does
  (coverage, inspector, heap limits per worker) is not reimplemented; the one
  piece of borrowed code is the acorn parser, vendored with its license. Node 22
  or newer; instrumenting ES modules needs 22.15 or later.
- **It writes nothing outside its output folder.** Corpora you give it are
  read, never touched; only `--minimize` leaves its result next to the file you
  name, as `.min`. A test reads the source and fails if a new write or any
  network code appears in it.
