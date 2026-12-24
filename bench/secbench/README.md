# The SecBench.js comparison

These are the scripts behind the numbers in the main README: the cases of
[SecBench.js](https://github.com/cristianstaicu/SecBench.js),
each vulnerable version and its fixed one, fuzzed by Craquelure and by
[Jazzer.js](https://github.com/CodeIntelligenceTesting/jazzer.js) 4.0.0 for 60
seconds, one process, seed 1. Every finding of either tool is then replayed in
plain `node` with nothing loaded, and only what replays is counted.

It needs Linux (WSL works), bash, git, Node 22 or later and a few GB of disk.
Everything is written under `$SB_HOME`, `~/secbench` by default.

## Steps

1. `bash setup.sh` clones SecBench.js at the commit that was measured, installs
   Jazzer.js 4.0.0 with `harness.js`, and installs every vulnerable and fixed
   version with `--ignore-scripts`. Run again, it skips what is already there.
2. `P=6 bash run.sh vuln` and `P=6 bash run.sh fixed` run Craquelure from this
   checkout, six packages at a time. About an hour each. `bash progress.sh`
   says how far it got.
3. `bash jrun.sh vuln` and `bash jrun.sh fixed` do the same with Jazzer.js.
4. `bash confirm.sh` replays every prototype pollution report of both tools.
   `watch.cjs` compares the prototypes before and after, minus whatever changes
   just by loading the package.
5. `bash rconfirm.sh` replays every ReDoS report at about 100 KB in a worker that
   `slowrun.cjs` pauses after one second to read the stack. A report counts if
   it is still running inside the package; it is at the sink if the line is the
   one the advisory names. `NAME` and `TAG` pick the output folder and the results
   file, and `JZ=0` leaves Jazzer's reports alone, for a run of this tool only.
6. `bash final.sh` prints the numbers.

`judge.js` reads one output folder of Craquelure. `jreplay.cjs` runs one
Jazzer.js input through its harness.

## The injection and path cases

The command injection, code injection and path traversal cases run with the
same scripts. `CLASSES` picks the classes and `TAG` names the results file:

    CLASSES="command-injection code-injection path-traversal" bash setup.sh
    CLASSES="command-injection code-injection path-traversal" TAG=-inj P=4 bash run.sh vuln

These packages run shell commands and start servers, and Jazzer.js lets them.
On the first try one of them opened a browser tab on the host, several file
servers listened on every interface, and 38 path cases failed because the
previous case still held port 8888. Every case now runs through `WRAP`, which
gives it its own network with nothing but loopback, hides `/mnt` (the Windows
drives under WSL) and caps it at 1 GB and 200 processes:

    WRAP="systemd-run --user --scope -q -p MemoryMax=1G -p MemorySwapMax=0 -p TasksMax=200 bwrap --dev-bind / / --tmpfs /mnt --unshare-net --die-with-parent"

`RESUME=1` lets `jrun.sh` carry on from its results file. `NAME` gives
Craquelure's output folder another name, so two versions can be measured side by
side.

`CLIENT=1` gives Craquelure a small project that calls the package. `client.js`
makes it from the advisory's test, with the attack replaced by a field of a
request, and the run gets `--used-by client`. `LIST` is a file with the cases to
run, one `class/entry` per line. The 160 cases of the main README, with the call
and without it:

    CLIENT=1 NAME=calls TAG=-calls LIST=missed.txt P=8 bash run.sh vuln 30
    NAME=plain TAG=-plain LIST=missed.txt P=8 bash run.sh vuln 30

With `NAME` set, the three confirm scripts only look at the cases that ran.

`bash iconfirm.sh` replays the reports of both tools in plain `node` with
`sinks.cjs` loaded, from an empty folder two levels down, under the same `WRAP`.
`sinks.cjs` watches the sinks and counts the two marks, `fzcanary` and Jazzer's
`jaz_zer`, by the same rules:

- code: the mark is a name when the text is split into JavaScript tokens (not
  inside a string, a template or a comment), and the whole text compiles;
- command: the mark starts a command of its own once the shell has split the
  line, not an argument and not quoted;
- path: the path with the mark resolves outside both the working folder and the
  package.

A report is at the sink if the stack names the file the advisory names. A
connection to anything but loopback is blocked and noted. `TOOLS`, `WHICHES`
and `ICLASSES` narrow what it replays.

## What is fair and what is not

Jazzer.js has no mode without a harness, so `harness.js` is a generic one: it
calls every exported function with one to three arguments built from the input,
as strings, JSON or numbers. A harness written by hand for each package would
do better, and so would Craquelure with one. The point of the comparison is the
case where nobody writes one.

Both tools get the same time, one process and the same seed. Neither is given
the advisory, the vulnerable function or a dictionary.
