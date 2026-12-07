# The SecBench.js comparison

These are the scripts behind the numbers in the main README: the prototype
pollution and ReDoS cases of [SecBench.js](https://github.com/cristianstaicu/SecBench.js),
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
   one the advisory names.
6. `bash final.sh` prints the numbers.

`judge.js` reads one output folder of Craquelure. `jreplay.cjs` runs one
Jazzer.js input through its harness.

## What is fair and what is not

Jazzer.js has no mode without a harness, so `harness.js` is a generic one: it
calls every exported function with one to three arguments built from the input,
as strings, JSON or numbers. A harness written by hand for each package would
do better, and so would Craquelure with one. The point of the comparison is the
case where nobody writes one.

Both tools get the same time, one process and the same seed. Neither is given
the advisory, the vulnerable function or a dictionary.
