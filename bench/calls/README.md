# Twenty-four ways to be called

Small packages with one planted bug each, one per way a published bug has to be
called before it shows. The ways were taken from the 101 command injection, 40
code injection and 170 path traversal cases of
[SecBench.js](https://github.com/cristianstaicu/SecBench.js): an options object
with required fields, a list, a constructor that keeps its arguments for later,
a path that has to exist, a choice between fixed words, a branch for another
operating system, a second command that needs what the first one printed, a
server the package starts by itself.

```
node bench/calls/run.js
node bench/calls/run.js --time 20 --seed 2
node bench/calls/run.js --tool ../another-checkout/fuzz.js
```

Four packages at a time, about two minutes. A case counts only if the finding
reproduces in a clean worker.

These are not the published packages, and the tool was improved while looking at
this list, so the number says that these ways of calling are covered, not how
many published bugs it finds.
