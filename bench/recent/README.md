# Published injections outside SecBench.js

Two sets of npm advisories for command injection (CWE-78) and code injection
(CWE-94), run with Craquelure and with
[NodeMedic-FINE](https://github.com/NodeMedicAnalysis/NodeMedic-FINE).

- `cases.tsv`: 148 advisories from 2025 and 2026. 0.8.0 was improved by looking
  at what 0.7.0 missed here.
- `cases-2023-2024.tsv`: 48 from 2023 and 2024. They were listed and installed
  by a script before that work began and nobody looked at them until 0.8.0 was
  finished.

Both lists are every reviewed advisory of those years and weaknesses in the
GitHub database whose package is not in SecBench.js, still has a vulnerable
version on npm and unpacks to less than 5 MB. The newest vulnerable version is
the one tested. No case was left out by hand.

## Steps

It needs Linux, bash, Node 22 or later and, for NodeMedic-FINE, Docker.
`SB_HOME` is where everything is written and `WRAP` the box each package runs
in; [`../secbench`](../secbench) explains both.

1. `CASES=$PWD/cases-2023-2024.tsv SB_HOME=~/bench-unseen bash setup.sh` installs
   the packages without their scripts and marks with `ok` those that load as a
   library and export something to call. Without `CASES` it is the other set.
2. `ls -d */*/ok | sed 's#/ok##' > $SB_HOME/list.txt`, from `$SB_HOME/work/vuln`.
3. `LIST=$SB_HOME/list.txt NAME=v8 TAG=-v8 P=6 bash ../secbench/run.sh vuln 60`
4. `NAME=v8 TOOLS=ours WHICHES=vuln ICLASSES="command-injection code-injection" OUT=$SB_HOME/ic.tsv bash ../secbench/iconfirm.sh`
   replays each finding in a plain `node`.
5. `LIST=$SB_HOME/list.txt P=3 bash nodemedic.sh` runs the other tool from a
   local image called `nodemedic-fine:latest`, built from its own Dockerfile at
   commit `cddb1a9`. The build needed two changes: TypeScript pinned to 5.3.3,
   and `build_field_categories.ts` compiled and run.
6. `node compare.js v8 $SB_HOME/ic.tsv` puts them side by side.

## Reading the result

A replay proves that the input runs, not that it is the bug of the advisory: a
template engine runs its template. So every hit of either tool was then read
next to its advisory. In the 2023-2024 set, 37 rows load, 36 of them different
packages or advisories:

| Package | Craquelure | NodeMedic-FINE |
| ------- | ---------- | -------------- |
| exec-local-bin 1.1.1 | yes | yes |
| find-exec 1.0.2 | yes | no |
| ggit 2.4.12 | same line, by another function | no |
| global-modules-path 2.3.1 | yes | no |
| is-http2 1.2.0 | no | yes |
| mt7688-wiscan 0.8.2 | yes | yes |
| node-qpdf 1.0.3 | same line, by another function | no |
| puppet-facter 0.0.2 | yes | yes |
| smartctl 1.0.0 | same line, by another function | same line, by another function |

8 and 5. Neither found the bug of the other 27. Craquelure's replay also ran
input in seven more rows that are not counted: what the advisory describes is
something else.
