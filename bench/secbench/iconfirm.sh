set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
S=$(cd "$(dirname "$0")" && pwd)
W=$SB_HOME/work
R=${OUT:-$SB_HOME/iconfirmed.tsv}
has() { [[ " ${TOOLS:-ours jazzer} " == *" $1 "* ]]; }
: > $R
kind() { case $1 in command-injection|code-injection) echo command,code;; path-traversal) echo path;; esac; }
verdict() {
  node -e '
    const [log, want, at] = process.argv.slice(1);
    const m = /^SINKS (.*)$/m.exec(log);
    const hits = m ? JSON.parse(m[1]).filter((h) => want.split(/,/).includes(h.kind)) : [];
    console.log(!hits.length ? "-" : at && hits.some((h) => h.stack.replace(/\\/g, "/").includes(at)) ? "SINK" : "YES");
  ' "$1" "$2" "$3"
}
for which in ${WHICHES:-vuln fixed}; do
  for cls in ${ICLASSES:-command-injection code-injection path-traversal}; do
    for d in $W/$which/$cls/*/; do
      d=${d%/}; e=$(basename $d); [ -f $d/ok ] || continue
      [ -z "${NAME:-}" ] || [ -d $d/out-$NAME ] || continue
      pkg=$(cat $d/pkg); want=$(kind $cls)
      sink=$(node -e 'console.log(require(process.argv[1]).sink || "")' $SB_HOME/SecBench.js/$cls/$e/package.json)
      at=""; [ -n "$sink" ] && at="node_modules/$pkg/${sink%:*}:"
      run=$d/replay/a/b; rm -rf $d/replay; mkdir -p $run
      export SB_ROOTS=$d/node_modules/$pkg
      ours=-
      has ours && for r in $d/out-${NAME:-ours}/findings/*/repro.mjs; do
        [ -f "$r" ] || continue
        log=$(cd $run && ${WRAP:-} timeout 20 node --require $S/sinks.cjs $r 2>&1 >/dev/null)
        v=$(verdict "$log" $want "$at")
        [ $v = SINK ] && { ours=SINK; break; }
        [ $v = YES ] && ours=YES
      done
      jz=-
      if has jazzer && [ -f $d/jz.log ] && grep -qE "Command Injection|Remote Code Execution|Path Traversal" $d/jz.log; then
        jz=claimed
        for c in $d/crash-*; do
          [ -f "$c" ] || continue
          log=$(cd $run && SB_PKG=$d/node_modules/$pkg ${WRAP:-} timeout 20 node --require $S/sinks.cjs $S/jreplay.cjs $c 2>&1 >/dev/null)
          v=$(verdict "$log" $want "$at")
          [ $v = SINK ] && { jz=SINK; break; }
          [ $v = YES ] && jz=YES
        done
      fi
      printf '%s\t%s\t%s\t%s\t%s\n' $which $cls $e $ours $jz >> $R
    done
  done
done
for which in vuln fixed; do
  for cls in command-injection code-injection path-traversal; do
    l=$(grep "^$which	$cls	" $R)
    echo "$which $cls: cases $(grep -c . <<< "$l"), ours $(cut -f4 <<< "$l" | grep -cE 'YES|SINK') (at the line $(cut -f4 <<< "$l" | grep -c SINK)), jazzer $(cut -f5 <<< "$l" | grep -cE 'YES|SINK') (at the line $(cut -f5 <<< "$l" | grep -c SINK)), jazzer claimed only $(cut -f5 <<< "$l" | grep -c claimed)"
  done
done
