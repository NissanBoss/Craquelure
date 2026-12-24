set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
S=$(cd "$(dirname "$0")" && pwd)
W=$SB_HOME/work
R=$SB_HOME/rconfirmed${TAG:-}.tsv
: > $R
judge() {
  out=$1; sinkpat=$2
  line=$(grep -m1 '^SLOW ' <<< "$out")
  [ -z "$line" ] && { echo -; return; }
  grep -q -e 'big.mjs:\|harness.js:[0-9]*:[0-9]* module.exports.fuzz' <<< "$line" || { echo load; return; }
  if [ -n "$sinkpat" ] && grep -qF "$sinkpat" <<< "$line"; then echo SINK; else echo SLOW; fi
}
best() { case "$1 $2" in *SINK*) echo SINK;; *SLOW*) echo SLOW;; *load*) echo load;; *) echo -;; esac; }
for which in vuln fixed; do
  for d in $W/$which/redos/*/; do
    d=${d%/}; e=$(basename $d); [ -f $d/ok ] || continue
    [ -z "${NAME:-}" ] || [ -d $d/out-$NAME ] || continue
    pkg=$(cat $d/pkg)
    sink=$(node -e "console.log(require('$SB_HOME/SecBench.js/redos/$e/package.json').sink||'')")
    sf=${sink%%:*}; rest=${sink#*:}; sl=${rest%%:*}
    pat=""; [ -n "$sf" ] && [ "$which" = vuln ] && pat="/node_modules/$pkg/$sf:$sl:"
    ours=-
    for f in $d/out-${NAME:-ours}/findings/hang-* $d/out-${NAME:-ours}/findings/complexity-*; do
      [ -f $f/repro.mjs ] || continue
      (cd $f && node -e "
        const fs=require('fs');let s=fs.readFileSync('repro.mjs','utf8');
        s=s.replace(/'([0-9a-f]+)'\.repeat\((\d+)\)/,(m,u,n)=>\"'\"+u+\"'.repeat(\"+Math.max(+n,Math.floor(200000/u.length))+\")\");
        s=s.replace(/(\"(?:[^\"\\\\]|\\\\.)*\")\.repeat\((\d+)\)/,(m,u,n)=>u+'.repeat('+Math.max(+n,Math.floor(100000/JSON.parse(u).length))+')');
        fs.writeFileSync('big.mjs',s);")
      out=$(cd $f && ${WRAP:-} timeout 60 node $S/slowrun.cjs big.mjs 2>/dev/null)
      ours=$(best $ours $(judge "$out" "$pat"))
      [ $ours = SINK ] && break
    done
    jz=-
    [ "${JZ:-1}" = 0 ] || for c in $d/timeout-*; do
      [ -f "$c" ] || continue
      out=$(cd $d && SB_PKG=$d/node_modules/$pkg timeout 60 node $S/slowrun.cjs $S/jreplay.cjs $c 2>/dev/null)
      jz=$(best $jz $(judge "$out" "$pat"))
      [ $jz = SINK ] && break
    done
    printf '%s\t%s\t%s\t%s\n' $which $e $ours $jz >> $R
  done
done
for which in vuln fixed; do
  for t in 3 4; do
    name=$([ $t = 3 ] && echo ours || echo jazzer)
    echo "$which $name: slow-or-sink $(grep "^$which	" $R | cut -f$t | grep -cE 'SLOW|SINK'), at the sink $(grep "^$which	" $R | cut -f$t | grep -c SINK), only while loading $(grep "^$which	" $R | cut -f$t | grep -c load)"
  done
done
