set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
S=$(cd "$(dirname "$0")" && pwd)
WHICH=$1
SECS=${2:-60}
VP=${3:-}
W=$SB_HOME/work
R=$SB_HOME/results-jazzer$VP-$WHICH${TAG:-}.tsv
[ -n "${RESUME:-}" ] && touch $R || : > $R
one() {
  d=$1
  entry=$(basename $d); cls=$(basename $(dirname $d))
  pkg=$(cat $d/pkg)
  extra=""; [ -n "$VP" ] && extra="-use_value_profile=1"
  rm -rf $d/jz-corpus; mkdir -p $d/jz-corpus
  log=$d/jz$VP.log
  (cd $d && SB_PKG=$d/node_modules/$pkg ${WRAP:-} timeout $((SECS + 120)) node $SB_HOME/jz/node_modules/@jazzer.js/core/dist/cli.js $SB_HOME/jz/harness.js jz-corpus --sync -i "/node_modules/$pkg/" -e "/__none__/" --timeout=1000 -- -max_total_time=$SECS -seed=1 $extra > $log 2>&1)
  what=$(grep -m1 -oE "Prototype Pollution[^\n]{0,60}|Remote Code Execution|libFuzzer: timeout|ALARM: working on the last Unit|Command Injection|Path Traversal|==[0-9]+== Uncaught Exception[^\n]{0,60}|Error: [^\n]{0,60}" $log | head -1)
  hit=-
  case $cls in
    prototype-pollution) grep -qi "Prototype Pollution" $log && hit=HIT;;
    redos) grep -qE "libFuzzer: timeout|ALARM: working on the last Unit" $log && hit=HIT;;
    command-injection|code-injection) grep -qE "Command Injection|Remote Code Execution" $log && hit=HIT;;
    path-traversal) grep -q "Path Traversal" $log && hit=HIT;;
  esac
  printf '%s\t%s\t%s\t%s\n' "$cls" "$entry" "$hit" "${what:-none}" >> $R
}
export -f one
export SECS R VP S SB_HOME
ls -d $(for c in ${CLASSES:-prototype-pollution redos}; do echo $W/$WHICH/$c/*/; done) | while read d; do d=${d%/}; [ -f $d/ok ] && ! grep -q "^$(basename $(dirname $d))	$(basename $d)	" $R && echo $d; done | xargs -P ${P:-6} -I{} bash -c "one {}"
echo "jazzer$VP $WHICH: $(wc -l < $R) runs"
for c in prototype-pollution redos command-injection code-injection path-traversal; do
  echo "$c: $(grep -c "^$c	" $R) cases, hit $(grep "^$c	" $R | grep -c '	HIT	')"
done
