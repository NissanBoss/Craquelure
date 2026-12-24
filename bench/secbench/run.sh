set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
WHICH=$1
SECS=${2:-60}
W=$SB_HOME/work
R=$SB_HOME/results-ours-$WHICH${TAG:-}.tsv
S=$(cd "$(dirname "$0")" && pwd)
J=$S/judge.js
TOOL=$S/../../fuzz.js
: > $R
one() {
  d=$1
  entry=$(basename $d); cls=$(basename $(dirname $d))
  pkg=$(cat $d/pkg)
  rm -rf $d/out-${NAME:-ours}
  by=""
  [ -n "${CLIENT:-}" ] && node $S/client.js $(ls $SB_HOME/SecBench.js/$cls/$entry/*.test.js | head -1) $d/client && by="--used-by client"
  (cd $d && ${WRAP:-} timeout $((SECS + 120)) node $TOOL --auto node_modules/$pkg $by -o out-${NAME:-ours} --time $SECS -j 1 --seed 1 > ${NAME:-ours}.log 2>&1)
  node $J $d/out-${NAME:-ours} $cls $entry $pkg >> $R
}
export -f one
export SECS R J S TOOL NAME CLIENT
{ if [ -n "${LIST:-}" ]; then sed "s|^|$W/$WHICH/|" "$LIST"; else ls -d $(for c in ${CLASSES:-prototype-pollution redos}; do echo $W/$WHICH/$c/*/; done); fi; } | while read d; do [ -f $d/ok ] && echo ${d%/}; done | xargs -P ${P:-6} -I{} bash -c "one {}"
echo "$WHICH: $(wc -l < $R) runs"
for c in prototype-pollution redos command-injection code-injection path-traversal; do
  echo "$c: $(grep -c "^$c	" $R) cases, hit $(grep "^$c	" $R | grep -c '	HIT	'), at the sink $(grep "^$c	" $R | grep -c '	SINK	')"
done
