set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
cd "$SB_HOME"
for f in results-*.tsv; do
  [ -f "$f" ] || continue
  for c in prototype-pollution redos command-injection code-injection path-traversal; do
    echo "$f $c: $(grep -c "^$c	" $f) done, hit $(grep "^$c	" $f | grep -c '	HIT	')"
  done
done
