set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
S=$(cd "$(dirname "$0")" && pwd)
W=$SB_HOME/work
R=$SB_HOME/confirmed${TAG:-}.tsv
: > $R
keys() { grep -a -o 'PROTO-CHANGED .*' | cut -d' ' -f2- | tr ' ' '\n' | sort -u; }
fresh() { comm -23 <(keys <<< "$1") <(printf '%s\n' "$2" | sort -u) | grep -c . ; }
for which in vuln fixed; do
  for d in $W/$which/prototype-pollution/*/; do
    d=${d%/}; e=$(basename $d); [ -f $d/ok ] || continue
    [ -z "${NAME:-}" ] || [ -d $d/out-$NAME ] || continue
    pkg=$(cat $d/pkg)
    printf 'import * as ns from "%s";\n' "$pkg" > $d/base.mjs
    base=$( (cd $d && timeout 20 node --require $S/watch.cjs base.mjs; cd $d && timeout 20 node --require $S/watch.cjs -e "require('$pkg')") 2>/dev/null | keys)
    ours=-
    for r in $d/out-${NAME:-ours}/findings/pollution-*/repro.mjs; do
      [ -f "$r" ] || continue
      out=$(cd $(dirname $r) && timeout 20 node --require $S/watch.cjs repro.mjs 2>/dev/null)
      [ "$(fresh "$out" "$base")" -gt 0 ] && { ours=YES; break; }
    done
    jz=-
    if [ "${JZ:-1}" != 0 ] && [ -f $d/jz.log ] && grep -qai "Prototype Pollution" $d/jz.log; then
      jz=claimed
      for c in $d/crash-*; do
        [ -f "$c" ] || continue
        out=$(cd $d && SB_PKG=$d/node_modules/$pkg timeout 20 node --require $S/watch.cjs $S/jreplay.cjs $c 2>/dev/null)
        [ "$(fresh "$out" "$base")" -gt 0 ] && { jz=YES; break; }
      done
    fi
    printf '%s\t%s\t%s\t%s\n' $which $e $ours $jz >> $R
  done
done
for which in vuln fixed; do
  echo "$which: cases $(grep -c "^$which	" $R), ours confirmed $(grep "^$which	" $R | cut -f3 | grep -c YES), jazzer confirmed $(grep "^$which	" $R | cut -f4 | grep -c YES), jazzer claimed-only $(grep "^$which	" $R | cut -f4 | grep -c claimed)"
done
