set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
cd "$SB_HOME"
for w in vuln fixed; do
  o=$(awk -F'\t' -v w=$w '$1==w && $3=="YES"' confirmed.tsv | wc -l)
  j=$(awk -F'\t' -v w=$w '$1==w && $4=="YES"' confirmed.tsv | wc -l)
  oc=$(grep '	HIT	' results-ours-$w.tsv | grep -c '^prototype-pollution')
  jc=$(grep '	HIT	' results-jazzer-$w.tsv | grep -c '^prototype-pollution')
  echo "pp $w: ours claimed $oc confirmed $o | jazzer claimed $jc confirmed $j"
  o=$(awk -F'\t' -v w=$w '$1==w && ($3=="SLOW"||$3=="SINK")' rconfirmed.tsv | wc -l)
  os=$(awk -F'\t' -v w=$w '$1==w && $3=="SINK"' rconfirmed.tsv | wc -l)
  j=$(awk -F'\t' -v w=$w '$1==w && ($4=="SLOW"||$4=="SINK")' rconfirmed.tsv | wc -l)
  js=$(awk -F'\t' -v w=$w '$1==w && $4=="SINK"' rconfirmed.tsv | wc -l)
  oc=$(grep '	HIT	' results-ours-$w.tsv | grep -c '^redos')
  jc=$(grep '	HIT	' results-jazzer-$w.tsv | grep -c '^redos')
  echo "redos $w: ours claimed $oc confirmed $o sink $os | jazzer claimed $jc confirmed $j sink $js"
done
echo "jazzer only:"
awk -F'\t' '$1=="vuln" && $4=="YES" && $3!="YES" {print "  pp", $2}' confirmed.tsv
awk -F'\t' '$1=="vuln" && ($4=="SLOW"||$4=="SINK") && !($3=="SLOW"||$3=="SINK") {print "  redos", $2}' rconfirmed.tsv
