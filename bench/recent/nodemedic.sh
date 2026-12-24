set -u
export SB_HOME=${SB_HOME:-$HOME/bench-recent}
one() {
  d=$1; name=$(cat $d/pkg); ver=$(cat $d/ver)
  n=$SB_HOME/nm/$(basename $(dirname $d))/$(basename $d)
  [ -f $n/done ] && return
  mkdir -p $n/packages $n/artifacts
  box="docker run --rm --memory 1500m --memory-swap 1500m --pids-limit 300 -v $n/packages:/nodetaint/packageData:rw -v $n/artifacts:/nodetaint/analysisArtifacts:rw"
  timeout 400 $box nodemedic-fine:latest --package="$name" --version="$ver" --mode=gather > $n/gather.log 2>&1
  timeout 1900 $box --network none nodemedic-fine:latest --package="$name" --version="$ver" --mode=analysis > $n/analysis.log 2>&1
  touch $n/done
}
export -f one
{ if [ -n "${LIST:-}" ]; then sed "s|^|$SB_HOME/work/vuln/|" "$LIST"; else ls -d $SB_HOME/work/vuln/*/*/; fi; } | while read d; do [ -f $d/ok ] && echo ${d%/}; done | xargs -P ${P:-3} -I{} bash -c "one {}"
