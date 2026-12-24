set -u
export SB_HOME=${SB_HOME:-$HOME/bench-recent}
export S=$(cd "$(dirname "$0")" && pwd)
one() {
  cls=$1; name=$2; ver=$3
  entry=$(tr '/' '+' <<< "${name#@}")_$ver
  d=$SB_HOME/work/vuln/$cls/$entry
  [ -f $d/loads ] && return
  rm -rf $d; mkdir -p $d $SB_HOME/SecBench.js/$cls/$entry
  echo '{}' > $SB_HOME/SecBench.js/$cls/$entry/package.json
  cd $d; echo '{"private":true}' > package.json
  if ! timeout 300 npm install --ignore-scripts --no-audit --no-fund --silent "$name@$ver" > install.log 2>&1; then echo "no install 0" > loads; return; fi
  echo "$name" > pkg; echo "$ver" > ver
  got=$(${WRAP:-} timeout 30 node --experimental-import-meta-resolve $S/loads.mjs . "$name" 2>/dev/null < /dev/null | grep -a '^LOADS' | tail -1)
  echo "${got:-LOADS no 0 crashed or hung}" > loads
  grep -q '^LOADS \(require\|import\)' loads && touch ok
}
export -f one
grep -v '^#' ${CASES:-$S/cases.tsv} | cut -f1-3 | xargs -P ${P:-6} -L 1 bash -c 'one $0 $1 $2'
for c in command-injection code-injection; do
  echo "$c: $(ls -d $SB_HOME/work/vuln/$c/*/ | wc -l) cases, $(ls $SB_HOME/work/vuln/$c/*/ok | wc -l) load and have something to call"
done
