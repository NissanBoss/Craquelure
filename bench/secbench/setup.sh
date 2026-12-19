set -u
export SB_HOME=${SB_HOME:-$HOME/secbench}
SB=$SB_HOME/SecBench.js
W=$SB_HOME/work
S=$(cd "$(dirname "$0")" && pwd)
[ -d $SB ] || git clone -q https://github.com/cristianstaicu/SecBench.js $SB
git -C $SB checkout -q 5d362353550a8baa42bba34edd26e5fb86d41b60
mkdir -p $SB_HOME/jz
cp $S/harness.js $SB_HOME/jz/
[ -d $SB_HOME/jz/node_modules/@jazzer.js/core ] || (cd $SB_HOME/jz && echo '{"private":true}' > package.json && npm install --no-audit --no-fund --silent @jazzer.js/core@4.0.0)
mkdir -p $W
one() {
  class=$1; entry=$2; which=$3
  meta=$SB/$class/$entry/package.json
  pkg=$(node -e "const d=require('$meta').dependencies;console.log(Object.keys(d)[0])")
  if [ $which = vuln ]; then ver=$(node -e "const d=require('$meta').dependencies;console.log(Object.values(d)[0])")
  else ver=$(node -e "console.log(require('$meta').fixedVersion||'')"); fi
  case "$ver" in ''|n/a|N/A|*' '*) return;; esac
  d=$W/$which/$class/$entry
  [ -f $d/ok ] && return
  rm -rf $d; mkdir -p $d; cd $d
  echo '{"private":true}' > package.json
  if timeout 300 npm install --ignore-scripts --no-audit --no-fund --silent "$pkg@$ver" > install.log 2>&1; then
    echo "$pkg" > pkg; echo "$ver" > ver; touch ok
  else echo "FAIL $class $entry $which"; fi
}
export -f one
export SB W
for class in ${CLASSES:-prototype-pollution redos command-injection code-injection path-traversal}; do
  for e in $(ls $SB/$class); do [ -f $SB/$class/$e/package.json ] && echo "$class $e vuln" && echo "$class $e fixed"; done
done | xargs -P 8 -L 1 bash -c 'one $0 $1 $2'
echo vuln $(ls -d $W/vuln/*/*/ok 2>/dev/null | wc -l) fixed $(ls -d $W/fixed/*/*/ok 2>/dev/null | wc -l)
