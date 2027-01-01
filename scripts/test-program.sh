#!/usr/bin/env bash
# Runs the program the way the README says, on Linux, Windows (Git Bash) or macOS.
#   scripts/test-program.sh PROGRAM [VERSION]
set -euo pipefail
old=${OLD_COPY:-https://raw.githubusercontent.com/madler/zlib/v1.2.12/inflate.c}
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
version=${2:-}
work=$(mktemp -d)
cd "$work"
git init -q .
mkdir -p deps/zlib
curl -fsSL --retry 3 -o deps/zlib/inflate.c "$old"
"$bin" version | grep -F "stalecopy $version"
code=0
"$bin" scan . > before.txt || code=$?
cat before.txt
test "$code" = 1
grep -Eq 'MISSING_FIX +CVE-2022-37434 +deps/zlib/inflate.c' before.txt
# Do what the report says until nothing is left. This CVE has two fixes: the
# second one repairs the first.
for round in 1 2 3; do
  "$bin" tree -fail-on never . > now.txt
  found=$(grep -A3 'MISSING_FIX.*CVE-2022-37434' now.txt || true)
  [[ -n $found ]] || break
  link=$(grep -oE 'https://github.com/[^ ]+[.]patch' <<< "$found" | head -n 1)
  cmd=$(sed -n 's/.*and run: //p' <<< "$found" | head -n 1)
  echo "+ $link"
  echo "+ $cmd"
  curl -fsSL --retry 3 -o fix.patch "$link"
  read -r -a words <<< "$cmd"
  test "${words[0]} ${words[1]}" = "git apply"
  "${words[@]}"
done
test -z "$found"
test "$round" -gt 1
"$bin" tree . > /dev/null # exit code 0: nothing left
echo "found, fixed and scanned again: $(uname -s) $(uname -m)"
