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
# Do what the report says, then scan again.
link=$(grep -A3 'MISSING_FIX.*CVE-2022-37434' before.txt | grep -oE 'https://github.com/[^ ]+[.]patch' | head -n 1)
cmd=$(grep -A3 'MISSING_FIX.*CVE-2022-37434' before.txt | sed -n 's/.*and run: //p' | head -n 1)
curl -fsSL --retry 3 -o fix.patch "$link"
echo "+ $cmd"
read -r -a words <<< "$cmd"
test "${words[0]} ${words[1]}" = "git apply"
"${words[@]}"
"$bin" tree . > after.txt
if grep -q 'MISSING_FIX.*CVE-2022-37434.*eff308af425b' after.txt; then cat after.txt; exit 1; fi
echo "found, fixed and scanned again: $(uname -s) $(uname -m)"
