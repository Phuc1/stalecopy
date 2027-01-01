#!/usr/bin/env bash
# Checks every pinned fix in signatures/watchlist.txt against the newest code of
# the project it comes from. That code has the fix. When the matcher still says
# MISSING_FIX or PARTIAL_FIX there, the project has rewritten the place since,
# and the pin would raise false alarms in up to date copies.
# A fix that lives on a release branch is compared with the newest code of that
# branch and of the main branch. The code just before the fix must be reported,
# otherwise the signature is blind.
#   scripts/calibrate.sh [WORKDIR [LIST]]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=${1:-$(mktemp -d)}
list=${2:-$root/signatures/watchlist.txt}
mkdir -p "$work/up"
bin=$work/stalecopy
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o "$bin" ./cmd/stalecopy)
pin='^([A-Za-z0-9-]+)=([A-Za-z0-9-]+/[A-Za-z0-9._-]+)@([0-9a-f]{40})([[:space:]]|$)'
n=0 bad=0
while read -r line; do
  [[ $line =~ $pin ]] || continue
  id=${BASH_REMATCH[1]} repo=${BASH_REMATCH[2]} sha=${BASH_REMATCH[3]}
  d=$work/up/${repo//\//_}
  [[ -d $d ]] || git clone -q --filter=blob:none "https://github.com/$repo" "$d"
  refs=(origin/HEAD)
  if ! git -C "$d" merge-base --is-ancestor "$sha" origin/HEAD; then
    b=$(git -C "$d" for-each-ref --sort=-committerdate --count=1 --format='%(refname:short)' --contains "$sha" refs/remotes/origin)
    [[ -n $b ]] && refs+=("$b")
  fi
  s=$work/sig/$id-${sha:0:12}
  mkdir -p "$s"
  git -C "$d" show --format=email -m --first-parent "$sha" > "$s/$id.patch"
  n=$((n + 1))
  git -C "$d" checkout -q --detach "$sha^"
  if ! "$bin" tree -sigs "$s" -fail-on never -format json "$d" 2> /dev/null |
    jq -e 'any(.copies[]?; .verdict == "MISSING_FIX")' > /dev/null; then
    echo "BLIND     $id $repo@${sha:0:12}"; bad=$((bad + 1)); continue
  fi
  for ref in "${refs[@]}"; do
    git -C "$d" checkout -q --detach "$ref"
    # An unusable patch is an error here as well.
    if ! out=$("$bin" tree -sigs "$s" -fail-on never -format json "$d"); then
      echo "UNUSABLE  $id $repo@${sha:0:12}"; bad=$((bad + 1)); break
    fi
    v=$(jq -r '[.copies[]? | select(.verdict == "MISSING_FIX" or .verdict == "PARTIAL_FIX") | .file] | unique | join(", ")' <<< "$out")
    if [[ -n $v ]]; then
      echo "REWRITTEN $id $repo@${sha:0:12} on $ref: $v"; bad=$((bad + 1)); break
    fi
  done
done < "$list"
echo "$n pinned fix commits checked, $bad to remove"
[[ $bad == 0 ]]
