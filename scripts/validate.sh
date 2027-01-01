#!/usr/bin/env bash
# Measures the matcher on real releases: clones each project at each tag and
# compares the verdict with docs/validation.tsv. Nothing from the clones runs.
#   scripts/validate.sh [WORKDIR]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=${1:-$(mktemp -d)}
mkdir -p "$work/sigs" "$work/src"
bin=$work/stalecopy
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o "$bin" ./cmd/stalecopy)

while IFS=$'\t' read -r id repo sha; do
  [[ $id == \#* || -z $id ]] && continue
  out=$work/sigs/${id}__${repo//\//_}__${sha:0:12}.patch
  [[ -s $out ]] && continue
  g=$work/fix-${repo//\//_}-${sha:0:12}
  git init -q "$g"
  git -C "$g" fetch -q --depth 2 "https://github.com/$repo" "$sha"
  git -C "$g" show --format=email -m --first-parent "$sha" > "$out"
done < "$root/docs/validation-fixes.tsv"

printf 'project\ttag\tvulnerability\texpected\tgot\tset\tresult\n' > "$work/result.tsv"
while IFS=$'\t' read -r repo tag id want set; do
  [[ $repo == \#* || -z $repo ]] && continue
  d=$work/src/${repo//\//_}-$tag
  [[ -d $d ]] || git -c advice.detachedHead=false clone -q --depth 1 -b "$tag" "https://github.com/$repo" "$d"
  # Strongest verdict of this vulnerability in the tree.
  got=$("$bin" tree -sigs "$work/sigs" -format json -fail-on never "$d" |
    jq -r --arg id "$id" '[.copies[]? | select(.id == $id and (.superseded | not)) | .verdict] |
      if any(. == "MISSING_FIX" or . == "PARTIAL_FIX") then "missing"
      elif any(. == "FIXED") then "fixed"
      elif any(. == "REVIEW") then "review" else "nothing" end')
  case $want/$got in
    missing/missing | fixed/fixed) r=ok ;;
    */review) r=unsure ;;
    missing/*) r=MISSED ;;
    fixed/missing) r=FALSE_ALARM ;;
    *) r=ok ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$repo" "$tag" "$id" "$want" "$got" "$set" "$r" >> "$work/result.tsv"
done < "$root/docs/validation.tsv"

awk -F'\t' '{printf "%-22s %-9s %-15s %-8s %-8s %-8s %s\n", $1, $2, $3, $4, $5, $6, $7}' "$work/result.tsv"
echo
for s in tuned holdout; do
  awk -F'\t' -v s="$s" '$6==s {n++; c[$7]++} END {printf "%-8s %d cases: %d right, %d unsure, %d missed, %d false alarms\n", s, n, c["ok"], c["unsure"], c["MISSED"], c["FALSE_ALARM"]}' "$work/result.tsv"
done
! grep -qE 'MISSED|FALSE_ALARM' "$work/result.tsv"
