#!/usr/bin/env bash
# Lists vulnerabilities that osv.dev knows for the projects in the watch list and
# that the list does not have yet. Runs every week after calibrate.sh, whose
# clones it uses. A person reads the commit before it goes into the list.
#   scripts/new-fixes.sh WORKDIR_OF_CALIBRATE
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$1
osv=${OSV_API:-https://api.osv.dev}
pin='^([A-Za-z0-9-]+)=([A-Za-z0-9-]+/[A-Za-z0-9._-]+)@([0-9a-f]{40})'
found=$work/new-fixes.jsonl
: > "$found"
asked=0
while read -r line; do
  [[ $line =~ $pin ]] || continue
  repo=${BASH_REMATCH[2]} sha=${BASH_REMATCH[3]}
  # The state before this fix: osv.dev answers with everything that affects it.
  old=$(git -C "$work/up/${repo//\//_}" rev-parse "$sha^")
  curl -fsS --retry 3 -d "{\"commit\":\"$old\"}" "$osv/v1/query" |
    jq -c --arg repo "$repo" '.vulns[]? | select(.withdrawn == null) | {repo: $repo, id, aliases: (.aliases // []), date: .published[:10],
      commits: [.references[]?.url | select(test("/commit/[0-9a-f]{7,40}"))]}' >> "$found"
  asked=$((asked + 1))
done < "$root/signatures/watchlist.txt"
echo "## New fixes to look at"
echo
echo "$asked states asked at osv.dev. Not in signatures/watchlist.txt yet:"
echo
echo "| Project | Id | Published | Commit named by OSV |"
echo "|---|---|---|---|"
jq -rs --rawfile list "$root/signatures/watchlist.txt" '
  unique_by(.repo + .id) | sort_by(.date) | reverse[]
  | select([.id] + .aliases | any(. as $i | $list | contains($i)) | not)
  | "| \(.repo) | \(.id) \(.aliases | join(" ")) | \(.date) | \(.commits | unique | .[:2] | join(" ") | if . == "" then "none" else . end) |"' "$found"
