#!/usr/bin/env bash
# Keeps the newest 3 versions of the image on Docker Hub and deletes older ones.
# Only tags of the form 1.2.3 are ever touched. Without --delete it only prints.
#   DOCKERHUB_USERNAME=... DOCKERHUB_TOKEN=... scripts/retention.sh REPO CURRENT [--delete]
# The token needs the right "Read, Write, Delete".
set -euo pipefail
repo=$1 current=$2 mode=${3:-}
keep=${KEEP:-3}
api=${HUB_API:-https://hub.docker.com/v2}
[[ $keep =~ ^[1-9][0-9]*$ ]] || { echo "KEEP must be 1 or more" >&2; exit 2; }
jwt=$(jq -n '{identifier: env.DOCKERHUB_USERNAME, secret: env.DOCKERHUB_TOKEN}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$api/auth/token" | jq -er .access_token)
hub() { curl -sS -H @<(printf 'Authorization: Bearer %s\n' "$jwt") "$@"; }

tags=() url="$api/repositories/$repo/tags?page_size=100"
while [[ -n $url && $url != null ]]; do
  page=$(hub -f "$url")
  mapfile -t -O "${#tags[@]}" tags < <(jq -r '.results[].name' <<< "$page")
  url=$(jq -r .next <<< "$page")
done
mapfile -t versions < <(printf '%s\n' "${tags[@]}" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -rV)
printf 'versions: %s\n' "${versions[*]}"
kept=("${versions[@]:0:keep}") old=("${versions[@]:keep}")
# Never clean up after a release that did not arrive.
if [[ ! " ${kept[*]} " == *" $current "* ]]; then
  echo "$current is not among the newest $keep versions, nothing deleted" >&2; exit 1
fi
printf 'keep:     %s\n' "${kept[*]}"
for t in "${old[@]}"; do
  if [[ $mode != --delete ]]; then echo "would delete $t"; continue; fi
  code=$(hub -o /dev/null -w '%{http_code}' -X DELETE "$api/repositories/$repo/tags/$t")
  case $code in
    2??) echo "deleted  $t" ;;
    *) echo "::warning::Docker Hub refused to delete $t (HTTP $code). The token needs Read, Write, Delete."; exit 1 ;;
  esac
done
