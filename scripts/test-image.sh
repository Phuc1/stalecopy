#!/usr/bin/env bash
# Tests an image the way people run it. No image is pushed before this passes.
#   scripts/test-image.sh IMAGE [VERSION]
# PATCHES=/folder uses fix commits from a folder instead of github.com.
set -euo pipefail
image=$1 version=${2:-}
work=$(mktemp -d)
vol=stalecopy-test-$$
trap 'docker volume rm -f "$vol" > /dev/null 2>&1 || true' EXIT
pass=0
# The same limits as in compose.yaml.
safe=(--rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 1g --pids-limit 256)
run() { docker run "${safe[@]}" "$@"; }
check() { # NAME WANTED_EXIT PATTERN COMMAND...
  local name=$1 want=$2 pat=$3 out code=0
  shift 3
  out=$("$@" 2>&1) || code=$?
  if [[ $code != "$want" ]] || ! grep -Eq -- "$pat" <<< "$out"; then
    echo "FAILED  $name: exit $code, wanted $want and /$pat/"; echo "$out" | tail -n 30; exit 1
  fi
  pass=$((pass + 1)); echo "ok      $name"
}

mkdir -p "$work/old/zlib" "$work/clean" "$work/conf" "$work/ai" "$work/net/shared/Microsoft.AspNetCore.App/8.0.20"
chmod -R a+rX "$work"
# The place of CVE-2022-37434 in zlib 1.2.12, with the lines around it.
cat > "$work/old/zlib/inflate.c" << 'C'
        case EXTRA:
            if (state->flags & 0x0400) {
                copy = state->length;
                if (copy > have) copy = have;
                if (copy) {
                    if (state->head != Z_NULL &&
                        state->head->extra != Z_NULL) {
                        len = state->head->extra_len - state->length;
                        zmemcpy(state->head->extra + len, next,
                                len + copy > state->head->extra_max ?
                                state->head->extra_max - len : copy);
                    }
                    if ((state->flags & 0x0200) && (state->wrap & 4))
                        state->check = crc32(state->check, next, copy);
C
printf 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n' > "$work/conf/site.conf"
printf 'm = load("x", trust_remote_code=True)\n' > "$work/ai/serve.py"
echo hello > "$work/clean/readme.txt"

check "version" 0 "^stalecopy ${version:-.}" run "$image" version
check "no port" 0 '^(map\[\]|<nil>)$' docker image inspect -f '{{.Config.ExposedPorts}}' "$image"
check "not root" 0 '^65532' docker image inspect -f '{{.Config.User}}' "$image"
if [[ -n ${PATCHES:-} ]]; then
  check "own patches, no network" 1 'MISSING_FIX +CVE-2022-37434 +zlib/inflate.c' \
    run --network none -v "$PATCHES:/p:ro" -v "$work/old:/src:ro" "$image" tree -sigs /p
else
  check "scan, the one command" 1 'MISSING_FIX +CVE-2022-37434 +zlib/inflate.c' \
    run -v "$vol:/sigs" -v "$work/old:/src:ro" "$image"
  check "second run without network" 1 'MISSING_FIX +CVE-2022-37434 +zlib/inflate.c' \
    run --network none -v "$vol:/sigs" -v "$work/old:/src:ro" "$image" tree
  check ".NET runtime" 1 'CVE-2025-55315' run -v "$work/net:/src:ro" "$image" deps
  check "nothing found" 0 'No stale copy found' run -v "$vol:/sigs" -v "$work/clean:/src:ro" "$image" scan
fi
check "config" 1 'nginx-old-tls' run --network none -v "$work/conf:/src:ro" "$image" config
check "ai" 1 'ai-trust-remote-code' run --network none -v "$work/ai:/src:ro" "$image" ai
mkdir -p "$work/web/Upload"
printf 'not a page: Request["c"] ProcessStartInfo\n' > "$work/web/Upload/x.aspx"
check "hunt" 1 'hunt-web-shell' run --network none -v "$work/web:/src:ro" "$image" hunt
check "JSON" 0 '"rule": "nginx-old-tls"' run --network none -v "$work/conf:/src:ro" "$image" config -format json -fail-on never
check "no network and no patches is an error" 2 'no fix commit could be downloaded' \
  run --network none --tmpfs /sigs:uid=65532 -v "$work/old:/src:ro" "$image" tree
echo "$pass checks passed: $image"
