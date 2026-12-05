#!/usr/bin/env bash
set -euo pipefail
image=${1:?Expected an image}
version=${2:?Expected a version}
engine=${CONTAINER_ENGINE:-docker}
actual="$("$engine" run --rm --read-only --network=none "$image" -V)"
[[ "$actual" == "www $version" ]] || { echo "Unexpected image version: $actual" >&2; exit 1; }

fixture="$(mktemp -d)"
container=
cleanup() {
    if [[ -n "$container" ]]; then "$engine" rm -f "$container" >/dev/null; fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
chmod 0755 "$fixture"
echo "www $version" >"$fixture/index.html"
volume=ro
if [[ "$engine" == podman ]]; then volume=ro,Z; fi
container="$("$engine" run -d --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$fixture:/srv:$volume" -p 127.0.0.1::8000 "$image")"
address="$("$engine" port "$container" 8000/tcp)"
body="$(curl --noproxy '*' --fail --silent --show-error --retry-connrefused --retry 5 "http://$address/")"
[[ "$body" == "www $version" ]]
