#!/bin/bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
[[ $# -eq 1 && -x "$1" ]] || exit 64
image=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["serverImage"])' \
    "$root/tests/fixtures/fixture-manifest.json")
docker --context colima-claviger-test run --rm --network none \
    --mount "type=bind,source=$1,target=/claviger-sdk-tests,readonly" \
    --entrypoint /claviger-sdk-tests "$image"
