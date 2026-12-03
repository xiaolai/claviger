#!/usr/bin/env bash
set -euo pipefail
set +x

root=$(cd -- "$(dirname -- "$0")/.." && pwd)

env_file=""
if [[ -f "$root/.env" ]]; then
    env_file="$root/.env"
elif [[ -f "$root/../.env" ]]; then
    env_file="$root/../.env"
fi

if [[ -n "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
fi

server="${VAULTWARDEN_SERVER:-}"
user="${VAULTWARDEN_USER:-${VUALTWARDEN_USER:-}}"
password="${VAULTWARDEN_PASSWORD:-}"

if [[ -z "$server" || -z "$user" || -z "$password" ]]; then
    echo "FAIL: missing required .env variables (VAULTWARDEN_SERVER, VAULTWARDEN_USER/VUALTWARDEN_USER, VAULTWARDEN_PASSWORD)" >&2
    exit 1
fi

base="${server%/}"

alive_status=$(curl -sS -o /dev/null -w '%{http_code}' "$base/alive")
if [[ "$alive_status" != "200" ]]; then
    echo "FAIL: /alive returned HTTP $alive_status" >&2
    exit 1
fi

prelogin_body=$(CLAVIGER_SMOKE_USER="$user" python3 -c 'import json, os; print(json.dumps({"email": os.environ["CLAVIGER_SMOKE_USER"]}))')

tmp_resp=$(mktemp)
trap 'rm -f "$tmp_resp"' EXIT

prelogin_status=$(curl -sS -o "$tmp_resp" -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/json" \
    -H "Accept: application/json" \
    --data "$prelogin_body" \
    "$base/identity/accounts/prelogin")

if [[ "$prelogin_status" != "200" ]]; then
    echo "FAIL: /identity/accounts/prelogin returned HTTP $prelogin_status" >&2
    exit 1
fi

kdf_info=$(python3 - "$tmp_resp" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
kdf = data.get("kdf", data.get("Kdf"))
iters = data.get("kdfIterations", data.get("KdfIterations"))
if kdf is None or iters is None:
    raise SystemExit("missing kdf fields")
print(f"kdf={kdf} iterations={iters}")
PY
)

echo "PASS: live Vaultwarden smoke test (/alive=200, /prelogin=200, $kdf_info)"
