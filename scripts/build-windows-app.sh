#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
mode=desktop
flags=()
version=1.0.10
if [[ -f "$root/contracts/app-metadata.json" ]] && command -v python3 >/dev/null 2>&1; then
  contract_version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$root/contracts/app-metadata.json" 2>/dev/null || true)
  if [[ -n "$contract_version" ]]; then version=$contract_version; fi
fi
usage() {
  printf '%s\n' 'Usage: build-windows-app.sh [--fixture] [--version MAJOR.MINOR.PATCH] <new Claviger.exe>' >&2
  exit 2
}
while [[ $# -gt 1 ]]; do
  case "$1" in
    --fixture) mode=desktop-fixture; flags=(-DCLAVIGER_DESKTOP_FIXTURE_BUILD -DCLAVIGER_FIXTURE_BUILD); shift ;;
    --version) version=$2; shift 2 ;;
    *) usage ;;
  esac
done
if [[ ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then flags+=(-DCLAVIGER_DESKTOP_WRITE_BUILD); fi
[[ $# -eq 1 && ! -e $1 ]] || usage
[[ "$version" =~ ^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$ ]] || usage
IFS=. read -r major minor patch <<< "$version"
(( major <= 65535 && minor <= 65535 && patch <= 65535 )) || usage
out=$1
archive=$(CLAVIGER_NATIVE_TARGET=x86_64-pc-windows-gnu CLAVIGER_RUST_TARGET_DIR="$root/.native-build/windows" \
  "$root/scripts/build-native-sdk.sh" "$mode")
resource=$(mktemp "${TMPDIR:-/tmp}/claviger-resource.XXXXXX")
trap 'rm -- "$resource"' EXIT
x86_64-w64-mingw32-windres -O coff -I "$root/apps/desktop/windows" -I "$root/apps/desktop/include" \
  -D "CLAVIGER_MAJOR=$major" -D "CLAVIGER_MINOR=$minor" \
  -D "CLAVIGER_PATCH=$patch" "$root/apps/desktop/windows/Claviger.rc" "$resource"
x86_64-w64-mingw32-gcc -std=c17 -O2 -s -Wall -Wextra -Werror -municode -mwindows \
  "-ffile-prefix-map=$root=/claviger" -Wl,--no-insert-timestamp \
  ${flags[@]+"${flags[@]}"} -I "$root/apps/desktop/include" "$root/apps/desktop/windows/main.c" "$root/apps/desktop/windows/cache.c" "$archive" "$resource" \
  -lbcrypt -lws2_32 -lcrypt32 -luserenv -lntdll -liphlpapi -ladvapi32 -lole32 -luser32 -lgdi32 -lwtsapi32 -lcomctl32 -lcomdlg32 -lshell32 \
  -o "$out"
printf '%s\n' "$out"
