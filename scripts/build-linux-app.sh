#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
flags=()
if [[ ${1:-} == --fixture ]]; then flags=(-DCLAVIGER_DESKTOP_FIXTURE_BUILD); shift; fi
if [[ ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then flags+=(-DCLAVIGER_DESKTOP_WRITE_BUILD); fi
[[ $# -eq 2 && -f $1 && ! -e $2 ]] || { printf '%s\n' 'Usage: build-linux-app.sh [--fixture] <desktop-core archive> <new executable>' >&2; exit 2; }
dependencies=$(pkg-config --cflags --libs gtk4 libsecret-1)
read -ra gtk_flags <<< "$dependencies"
"${CC:-cc}" -std=c17 -O2 -Wall -Wextra -Werror ${flags[@]+"${flags[@]}"} -I "$root/apps/desktop/include" \
  "-ffile-prefix-map=$root=/claviger" -Wl,--strip-debug \
  "$root/apps/desktop/linux/main.c" "$root/apps/desktop/linux/cache.c" "$1" "${gtk_flags[@]}" -ldl -lpthread -lm -o "$2"
printf '%s\n' "$2"
