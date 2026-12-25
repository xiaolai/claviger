#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
flags=()
if [[ ${1:-} == --fixture ]]; then flags=(-DCLAVIGER_DESKTOP_FIXTURE_BUILD -DCLAVIGER_FIXTURE_BUILD); shift; fi
if [[ ${CLAVIGER_DESKTOP_WRITES:-0} == 1 ]]; then flags+=(-DCLAVIGER_DESKTOP_WRITE_BUILD); fi
[[ $# -eq 2 && -f $1 && ! -e $2 ]] || { printf '%s\n' 'Usage: build-linux-app.sh [--fixture] <desktop-core archive> <new executable>' >&2; exit 2; }
stage=$(mktemp -d "${TMPDIR:-/tmp}/claviger-linux-css.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
python3 - "$root/apps/desktop/linux/generated" "$stage/spina_css_embedded.h" <<'PYCSS'
import json
from pathlib import Path
import sys
gen = Path(sys.argv[1])
out = Path(sys.argv[2])
tokens = (gen / "spina-tokens.generated.css").read_text(encoding="utf-8")
adaptive = (gen / "spina-adaptive.generated.css").read_text(encoding="utf-8")
out.write_text(
    f"static const char SPINA_TOKENS_CSS[] = {json.dumps(tokens)};\n"
    f"static const char SPINA_ADAPTIVE_CSS[] = {json.dumps(adaptive)};\n",
    encoding="utf-8",
)
PYCSS
dependencies=$(pkg-config --cflags --libs gtk4 libsecret-1)
read -ra gtk_flags <<< "$dependencies"
"${CC:-cc}" -std=c17 -O2 -Wall -Wextra -Werror -DCLAVIGER_HAVE_EMBEDDED_SPINA_CSS ${flags[@]+"${flags[@]}"} \
  -I "$stage" -I "$root/apps/desktop/include" \
  "-ffile-prefix-map=$root=/claviger" -Wl,--strip-debug \
  "$root/apps/desktop/linux/main.c" "$root/apps/desktop/linux/cache.c" "$1" "${gtk_flags[@]}" -ldl -lpthread -lm -o "$2"
printf '%s\n' "$2"
