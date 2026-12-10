#!/usr/bin/env bash
set -euo pipefail

# Installs or removes pro.claviger.native_host.json for Chrome, Brave, Arc, and Edge on macOS.

HOST_NAME="pro.claviger.native_host"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_BINARY_PATH="${SCRIPT_DIR}/target/release/claviger-native-host"
if [[ ! -x "${DEFAULT_BINARY_PATH}" && -x "/Applications/Claviger.app/Contents/Helpers/claviger-native-host" ]]; then
  DEFAULT_BINARY_PATH="/Applications/Claviger.app/Contents/Helpers/claviger-native-host"
fi
BINARY_PATH="${DEFAULT_BINARY_PATH}"
EXTENSION_ID="${CLAVIGER_EXTENSION_ID:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
TARGET_ROOT=""
UNINSTALL=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      BINARY_PATH="$2"
      shift 2
      ;;
    --extension-id)
      EXTENSION_ID="$2"
      shift 2
      ;;
    --target-dir)
      TARGET_ROOT="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--binary <path>] [--extension-id <32-char-id>] [--target-dir <dir>] [--uninstall] [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

BASE_SUPPORT="${TARGET_ROOT:-${HOME}/Library/Application Support}"

BROWSER_DIRS=(
  "${BASE_SUPPORT}/Google/Chrome/NativeMessagingHosts"
  "${BASE_SUPPORT}/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  "${BASE_SUPPORT}/Arc/User Data/NativeMessagingHosts"
  "${BASE_SUPPORT}/Microsoft Edge/NativeMessagingHosts"
)

MANIFEST_JSON=$(cat <<EOF
{
  "name": "${HOST_NAME}",
  "description": "Claviger Desktop Native Messaging Host",
  "path": "${BINARY_PATH}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${EXTENSION_ID}/"
  ]
}
EOF
)

for dir in "${BROWSER_DIRS[@]}"; do
  dest="${dir}/${HOST_NAME}.json"
  if [[ "${UNINSTALL}" -eq 1 ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[dry-run] rm -f \"${dest}\""
    else
      rm -f "${dest}"
      echo "Removed ${dest}"
    fi
  else
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[dry-run] install \"${dest}\" -> ${BINARY_PATH}"
    else
      mkdir -p "${dir}"
      printf '%s\n' "${MANIFEST_JSON}" > "${dest}"
      chmod 0644 "${dest}"
      echo "Installed ${dest}"
    fi
  fi
done
