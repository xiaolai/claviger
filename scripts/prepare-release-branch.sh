#!/usr/bin/env bash
set -euo pipefail

# Build a clean single squashed release commit on top of origin/main (release/v<ver>)
# and scan tracked files + commit message for personal paths, UDIDs, Team IDs, or host aliases.
#
# Usage:
#   scripts/prepare-release-branch.sh [--dry-run] [--version <ver>] [--base <ref>] [--branch <name>]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

DEFAULT_VERSION="$(sed -n 's/.*<key>CFBundleShortVersionString<\/key><string>\([^<]*\)<\/string>.*/\1/p' "$REPO_ROOT/scripts/build-native-app.sh" | head -n 1)"
VERSION="${DEFAULT_VERSION:-0.4.1}"
BASE_REF="origin/main"
RELEASE_BRANCH=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/prepare-release-branch.sh [options]

Options:
  --dry-run            Scan tracked files and candidate release commit message without creating a branch
  --version <ver>      Release version (default: parsed from scripts/build-native-app.sh)
  --base <ref>         Base git ref for the squashed release commit (default: origin/main)
  --branch <name>      Target branch name (default: release/v<version>)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --version)
      VERSION="${2:?Missing value for --version}"
      shift 2
      ;;
    --base)
      BASE_REF="${2:?Missing value for --base}"
      shift 2
      ;;
    --branch)
      RELEASE_BRANCH="${2:?Missing value for --branch}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$RELEASE_BRANCH" ]]; then
  RELEASE_BRANCH="release/v${VERSION}"
fi

if ! git rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  echo "FAIL: base ref '${BASE_REF}' does not resolve to a commit." >&2
  exit 1
fi

COMMIT_MSG="$(cat <<EOF
Claviger v${VERSION} — Public release

Squashed release commit prepared from verified repository tree.
See CHANGELOG.md for full v${VERSION} release notes.
EOF
)"

echo "==> Scanning tracked files and release commit message for privacy/secret leaks..."

python3 - "$REPO_ROOT" "$COMMIT_MSG" <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
commit_msg = sys.argv[2]

# Files that legitimately contain synthetic test fixtures or scrubber pattern lists
ALLOWLIST_PATH_PATTERNS = {
    "core/native-messaging/src/lib.rs": [r"/Users/example"],
    "tests/compat/test_desktop_build_paths.py": [r"/Users/fixture"],
    "scripts/package-desktop.py": [r'"/Users/"'],
    "scripts/build-nsh-app.sh": [r'b"/Users/"'],
    "scripts/prepare-release-branch.sh": None,  # Self-reference to regex definitions
}

CHECKS = [
    ("personal_home_path", re.compile(r"/Users/[A-Za-z0-9._-]+")),
    ("personal_myprojects_path", re.compile(r"github/[^/\s]+/myprojects/")),
    ("tailnet_magicdns_host", re.compile(r"\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b", re.IGNORECASE)),
    ("tailscale_cgnat_ip", re.compile(r"\b100\.(?:6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("apple_udid", re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b")),
    ("hardcoded_team_id", re.compile(r"DEVELOPMENT_TEAM\s*=\s*['\"]?[A-Z0-9]{10}['\"]?")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]
extra_host_rx = os.environ.get("CLAVIGER_PRIVATE_HOST_REGEX", "").strip()
if extra_host_rx:
    CHECKS.append(("private_host_alias", re.compile(extra_host_rx, re.IGNORECASE)))

def is_allowlisted(rel_path: str, line: str) -> bool:
    allowed = ALLOWLIST_PATH_PATTERNS.get(rel_path)
    if allowed is None and rel_path in ALLOWLIST_PATH_PATTERNS:
        return True
    if not allowed:
        return False
    return any(re.search(pat, line) for pat in allowed)

findings = []

# 1. Scan commit message
for lineno, line in enumerate(commit_msg.splitlines(), start=1):
    for name, regex in CHECKS:
        if regex.search(line):
            findings.append(f"<commit-message>:{lineno}: matched {name}")

# 2. Scan all tracked files in HEAD (and working tree if clean/staged)
tracked = subprocess.check_output(
    ["git", "-C", str(repo_root), "ls-files", "-z"],
).split(b"\x00")

for raw_rel in tracked:
    if not raw_rel:
        continue
    rel = raw_rel.decode("utf-8", errors="replace")
    if rel in ALLOWLIST_PATH_PATTERNS and ALLOWLIST_PATH_PATTERNS[rel] is None:
        continue
    full = repo_root / rel
    if not full.is_file() or full.is_symlink():
        continue
    data = full.read_bytes()
    if b"\x00" in data[:8192]:
        continue  # skip binary files
    text = data.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, regex in CHECKS:
            if regex.search(line) and not is_allowlisted(rel, line):
                findings.append(f"{rel}:{lineno}: matched {name}")

if findings:
    print("FAIL: privacy/secret scan found issues:", file=sys.stderr)
    for item in findings[:50]:
        print(f"  - {item}", file=sys.stderr)
    if len(findings) > 50:
        print(f"  ... and {len(findings) - 50} more", file=sys.stderr)
    sys.exit(1)

print(f"PASS: privacy/secret scan clean across {len([t for t in tracked if t])} tracked files and release commit message.")
PY

BASE_SHA="$(git rev-parse "${BASE_REF}^{commit}")"
TREE_SHA="$(git rev-parse HEAD^{tree})"
AHEAD_COUNT="$(git rev-list --count "${BASE_SHA}..HEAD")"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "==> Dry run complete:"
  echo "    Base:    ${BASE_REF} (${BASE_SHA:0:7})"
  echo "    Tree:    HEAD (${TREE_SHA:0:7}, ${AHEAD_COUNT} commits would be squashed into 1)"
  echo "    Branch:  ${RELEASE_BRANCH} (not created due to --dry-run)"
  exit 0
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "FAIL: working tree is dirty. Commit or stash changes before creating ${RELEASE_BRANCH}." >&2
  exit 1
fi

NEW_COMMIT="$(printf '%s\n' "$COMMIT_MSG" | git commit-tree "$TREE_SHA" -p "$BASE_SHA")"
git branch -f "$RELEASE_BRANCH" "$NEW_COMMIT"

echo "==> Created clean squashed release branch:"
echo "    Branch:  ${RELEASE_BRANCH}"
echo "    Commit:  ${NEW_COMMIT:0:7} (parent: ${BASE_SHA:0:7})"
echo "    Note:    Not pushed. Review with 'git show --stat ${RELEASE_BRANCH}' before publishing."
