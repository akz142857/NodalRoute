#!/usr/bin/env bash
set -euo pipefail

# Fetches the latest official SagerNet/sing-box macOS binary into
# apps/desktop/src-tauri/resources/cores/sing-box for bundling into NodalRoute.app.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="$ROOT_DIR/apps/desktop/src-tauri/resources/cores"
mkdir -p "$TARGET_DIR"

ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  SUFFIX="darwin-arm64.tar.gz"
else
  SUFFIX="darwin-amd64.tar.gz"
fi

echo "Querying latest official SagerNet/sing-box release for ${SUFFIX}..."
RELEASE_JSON="$(curl -fsSL -H "Accept: application/vnd.github+json" -H "User-Agent: NodalRoute-Build/0.1" \
  https://api.github.com/repos/SagerNet/sing-box/releases/latest)"

DOWNLOAD_URL="$(printf '%s' "$RELEASE_JSON" | node -e "
  const fs = require('fs');
  const suffix = process.argv[1];
  const data = JSON.parse(fs.readFileSync(0, 'utf8'));
  const asset = (data.assets || []).find(a => a.name && a.name.endsWith(suffix) && !a.name.includes('legacy'));
  if (!asset) { process.exit(1); }
  console.log(asset.browser_download_url);
" "$SUFFIX")"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading: $DOWNLOAD_URL"
curl -fL --retry 3 "$DOWNLOAD_URL" -o "$TMP_DIR/sing-box.tar.gz"
tar -xzf "$TMP_DIR/sing-box.tar.gz" -C "$TMP_DIR"

EXTRACTED_BIN="$(find "$TMP_DIR" -type f -name sing-box | head -n 1)"
if [[ -z "$EXTRACTED_BIN" ]]; then
  echo "Error: sing-box binary not found inside archive" >&2
  exit 1
fi

chmod 755 "$EXTRACTED_BIN"
xattr -d com.apple.quarantine "$EXTRACTED_BIN" 2>/dev/null || true
cp "$EXTRACTED_BIN" "$TARGET_DIR/sing-box"
chmod 755 "$TARGET_DIR/sing-box"

echo "Verified bundled sing-box:"
"$TARGET_DIR/sing-box" version | head -n 1
echo "Installed -> $TARGET_DIR/sing-box"
