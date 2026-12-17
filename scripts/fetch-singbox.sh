#!/usr/bin/env bash
set -euo pipefail

# Fetches the latest official SagerNet/sing-box macOS binary into
# apps/desktop/src-tauri/resources/cores/sing-box for local development only.
# Installers use scripts/bundle_core.py and a separate staging directory.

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

ASSET="$(printf '%s' "$RELEASE_JSON" | node -e "
  const fs = require('fs');
  const suffix = process.argv[1];
  const data = JSON.parse(fs.readFileSync(0, 'utf8'));
  const expected = 'sing-box-' + data.tag_name.replace(/^v/, '') + '-' + suffix;
  const asset = (data.assets || []).find(a => a.name === expected);
  if (!asset || !/^sha256:[a-f0-9]{64}$/.test(asset.digest) ||
      !/^sing-box-[0-9a-zA-Z._-]+$/.test(asset.name) ||
      asset.browser_download_url !== 'https://github.com/SagerNet/sing-box/releases/download/' + data.tag_name + '/' + asset.name) {
    console.error('Missing release digest or unexpected download URL');
    process.exit(1);
  }
  console.log(asset.browser_download_url, asset.digest.slice(7));
" "$SUFFIX")"

read -r DOWNLOAD_URL DIGEST <<< "$ASSET"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading: $DOWNLOAD_URL"
curl -fL --proto '=https' --retry 3 "$DOWNLOAD_URL" -o "$TMP_DIR/sing-box.tar.gz"
printf '%s  %s\n' "$DIGEST" "$TMP_DIR/sing-box.tar.gz" | shasum -a 256 --check
tar -xzf "$TMP_DIR/sing-box.tar.gz" -C "$TMP_DIR"

EXTRACTED_BIN="$(find "$TMP_DIR" -type f -name sing-box | head -n 1)"
if [[ -z "$EXTRACTED_BIN" ]]; then
  echo "Error: sing-box binary not found inside archive" >&2
  exit 1
fi

chmod 755 "$EXTRACTED_BIN"
VERSION="$("$EXTRACTED_BIN" version | awk 'NR == 1 {print $3}')"
if [[ "${DOWNLOAD_URL##*/}" != "sing-box-$VERSION-$SUFFIX" ]]; then
  echo "Error: release and binary version do not match" >&2
  exit 1
fi
STAGED="$(mktemp "$TARGET_DIR/.sing-box.XXXXXXXX")"
trap 'rm -rf "$TMP_DIR"; rm -f "$STAGED"' EXIT
cp "$EXTRACTED_BIN" "$STAGED"
chmod 755 "$STAGED"
mv -f "$STAGED" "$TARGET_DIR/sing-box"

echo "Verified development sing-box:"
echo "sing-box version $VERSION"
echo "Installed -> $TARGET_DIR/sing-box"
