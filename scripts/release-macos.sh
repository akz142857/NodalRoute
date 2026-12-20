#!/usr/bin/env bash
# Build from committed sources, then sign and notarize separately on a trusted Mac.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
revision=$(git rev-parse HEAD)
out="$root/target/distribution/$revision"
stage="$out/volume"
app="$stage/NodalRoute.app"
src="$out/source"
git diff --quiet HEAD -- .github/workflows/ci.yml scripts/release-macos.sh scripts/verify-macos.sh scripts/github-release.py scripts/update_package.py scripts/clean_build.py scripts/bundle_core.py licenses LICENSE
toolchain=$(sed -n 's/^  RUSTUP_TOOLCHAIN: //p' .github/workflows/ci.yml)
[[ "$toolchain" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid CI Rust toolchain" >&2; exit 1; }
export RUSTUP_TOOLCHAIN="$toolchain"
version=$(python3 -B scripts/github-release.py check)
git diff --quiet HEAD -- "docs/releases/$version.md" "docs/releases/$version-windows.md" \
  apps/desktop/src-tauri/tauri.conf.json apps/desktop/src-tauri/tauri.windows.conf.json scripts/windows-update.py
file="NodalRoute_${version}_universal.dmg"
dmg="$out/$file"

build_python() {
  local candidate
  for candidate in python3 python3.12 python3.13 python3.14; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then
      echo "$candidate"
      return 0
    fi
  done
  echo "Building the core requires Python 3.12+" >&2
  return 1
}

build() {
  # No untracked resources, local .env files, or credentials from the signing step.
  unset APPLE_API_KEY APPLE_API_KEY_PATH APPLE_API_ISSUER APPLE_SIGNING_IDENTITY APPLE_NOTARY_PROFILE
  unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PATH TAURI_SIGNING_PRIVATE_KEY_PASSWORD
  # Fail before compiling either architecture or creating a partial staging tree.
  local python arch
  python=$(build_python)
  for arch in aarch64 x86_64; do
    rustup target list --installed | grep -Fxq "$arch-apple-darwin" ||
      { echo "Missing $arch-apple-darwin for Rust $toolchain" >&2; exit 1; }
  done
  # A signed release no longer has a source snapshot. Windows may stage first.
  mkdir -p "$out"
  if [[ -e "$out/SHA256SUMS" || -e "$out/app.submit.json" || -e "$out/dmg.submit.json" ]]; then
    echo "macOS release already exists at $out" >&2
    return 1
  fi
  mkdir "$src"
  git archive "$revision" | tar -x -C "$src"
  cd "$src"
  export MACOSX_DEPLOYMENT_TARGET=13.0 CARGO_TARGET_DIR="$out/target"
  pnpm --dir apps/desktop install --frozen-lockfile
  pnpm --dir apps/desktop build
  # Strip alone retains the builder's home in panic and source locations.
  export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build"
  cargo build --locked --release -p nodalroute-desktop --features tauri/custom-protocol \
    --target aarch64-apple-darwin --target x86_64-apple-darwin
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  # Keep nested code in MacOS, separate from the non-executable notices.
  "$python" -B scripts/bundle_core.py macos --output "$app/Contents/Resources/cores" \
    --kit "$out/$(python3 -B -c 'from scripts.bundle_core import SOURCE; print(SOURCE)')"
  mv "$app/Contents/Resources/cores/sing-box" "$app/Contents/MacOS/sing-box"
  "$app/Contents/MacOS/sing-box" version
  lipo -create "$CARGO_TARGET_DIR"/{aarch64,x86_64}-apple-darwin/release/nodalroute-desktop \
    -output "$app/Contents/MacOS/NodalRoute"
  xcrun actool apps/desktop/src-tauri/icons/route/Icon.icon --platform macosx --target-device mac \
    --minimum-deployment-target "$MACOSX_DEPLOYMENT_TARGET" --app-icon Icon \
    --compile "$app/Contents/Resources" --output-partial-info-plist "$out/icon.plist"
  python3 - "$app" "$out/icon.plist" "$revision" <<'PY'
import json, pathlib, plistlib, sys
app, icons, revision = sys.argv[1:]
executable = pathlib.Path(app) / 'Contents/MacOS/NodalRoute'
if (str(pathlib.Path.home()) + '/').encode() in executable.read_bytes():
    raise SystemExit("Release binary contains the local home directory")
config = json.loads(pathlib.Path('apps/desktop/src-tauri/tauri.conf.json').read_text())
info = plistlib.loads(pathlib.Path(icons).read_bytes())
info.update(
    CFBundleName=config['productName'], CFBundleDisplayName=config['productName'],
    CFBundleExecutable='NodalRoute', CFBundlePackageType='APPL',
    CFBundleIdentifier=config['identifier'], CFBundleInfoDictionaryVersion='6.0',
    CFBundleVersion=config['version'], CFBundleShortVersionString=config['version'],
    LSApplicationCategoryType='public.app-category.developer-tools',
    LSMinimumSystemVersion=config['bundle']['macOS']['minimumSystemVersion'],
    NSHighResolutionCapable=True, NodalRouteSourceRevision=revision,
    NSLocalNetworkUsageDescription='NodalRoute uses local network access for nearby device and network diagnostics.',
    NSAppleEventsUsageDescription='NodalRoute requests authorization when you enable privileged network features.',
)
(pathlib.Path(app) / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
PY
  ln -s /Applications "$stage/Applications"
  touch "$out/built"
}

notarize() {
  local subject="$1" label="$2" receipt="$out/$2" id status
  if [[ ! -s "$receipt.submit.json" ]]; then
    xcrun notarytool submit "$subject" "${auth[@]}" --no-wait --output-format json > "$receipt.tmp"
    mv "$receipt.tmp" "$receipt.submit.json"
  fi
  id=$(plutil -extract id raw "$receipt.submit.json")
  echo "Waiting for Apple ($label) $id"
  xcrun notarytool wait "$id" "${auth[@]}" --timeout 30m --output-format json > "$receipt.result.json"
  status=$(plutil -extract status raw "$receipt.result.json")
  echo "$label: $status"
  [[ "$status" == Accepted ]] || { echo "Inspect notarytool log for $id" >&2; exit 1; }
}

staple() {
  local attempt
  for attempt in 1 2 3 4; do
    if xcrun stapler staple "$1" && xcrun stapler validate "$1"; then return 0; fi
    sleep "$((attempt * 5))"
  done
  return 1
}

sign_release() {
  [[ -f "$out/built" && ! -e "$out/SHA256SUMS" ]]
  local identity="${APPLE_SIGNING_IDENTITY:?Set the SHA-1 of the Developer ID Application certificate}"
  [[ "$identity" =~ ^[A-F0-9]{40}$ ]]
  local identities
  identities=$(security find-identity -v -p codesigning)
  grep -F "$identity \"Developer ID Application:" <<< "$identities" | grep -F '(V49J3X8K3S)' >/dev/null
  if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
    auth=(--keychain-profile "$APPLE_NOTARY_PROFILE")
  else
    auth=(--key "${APPLE_API_KEY_PATH:?}" --key-id "${APPLE_API_KEY:?}" --issuer "${APPLE_API_ISSUER:?}")
  fi
  if [[ ! -s "$out/app.submit.json" ]]; then
    codesign --force --sign "$identity" --options runtime --timestamp \
      --identifier com.claycosmos.nodalroute.sing-box "$app/Contents/MacOS/sing-box"
    codesign --force --sign "$identity" --options runtime --timestamp \
      --entitlements "$src/apps/desktop/src-tauri/Entitlements.plist" "$app"
    codesign --verify --deep --strict --all-architectures "$app"
    ditto -c -k --keepParent --sequesterRsrc "$app" "$out/NodalRoute.zip"
  fi
  if [[ ! -s "$out/dmg.submit.json" ]]; then
    notarize "$out/NodalRoute.zip" app
    staple "$app"
    spctl --assess --type execute --verbose=2 "$app"
    hdiutil create -ov -fs HFS+ -format UDZO -volname NodalRoute -srcfolder "$stage" "$dmg"
    codesign --force --timestamp --sign "$identity" --identifier com.claycosmos.nodalroute.dmg "$dmg"
  fi
  notarize "$dmg" dmg
  staple "$dmg"
  # Package the already signed and stapled app, never a second Tauri build.
  unset APPLE_API_KEY APPLE_API_KEY_PATH APPLE_API_ISSUER APPLE_SIGNING_IDENTITY APPLE_NOTARY_PROFILE
  python3 -B scripts/github-release.py updater
  unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PATH TAURI_SIGNING_PRIVATE_KEY_PASSWORD
  unset NODALROUTE_TEST_PUBLIC_KEY
  "$root/scripts/verify-macos.sh" "$dmg" "$version" "$revision" "$out/NodalRoute.app.tar.gz"
  # Use the actual client verifier and public key from this exact source revision.
  (cd "$src" && NODALROUTE_UPDATE_DIR="$out" CARGO_TARGET_DIR="$out/target" \
    cargo test --locked -p nodalroute-desktop updates::tests::signed_archive_round_trip -- --ignored --exact)
  python3 -B scripts/github-release.py checksums > "$out/SHA256SUMS.tmp"
  mv "$out/SHA256SUMS.tmp" "$out/SHA256SUMS"
  (cd "$out" && shasum -a 256 -c SHA256SUMS && shasum -a 256 SHA256SUMS)
  python3 -B scripts/github-release.py cleanup "$revision" || echo "Warning: release cache cleanup failed" >&2
}

case "${1:-}" in
  build) build ;;
  sign) sign_release ;;
  stage) python3 -B scripts/github-release.py stage ;;
  published) python3 -B scripts/github-release.py published ;;
  *) echo "Usage: $0 build | sign | stage | published" >&2; exit 2 ;;
esac
