#!/usr/bin/env bash
# Verify the actual bytes delivered to users without running the application.
set -euo pipefail
dmg="${1:?DMG path required}"
version="${2:?version required}"
revision="${3:?commit required}"
app_id=com.claycosmos.nodalroute
developer='anchor apple generic and certificate leaf[subject.OU] = "V49J3X8K3S" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'

codesign --verify --strict -R="identifier \"$app_id.dmg\" and $developer" "$dmg"
xcrun stapler validate "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"

mount_dir=$(mktemp -d)
trap 'hdiutil detach "$mount_dir" >/dev/null && rmdir "$mount_dir"' EXIT
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$mount_dir" "$dmg"
app="$mount_dir/NodalRoute.app"
[[ -d "$app" && ! -L "$app" && "$(readlink "$mount_dir/Applications")" == /Applications ]]
plist="$app/Contents/Info.plist"
bin="$app/Contents/MacOS/NodalRoute"
core="$app/Contents/MacOS/sing-box"
[[ -x "$core" && ! -L "$core" ]]
codesign --verify --strict --all-architectures -R="identifier \"$app_id.sing-box\" and $developer" "$core"
python3 -B "$(dirname "$0")/bundle_core.py" verify --output "$app/Contents/Resources/cores"
codesign --verify --deep --strict --all-architectures -R="identifier \"$app_id\" and $developer" "$app"
xcrun stapler validate "$app"
spctl --assess --type execute --verbose=2 "$app"
check_value() {
  local actual
  actual=$(plutil -extract "$1" raw "$plist")
  [[ "$actual" == "$2" ]] || { echo "Unexpected $1: $actual" >&2; exit 1; }
}
check_value CFBundleIdentifier "$app_id"
check_value CFBundleExecutable NodalRoute
check_value CFBundleShortVersionString "$version"
check_value CFBundleVersion "$version"
check_value LSMinimumSystemVersion 13.0
check_value NodalRouteSourceRevision "$revision"
check_value CFBundleIconName Icon
[[ -s "$app/Contents/Resources/Assets.car" && -s "$app/Contents/Resources/Icon.icns" ]]
for arch in arm64 x86_64; do
  lipo "$bin" -verify_arch "$arch"
  lipo "$core" -verify_arch "$arch"
  xcrun vtool -arch "$arch" -show-build "$core" | grep -E 'minos 13\.0(\.0)?$'
  core_signature=$(codesign --display --verbose=4 --arch "$arch" "$core" 2>&1)
  [[ "$core_signature" == *"(runtime)"* && "$core_signature" == *"Timestamp="* ]]
  signature=$(codesign --display --verbose=4 --arch "$arch" "$app" 2>&1)
  [[ "$signature" == *"(runtime)"* && "$signature" == *"Timestamp="* ]]
  xcrun vtool -arch "$arch" -show-build "$bin" | grep -E 'minos 13\.0(\.0)?$'
done
if [[ -n "${4:-}" ]]; then
  python3 -B "$(dirname "$0")/update_package.py" "$app" "$4"
fi
echo "Verified NodalRoute $version ($revision), Universal, Developer ID and stapled tickets"
