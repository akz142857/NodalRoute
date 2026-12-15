#!/usr/bin/env bash
set -euo pipefail

# NodalRoute macOS Release Builder (.app + .dmg)
# Usage:
#   ./scripts/release-macos.sh              # Build release .app & .dmg (unsigned / ad-hoc for local install)
#   APPLE_SIGNING_IDENTITY="Developer ID Application: ..." ./scripts/release-macos.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Verifying Rust workspace quality & tests..."
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

echo "==> [2/4] Building optimized frontend bundle..."
pnpm --dir apps/desktop build

echo "==> [3/4] Building Tauri macOS Release .app & .dmg..."
pnpm --dir apps/desktop tauri build --bundles app,dmg

echo "==> [4/4] Done! Artifacts located in:"
echo "  - $ROOT_DIR/target/release/bundle/macos/NodalRoute.app"
echo "  - $ROOT_DIR/target/release/bundle/dmg/"
echo ""
echo "Tip: To install locally into /Applications:"
echo "  rm -rf /Applications/NodalRoute.app && cp -R target/release/bundle/macos/NodalRoute.app /Applications/"
