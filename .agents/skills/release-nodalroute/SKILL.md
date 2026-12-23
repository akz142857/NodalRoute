---
name: release-nodalroute
description: >-
  End-to-end release runbook for publishing a signed and Apple-notarized GitHub
  Release of NodalRoute (macOS Universal DMG + Windows x64 NSIS + signed Tauri
  updater manifests + sing-box source kit). Use when the user asks to cut,
  prepare, sign, notarize, or publish a new NodalRoute release version.
---

# Release NodalRoute (macOS Notarized + Windows)

Follow this runbook to publish a synchronized macOS (Developer ID signed & Apple notarized) and Windows x64 GitHub Release from `main`. The canonical policy lives in [docs/RELEASING.md](../../../docs/RELEASING.md).

## Scope and release gates

Follow only the phases the user requested. A review, dry run or local preparation ends before pushing, signing, uploading or publishing unless those effects are authorized. The stage command dispatches publication immediately. Check the requested version and commit before any external action.

- **Never commit, print, or log secrets** (Apple API keys, notary profiles/passwords, or Tauri private keys/passwords). Pass them only in-process to signing/notarization commands.
- Both `CI` (`ci.yml`) and `Windows installer` (`windows.yml`) must pass on the exact release commit on `main` before staging or publishing.
- **Never move or overwrite an existing release tag** (`v<version>`).
- **Use the exact Rust toolchain pinned in `.github/workflows/ci.yml`** (`RUSTUP_TOOLCHAIN`) for local build, sign, and stage steps so Cargo tests and binaries match CI.

---

## Step 1: Sync `main` and Verify Prerequisites

1. Ensure the working tree is clean, switch to `main`, and fast-forward to latest:
   ```bash
   git status
   git switch main
   git pull --ff-only
   ```
2. Verify recent `main` CI runs are green before cutting a release:
   ```bash
   gh auth status
   gh run list --branch main --limit 6
   ```
3. Check the pinned Rust version in `.github/workflows/ci.yml` (`RUSTUP_TOOLCHAIN`) and ensure both macOS targets are installed:
   ```bash
   rustup toolchain list
   rustup target list --installed --toolchain <RUSTUP_TOOLCHAIN>
   # If missing:
   rustup toolchain install <RUSTUP_TOOLCHAIN> --profile minimal \
     --target aarch64-apple-darwin --target x86_64-apple-darwin
   ```
4. Verify local toolchains:
   - **Python 3.12+** for the core. The build checks `python3` and versioned executables on PATH before compiling either architecture. The release script selects the CI Rust toolchain automatically.
   - **Node 24**, **pnpm 10.32.1**, **Go** (with `GOTOOLCHAIN` auto-download enabled for the version pinned in `scripts/bundle_core.py`), and **Xcode 26+**.
   - **Tauri updater key**: `~/.tauri/nodalroute.key` (or `TAURI_SIGNING_PRIVATE_KEY_PATH`).

---

## Step 2: Prepare Version Bump and Release Notes

1. Inspect all changes since the previous release tag:
   ```bash
   git tag --sort=-v:refname | head -n 5
   git log <prev_tag>..HEAD --oneline --no-merges
   ```
   Review commit messages and diffs so release notes accurately reflect user-facing changes.
2. Update the version string to `<version>` (strict `X.Y.Z`) in:
   - `Cargo.toml` (`[workspace.package].version`)
   - `apps/desktop/package.json` (`version`)
   - `apps/desktop/src-tauri/tauri.conf.json` (`version`)
3. Refresh `Cargo.lock` workspace versions offline without touching third-party crate versions:
   ```bash
   cargo update --workspace --offline
   ```
4. Create both release note files (use the previous version's files in `docs/releases/` as style reference):
   - `docs/releases/<version>.md` — full notes for GitHub Release and macOS updater (`latest.json`), including macOS-specific changes and the `安装与升级` section referencing `NodalRoute_<version>_universal.dmg` and `NodalRoute_<version>_x64-setup.exe`.
   - `docs/releases/<version>-windows.md` — notes for Windows updater (`latest-windows.json`), omitting macOS-only items and referencing `NodalRoute_<version>_x64-setup.exe`.
   - Do **not** manually append the `sing-box` GPL source URL; `scripts/update_package.py` appends it automatically.
5. Validate version consistency and metadata:
   ```bash
   python3 -B scripts/github-release.py check
   ```
   Confirm it prints `<version>` with exit code `0`.
6. Commit and push to `origin/main`:
   ```bash
   git add Cargo.toml Cargo.lock apps/desktop/package.json \
     apps/desktop/src-tauri/tauri.conf.json \
     docs/releases/<version>.md docs/releases/<version>-windows.md
   git commit -m "release: prepare NodalRoute <version> for macOS and Windows"
   git push origin main
   ```

---

## Step 3: Build macOS Universal App and Wait for CI (in Parallel)

Record `REV=$(git rev-parse HEAD)`. Run these two steps concurrently:

1. **Local macOS universal build** (needs no Apple or Tauri credentials):
   ```bash
   RUSTUP_TOOLCHAIN=<RUSTUP_TOOLCHAIN> ./scripts/release-macos.sh build
   ```
   Outputs to `target/distribution/$REV/` (`volume/NodalRoute.app`, `sing-box-<core>-source.zip`, `built`).
2. **Watch GitHub Actions on `$REV`**:
   ```bash
   gh run list --branch main --commit "$REV" \
     --json databaseId,workflowName,status,conclusion
   gh run watch <ci_run_id> --exit-status
   gh run watch <windows_run_id> --exit-status
   ```
   Both **CI** and **Windows installer** must finish with `success`.

---

## Step 4: Download and Sign Windows Installer

Once both CI workflows succeed on `$REV` (can run before or after Step 5):

```bash
python3 -B scripts/github-release.py windows
python3 -B scripts/windows-update.py "target/distribution/$REV"
(cd "target/distribution/$REV" && shasum -a 256 -c SHA256SUMS-windows)
```

This downloads and digest-verifies `NodalRoute_<version>_x64-setup.exe` from the CI run, signs it with the configured updater key, and writes `.sig`, `latest-windows.json`, and `SHA256SUMS-windows`.

---

## Step 5: Sign and Notarize macOS Release

1. Locate the signing identity for team `V49J3X8K3S`:
   ```bash
   security find-identity -v -p codesigning | grep "Developer ID Application:" | grep "(V49J3X8K3S)"
   ```
   Set `APPLE_SIGNING_IDENTITY` to the 40-character uppercase SHA-1 fingerprint.
2. Locate Apple notarization credentials (never print values):
   - Prefer `APPLE_NOTARY_PROFILE` if configured in the environment or keychain.
   - Otherwise use App Store Connect API key variables (`APPLE_API_KEY_PATH`, `APPLE_API_KEY`, `APPLE_API_ISSUER`). Read only these fields from a trusted local release environment file if needed. Do not execute the file or import other products' signing settings.
   - If neither is found, ask the user to configure a local credential without pasting it into chat.
   - If `~/.tauri/nodalroute.key` is encrypted, also supply `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` for this command only.
3. Run signing, notarization, stapling, updater packaging, local Gatekeeper + round-trip verification, checksum generation, and build-cache cleanup:
   ```bash
   RUSTUP_TOOLCHAIN=<RUSTUP_TOOLCHAIN> ./scripts/release-macos.sh sign
   ```
   Verify the output shows:
   - `app: Accepted` and `dmg: Accepted`
   - `Verified NodalRoute <version> (<REV>), Universal, Developer ID and stapled tickets`
   - `test updates::tests::signed_archive_round_trip ... ok`
   - `SHA256SUMS` check `OK`

---

## Step 6: Stage Draft and Publish via GitHub Actions

1. Run the staging script (verifies Windows signature with the client verifier, re-checks the DMG, builds the combined 9-asset `SHA256SUMS`, uploads all 10 files to a GitHub draft release, validates draft digests/notes, and triggers `release.yml`):
   ```bash
   RUSTUP_TOOLCHAIN=<RUSTUP_TOOLCHAIN> ./scripts/release-macos.sh stage
   ```
   Note the printed draft ID, `SHA256SUMS` SHA-256, and workflow run URL/ID.
2. Watch the dispatched `Publish notarized macOS release` (`release.yml`) run until both `verify` and `publish` jobs succeed:
   ```bash
   gh run watch <release_run_id> --exit-status
   ```

---

## Step 7: Post-Publish Verification

```bash
git fetch --tags
./scripts/release-macos.sh published
gh release view "v<version>" --repo akz142857/NodalRoute \
  --json tagName,isDraft,isPrerelease,url,targetCommitish,assets \
  --jq '{tagName,isDraft,isPrerelease,url,targetCommitish,assets:[.assets[].name]}'
```

The read-only `published` check compares the public tag, Latest release, notes, all asset digests and the exact bytes downloaded from the two updater endpoints and SHA256SUMS with the local signed output. Retry this check if CDN propagation lags. Never republish or move the tag to resolve a stale cache.

Confirm:
- `isDraft: false`, `isPrerelease: false`, `targetCommitish == $REV`
- All 10 assets are present (`NodalRoute_<version>_universal.dmg`, `NodalRoute.app.tar.gz`, `NodalRoute.app.tar.gz.sig`, `latest.json`, `NodalRoute_<version>_x64-setup.exe`, `NodalRoute_<version>_x64-setup.exe.sig`, `latest-windows.json`, `SHA256SUMS`, `SHA256SUMS-windows`, `sing-box-<core>-source.zip`)
- Both `latest.json` and `latest-windows.json` report `"version": "<version>"`.

---

## Recovery Checklist

- **Notarization wait timed out**: re-run `./scripts/release-macos.sh sign` on the same `$REV`; it reuses `app.submit.json` / `dmg.submit.json`.
- **Apple rejected notarization**: inspect with `xcrun notarytool log <submission_id>` using the same auth, fix the issue in a new commit, and restart from Step 3.
- **Need to rebuild the same commit**: preserve earlier artifacts. Inspect `target/distribution/$REV` first. An existing source directory or macOS signing record blocks a new build. Windows artifacts alone can remain in place.
- **Retry publishing an existing draft**: verify draft assets/signatures, then trigger `release.yml` on `main` with the existing `release_id` and `shasum -a 256 SHA256SUMS`.
- **Cleanup skipped during `sign`**: after verifying `$REV` is still `HEAD`, run `python3 -B scripts/github-release.py cleanup "$REV"`.
