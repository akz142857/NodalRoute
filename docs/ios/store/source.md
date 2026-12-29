# NodalRoute iOS · Local source review kit

Internal engineering candidate. No App Store, TestFlight, third-party redistribution or change of project license is authorized by this archive. Retain all original notices. Refer to licenses/GPL-3.0.txt and ThirdPartyNotices.txt. This is an independent implementation and is not endorsed by upstream authors.

## Rebuild

Use a Mac with the tool versions listed in build.json, full Xcode with the iOS SDK, XcodeGen, Python 3.9 or later, Go 1.26.11 and Rust with the aarch64-apple-ios target installed. Extract into a fresh writable folder. Verify the ZIP digest against the separate candidate record. Run the following from the extracted root.

    python3 -B rebuild.py

The script checks the input manifest before building, uses the packaged file-only Go proxy and local Cargo registry and generates an unsigned Store application with an embedded provider. It does not log into Apple, sign for a device, install, upload, or configure a VPN. Allow local Xcode build services. The Apple SDK, compiler binaries and system libraries are not included. No publisher keys or provisioning profiles are provided. To build your own edits, verify first, edit the source and run with --modified. Reassess notices and licensing for any changes. To install on hardware you need your own Apple team, unique App and PacketTunnel identifiers, matching Keychain groups and Network Extension profiles. Update IDs and entitlement checks together. Do not reuse the publisher's identifiers or product records.

## Materials and boundaries

- upstream/ includes the pinned source archive. proxy/ contains the original module sources, not a precompiled core. The minimal.py recipe is applied on each build. See changes/ for a reviewable diff of staged changes and the original modified runtime files. No edits to the installed Go distribution are needed.
- apps/ios and scripts/ios/m0 contain the Swift targets, Go bridge and build inputs. crates/ contains the iOS Rust closure. Cargo.toml and Cargo.lock are scoped to those three workspace members. originals/ retains the monorepo manifests for comparison. registry/ includes the locked Cargo index entries and source archives for the iOS build. Dormant cross-platform dependency records may have index metadata only.
- The generated project is not the canonical source. Edit apps/ios/project.yml and regenerate. Final archive verification, App Review, legal approval, storefront availability and actual provisioned installation remain separate. Unsigned rebuilding does not prove byte identity or compatibility with Apple's distribution terms.
