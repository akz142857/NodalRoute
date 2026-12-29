"""M0 packet-flow checks with an isolated loopback SS2022 peer. Run from the NodalRoute checkout on Apple Silicon."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import minimal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / "target/ios-m0"
ARCHIVE = ROOT / "target/sing-box-cache/sing-box-1.14.9.tar.gz"
DIGEST = "04cbbccd0efe6637527e0f2a0843b0f74ef02c3c50283fc8aadaa57298044389"
TAGS = "with_gvisor,with_low_memory,with_utls"
GO = "go1.26.11"


def run(*cmd, env=None, capture=False):
    result = subprocess.run(cmd, check=True, env=env, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else None


def prepare(src, env):
    if not ARCHIVE.is_file() or hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit(f"Missing or unexpected upstream source: {ARCHIVE.name}. See docs/ios/M0-PACKET-FLOW.md")
    run("tar", "-xf", ARCHIVE, "--strip-components", "1", "-C", src)
    minimal.stage(src, env)


def build(src, env, sdk, triple, expected, soak=0, delay=100, recovery=0, inspect_release=False):
    print(f"Building {sdk} {triple}", flush=True)
    sdk_path = run("xcrun", "--sdk", sdk, "--show-sdk-path", capture=True)
    flags = f'-isysroot "{sdk_path}" -target {triple} -fapplication-extension'
    host = sdk == "macosx"
    env = dict(env, SDKROOT=sdk_path, GOARCH="arm64", GOOS="darwin" if host else "ios",
               CC=run("xcrun", "--sdk", sdk, "-f", "clang", capture=True),
               CGO_CFLAGS=flags, CGO_LDFLAGS=flags)
    if inspect_release:
        if not host or not recovery:
            raise ValueError("Release measurements require the standalone macOS recovery fixture")
        shutil.copyfile(HERE / "release_probe.go", src / "cmd/nrm0/release_probe.go")
    if not host:
        minimal.disable_process_exec(src, env)
    deps = set(run("go", "list", "-tags", TAGS, "-deps", "./cmd/nrm0", env=env, capture=True).splitlines())
    unwanted = deps & {"os/exec", "github.com/sagernet/sing-box/internal/m0peer", "net/http/pprof", "runtime/pprof", "github.com/sagernet/sing/common/shell",
                       "github.com/sagernet/sing-box/transport/v2ray", "google.golang.org/grpc",
                       "github.com/sagernet/sing-box/experimental/libbox",
                       "github.com/sagernet/sing-box/dns/transport/local",
                       "github.com/sagernet/sing-box/dns/transport/local/systemconfig",
                       "github.com/sagernet/sing-box/service/powerreport"}
    if unwanted:
        raise SystemExit(f"Unexpected mobile dependencies: {sorted(unwanted)}")
    archive = src / f"{sdk}.a"
    run("go", "build", "-tags", TAGS, "-buildmode=c-archive", "-o", archive, "./cmd/nrm0", env=env)
    mods = run("go", "list", "-tags", TAGS, "-deps", "-f",
               "{{with .Module}}{{.Path}} {{.Version}}{{end}}", "./cmd/nrm0", env=env, capture=True)
    modules = sorted(set(line.strip() for line in mods.splitlines() if line.strip()))
    (OUT / f"{sdk}-modules.txt").write_text("\n".join(modules) + "\n")
    header = archive.with_suffix(".h")
    if host:
        header = src / "HostBridge.h"
        header.write_text(f'#include "macosx.h"\n#include "{ROOT}/crates/ios-bridge/include/NRCompiler.h"\n')
    swift = ["xcrun", "--sdk", sdk, "swiftc", "-sdk", sdk_path, "-target", triple,
             "-swift-version", "6", "-warnings-as-errors", "-application-extension",
             "-module-cache-path", OUT / "swift-cache", "-import-objc-header", header,
             HERE / "PacketFlow.swift", HERE / "ProbeSupport.swift", HERE / "MemorySample.swift", archive, "-framework", "Security", "-framework", "CoreFoundation",
             "-framework", "SystemConfiguration", "-lresolv"]
    if host and (soak or recovery):
        program = src / "Soak"
        if inspect_release:
            swift.extend(["-D", "NR_RELEASE_PROBE", HERE / "ReleaseProbe.swift"])
        swift.extend(["-D", "NR_FLOW_TIMING" if soak else "NR_STOP_TIMING"])
        run(*swift, "-O", "-parse-as-library", HERE / "Soak.swift", HERE / "RecoveryStress.swift", "-o", program, env=env)
        arguments = ["recover", str(recovery)] if recovery else [str(soak), str(delay)]
        subprocess.run([program, *arguments], env=env, check=True, timeout=60 + (min(recovery * 2, 900) or soak))
        return
    if host:
        smoke = src / "Smoke"
        run(*swift, "-D", "NR_M3_CHECKS", ROOT / "apps/ios/NodalRouteApp/NodeCompiler.swift",
            ROOT / "apps/ios/NodalRouteApp/StabilityTrial.swift",
            ROOT / "apps/ios/Shared/ConfigDelivery.swift", ROOT / "apps/ios/Shared/TunnelHealth.swift",
            ROOT / "apps/ios/NodalRouteApp/RoutePolicy.swift", ROOT / "apps/ios/NodalRouteApp/ProfileBackup.swift",
            ROOT / "apps/ios/NodalRouteApp/ConnectionState.swift",
            ROOT / "apps/ios/NodalRouteApp/VPNController.swift", ROOT / "apps/ios/NodalRouteApp/SessionDiagnostics.swift",
            HERE / "VPNChecks.swift",
            ROOT / "apps/ios/NodalRouteApp/ProfileStore.swift", ROOT / "apps/ios/NodalRouteApp/Subscription.swift", HERE / "ProfileStoreChecks.swift",
            rust_archive(sdk), "-parse-as-library", HERE / "Smoke.swift", "-o", smoke, env=env)
        wire = src / "dns-wire.json"
        run(smoke, wire, env=env)
        run("go", "test", "-tags", TAGS, "-v", "-count=1", "-run", "^Test(M0RemoteDualStack|M1TLSLocal|M1Selected)$",
            "./mobilecore", env=dict(env, NR_SWIFT_COMPILER=str(smoke)))
        run("go", "test", "-v", "-count=1", "./internal/m0peer",
            env=dict(env, NR_DNS_WIRE=str(wire)))
        return
    product = src / f"{sdk}.dylib"
    run(*swift, "-emit-library", "-module-name", "FlowCheck", "-Xlinker", "-dead_strip",
        "-Xlinker", "-no_adhoc_codesign", "-o", product, env=env)
    check_dynamic_lookups(archive)
    check_kernel_imports(run("xcrun", "nm", "-u", archive, capture=True).splitlines())
    check_binary(product, expected, sdk, ("(*m0Platform).OpenInterface", "PacketPump"))
    print(f"{expected} link OK, {len(modules)} modules, restricted imports absent", flush=True)


def check_dynamic_lookups(product):
    data = product.read_bytes()
    private = b"nw_connection_create_with_connected_socket_and_parameters"
    for marker in (private, private[::-1], b"/var/run/mDNSResponder", b"DNSSD_UDS_PATH", b"apple-private-tls", b"box_apple_tls_", b"NRInspectHeap"):
        if marker in data:
            raise SystemExit(f"{product.name}: unexpected diagnostic or restricted backend: {marker!r}")

    if b"_dlsym" not in data:
        return
    # Only the app links Rust std. Its Darwin version fallback dynamically
    # resolves CoreFoundation plist functions. Clang has a similar OS check.
    # Keep the exact call sites (apart from Rust crate hashes) under review.
    if product.name != "NodalRoute":
        raise SystemExit(f"Unexpected dlsym reference in {product.name}")
    caller = None
    callers = set()
    with subprocess.Popen(["xcrun", "otool", "-tvV", product], stdout=subprocess.PIPE) as tool:
        for line in tool.stdout:
            if line.rstrip().endswith(b":"):
                caller = line.strip()
            if b"symbol stub for: _dlsym" in line:
                callers.add(caller)
        normalized = {re.sub(rb"Cs[0-9a-zA-Z]+_", b"Cs_", name) for name in callers}
        reviewed = {
            b"__initializeAvailabilityCheck:",
            b"__RNvNtNtNtCs_3std3sys16platform_version6darwin14lookup_version:",
            b"__RNvNtNtNtCs_3std3sys16platform_version6darwin18string_version_key:",
            b"__RINvNtCs_4core3ptr13drop_in_placeINtNtNtNtCs_3std3sys16platform_version6darwin8DeferredNCNvBJ_18string_version_key0EEBP_:",
        }
        if tool.wait() or not normalized or normalized - reviewed:
            raise SystemExit(f"Review dlsym callers in {product.name}: {normalized - reviewed}")
    print("SwiftUI host: dlsym calls limited to reviewed OS version checks", flush=True)


METADATA = {"_stat", "_lstat", "_fstat", "_fstatat", "_getattrlist", "_getattrlistat",
            "_getattrlistbulk", "_fgetattrlist", "_getdirentriesattr", "_getattrlistatx"}
DISK_SPACE = {"_statfs", "_fstatfs", "_statvfs", "_fstatvfs", "_getfsstat", "_getmntinfo"}


def privacy_imports(lines):
    # nm formats differ between final Mach-O files and archive members.
    return {line.split()[-1].split("$", 1)[0] for line in lines if line.strip()}


def check_kernel_imports(lines):
    symbols = privacy_imports(lines)
    unwanted = symbols & (METADATA | DISK_SPACE)
    if unwanted:
        raise ValueError("Unexpected file metadata in mobile kernel: " + ", ".join(sorted(unwanted)))


def check_binary(product, expected, label, extra=()):
    check_dynamic_lookups(product)
    info = run("xcrun", "vtool", "-show-build", product, capture=True)
    fields = [line.split() for line in info.splitlines()]
    if ["platform", expected] not in fields or ["minos", "17.0"] not in fields:
        raise SystemExit("Unexpected Apple platform or minimum OS")
    symbols = run("xcrun", "nm", product, capture=True)
    for required in ("_NRM0Start", "_NRM0StartRemote", "_NRStartSelected", "_NRStartVPN", "_NRM0Send", "_NRM0Receive", "_NRM0Stop",
                     "$_NEPacket", *extra):
        if required not in symbols:
            raise SystemExit(f"Missing {required}")
    for forbidden in ("NRInspectHeap", "GetTunnelFileDescriptor", "getTunnelName", ".OpenTun",
                      "(*platformInterfaceWrapper).OpenInterface", "_proc_pid_rusage", "$_UIDevice",
                      "_fork", "_execve", "_posix_spawn", "_proc_regionfilename", "_mach_vm_region", "flushDNSCache", "dscacheutil"):
        if forbidden in symbols:
            raise SystemExit(f"Unexpected dependency: {forbidden}")
    imports = run("xcrun", "nm", "-u", product, capture=True).splitlines()
    if product.name != "NodalRoute":
        check_kernel_imports(imports)
    (OUT / f"{label}-imports.txt").write_text("\n".join(imports) + "\n")


def build_app(sdk, expected, configuration, destination, *, mobile=None, root=ROOT):
    project = root / "apps/ios"
    # Preserve the reference build explicitly. Never combine Xray and legacy notices.
    libraries = mobile or OUT
    notices = mobile or ROOT / "target/ios-store"
    derived = libraries / "Derived"
    flags = ["NR_XRAY=NO"]
    if mobile:
        # DerivedData contains precompiled modules that dsymutil must still open.
        # Only remap first-party source directories, never the SDK module cache.
        maps = " ".join(f'-file-prefix-map "{root/folder}=/nr/{folder}"' for folder in ("apps", "scripts"))
        flags = ["NR_XRAY=YES", "SWIFT_COMPILATION_MODE=wholemodule",
                 f"OTHER_SWIFT_FLAGS=$(inherited) {maps}"]
    if mobile and configuration == "Store":
        # Exclude host-only debug records at link time. Even after strip -S
        # their variable string-table lengths can affect the linker's LC_UUID.
        # Scope to unsigned verification, never change archive symbolication.
        flags += ["OTHER_LDFLAGS=$(inherited) -Wl,-S", "GCC_GENERATE_DEBUGGING_SYMBOLS=NO",
                  "DEBUG_INFORMATION_FORMAT=", "SWIFT_SERIALIZE_DEBUGGING_OPTIONS=NO"]
    run("xcodebuild", "-quiet", "-jobs", "2", "-project", project / "NodalRoute.xcodeproj", "-scheme", "NodalRoute",
        "-configuration", configuration, "-sdk", sdk, "-destination", f"generic/platform={destination}",
        "-derivedDataPath", derived, f"NR_MOBILE_DIR={libraries / sdk}", f"NR_NOTICE_DIR={notices}", "CODE_SIGNING_ALLOWED=NO", "ARCHS=arm64", *flags, "build",
        env=dict(os.environ, ZERO_AR_DATE="1", SOURCE_DATE_EPOCH="946684800", SWIFT_DETERMINISTIC_HASHING="1") if mobile else None)
    app = derived / f"Build/Products/{configuration}-{sdk}/NodalRoute.app"
    plugin = app / "PlugIns/PacketTunnel.appex"
    metadata = plistlib.loads((app / "Info.plist").read_bytes())
    extension = plistlib.loads((plugin / "Info.plist").read_bytes())
    if (extension["CFBundleIdentifier"] != metadata["CFBundleIdentifier"] + ".PacketTunnel"
            or extension["CFBundleVersion"] != metadata["CFBundleVersion"]
            or extension["NSExtension"] != {
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
                "NSExtensionPrincipalClass": "PacketTunnel.PacketTunnelProvider"}):
        raise SystemExit("Unexpected embedded provider metadata")
    store = configuration == "Store"
    if store and mobile:
        # Strip any remaining debug records before checking the real products.
        for binary in (app/"NodalRoute", plugin/"PacketTunnel"):
            run("xcrun", "strip", "-S", binary)
            if os.fsencode(root) in binary.read_bytes():
                raise SystemExit("Store executable contains a build path")
    bundle = "com.claycosmos.nodalroute.ios" + ("" if store else ".m0")
    group = "com.claycosmos.nodalroute.ios." + ("store." if store else "") + "delivery"
    if metadata["CFBundleIdentifier"] != bundle:
        raise SystemExit("Unexpected app identity")
    for info in (metadata, extension):
        if not info["NRDeliveryGroup"].endswith(group) or not info["NRPrivateGroup"].endswith(info["CFBundleIdentifier"]):
            raise SystemExit("Unexpected Keychain access group")
    for name in ("NodalRoute", "PacketTunnel"):
        entitlements = plistlib.loads((project / f"{name}.entitlements").read_bytes())
        if entitlements != {"com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
                            "keychain-access-groups": ["$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)",
                                                       "$(AppIdentifierPrefix)$(NR_DELIVERY)"]}:
            raise SystemExit(f"Unexpected requested entitlements: {name}")
    check_binary(app / "NodalRoute", expected, sdk + "-app", ("_nr_ios_compile", "_nr_ios_catalog", "_nr_ios_extract", "_nr_ios_policy", "_NRCheckNode", "_NRReserveLatency", "_NRCancelLatency", "_NRMeasureSelected"))
    if "_nr_ios_" in run("xcrun", "nm", plugin / "PacketTunnel", capture=True):
        raise SystemExit("Rust compiler linked into the extension")
    if configuration != "Debug" and any(marker in (app / "NodalRoute").read_bytes()
                                          for marker in (b"m3.trial.1", b"/.well-known/nodalroute")):
        raise SystemExit("Device trial code in production app")
    check_binary(plugin / "PacketTunnel", expected, sdk + "-extension",
                 ("$_NEPacketTunnelProvider", "PacketTunnelProviderC"))
    print(f"{sdk} {configuration}: unsigned app and embedded provider checks passed", flush=True)


RUST_TARGETS = {"macosx": "aarch64-apple-darwin", "iphoneos": "aarch64-apple-ios",
                "iphonesimulator": "aarch64-apple-ios-sim"}


def rust_archive(sdk):
    return ROOT / "target" / RUST_TARGETS[sdk] / "release/libnr_ios.a"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true",
                        help="allow verified upstream source and locked Go dependency downloads")
    parser.add_argument("--apps", action="store_true", help="also build and check unsigned App and Extension")
    parser.add_argument("--soak-seconds", type=int, help="Run only the macOS packet pump endurance fixture")
    parser.add_argument("--delay-ms", type=int, help="Pause after each batch of eight replies (default 100)")
    parser.add_argument("--recovery-cycles", type=int, help="Alternate packet pump failures and verified restarts")
    parser.add_argument("--inspect-release", action="store_true",
                        help="Measure post-stop heap and native memory in a host-only recovery run")
    args = parser.parse_args()
    if args.inspect_release and args.recovery_cycles is None:
        parser.error("--inspect-release requires --recovery-cycles")
    if args.delay_ms is not None and (args.soak_seconds is None or not 1 <= args.delay_ms <= 1000):
        parser.error("--delay-ms 1..1000 requires --soak-seconds")
    if args.recovery_cycles is not None and (args.apps or args.fetch or args.soak_seconds is not None
                                              or not 1 <= args.recovery_cycles <= 50000):
        parser.error("use --recovery-cycles 1..50000 alone")
    if args.soak_seconds is not None and (args.apps or args.fetch or not 1 <= args.soak_seconds <= 86400):
        parser.error("use --soak-seconds 1..86400 alone")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("Requires Apple Silicon, Xcode and the cached Go toolchain")
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN=GO, GOPROXY="off",
               GOCACHE=str(OUT / "go-cache"), CGO_ENABLED="1", GOFLAGS="-mod=readonly -buildvcs=false -trimpath")
    if args.soak_seconds or args.recovery_cycles:
        with tempfile.TemporaryDirectory(dir=OUT, prefix="soak-") as directory:
            src = Path(directory)
            prepare(src, env)
            try:
                os.chdir(src)
                build(src, env, "macosx", "arm64-apple-macos13.0", None, soak=args.soak_seconds or 0,
                      delay=args.delay_ms or 100, recovery=args.recovery_cycles or 0, inspect_release=args.inspect_release)
            finally:
                os.chdir(ROOT)
        return
    if args.fetch:
        sys.path.insert(0, str(ROOT / "scripts"))
        import bundle_core
        if bundle_core.SHA256 != DIGEST or bundle_core.UPSTREAM != ARCHIVE.name:
            raise SystemExit("Desktop source pin changed. Reassess M0 before fetching.")
        bundle_core.fetch()
        env.update(GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org")
    cargo = ["cargo", "build", "--manifest-path", ROOT / "Cargo.toml", "--locked",
             "--target-dir", ROOT / "target", "--release", "-p", "ios-bridge"]
    if not args.fetch:
        cargo.append("--offline")
    for target in RUST_TARGETS.values():
        cargo.extend(["--target", target])
    run(*cargo, env=dict(os.environ, IPHONEOS_DEPLOYMENT_TARGET="17.0"))
    run(sys.executable, "-B", HERE / "device_test.py")
    run(sys.executable, "-B", HERE / "stability_report_test.py")
    run("xcodebuild", "-version")
    run("go", "version", env=env)
    with tempfile.TemporaryDirectory(dir=OUT, prefix="flow-") as directory:
        src = Path(directory)
        prepare(src, env)
        os.chdir(src)
        try:
            run("go", "test", "-race", "-tags", TAGS, "-run", "^Test(M0|M1Selected)", "-count=3",
                "-timeout=120s", "-v", "./mobilecore", env=env)
            run("go", "build", "-o", OUT / "m0peer", "./cmd/m0peer", env=env)
            build(src, env, "macosx", "arm64-apple-macos13.0", None)
            build(src, env, "iphoneos", "arm64-apple-ios17.0", "IOS")
            build(src, env, "iphonesimulator", "arm64-apple-ios17.0-simulator", "IOSSIMULATOR")
        finally:
            os.chdir(ROOT)
        for sdk in ("iphoneos", "iphonesimulator"):
            dest = OUT / sdk
            dest.mkdir(exist_ok=True)
            shutil.copyfile(rust_archive(sdk), dest / "libnr_ios.a")
            for suffix, name in (("a", "libNRMobile.a"), ("h", "NRMobile.h")):
                os.replace(src / f"{sdk}.{suffix}", dest / name)
    if args.apps:
        build_app("iphoneos", "IOS", "Release", "iOS")
        build_app("iphonesimulator", "IOSSIMULATOR", "Debug", "iOS Simulator")
    print("M0 host and loopback checks passed. No live system flow or distribution check.")


if __name__ == "__main__":
    main()
