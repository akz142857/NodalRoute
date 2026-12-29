"""Offline M4 acceptance. No device, system tunnel, signing or publishing."""
from contextlib import ExitStack
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import tempfile

from run import ROOT, HERE, M0, ENV, SDKS, build, compare, verify, run, check, inventory
from run_xray import MATRIX, helpers, mock
from xray_scope import ENV_X, TOOLCHAIN, XRAY, VERSION, stage, ledger, audit_scope, source_kit, rust_scope
import check as store
import sourcekit
import repro
import mpl

OUT = ROOT / "target/ios-xray-mobile"
TAGS = "xray,mobile"
sha = inventory.sha


def prepare(tmp):
    stage(tmp)
    src = tmp / "mobile"
    src.mkdir()
    for path in HERE.glob("*.go"):
        shutil.copyfile(path, src/path.name)
    for name in ("profile.go", "policy.go", "contract.go"):
        body = (M0/name).read_text()
        check(body.count("package libbox") == 1, "shared source changed")
        (src/("shared_"+name)).write_text(body.replace("package libbox", "package main"))
    shutil.copyfile(ROOT/"crates/singbox-compiler/src/ios_profile.json", src/"ios_profile.json")
    for suffix in ("mod", "sum"):
        shutil.copyfile(HERE/("xray."+suffix), src/("go."+suffix))
    with (src/"go.mod").open("a") as module:
        module.write(f"\nreplace {XRAY} => ../source/{XRAY}@{VERSION}\n")
    return src, ["-tags", TAGS]


def validate(tmp, src, opts):
    (tmp/"cases.json").write_text(json.dumps(list(MATRIX)))
    # Do not reuse a live server across the production plane, the legacy
    # per-query resolver, and deliberate authentication failures. Each group
    # gets a fresh process, socket and key. Keep the original deadlines.
    for race in (False, True):
        groups = ([["-run", "^Test(Mobile|Batch)"]] if race else
                  [["-skip", "^TestXray"], ["-run", "^TestXray$"]])
        groups += [["-run","^TestXrayDNSLifecycle$"], ["-run","^TestXrayFailClosed$"]]
        for group in groups:
            with ExitStack() as stack:
                for name in MATRIX:
                    stack.enter_context(mock(tmp, name))
                env = dict(ENV_X, LAB_PROFILES=str(tmp))
                if race:
                    env["GOMAXPROCS"] = "4"
                run("go", "test", *opts, *(["-race"] if race else []), *group, "-parallel=4",
                    "-count=1", "-timeout=360s", "-v", ".", cwd=src, env=env, timeout=400)
    return list(MATRIX)


def notices(tmp, lock):
    rust = json.loads((tmp/"rust-audit.json").read_text())
    docs = dict(rust["notices"])
    allowed = tuple(n+"@"+r["version"]+"/" for n, r in lock.items() if r["compiled"])
    for k, text in json.loads((tmp/"notices.json").read_text()).items():
        if k.startswith(allowed+(TOOLCHAIN+"/",)):
            docs[k] = text
    text = "\n\n".join(name+"\n"+body for name, body in sorted(docs.items()))
    check("Mozilla Public License" in text and "github.com/sagernet/sing-box" not in text,
          "incorrect notices")
    (tmp/"ThirdPartyNotices.txt").write_text(text)
    return mpl.generate(tmp)


def inspect(path):
    data = path.read_bytes()
    for token in (b"github.com/sagernet/sing", b"github.com/xtls/reality", b"gopher-lua",
                  b"proxy/tun.", b"browser_dialer", b"NRLabEcho", b"NRLabDNSStart", b"NRBenchDNS"):
        check(token not in data, "forbidden component "+token.decode())
    for token in (b"shadowsocks_2022", b"proxy/shadowsocks.", b"vless/outbound", b"reality.UClient",
                  b"_NRStartVPN", b"_NRCheckNode", b"_NRMeasureSelected"):
        check(token in data, "missing "+token.decode())
    return dict(bytes=len(data), sha256=sha(data))


def host(tmp):
    ios = ROOT/"apps/ios"
    bridge = tmp/"HostBridge.h"
    bridge.write_text('#include "candidate-macosx.h"\n#include "' +
                      str(ROOT/"crates/ios-bridge/include/NRCompiler.h")+'"\n')
    common = ["xcrun", "swiftc", "-target", SDKS["macosx"][0], "-swift-version", "6",
              "-warnings-as-errors", "-application-extension", "-parse-as-library",
              "-module-cache-path", verify.OUT/"swift-cache", "-import-objc-header", bridge,
              M0/"PacketFlow.swift", M0/"ProbeSupport.swift", M0/"MemorySample.swift",
              tmp/"candidate-macosx.a", "-framework", "Security", "-framework", "CoreFoundation",
              "-framework", "SystemConfiguration", "-lresolv"]
    sources = ["NodeCompiler", "StabilityTrial", "RoutePolicy", "ProfileBackup", "ConnectionState",
               "VPNController", "SessionDiagnostics", "ProfileStore", "Subscription"]
    run(*common, "-D", "NR_M3_CHECKS", *(ios/"NodalRouteApp"/(n+".swift") for n in sources),
        ios/"Shared/ConfigDelivery.swift", ios/"Shared/TunnelHealth.swift",
        M0/"VPNChecks.swift", M0/"ProfileStoreChecks.swift", M0/"Smoke.swift",
        verify.rust_archive("macosx"), "-o", tmp/"smoke")
    run(tmp/"smoke", tmp/"wire.json")
    run(*common, "-O", "-D", "NR_STOP_TIMING", M0/"RecoveryStress.swift", M0/"Soak.swift",
        "-o", tmp/"soak")


def build_inputs(tmp):
    files = {}
    sourcekit.collect_sources(files)
    files.pop("licenses/GPL-3.0.txt")
    for name in list(files):
        if name.startswith("scripts/ios/m0/") and name.endswith(".go") and Path(name).name not in (
                "profile.go", "contract.go", "policy.go"):
            del files[name]
    work = tmp/"rust"
    work.mkdir()
    records = json.loads((tmp/"rust-audit.json").read_text())["components"]
    sourcekit.rust_inputs(files, work, [dict(r, ecosystem="Rust") for r in records])
    for name, value in files.items():
        if name.startswith(("registry/",".cargo/")):
            dest = work/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(value if isinstance(value, bytes) else value.read_bytes())
    return files


def package(tmp, src, lock, files):
    source_kit(tmp, src)
    mpl.verify_package(tmp/mpl.NAME, tmp/"source-review.zip")
    cache = Path(run("go", "env", "GOMODCACHE", env=ENV_X, capture=True))/"cache/download"
    for name, record in lock.items():
        if record["compiled"] and name != XRAY:
            rel = inventory.proxy_base(name, record["version"])
            # A file proxy needs only the locked version here. Some preloaded
            # Go caches omit .info, and origin metadata is not distributable.
            files["modules/"+rel+".info"] = json.dumps({"Version": record["version"]}).encode()
            for ext in [".zip", ".mod"]:
                files["modules/"+rel+ext] = cache/(rel+ext)
    for name in ("repro.py","mpl.py","rebuild_mobile.py","mobile.py","xray_scope.py","run.py","run_xray.py"):
        files["experiments/ios-kernel/"+name] = HERE/name
    for name in ("inventory.py","rights.py","sourcekit.py","check.py"):
        files["scripts/ios/store/"+name] = ROOT/"scripts/ios/store"/name
    for name in ("source-review.zip", "ThirdPartyNotices.txt", "SourceOffer.txt", "product.json", mpl.NAME):
        files[name] = tmp/name
    files["README.txt"] = (
        "Internal unsigned source review. After verifying and extracting this kit, run\n"
        "python3 -B experiments/ios-kernel/rebuild_mobile.py --kit /path/to/kit.zip --sha256 TRUSTED_DIGEST\n"
        "The script unpacks source-review.zip. mobile/ is the assembled Go package.\n"
        "The enclosed modified source/github.com/xtls/xray-core@"+VERSION+
        " is already selected by mobile/go.mod. Build tags xray,mobile, Go "+TOOLCHAIN+
        ", arm64 iOS 17 c-archive with go/mobile syscall overrides from this kit.\n"
        "modules/ contains compiled dependency archives for a file proxy. Cargo registry is offline.\n"
        "XcodeGen apps/ios/project.yml expects target/ios-xray-mobile. No peer inputs, signing or approval.\n"
    ).encode()
    kit = tmp/"NodalRoute-Xray-source.zip"
    sourcekit.write_kit(files, kit)
    return sha(kit.read_bytes())


def main(frozen=None):
    OUT.mkdir(parents=True, exist_ok=True)
    verify.OUT.mkdir(parents=True, exist_ok=True)
    run("xcodegen", "generate", "--spec", "apps/ios/project.yml", cwd=ROOT)
    result = dict(source=store.source_digest(frozen), commit=run("git", "rev-parse", "HEAD", capture=True),
                  go=TOOLCHAIN, rust=run("rustc", "-V", capture=True), soc=run("sysctl", "-n", "machdep.cpu.brand_string", capture=True),
                  macOS=run("sw_vers", "-productVersion", capture=True),
                  xcode=run("xcodebuild", "-version", capture=True), distribution="BLOCKED")
    check(run("go", "env", "GOVERSION", env=ENV_X, capture=True)==TOOLCHAIN, "toolchain drift")
    run("go", "mod", "verify", "-modfile=xray.mod", env=ENV_X)
    with tempfile.TemporaryDirectory(dir=OUT) as directory, ThreadPoolExecutor(max_workers=1) as pool:
        tmp = Path(directory)
        src, opts = prepare(tmp)
        base = tmp/"reference"
        base.mkdir()
        verify.prepare(base, ENV)
        helpers(tmp, base)
        # The two builds temporarily add host-only C entry points. Keep protocol
        # tests in a separate copy and join them before timing or publishing results.
        tests = pool.submit(validate, tmp, shutil.copytree(src, tmp/"tests"), opts)
        run("go", "test", "-tags", verify.TAGS, "-run", "^TestM0(Profile|Transport|Policy)",
            "-count=1", "./mobilecore", cwd=base, env=ENV)
        lock = ledger(tmp, mobile=True)
        result["rustComponents"] = rust_scope(tmp)
        (tmp/"audit.json").write_text(json.dumps(lock, indent=2, sort_keys=True))
        result["mplSHA256"] = notices(tmp, lock)
        files = build_inputs(tmp)

        def audit(src, pkg, options, env, modules, sdk):
            return audit_scope(tmp, lock, env, modules, sdk, src, TAGS)

        product = {}
        for sdk, (_, platform) in SDKS.items():
            if not platform:
                shutil.copyfile(HERE/"testdata/bench_abi.go", src/"bench_abi.go")
                for name, dest in [("baseline", "mobilecore"), ("reference_abi", "cmd/nrm0")]:
                    shutil.copyfile(HERE/"testdata"/(name+".go"), base/dest/"bench.go")
            result[sdk] = {"candidate": build(tmp, src, sdk, True, xray=True, audit=audit, mobile=True),
                           "baseline": build(tmp, base, sdk, False, xray=True, mobile=True)}
            if not platform:
                # Same stack, compiler and peer. Change only the DNS relay in a host-only copy.
                control = shutil.copytree(src, tmp/"piped")
                flow = control/"mobile_flow.go"
                branch = "if datagram && dst.Port() == 53 && p.s.vpn {"
                check(flow.read_text().count(branch)==1, "DNS control drift")
                flow.write_text(flow.read_text().replace(branch, "if false {"))
                build(tmp, control, sdk, True, xray=True, audit=lambda *_: None, mobile=True, label="piped")
                (src/"bench_abi.go").unlink()
                for dest in ("mobilecore", "cmd/nrm0"):
                    (base/dest/"bench.go").unlink()
                host(tmp)
                continue
            rust = repro.rust_library(tmp/"rust", verify.RUST_TARGETS[sdk])
            dest = tmp/sdk
            dest.mkdir()
            for ext, name in [(".a", "libNRMobile.a"), (".h", "NRMobile.h")]:
                shutil.copyfile(tmp/("candidate-"+sdk+ext), dest/name)
            shutil.copyfile(rust, dest/"libnr_ios.a")
            info = product[sdk] = {"archive": inspect(dest/"libNRMobile.a"),
                                  "compiler": sha((dest/"libnr_ios.a").read_bytes())}
            for config in ["Release" if sdk=="iphoneos" else "Debug", "Store"]:
                verify.build_app(sdk, platform, config, "iOS" if sdk=="iphoneos" else "iOS Simulator", mobile=tmp)
            app = tmp/f"Derived/Build/Products/Store-{sdk}/NodalRoute.app"
            info.update(store.inspect(sdk, tmp))
            info["app"] = inspect(app/"NodalRoute")
            info["extension"] = inspect(app/"PlugIns/PacketTunnel.appex/PacketTunnel")
            check(all(item["reasons"] for categories in info["privacy"].values()
                      for item in categories.values()), "uncovered privacy import")
        (tmp/"product.json").write_text(json.dumps(product, sort_keys=True, indent=2))
        result["kitSHA256"] = package(tmp, src, lock, files)
        result["cases"] = tests.result()
        for name, args in [("recovery", ["recover", "1000"]), ("soak", ["60", "2"])]:
            log = run(tmp/"soak", *args, capture=True, timeout=180)
            check(name+" passed" in log, "incomplete stability run")
            result[name] = log.splitlines()
            print(log.splitlines()[-1])
        # Keep only host executables, never profiles, peer keys or certificates.
        tools = OUT/"measurement-tools"
        tools.mkdir(exist_ok=True)
        result["measurementTools"] = {}
        for tool in ("peer","compile","baseline-macosx","piped-macosx","candidate-macosx"):
            result["measurementTools"][tool] = sha((tmp/tool).read_bytes())
            (tmp/tool).replace(tools/tool)
        check(result["source"] == store.source_digest(frozen), "source changed during validation")
        (tmp/"results.json").write_text(json.dumps(result, sort_keys=True, indent=2))
        for sdk in ["iphoneos","iphonesimulator"]:
            (OUT/sdk).mkdir(exist_ok=True)
            for file in (tmp/sdk).iterdir():
                file.replace(OUT/sdk/file.name)
            src_app = tmp/f"Derived/Build/Products/Store-{sdk}/NodalRoute.app"
            # Keep verified unsigned bundles together without Xcode's caches.
            shutil.make_archive(str(OUT/("Store-"+sdk)), "zip", src_app.parent, src_app.name)
        for name in ["NodalRoute-Xray-source.zip","audit.json","rust-audit.json","product.json",
                     "ThirdPartyNotices.txt","SourceOffer.txt","mobile.patch",mpl.NAME,"results.json"]:
            (tmp/name).replace(OUT/name)
        print("Mobile review complete. Distribution BLOCKED.")


def measure():
    # Performance is a separate acceptance step, so a lost datagram never
    # forces a new signed-off build or silently drops an incomplete sample.
    path = OUT/"results.json"
    before = path.read_bytes()
    result = json.loads(before)
    with tempfile.TemporaryDirectory(dir=OUT) as name:
        tmp = Path(name)
        for tool in ("peer","compile","baseline-macosx","piped-macosx","candidate-macosx"):
            shutil.copy2(OUT/"measurement-tools"/tool, tmp/tool)
            check(sha((tmp/tool).read_bytes()) == result["measurementTools"][tool], "stale DNS harness")
        result["remoteDNS"] = compare(tmp, dns_peer=mock)
        result["benchmark"] = compare(tmp)
        check(before == path.read_bytes(), "candidate changed during measurement")
        (tmp/"results.json").write_text(json.dumps(result, sort_keys=True, indent=2))
        (tmp/"results.json").replace(path)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measure-only", action="store_true")
    if not parser.parse_args().measure_only:
        main()
    measure()
