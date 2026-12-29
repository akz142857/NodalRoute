"""Verify and rebuild a trusted local M4 source kit without signing or publishing."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

from run import ROOT, HERE, SDKS, run, verify, check, inventory
from xray_scope import XRAY, VERSION, ENV_X, TOOLCHAIN
import sourcekit
import repro
import mpl

OUT = ROOT / "target/ios-xray-mobile"


def rebuild(kit, expected):
    check(inventory.sha(kit.read_bytes()) == expected, "source kit digest mismatch")
    entries = sourcekit.verify_kit(kit)
    # Check the live driver and build helpers against the reviewed kit before executing them.
    for path in (Path(__file__).resolve(), HERE/"run.py", HERE/"repro.py", HERE/"mobile.py",
                 HERE/"mpl.py", HERE/"xray_scope.py", ROOT/"scripts/ios/m0/verify.py",
                 ROOT/"scripts/ios/m0/minimal.py"):
        check(entries.get(str(path.relative_to(ROOT))) == inventory.sha(path.read_bytes()), "rebuild driver changed")
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        with zipfile.ZipFile(kit) as z:
            z.extractall(work)
        with zipfile.ZipFile(work/"source-review.zip") as z:
            check(all(sourcekit.safe(k) for k in z.namelist()), "unsafe review source path")
            z.extractall(work)
        public_hash = mpl.verify_package(work/mpl.NAME,work/"source-review.zip")
        mobile = work/"mobile"
        module = mobile/"go.mod"
        check(f"replace {XRAY} => ../source/{XRAY}@{VERSION}" in module.read_text(), "Xray replacement drift")
        sdk = run("xcrun", "--sdk", "iphoneos", "--show-sdk-path", capture=True)
        flags = f'-isysroot "{sdk}" -target {SDKS["iphoneos"][0]} -fapplication-extension'
        env = dict(ENV_X, GOOS="ios", GOARCH="arm64", SDKROOT=sdk,
                   CC=run("xcrun", "--sdk", "iphoneos", "-f", "clang", capture=True),
                   CGO_CFLAGS=flags, CGO_LDFLAGS=flags)
        check(run("go", "env", "GOVERSION", env=env, capture=True) == TOOLCHAIN, "wrong Go")
        verify.minimal.disable_process_exec(work, env)
        for path in (work/"go/mobile").iterdir():
            check(path.read_bytes() == (work/"ios-go/src/syscall"/path.name).read_bytes(), "toolchain drift")
        env = repro.environment(env)
        env.update(GOPROXY=(work/"modules").as_uri(), GOMODCACHE=str(work/"gomodcache"),
                   GOSUMDB="off", GOTOOLCHAIN="local", GOCACHE=str(work/"go-cache"))
        go = work/"candidate-iphoneos.a"
        run("go", "build", "-tags", "xray,mobile", *repro.GO_LINK, "-buildmode=c-archive", "-o", go, ".",
            cwd=mobile, env=env)
        verify.check_dynamic_lookups(go)
        verify.check_kernel_imports(run("xcrun", "nm", "-u", go, capture=True).splitlines())
        product = json.loads((work/"product.json").read_text())["iphoneos"]
        go_hash = inventory.sha(go.read_bytes())
        go_equal = go_hash == product["archive"]["sha256"]
        target = verify.RUST_TARGETS["iphoneos"]
        rust = repro.rust_library(work, target)
        rust_hash = inventory.sha(rust.read_bytes())
        dest = work/"target/ios-xray-mobile/iphoneos"
        dest.mkdir(parents=True)
        for path, name in [(go,"libNRMobile.a"),(go.with_suffix(".h"),"NRMobile.h"),(rust,"libnr_ios.a")]:
            shutil.copyfile(path, dest/name)
        for name in ["ThirdPartyNotices.txt","SourceOffer.txt",mpl.NAME]:
            shutil.copyfile(work/name, dest.parent/name)
        run("xcodegen", "generate", "--spec", "apps/ios/project.yml", cwd=work)
        verify.OUT.mkdir(exist_ok=True, parents=True)
        verify.build_app("iphoneos","IOS","Store","iOS", mobile=dest.parent, root=work)
        app = dest.parent/"Derived/Build/Products/Store-iphoneos/NodalRoute.app"
        check(inventory.sha((app/mpl.NAME).read_bytes())==public_hash, "rebuilt offer mismatch")
        report = dict(entries=len(entries), kitSHA256=expected, mplSHA256=public_hash,
                      goSHA256=go_hash, rustSHA256=rust_hash, goIdentical=go_equal,
                      rustIdentical=rust_hash==product["compiler"])
        for binary, label in [(app/"NodalRoute","app"),(app/"PlugIns/PacketTunnel.appex/PacketTunnel","extension")]:
            verify.check_binary(binary,"IOS","rebuild-"+label,("_NRCheckNode",))
            from mobile import inspect
            report[label] = inspect(binary)
            report[label]["identical"] = report[label]["sha256"] == product[label]["sha256"]
        report["identical"] = all((go_equal,report["rustIdentical"],report["app"]["identical"],
                                   report["extension"]["identical"]))
        if not report["identical"]:
            debug = OUT/"rebuild-diff"
            debug.mkdir(exist_ok=True)
            for path in (go,rust,app/"NodalRoute",app/"PlugIns/PacketTunnel.appex/PacketTunnel"):
                shutil.copyfile(path,debug/path.name)
        return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kit", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if bool(args.kit) != bool(args.sha256):
        parser.error("specify both --kit and --sha256")
    OUT.mkdir(parents=True, exist_ok=True)
    expected = args.sha256 or json.loads((OUT/"results.json").read_text())["kitSHA256"]
    report = rebuild(args.kit or OUT/"NodalRoute-Xray-source.zip", expected)
    (OUT/"rebuild.json").write_text(json.dumps(report, indent=2, sort_keys=True))
    print(json.dumps(report))
    check(report["identical"], "unsigned rebuild differs")
