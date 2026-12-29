"""Runs from the extracted kit only. No Apple account, network fetch or installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def check_inputs(folder):
    entries = json.loads((folder/"manifest.json").read_text())
    for name, digest in entries.items():
        path = folder/name
        if (not path.is_file() or path.is_symlink() or folder not in path.resolve().parents
                or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise ValueError("Source manifest mismatch: " + name)


def run(*args, **kwargs):
    subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--modified", action="store_true", help="rebuild your own edits to a verified kit")
    args = parser.parse_args()
    if not args.modified:
        check_inputs(ROOT)
    sys.path.insert(0, str(ROOT/"scripts/ios/m0"))
    import verify
    info = json.loads((ROOT/"build.json").read_text())
    go = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True,
              env=dict(os.environ, GOTOOLCHAIN=info["go"], GOENV="off", GOPROXY="off", GOWORK="off")).strip())
    if (go/"VERSION").read_text().splitlines()[0] != info["go"]:
        raise RuntimeError("Install " + info["go"] + " first")
    out = ROOT/"target"
    out.mkdir(exist_ok=True)
    os.environ.update(CARGO_HOME=str(out/"cargo"), CARGO_NET_OFFLINE="true",
                      GOTOOLCHAIN="local", GOWORK="off", GOENV="off", CGO_ENABLED="1",
                      GOPATH=str(out/"go"), GOCACHE=str(out/"go-cache"), GOMODCACHE=str(out/"go/pkg/mod"),
                      PATH=str(go/"bin")+os.pathsep+os.environ["PATH"],
                      GOPROXY=(ROOT/"proxy").as_uri(), GOFLAGS="-mod=readonly -buildvcs=false -trimpath")
    os.environ.pop("GOROOT", None)
    run("cargo", "build", "--frozen", "--release", "-p", "ios-bridge", "--target", "aarch64-apple-ios",
        "--target-dir", out, env=dict(os.environ, IPHONEOS_DEPLOYMENT_TARGET="17.0"))
    verify.ARCHIVE = ROOT/"upstream"/verify.ARCHIVE.name
    with tempfile.TemporaryDirectory(dir=out) as work:
        source = Path(work)
        env = os.environ.copy()
        verify.prepare(source, env)
        verify.OUT.mkdir(exist_ok=True)
        os.chdir(source)
        try:
            verify.build(source, env, "iphoneos", "arm64-apple-ios17.0", "IOS")
        finally:
            os.chdir(ROOT)
        if not args.modified and (verify.OUT/"iphoneos-modules.txt").read_text().splitlines() != info["modules"]:
            raise ValueError("Go module closure changed")
        dest = verify.OUT/"iphoneos"
        dest.mkdir(exist_ok=True)
        shutil.copyfile(verify.rust_archive("iphoneos"), dest/"libnr_ios.a")
        shutil.copyfile(source/"iphoneos.a", dest/"libNRMobile.a")
        shutil.copyfile(source/"iphoneos.h", dest/"NRMobile.h")
    (out/"ios-store").mkdir(exist_ok=True)
    for name in ("ThirdPartyNotices.txt", "SourceOffer.txt"):
        shutil.copyfile(ROOT/name, out/"ios-store"/name)
    run("xcodegen", "generate", "--spec", "apps/ios/project.yml")
    verify.build_app("iphoneos", "IOS", "Store", "iOS")
    print("Rebuilt unsigned Store app and embedded provider")


if __name__ == "__main__":
    main()
