"""Offline developer checks for the iOS profile editor. No device or distribution steps."""
from pathlib import Path
import shutil
import subprocess
import tempfile

from mobile import ENV_X, ROOT, SDKS, host, prepare, run, verify, ledger, audit_scope, TAGS, repro

DEV = ROOT / "target/ios-local-dev"


def main():
    DEV.mkdir(parents=True, exist_ok=True)
    verify.OUT.mkdir(parents=True, exist_ok=True)
    targets = ["macosx", "iphoneos", "iphonesimulator"]
    args = [arg for sdk in targets for arg in ("--target", verify.RUST_TARGETS[sdk])]
    run("cargo", "build", "--locked", "--offline", "--release", "-p", "ios-bridge", *args, cwd=ROOT)
    run("xcodegen", "generate", "--spec", "apps/ios/project.yml", cwd=ROOT)
    with tempfile.TemporaryDirectory(dir=DEV) as directory:
        tmp = Path(directory)
        src, opts = prepare(tmp)
        run("go", "test", *opts, "-run", "^Test(ProfileInsights|MobileDNSDatagrams)$",
            "-count=1", ".", cwd=src, env=ENV_X)
        lock = ledger(tmp, mobile=True)
        for platform in targets:
            sdk = run("xcrun", "--sdk", platform, "--show-sdk-path", capture=True)
            flags = f'-isysroot "{sdk}" -target {SDKS[platform][0]} -fapplication-extension'
            mobile = platform != "macosx"
            env = dict(ENV_X, SDKROOT=sdk, GOARCH="arm64", GOOS="ios" if mobile else "darwin",
                       CC=run("xcrun", "--sdk", platform, "-f", "clang", capture=True),
                       CGO_CFLAGS=flags, CGO_LDFLAGS=flags)
            if mobile:
                verify.minimal.disable_process_exec(tmp, env)
                env = repro.environment(env)
            rows = run("go", "list", *opts, "-deps", "-f",
                       '{{with .Module}}{{.Path}} {{.Version}} {{if .Replace}}replace{{end}}{{end}}',
                       ".", cwd=src, env=env, capture=True)
            modules = sorted(set(line.strip() for line in rows.splitlines() if line.strip()))
            audit_scope(tmp, lock, env, modules, platform, src, TAGS)
            out = tmp / ("NRMobile.a" if mobile else "candidate-macosx.a")
            run("go", "build", *opts, *(repro.GO_LINK if mobile else []),
                "-buildmode=c-archive", "-o", out, ".", cwd=src, env=env)
            if mobile:
                directory = DEV / platform
                directory.mkdir(exist_ok=True)
                shutil.copyfile(out, directory / "libNRMobile.a")
                shutil.copyfile(out.with_suffix(".h"), directory / "NRMobile.h")
                shutil.copyfile(verify.rust_archive(platform), directory / "libnr_ios.a")
            print(platform, "compiled and checked", flush=True)
        host(tmp)
        run("cargo", "build", "--offline", "--locked", "-p", "sync-backup", "--example", "ios_fixture", cwd=ROOT)
        fixture = ROOT / "target/debug/examples/ios_fixture"
        original = subprocess.check_output([fixture, "generate"], timeout=20)
        transfer = subprocess.check_output([tmp / "smoke", "--desktop-interop"], input=original, timeout=20)
        subprocess.run([fixture, "verify"], input=transfer, check=True, timeout=20)


if __name__ == "__main__":
    main()
