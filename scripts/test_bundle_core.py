"""macOS acceptance: rebuild both targets with a clean offline module cache."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

import bundle_core as core


def check_update_recovery(binary):
    # Use the verified core while it still exists. The test substitutes
    # loopback inbounds and an in-memory proxy backend for privileged changes.
    subprocess.run(
        ["cargo", "test", "--locked", "-p", "orchestrator", "--lib",
         "tun_session::tests::app_update_round_trip_and_rollback", "--", "--ignored", "--exact"],
        cwd=core.ROOT, env=dict(os.environ, NODAL_ROUTE_TEST_SING_BOX=str(binary)), check=True,
    )

    subprocess.run(
        ["cargo", "test", "--locked", "-p", "orchestrator", "--lib",
         "rule_seeds::tests::real_kernel", "--", "--ignored"],
        cwd=core.ROOT, env=dict(os.environ, NODAL_ROUTE_TEST_SING_BOX=str(binary),
                               NR_TEST_BUNDLED_RULES="1"), check=True,
    )


def test_bundle(*, update_recovery=False):
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        kit = work / core.SOURCE
        script = Path("scripts/bundle_core.py")
        for target in ("macos", "windows"):
            extra = ["--kit", kit] if target == "macos" else []
            subprocess.run([sys.executable, "-B", script, target, "--output", work / target, *extra],
                           check=True, cwd=core.ROOT)
            core.verify_notices(work / target)
        mac = work / "macos/sing-box"
        subprocess.run(["codesign", "--verify", "--all-architectures", mac], check=True)
        for arch in ("arm64", "x86_64"):
            subprocess.run(["lipo", mac, "-verify_arch", arch], check=True)
            build = subprocess.check_output(["xcrun", "vtool", "-arch", arch, "-show-build", mac], text=True)
            assert "minos 13.0" in build, build
        assert subprocess.check_output([mac, "version"], text=True).startswith(f"sing-box version {core.VERSION}\n")
        config = work / "check.json"
        config.write_text('{"outbounds":[{"type":"direct"}],"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}')
        subprocess.run([mac, "check", "-c", config], check=True)
        if update_recovery:
            check_update_recovery(mac)
        win = work / "windows/sing-box.exe"
        with win.open("rb") as f:
            f.seek(60)
            f.seek(int.from_bytes(f.read(4), "little"))
            assert f.read(6) == b"PE\0\0\x64\x86"
        offline = work / "offline"
        with zipfile.ZipFile(kit) as archive:
            archive.extractall(offline)
        # Exercise the exact patched sources shipped with the binary.
        subprocess.run(["go", "test", "-mod=readonly", "-race", "-tags", "with_quic,with_clash_api",
                        "-run", "^TestNR", "./dns/transport", "./protocol/hysteria2", "./route/rule", "./experimental/cachefile"],
                       cwd=offline / "source", env=core.go_env(), check=True)
        go = Path(core.go(core.ROOT, core.go_env(), "env", "GOROOT")) / "bin"
        env = dict(os.environ, GOMODCACHE=str(work / "empty-cache"), PATH=f"{go}:{os.environ['PATH']}")
        for target, binary in (("macos", mac), ("windows", win)):
            out = work / ("rebuilt-" + target)
            subprocess.run([sys.executable, "-B", script, target, "--output", out],
                           cwd=offline, env=env, check=True)
            assert core.digest(out / binary.name) == core.digest(binary), f"{target} offline build differs"
        # A dropped dependency, extra entry or missing GPL text must block publication.
        extra_kit = work / "extra-entry.zip"
        extra_kit.write_bytes(kit.read_bytes())
        with zipfile.ZipFile(extra_kit, "a") as archive:
            archive.writestr("unexpected.txt", b"invalid")
        with zipfile.ZipFile(kit, "a") as archive:
            archive.writestr("proxy/unexpected.zip", b"invalid")
        (work / "macos/GPL-3.0.txt").unlink()
        for check, path in [(core.verify_kit, extra_kit), (core.verify_kit, kit),
                            (core.verify_notices, work / "macos")]:
            try:
                check(path)
            except SystemExit:
                continue
            raise AssertionError("Invalid source kit or notices accepted")
        print("Verified both bundled targets, offline rebuilds and rejection of damaged packages")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-update-recovery", action="store_true")
    test_bundle(update_recovery=parser.parse_args().check_update_recovery)
