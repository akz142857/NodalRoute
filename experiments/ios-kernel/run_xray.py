"""Local Xray outbound gate. Never installs, signs, publishes or changes network settings."""
import base64
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import select
import shutil
import statistics
import subprocess
import tempfile

from run import ROOT, HERE, ENV, SDKS, build, compare, verify, run, check, inventory
from xray_scope import ENV_X, TOOLCHAIN, stage, ledger, audit_scope, source_kit, rust_scope

OUT = ROOT / "target/ios-xray"
MATRIX = {
    "trojan-tcp": ("trojan", "tcp"), "trojan-ws": ("trojan", "ws"),
    "vless-tcp": ("vless", "tcp"), "vless-ws": ("vless", "ws"),
    "vless-vision": ("vless", "vision"), "vless-reality-vision": ("vless", "reality-vision"),
    "classic-128": ("ss","aes-128-gcm"), "classic-256": ("ss","aes-256-gcm"),
    "classic-chacha": ("ss","chacha20-ietf-poly1305"),
    "ss-128": ("ss", "2022-blake3-aes-128-gcm"),
    "ss-256": ("ss", "2022-blake3-aes-256-gcm"),
    "ss-chacha": ("ss", "2022-blake3-chacha20-poly1305"),
}
for fingerprint in ("chrome", "firefox", "edge", "ios", "safari"):
    MATRIX["vless-reality-" + fingerprint] = ("vless", "reality")


def helpers(tmp, base):
    run("cargo", "build", "--offline", "--locked", "--release", "--target",
        verify.RUST_TARGETS["macosx"], "-p", "ios-bridge", cwd=ROOT)
    run("xcrun", "swiftc", "-O", "-parse-as-library", "-module-cache-path", verify.OUT / "swift-cache",
        "-import-objc-header", ROOT / "crates/ios-bridge/include/NRCompiler.h", HERE / "Compile.swift",
        verify.rust_archive("macosx"), "-framework", "Security", "-framework", "CoreFoundation",
        "-framework", "SystemConfiguration", "-o", tmp / "compile")
    run("go", "build", "-tags", "with_utls", "-o", tmp / "peer", HERE / "testdata/peer.go", cwd=base)


@contextmanager
def mock(tmp, name):
    proto, mode = MATRIX[name]
    with subprocess.Popen([tmp / "peer", proto, mode], stdout=subprocess.PIPE) as proc:
        try:
            check(select.select([proc.stdout], [], [], 10)[0], "peer startup timeout")
            fields = proc.stdout.readline(8192).split()
            check(len(fields) in (2, 3), "peer unavailable: " + name)
            port, der = int(fields[0]), base64.b64decode(fields[1], validate=True)
            (tmp / (name + ".der")).write_bytes(der)
            node = dict(type=proto, tag="probe", server="127.0.0.1", server_port=port)
            if proto == "ss":
                node.update(type="shadowsocks", method=mode, password=fields[2].decode())
            else:
                tls = dict(enabled=True, server_name="peer.test")
                node["tls"] = tls
                if proto == "trojan":
                    node["password"] = "lab-fixture"
                else:
                    node["uuid"] = "12345678-1234-4234-8234-123456789abc"
                if mode == "ws":
                    node["transport"] = dict(type="ws", path="/lab")
                if "reality" in mode:
                    fp = "chrome" if mode.endswith("vision") else name.split("-")[-1]
                    tls["utls"] = dict(enabled=True, fingerprint=fp)
                    tls["reality"] = dict(enabled=True, public_key=fields[2].decode(), short_id="ab12")
                if mode.endswith("vision"):
                    node["flow"] = "xtls-rprx-vision"
            config = tmp / (name + ".json")
            subprocess.run([tmp / "compile", "stdin", "tcp", "0", config],
                           input=json.dumps({"outbounds": [node]}).encode(), check=True, timeout=10)
            yield config, tmp / (name + ".der")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def bench(tmp, profiles):
    results = {}
    for name in ("ss-128", "ss-256", "ss-chacha", "vless-reality-chrome", "vless-vision",
                 "vless-reality-vision", "trojan-ws"):
        print("cold TCP", name, flush=True)
        samples = {"candidate": [], "baseline": []}
        for label in ("baseline", "candidate", "candidate", "baseline") * 2:
            values = json.loads(run(tmp / (label + "-macosx"), *profiles[name], "cost",
                                    capture=True, timeout=45))
            check(len(values) == 10 and min(values) > 0, "incomplete TCP samples")
            samples[label].append(values)
        results[name] = samples
        for label, batches in samples.items():
            values = sorted(x for batch in batches for x in batch)
            print(label, "p50/p95 µs", statistics.median(values) / 1000, values[37] / 1000)
    return results


def main():
    OUT.mkdir(exist_ok=True, parents=True)
    check(run("go", "env", "GOVERSION", env=ENV_X, capture=True) == TOOLCHAIN, "toolchain drift")
    run("go", "mod", "verify", "-modfile=xray.mod", env=ENV_X)
    files = sorted(p for p in HERE.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    result = dict(commit=run("git", "rev-parse", "HEAD", capture=True), go=TOOLCHAIN,
                  inputs={str(p.relative_to(HERE)): inventory.sha(p.read_bytes()) for p in files},
                  xcode=run("xcodebuild", "-version", capture=True),
                  soc=run("sysctl", "-n", "machdep.cpu.brand_string", capture=True),
                  macOS=run("sw_vers", "-productVersion", capture=True))
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        tmp = Path(directory)
        mod = stage(tmp)
        lock = ledger(tmp)
        result["rustComponents"] = rust_scope(tmp)
        (tmp / "audit.json").write_text(json.dumps(lock, indent=2, sort_keys=True))
        base = tmp / "reference"
        base.mkdir()
        verify.prepare(base, ENV)
        helpers(tmp, base)

        def audit(src, pkg, options, env, modules, sdk):
            return audit_scope(tmp, lock, env, modules, sdk)

        for sdk in SDKS:
            if sdk == "macosx":
                shutil.copyfile(HERE / "testdata/baseline.go", base / "mobilecore/lab_echo.go")
                shutil.copyfile(HERE / "testdata/reference_abi.go", base / "cmd/nrm0/lab_echo.go")
            result[sdk] = {"candidate": build(tmp, HERE, sdk, True, xray=True, audit=audit),
                           "baseline": build(tmp, base, sdk, False, xray=True)}
            if sdk == "macosx":
                (base / "mobilecore/lab_echo.go").unlink()
                (base / "cmd/nrm0/lab_echo.go").unlink()
            else:
                binary = tmp / ("candidate-" + sdk)
                for path in [binary, binary.with_suffix(".a")]:
                    data = path.read_bytes()
                    for marker in (b"github.com/juju/ratelimit", b"github.com/xtls/reality",
                                   b"gopher-lua", b"browser_dialer", b"proxy/tun.", b"GetTunnelFileDescriptor"):
                        check(marker not in data, "unexpected dependency in " + path.name + ": " + marker.decode())
                    for marker in (b"shadowsocks_2022", b"vless/outbound", b"reality.UClient", b"_NRLabDNSStart"):
                        check(marker in data, "missing " + marker.decode())
        source_kit(tmp)
        (tmp / "cases.json").write_text(json.dumps(list(MATRIX)))
        with ExitStack() as peers:
            profiles = {name: peers.enter_context(mock(tmp, name)) for name in MATRIX}
            test_env = dict(ENV_X, LAB_PROFILES=str(tmp))
            run("go", "test", "-modfile=" + str(mod), "-tags", "xray", "-race",
                "-count=2", "-timeout=480s", "-v", ".", env=test_env, timeout=600)
            for name, paths in profiles.items():
                print("Swift + Rust + Xray", name, flush=True)
                for mode in ([], ["dns"]):
                    probe = subprocess.run([tmp / "candidate-macosx", *paths, *mode],
                                           capture_output=True, timeout=12)
                    check(probe.returncode == 0 and not probe.stdout and not probe.stderr,
                          "Swift check failed or emitted diagnostics: " + name + str(mode))
            result["cases"] = list(profiles)
            result["coldTCPNS"] = bench(tmp, profiles)
        result["benchmark"] = compare(tmp)
        result["kitSHA256"] = inventory.sha((tmp / "source-review.zip").read_bytes())
        check(result["inputs"] == {str(p.relative_to(HERE)): inventory.sha(p.read_bytes()) for p in files},
              "experiment sources changed during testing")
        (tmp / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True))
        for name in ["audit.json", "rust-audit.json", "mobile.patch", "notices.json", "source-review.zip",
                     *(sdk + "-packages.json" for sdk in SDKS), "results.json"]:
            (tmp / name).replace(OUT / name)


if __name__ == "__main__":
    main()
