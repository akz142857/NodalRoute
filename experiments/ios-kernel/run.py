"""Isolated Apple Silicon kernel comparison. Use python3 -B experiments/ios-kernel/run.py."""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import select
import shutil
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M0 = ROOT / "scripts/ios/m0"
OUT = ROOT / "target/ios-kernel"
sys.path.insert(0, str(ROOT / "scripts/ios/store"))
import inventory
from inventory import verify
import repro

ENV = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN=verify.GO,
           GOPROXY="off", GOCACHE=str(verify.OUT / "go-cache"), CGO_ENABLED="1",
           GOFLAGS="-mod=readonly -buildvcs=false -trimpath")
ALLOWED = {
    "github.com/google/btree": "Apache-2.0",
    "github.com/gorilla/websocket": "BSD-2-Clause",
    "github.com/sagernet/gvisor": "Apache-2.0",
    "golang.org/x/exp": "BSD-3-Clause",
    "golang.org/x/sys": "BSD-3-Clause",
    "golang.org/x/time": "BSD-3-Clause",
}
SDKS = {"macosx": ("arm64-apple-macos13.0", None),
        "iphoneos": ("arm64-apple-ios17.0", "IOS"),
        "iphonesimulator": ("arm64-apple-ios17.0-simulator", "IOSSIMULATOR")}


def run(*args, cwd=HERE, env=ENV, capture=False, timeout=300):
    result = subprocess.run(args, cwd=cwd, env=env, check=True, timeout=timeout,
                            stdout=subprocess.PIPE if capture else None, text=True)
    if capture:
        return result.stdout.strip()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def licenses(modules):
    cache = Path(run("go", "env", "GOMODCACHE", capture=True))
    records = {}
    docs = {}
    for line in modules:
        if line == "nodalroute.local/ios-kernel":
            continue
        name, version = line.split()
        check(name in ALLOWED, "unreviewed Go module: " + name)
        digest, files = inventory.go_files(name, version, cache)
        check("LICENSE" in files, "missing license: " + name)
        for filename, data in files.items():
            text = data.decode()
            check("GNU GENERAL PUBLIC LICENSE" not in text.upper(), "review " + name)
            docs[line + "/" + filename] = text
        records[name] = dict(version=version, declared=ALLOWED[name], zip=digest,
                             license=inventory.sha(files["LICENSE"]))
    goroot = Path(run("go", "env", "GOROOT", capture=True))
    for file in ("LICENSE", "PATENTS"):
        docs[verify.GO + "/" + file] = (goroot / file).read_text()
    return records, docs


def build(tmp, src, sdk, lab, *, xray=False, audit=None, mobile=False, label=None):
    label = label or ("candidate" if lab else "baseline")
    print(sdk, label, flush=True)
    target, platform = SDKS[sdk]
    sdk_path = run("xcrun", "--sdk", sdk, "--show-sdk-path", capture=True)
    flags = f'-isysroot "{sdk_path}" -target {target} -fapplication-extension'
    env = dict(ENV, SDKROOT=sdk_path, GOARCH="arm64", GOOS="ios" if platform else "darwin",
               CC=run("xcrun", "--sdk", sdk, "-f", "clang", capture=True),
               CGO_CFLAGS=flags, CGO_LDFLAGS=flags)
    if xray:
        env["GOTOOLCHAIN"] = "go1.27.5"
    if platform:
        verify.minimal.disable_process_exec(tmp, env)
    options = [] if lab else ["-tags", verify.TAGS]
    if xray and lab:
        options = (["-tags", "xray,mobile"] if mobile else
                   ["-modfile=" + str(tmp / "xray.mod"), "-tags", "xray"])
        if mobile:
            env = repro.environment(env)
    pkg = "." if lab else "./cmd/nrm0"
    deps = run("go", "list", *options, "-deps", "-f",
               '{{with .Module}}{{.Path}} {{.Version}} {{if .Replace}}replace{{end}}{{end}}',
               pkg, cwd=src, env=env, capture=True)
    modules = sorted(set(line.strip() for line in deps.splitlines() if line.strip()))
    stats = dict(modules=modules)
    if lab and xray:
        stats["dependencies"] = audit(src, pkg, options, env, modules, sdk)
    elif lab:
        records, docs = licenses(modules)
        stats["dependencies"] = records
        check("github.com/sagernet/gvisor" in records and "github.com/gorilla/websocket" in records,
              "missing network implementation")
        if sdk == "iphoneos":
            (tmp / "notices.json").write_text(json.dumps(docs, sort_keys=True, indent=2))
    stem = tmp / (label + "-" + sdk)
    archive = stem.with_suffix(".a")
    run("go", "build", *options, *(repro.GO_LINK if platform and mobile and lab else []), "-buildmode=c-archive", "-o", archive, pkg, cwd=src, env=env)
    flow = M0 / "PacketFlow.swift"
    if xray and (lab or mobile) and not platform:
        # Only the disposable host can adopt an isolated DNS test handle.
        host_flow = tmp / "PacketFlow.swift"
        host_flow.write_text(flow.read_text().replace("    init() throws {", "    init(labID: UInt64) { id = labID }\n    init() throws {", 1))
        flow = host_flow
    swift = ["xcrun", "--sdk", sdk, "swiftc", "-sdk", sdk_path, "-target", target, "-O",
             "-swift-version", "6", "-warnings-as-errors", "-application-extension", "-parse-as-library",
             "-module-name", "KernelMeasure", "-module-cache-path", verify.OUT / "swift-cache",
             "-import-objc-header", archive.with_suffix(".h"), flow,
             M0 / "ProbeSupport.swift", M0 / "MemorySample.swift", HERE / "Measure.swift", archive,
             "-framework", "Security", "-framework", "CoreFoundation", "-framework", "SystemConfiguration",
             "-lresolv", "-Xlinker", "-dead_strip"]
    if mobile and not platform:
        swift += ["-D","DNS_BENCH"]
    elif xray and not platform:
        swift += ["-D", "XRAY" if lab else "REFERENCE"]
    if lab and not mobile:
        swift += ["-D", "LAB"]
    if platform:
        swift += ["-emit-library", "-Xlinker", "-no_adhoc_codesign"]
    run(*swift, "-o", stem, env=env)
    if platform:
        verify.check_dynamic_lookups(archive)
        verify.check_kernel_imports(run("xcrun", "nm", "-u", archive, capture=True).splitlines())
        verify.check_binary(stem, platform, ("xray-" if xray else "") + stem.name, ("PacketPump", "_NRLabEcho") if lab and not mobile else ("PacketPump",))
        if lab and not mobile:
            for path in [archive, stem]:
                data = path.read_bytes()
                for marker in [b"github.com/sagernet/sing", b"github.com/sagernet/fswatch", b"NRMeasureSelected"]:
                    check(marker not in data, "unexpected baseline dependency")
    stats.update(bytes=stem.stat().st_size, archiveBytes=archive.stat().st_size,
                 sha256=inventory.sha(stem.read_bytes()))
    return stats


@contextmanager
def peer(tmp, proto, transport):
    with subprocess.Popen([tmp / "peer", proto, transport], stdout=subprocess.PIPE) as proc:
        try:
            check(select.select([proc.stdout], [], [], 10)[0], "peer startup timeout")
            port, der = proc.stdout.readline(8192).split()
            stem = tmp / (proto + "-" + transport)
            stem.with_suffix(".der").write_bytes(base64.b64decode(der, validate=True))
            run(tmp / "compile", proto, transport, port, stem.with_suffix(".json"))
            yield stem
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def correctness(tmp, base):
    run("cargo", "build", "--offline", "--locked", "--release", "--target",
        verify.RUST_TARGETS["macosx"], "-p", "ios-bridge", cwd=ROOT)
    run("xcrun", "swiftc", "-O", "-parse-as-library", "-module-cache-path", verify.OUT / "swift-cache",
        "-import-objc-header", ROOT / "crates/ios-bridge/include/NRCompiler.h", HERE / "Compile.swift",
        verify.rust_archive("macosx"), "-framework", "Security", "-framework", "CoreFoundation",
        "-framework", "SystemConfiguration", "-o", tmp / "compile")
    shutil.copyfile(HERE / "testdata/peer.go", base / "cmd/m0peer/lab_fixture.go")
    run("go", "build", "-o", tmp / "peer", "-tags", "with_utls", "./cmd/m0peer/lab_fixture.go", cwd=base)
    with ExitStack() as peers:
        profiles = [peers.enter_context(peer(tmp, proto, transport))
                    for proto in ("trojan", "vless") for transport in ("tcp", "ws")]
        run("go", "test", "-race", "-count=3", "-timeout=240s", "-v", ".",
            env=dict(ENV, LAB_PROFILES=str(tmp)))
        for stem in profiles:
            run(tmp / "candidate-macosx", stem.with_suffix(".json"), stem.with_suffix(".der"), timeout=10)


def compare(tmp, *args, dns_peer=None):
    samples = {"candidate": [], "baseline": []}
    order = ["baseline", "candidate", "candidate", "baseline"] * 2
    if dns_peer:
        from itertools import permutations
        samples["piped"] = []
        order = [label for row in permutations(samples) for label in row] * 2
    for name in order:
        executable = tmp / (name + "-macosx")
        if dns_peer:
            # Give every process a fresh peer, port and key. Peer startup and
            # profile compilation are outside the timed region.
            with dns_peer(tmp, "ss-128") as (profile, _):
                data = json.loads(run(executable, profile, capture=True, timeout=60))
        else:
            data = json.loads(run(executable, *args, capture=True, timeout=60))
        check((len(data["pairNS"]) == 250 and len(data["coldNS"]) == len(data["cpuUS"]) == 1) if args or dns_peer else
              (len(data["pairNS"]) == 1000 and len(data["restartNS"]) == 24), "missing samples")
        samples[name].append(data)
    summary = {}
    for label, runs in samples.items():
        summary[label] = {}
        for key in runs[0]:
            values = sorted(n for r in runs for n in r[key])
            medians = [statistics.median(r[key]) for r in runs]
            summary[label][key] = dict(n=len(values), median=statistics.median(values),
                                        p95=values[math.ceil(.95 * len(values)) - 1],
                                        low=min(medians), high=max(medians))
    print(json.dumps(summary, indent=2))
    return dict(order=order, summary=summary, samples=samples)


def main():
    OUT.mkdir(exist_ok=True, parents=True)
    run("go", "mod", "verify")
    check(run("go", "env", "GOVERSION", capture=True) == verify.GO, "unreviewed toolchain")
    sources = sorted(p for p in HERE.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    digest = hashlib.sha256(b"".join(p.read_bytes() for p in sources)).hexdigest()
    result = dict(commit=run("git", "rev-parse", "HEAD", capture=True),
                  lab=digest, go=verify.GO, xcode=run("xcodebuild", "-version", capture=True),
                  soc=run("sysctl", "-n", "machdep.cpu.brand_string", capture=True),
                  macOS=run("sw_vers", "-productVersion", capture=True))
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        tmp = Path(directory)
        base = tmp / "sing-box"
        base.mkdir()
        verify.prepare(base, ENV)
        for sdk in SDKS:
            result[sdk] = {"candidate": build(tmp, HERE, sdk, True),
                           "baseline": build(tmp, base, sdk, False)}
            if sdk == "macosx":
                correctness(tmp, base)
        result["benchmark"] = compare(tmp)
        (tmp / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True))
        for file in ("notices.json", "results.json"):
            (tmp / file).replace(OUT / file)


if __name__ == "__main__":
    main()
