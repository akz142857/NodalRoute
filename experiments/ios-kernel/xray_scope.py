"""Reproducible, client-only Xray source selection and dependency inventory."""
import difflib
import json
from pathlib import Path
import re
import shutil
import zipfile

from run import ENV, HERE, run, check, inventory

VERSION = "v1.260327.1-0.20261222153708-cb0b20ee851d"
XRAY = "github.com/xtls/xray-core"
UPSTREAM = "83b91278932217682b961dd45644d900219b229a8d942d3cc3706e508295a581"
TOOLCHAIN = "go1.27.5"
ENV_X = dict(ENV, GOTOOLCHAIN=TOOLCHAIN)
NOTICE = re.compile(r'^(?:licen[cs]e|copyright|notice|patents|copying|unlicense|authors)(?:[._-].*)?$', re.I)
DENIED = ("os/exec", "github.com/xtls/reality", "github.com/juju/ratelimit",
          "layeh.com/gopher-luar", "github.com/yuin/gopher-lua", "github.com/sagernet/sing",
          "github.com/sagernet/fswatch", XRAY + "/proxy/tun", XRAY + "/app/dns/localdns",
          XRAY + "/transport/internet/browser_dialer", XRAY + "/main", XRAY + "/infra/conf")


def stage(tmp):
    cache = Path(run("go", "env", "GOMODCACHE", env=ENV_X, capture=True))
    archive = cache / "cache/download" / (XRAY + "/@v/" + VERSION + ".zip")
    check(inventory.sha(archive.read_bytes()) == UPSTREAM, "Xray archive changed")
    base = tmp / "source"
    with zipfile.ZipFile(archive) as z:
        z.extractall(base)
    root = base / (XRAY + "@" + VERSION)
    edits = []

    def change(name, transform=None):
        path = root / name
        before = path.read_text()
        if transform is None:
            path.unlink()
            after = ""
        else:
            after = "// NodalRoute: restricted iOS client build, see mobile.patch.\n" + transform(before)
            path.write_text(after)
        edits.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                          "a/" + name, "b/" + name if after else "/dev/null"))

    def cut(text, start, end):
        a = text.index(start)
        return text[:a] + text[text.index(end, a):]

    # No command server, script loading, external browser, or OS TUN.
    for name in ("common/log/lua.go", "common/geodata/lua.go", "proxy/trojan/server.go", "proxy/hysteria/server.go",
                 "transport/internet/hysteria/hub.go", "proxy/shadowsocks/server.go",
                 "transport/internet/raw/hub.go", "transport/internet/websocket/hub.go"):
        change(name)

    def runtime(text):
        s = cut(text, 'import (', 'type instanceKey struct')
        s = s[:s.index("func (s *Instance) AddComponents")]
        return s.replace("type instanceKey struct", '''import (
    "github.com/xtls/xray-core/app/policy"
    "github.com/xtls/xray-core/app/routing"
)
type Instance struct {
    Ctx context.Context
    Policy *policy.Instance
    Dispatcher routing.Dispatcher
}
type instanceKey struct''').replace("package runtime", 'package runtime\nimport "context"')

    change("common/common.go", lambda s: cut(
        cut(s, "// envFile returns", "// CloseIfExists"), '\t"fmt"', '\t"reflect"').replace('\t"strings"\n', ''))
    change("core/runtime/instance.go", runtime)
    change("transport/internet/websocket/dialer.go", lambda s: cut(
        s, "\tif browser_dialer.HasBrowserDialer()", "\n\thost := dest.Address.String()").replace(
            '\t"github.com/xtls/xray-core/transport/internet/browser_dialer"\n', ''))
    change("proxy/proxy.go", lambda s: cut(s, " else if realityConn, ok := conn.(*reality.Conn)",
                                          " else if realityUConn, ok := conn.(*reality.UConn)"))

    # The server-only TLS implementation also brings in the fallback rate
    # limiter. Do not link either. Never follow an unverified handshake with
    # an HTTP request. Preserve the upstream authenticated client handshake.
    def reality(s):
        s = cut(s, "type Conn struct", "type UConn struct")
        s = s[:s.index("\tif !uConn.Verified {")] + '''\tif !uConn.Verified {
        _ = uConn.Close()
        return nil, errors.New("REALITY: authentication failed")
    }
    return uConn, nil
}
'''
        s = s.replace('\tgotls "crypto/tls"\n', '')
        for name in ("net/http", "io", "regexp", "strings", "sync", "sync/atomic",
                     "github.com/xtls/reality", XRAY + "/common/http2", XRAY + "/common/utils"):
            s = s.replace(f'\t"{name}"\n', '')
        return s

    change("transport/internet/tls/config.go", lambda s:
           s[:s.index("var bundleCertPool =")].replace(
               '\t"golang.org/x/crypto/x509roots/fallback/bundle"\n', '') + """
func loadCA(useSystem bool) *x509.CertPool {
    if useSystem {
        if pool, err := x509.SystemCertPool(); err == nil && pool != nil { return pool }
    }
    return x509.NewCertPool()
}
""")
    change("transport/internet/reality/reality.go", reality)
    change("transport/internet/reality/config.go", lambda s: cut(
        s, "import (", "func ConfigFromStreamSettings").replace("package reality", '''package reality
import (
    "io"
    "github.com/xtls/xray-core/transport/internet"
)
func KeyLogWriterFromConfig(*Config) io.Writer { return nil }'''))
    (tmp / "mobile.patch").write_text("".join(edits))
    mod = tmp / "xray.mod"
    mod.write_text((HERE / "xray.mod").read_text() + f"\nreplace {XRAY} => {json.dumps(str(root))}\n")
    shutil.copyfile(HERE / "xray.sum", mod.with_suffix(".sum"))
    return mod


def packages(mod, env=ENV_X, src=HERE, tags="xray"):
    fmt = '{{.ImportPath}}|{{with .Module}}{{.Path}} {{.Version}}{{end}}|{{.Dir}}|{{join .GoFiles " "}} {{join .CgoFiles " "}} {{join .SFiles " "}} {{join .CFiles " "}} {{join .EmbedFiles " "}}'
    rows = run("go", "list", "-deps", "-tags", tags, *([] if "mobile" in tags else ["-modfile=" + str(mod)]),
               "-f", fmt, ".", env=env, cwd=src, capture=True)
    return [line.split("|") for line in rows.splitlines()]


def ledger(tmp, mobile=False):
    cache = Path(run("go", "env", "GOMODCACHE", env=ENV_X, capture=True))
    lock = json.loads((HERE / "xray-lock.json").read_text())
    if mobile:
        # Mobile Hysteria 2 client and HTTP/3 headers.
        lock["github.com/google/uuid"]["compiled"] = True
        lock["github.com/quic-go/qpack"]["compiled"] = True
        lock["github.com/apernet/quic-go"]["compiled"] = True
    pinned = dict(re.findall(r'^\s+(\S+) (v\S+)', (HERE / "xray.mod").read_text(), re.M))
    check(pinned == {n: r["version"] for n, r in lock.items()}, "incomplete license inventory")
    notices = {}
    for name, record in lock.items():
        version = record["version"]
        path = cache / "cache/download" / (inventory.proxy_base(name, version) + ".zip")
        check(inventory.sha(path.read_bytes()) == record["archiveSHA256"], "source drift: " + name)
        prefix = name + "@" + version + "/"
        with zipfile.ZipFile(path) as z:
            files = {k[len(prefix):]: z.read(k) for k in z.namelist()
                     if k.startswith(prefix) and NOTICE.match(Path(k).name) and not k.endswith("/")}
        check(inventory.sha(files["LICENSE.md" if name == "github.com/quic-go/qpack" else "LICENSE"]) == record["rootSHA256"], "license drift: " + name)
        check(record["license"] and (not record["compiled"] or "GPL" not in record["license"]),
              "review copyleft license: " + name)
        record["notices"] = {k: inventory.sha(b) for k, b in files.items()}
        for k, b in files.items():
            notices[prefix + k] = b.decode("utf-8-sig")
        if name == XRAY:
            shutil.copyfile(path, tmp / "xray-upstream.zip")
    go = Path(run("go", "env", "GOROOT", env=ENV_X, capture=True))
    for name in ("LICENSE", "PATENTS"):
        notices[TOOLCHAIN + "/" + name] = (go / name).read_text()
    (tmp / "notices.json").write_text(json.dumps(notices, indent=2, sort_keys=True))
    return lock


def audit_scope(tmp, lock, env, modules, sdk, src=HERE, tags="xray"):
    rows = packages(tmp / "xray.mod", env, src, tags)
    expected = {n + " " + r["version"] for n, r in lock.items() if r["compiled"]}
    expected.add("nodalroute.local/ios-kernel")
    replaced = {n + (" replace" if n.startswith(XRAY + " ") else "") for n in expected}
    check(set(modules) == replaced, "unexpected compiled modules: " + str(set(modules) ^ replaced))
    check({mod.strip() for _, mod, _, _ in rows if mod} == expected, "package/module mismatch")
    records = {}
    for package, mod, directory, files in rows:
        check(not package.startswith(DENIED), "unexpected package: " + package)
        record = records[package] = {"module": mod.strip() or TOOLCHAIN, "files": {}}
        for name in files.split():
            data = (Path(directory) / name).read_bytes()
            entry = {"sha256": inventory.sha(data)}
            if mod and not mod.startswith("nodalroute.local/"):
                lines = data[:8192].decode("utf-8", "ignore").splitlines()
                entry["headers"] = [l.strip()[:256] for l in lines if re.search(
                    r'SPDX-License-Identifier|copyright|licensed under|license file', l, re.I)]
                check(not re.search(rb'(?:SPDX-License-Identifier:.*\b(?:A|L)?GPL-|GNU (?:Affero |Lesser )?General Public License)',
                                    data, re.I), "manual review required: " + package + "/" + name)
            record["files"][name] = entry
    (tmp / (sdk + "-packages.json")).write_text(json.dumps(records, sort_keys=True, indent=2))
    return dict(packages=len(records), sourceFiles=sum(len(v["files"]) for v in records.values()))


def source_kit(tmp, mobile=None):
    # Local review material. No configs, TLS keys, peer inputs, credentials or build paths.
    go = Path(run("go", "env", "GOROOT", env=ENV_X, capture=True))
    class SourceZip(zipfile.ZipFile):
        def add(self, path, name):
            self.writestr(zipfile.ZipInfo(name), path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    with SourceZip(tmp / "source-review.zip", "w") as z:
        for name in ("xray-upstream.zip", "mobile.patch", "notices.json", "audit.json", "rust-audit.json",
                     "iphoneos-packages.json", "iphonesimulator-packages.json", "macosx-packages.json"):
            z.add(tmp / name, name)
        for name in ("xray.mod", "xray.sum", "xray-lock.json", "xray_scope.py", "xray.go"):
            z.add(HERE / name, "adapter/" + name)
        if mobile:
            for path in sorted(mobile.iterdir()):
                if path.is_file() and path.suffix in (".go", ".json", ".mod", ".sum") and not path.name.endswith("_test.go"):
                    z.add(path, "mobile/" + path.name)
            for name in ("mobile.py", "run.py", "run_xray.py"):
                z.add(HERE / name, "adapter/" + name)
            z.add(tmp / "product.json", "product.json")
        for path in sorted((tmp / "source" / (XRAY + "@" + VERSION)).rglob("*")):
            if path.is_file():
                z.add(path, str(path.relative_to(tmp)))
        for name in ("syscall_darwin.go", "zsyscall_darwin_arm64.go", "zsyscall_darwin_arm64.s"):
            for root, label in [(go, "original"), (tmp / "ios-go", "mobile")]:
                z.add(root / "src/syscall" / name, "go/" + label + "/" + name)


def rust_scope(tmp):
    """Account separately for the App compiler. It is not part of the Go extension."""
    from run import ROOT
    import os
    import tarfile

    rust = Path(inventory.command("rustc", "--print", "sysroot")) / "share/doc/rust/licenses"
    files = {"Rust runtime/" + n: (rust / n).read_text() for n in ("Apache-2.0.txt", "MIT.txt")}
    files["NodalRoute/LICENSE"] = (ROOT / "LICENSE").read_text()
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    checksums = {}
    cargo = (ROOT / "Cargo.lock").read_text()
    for item in cargo.split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(name|version|checksum) = "([^"]+)"$', item, re.M))
        if "checksum" in fields:
            checksums[fields["name"], fields["version"]] = fields["checksum"]
    trees = []
    for platform in ("aarch64-apple-ios", "aarch64-apple-ios-sim"):
        tree = inventory.command("cargo", "tree", "--offline", "--locked", "--target", platform,
                                 "-p", "ios-bridge", "-e", "normal,build", "--prefix", "none",
                                 "--format", "{p}|{l}", "--no-dedupe")
        trees.append(sorted(set(tree.splitlines())))
    check(trees[0] == trees[1], "review target-dependent Rust dependencies")
    records = []
    for row in trees[0]:
        package, license_id = row.split("|", 1)
        name, version = package.split()[:2]
        version = version.removeprefix("v")
        local = name in ("core-model", "ios-bridge", "singbox-compiler")
        digest = checksums.get((name, version))
        if local:
            names = ["NodalRoute/LICENSE"]
            license_id = "MIT"
        else:
            check(license_id in {"MIT", "MIT OR Apache-2.0", "Apache-2.0 OR MIT",
                                 "MIT/Apache-2.0", "Unicode-3.0", "Unlicense OR MIT",
                                 "Apache-2.0 OR BSL-1.0", "(MIT OR Apache-2.0) AND Unicode-3.0"},
                  "unreviewed Rust license: " + name)
            archive = next((f for f in cache.glob(f"*/{name}-{version}.crate")
                            if inventory.sha(f.read_bytes()) == digest), None)
            check(archive is not None, "missing locked crate: " + name)
            names = []
            with tarfile.open(archive) as crate:
                for part in crate:
                    if part.isfile() and NOTICE.match(Path(part.name).name):
                        files[part.name] = crate.extractfile(part).read().decode("utf-8-sig")
                        names.append(part.name)
        check(names, "missing Rust notices: " + name)
        records.append(dict(name=name, version=version, license=license_id, sha256=digest, notices=names))
    report = dict(components=records, runtime=inventory.command("rustc", "--version"),
                  cargoLock=inventory.sha(cargo.encode()), notices=files)
    (tmp / "rust-audit.json").write_text(json.dumps(report, sort_keys=True, indent=2))
    return len(records)
