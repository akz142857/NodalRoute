"""Build the standalone sing-box executable and its redistributable source kit."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.14.9"
COMMIT = "45705f2fd5aaece9b64ee55802b5ec04e658c6a0"
UPSTREAM = f"sing-box-{VERSION}.tar.gz"
SOURCE = f"sing-box-{VERSION}-source.zip"
SHA256 = "04cbbccd0efe6637527e0f2a0843b0f74ef02c3c50283fc8aadaa57298044389"
TREE_SHA256 = "9c98ed9787bcb028da336f5df0d1655978458cece31dd7211776fe4ea48ac666"
GO = "go1.26.11"
KIT = (ROOT / "proxy").is_dir() and (ROOT / "source/go.mod").is_file()
# All .mod and .zip files used across the three targets, sorted by proxy path.
MODULES_SHA256 = "71a8397e73e5e332380dad9f88a933b1376e330bf85e29c9f53e108844c40ed7"
TARGETS = ("darwin/arm64", "darwin/amd64", "windows/amd64")
RESOURCES = ROOT / "apps/desktop/src-tauri/resources/bundled"
CACHE = ROOT / "target/sing-box-cache"
NOTICES = ("LICENSE-NodalRoute.txt", "LICENSE-sing-box.txt", "GPL-3.0.txt",
           "Dependencies.txt", "SOURCE.txt")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def fetch():
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = CACHE / UPSTREAM
    if not archive.exists():
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            download = Path(tmp) / UPSTREAM
            subprocess.run(["curl", "--proto", "=https", "--fail", "--location", "--retry", "3",
                            "--max-time", "120", "--max-filesize", "16777216", "-o", download,
                            f"https://codeload.github.com/SagerNet/sing-box/tar.gz/{COMMIT}"], check=True)
            require(digest(download) == SHA256, "Invalid sing-box source download")
            download.replace(archive)
    require(digest(archive) == SHA256, f"Invalid sing-box source: {archive}")
    return archive


def prepare_source(src):
    # Run only on the verified archive. The offline kit already contains
    # these exact sources, including the Darwin-only implementation.
    folder = src / "common/process"
    searcher = folder / "searcher_darwin.go"
    original = searcher.read_text()
    call = "return FindDarwinConnectionOwner(network, source, destination)"
    marker = "type darwinSearcher struct{}"
    require(original.count(call) == 1 and original.count(marker) == 1, "Unexpected Darwin searcher")
    patched = original.replace(marker,
        "// NodalRoute, 2026-12-20: verify local sockets with cgo before the standard search.\n"
        "var searchDarwinOwner = FindDarwinConnectionOwner\n\n" + marker).replace(
        call, "return searchDarwinOwner(network, source, destination)")
    # Keep the source kit hash independent of checkout and host line endings.
    searcher.write_bytes(patched.encode())
    helper = ROOT / "scripts/singbox/nodalroute_darwin.go"
    (folder / helper.name).write_bytes(helper.read_text(encoding="utf-8").encode())

    # Keep the upstream path intact for unprotected requests. The Darwin
    # wrapper handles both synchronous and asynchronous protected queries.
    patch_source(src / "dns/transport/https.go", [
        ("return NewHTTPSRaw(", "return nrHTTPS(ctx, options.Detour, NewHTTPSRaw("),
        ("\n\t\ttlsConfig,\n\t), nil", "\n\t\ttlsConfig,\n\t)), nil"),
    ])
    patch_source(src / "protocol/hysteria2/outbound.go", [
        ("client *hysteria2.Client", "client *nrClient"),
        ("client, err := hysteria2.NewClient(", "client, err := newNRClient(tag, options.Detour, "),
    ])
    # The DNS workers read mode concurrently with controller updates. Keep
    # the lock separate from hook delivery, which can itself query Mode().
    patch_source(src / "experimental/clashmode/manager.go", [
        ("mode         string", "modeAccess   sync.RWMutex\n\tmode         string"),
        ("m.mode = mode\n", "m.modeAccess.Lock()\n\t\t\tm.mode = mode\n\t\t\tm.modeAccess.Unlock()\n"),
        ("return m.mode\n", "m.modeAccess.RLock()\n\tdefer m.modeAccess.RUnlock()\n\treturn m.mode\n"),
        ("if newMode == m.mode {\n\t\treturn\n\t}\n\tm.mode = newMode\n",
         "m.modeAccess.Lock()\n\tif newMode == m.mode {\n\t\tm.modeAccess.Unlock()\n"
         "\t\treturn\n\t}\n\tm.mode = newMode\n\tm.modeAccess.Unlock()\n"),
    ])
    patch_rules(src)
    for package in ("dns/transport", "protocol/hysteria2", "route/rule", "experimental/cachefile"):
        for helper in (ROOT / "scripts/singbox" / package).glob("*.go"):
            (src / package / helper.name).write_bytes(helper.read_text(encoding="utf-8").encode())


def patch_rules(src):
    remote = src / "route/rule/rule_set_remote.go"
    original = remote.read_text()
    cache = original[original.index("\tif s.cacheFile != nil {"):original.index("\tvar loadedFromInitialPath")]
    update = original[original.index("func (s *RemoteRuleSet) updateOnce()"):original.index("func (s *RemoteRuleSet) fetch(")]
    patch_source(remote, [
        ("type RemoteRuleSet struct {", """type RemoteRuleSet struct {
    nrState atomic.Pointer[nrState]
    nrSource, nrFailure string
    nrFailures, nrSize int
    nrWriteFailed bool"""),
        (cache, "\ts.nrRestore()\n"),
        ("loadedFromInitialPath = true", 'loadedFromInitialPath = true\n            s.nrSource, s.nrSize = "initial", len(content)'),
        ('return E.Cause(err, "initial rule-set: ", s.tag)\n\t\t}\n\t}', '''return E.Cause(err, "initial rule-set: ", s.tag)
        }
    }
    if s.nrWriteFailed { s.nrFailure = "storage" }
    s.nrPublish(s.nrNext(),s.nrFailure)'''),
        (update, ""),
        ('s.logger.Debug("updating rule-set ", s.tag, " from URL: ", s.url)', 's.logger.Debug("updating rule-set ", s.tag)'),
        ("case http.StatusNotModified:", '''case http.StatusNotModified:
        if s.lastEtag == "" || s.lastUpdated.IsZero() || s.nrWriteFailed {
            s.lastEtag = ""
            return nrHTTPError(response.StatusCode)
        }'''),
        ("if savedRuleSet != nil {", "if savedRuleSet != nil && bytes.Equal(savedRuleSet.URLHash,s.urlHash[:]) {"),
        ('s.logger.Error("save rule-set updated time: ", err)', 's.nrWriteFailed = true\n                    s.logger.Error("save rule-set updated time: ", err)'),
        ('return E.New("unexpected status: ", response.Status)', 'return nrHTTPError(response.StatusCode)'),
        ('io.ReadAll(response.Body)', 'io.ReadAll(io.LimitReader(response.Body,(64<<20)+1))'),
        ('err = s.loadBytes(content)\n\tif err != nil {\n\t\treturn err', '''if len(content)>64<<20 {s.nrFailure="too_large"; return E.New("rule-set too large")}
    err = s.loadBytes(content)
    if err != nil {
        s.nrFailure="invalid"
        return err'''),
        ('eTagHeader := response.Header.Get("Etag")', '''s.nrSize = len(content)
    s.lastEtag = ""
    eTagHeader := response.Header.Get("Etag")'''),
        ('err = s.cacheFile.SaveRuleSet(s.tag, &adapter.SavedBinary{','err = s.nrSave(&adapter.SavedBinary{'),
        ('if err != nil {\n\t\t\ts.logger.Error("save rule-set cache: ", err)', '''s.nrWriteFailed = err != nil
        s.nrSource = "remote"
        if err != nil {
            s.lastEtag = ""
            s.logger.Error("save rule-set cache: ", err)'''),
        ('s.logger.Info("updated rule-set ", s.tag)', 's.nrSource = "remote"\n    s.logger.Info("updated rule-set ", s.tag)'),
    ])
    patch_source(src / "route/rule/rule_set_updater.go", [
        ("ruleSet.lastUpdated.Add(ruleSet.updateInterval)", "ruleSet.nrNext()"),
        ("ruleSet.updateOnce()\n\t\t\tnextUpdates[i] = now.Add(ruleSet.updateInterval)",
         "nextUpdates[i] = ruleSet.nrUpdate()"),
    ])
    patch_source(src / "experimental/cachefile/cache.go", [
        ('import (', 'import (\n    "bytes"'),
        ('bucketRuleSet  = []byte("rule_set")', 'bucketRuleSet  = []byte("rule_set")\n    nrPrevious = []byte("nr_previous_rules")'),
        ('string(bucketRuleSet),', 'string(bucketRuleSet),\n        string(nrPrevious),'),
        ('var savedSet adapter.SavedBinary', '''return c.nrLoad(tag, bucketRuleSet)
}
func (c *CacheFile) NRLoadPrevious(tag string) *adapter.SavedBinary {
    return c.nrLoad(tag, nrPrevious)
}
func (c *CacheFile) nrLoad(tag string, key []byte) *adapter.SavedBinary {
    var savedSet adapter.SavedBinary'''),
        ('bucket := c.bucket(t, bucketRuleSet)', 'bucket := c.bucket(t, key)'),
        ('func (c *CacheFile) SaveRuleSet(tag string, set *adapter.SavedBinary) error {', '''func (c *CacheFile) SaveRuleSet(tag string, set *adapter.SavedBinary) error {
    return c.NRSave(tag, set, false)
}
func (c *CacheFile) NRSave(tag string, set *adapter.SavedBinary, rotate bool) error {'''),
        ('return bucket.Put([]byte(tag), setBinary)', '''if rotate {
            previous := bucket.Get([]byte(tag))
            var old adapter.SavedBinary
            if old.UnmarshalBinary(previous)==nil && bytes.Equal(old.URLHash,set.URLHash) && !bytes.Equal(old.Content,set.Content) {
                backup,err:=c.createBucket(t,nrPrevious)
                if err!=nil{return err}
                if err=backup.Put([]byte(tag),previous); err!=nil{return err}
            }
        }
        return bucket.Put([]byte(tag), setBinary)'''),
    ])
    patch_source(src / "route/router.go", [
        ('func (r *Router) RuleSet(tag string)', '''func (r *Router) NRRuleStates() []any {
    result := make([]any,0,len(r.ruleSets))
    for _,set:=range r.ruleSets {
        if remote,ok:=set.(interface{ NRState() any });ok {result=append(result,remote.NRState())}
    }
    return result
}

func (r *Router) RuleSet(tag string)'''),
    ])
    patch_source(src / "experimental/clashapi/server.go", [
        ('r.Get("/version", version)', '''r.Get("/version", version)
        if rules,ok:=s.router.(interface{NRRuleStates() []any});ok {
            r.Get("/nr/rules",func(w http.ResponseWriter,request *http.Request){
                render.JSON(w,request,rules.NRRuleStates())
            })
        }'''),
    ])


def patch_source(path, changes):
    source = path.read_text(encoding="utf-8")
    for before, after in changes:
        require(source.count(before) == 1, f"Unexpected source in {path.name}")
        source = source.replace(before, after)
    path.write_bytes(("// NodalRoute, 2026-12-28: desktop recovery and rule update changes.\n" + source).encode())


def go_env():
    env = dict(os.environ, GOWORK="off", GOFLAGS="", GOENV="off", GOTOOLCHAIN=GO,
               GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org",
               GONOSUMDB="", GOPRIVATE="", GONOPROXY="", GOEXPERIMENT="")
    if KIT:
        env.update(GOPROXY=(ROOT / "proxy").as_uri(), GOSUMDB="off", GOTOOLCHAIN="local")
    return env


def go(src, env, *args):
    return subprocess.check_output(["go", *args], cwd=src, env=env, encoding="utf-8").strip()


def target(src, platform):
    os_name, arch = platform.split("/")
    env = dict(go_env(), GOOS=os_name, GOARCH=arch, GOAMD64="v1", GOARM64="v8.0",
               CGO_ENABLED="1" if os_name == "darwin" else "0", MACOSX_DEPLOYMENT_TARGET="13.0")
    # No Cronet, USB driver payloads or embedded WinDivert drivers.
    tags = (src / "release/DEFAULT_BUILD_TAGS_OTHERS").read_text().strip().split(",")
    tags.remove("with_usbip")
    if os_name == "windows":
        tags.append("with_external_windivert")
    return env, ["-mod=readonly", "-buildvcs=false", "-tags", ",".join(tags)]


def dependencies(src, platforms):
    modules = set()
    fmt = "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}"
    for platform in platforms:
        env, flags = target(src, platform)
        modules.update(go(src, env, "list", "-deps", *flags, "-f", fmt, "./cmd/sing-box").splitlines())
    cache = Path(go(src, go_env(), "env", "GOMODCACHE"))
    files = {}
    notices = []
    sums = set(" ".join(line.split()[:2]) for line in (src / "go.sum").read_text().splitlines())
    for module in sorted(modules):
        name, version = module.split()
        require(module in sums and module + "/go.mod" in sums, f"Unpinned Go module: {module}")
        escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), name)
        directory = cache / (escaped + "@" + version)
        licenses = sorted(f for f in directory.iterdir() if f.is_file()
                          and re.match(r"(?i)^(licen[sc]e|notice|copying|copyright)([._-]|$)", f.name))
        require(licenses, f"Missing license for {module}")
        for file in licenses:
            notices.append(f"\n--- {module} / {file.name} ---\n".encode() + file.read_bytes())
        for ext in (".mod", ".zip"):
            key = f"{escaped}/@v/{version}{ext}"
            files["proxy/" + key] = cache / "cache/download" / key
    notices += [(src / "common/ja3/LICENSE").read_bytes(),
                (Path(go(src, go_env(), "env", "GOROOT")) / "LICENSE").read_bytes()]
    return files, b"\n".join(notices)


def build(src, platform, output):
    env, flags = target(src, platform)
    ld = (src / "release/LDFLAGS").read_text().strip()
    go(src, env, "build", *flags, "-trimpath", "-ldflags",
       f"-X github.com/sagernet/sing-box/constant.Version={VERSION} {ld} -s -w -buildid=",
       "-o", output, "./cmd/sing-box")
    metadata = go(src, go_env(), "version", "-m", output)
    require("with_clash_api" in metadata and "with_quic" in metadata and
            "with_naive_outbound" not in metadata and "with_usbip" not in metadata,
            f"Invalid feature set for {platform}")


def source_note():
    return f"""NodalRoute distributes sing-box {VERSION} as a separate executable (GPL-3.0-or-later).
Independent NodalRoute build. On macOS we check live same-user loopback
TCP sockets via libproc for the local mixed port, prioritizing recent clients.
Unmatched connections use the standard process search. A foreground proxy
started with NODALROUTE_PARENT_PIPE=1 terminates when its stdin pipe closes.
See common/process/searcher_darwin.go and common/process/nodalroute_darwin.go.
On macOS, protected DoH timeouts can renew a verified pinned Hysteria2
session without changing routes. See dns/transport and protocol/hysteria2.
Concurrent routing mode reads are synchronized in experimental/clashmode.
Remote rule retry, previous copies and read-only status are added in route,
experimental/cachefile and experimental/clashapi.
Source revision: https://github.com/SagerNet/sing-box/tree/{COMMIT}
Upstream archive SHA-256: {SHA256}

Download {SOURCE} alongside your installer at
https://github.com/akz142857/NodalRoute/releases
Extract the ZIP to inspect or edit source/. Go module sources are under proxy/.
The unused WinDivert driver binaries are omitted. NaiveProxy and USB/IP are disabled.
See LICENSE-sing-box.txt (source/LICENSE in the kit) and GPL-3.0.txt for terms.
Use Python 3.12+, {GO} and (on macOS) Xcode command line tools.
From the extracted ZIP, rebuild offline with:
  python scripts/bundle_core.py windows --output out
  python3 scripts/bundle_core.py macos --output out
To rebuild changes, edit source/ and rerun the same command.
Select the resulting executable in Settings > Kernel Management.
No NodalRoute signing key is required.
""".encode()


def source_kit(out, src, modules):
    inputs = {"scripts/bundle_core.py": Path(__file__),
              "LICENSE": ROOT / "LICENSE", "licenses/GPL-3.0.txt": ROOT / "licenses/GPL-3.0.txt",
              "licenses/Wintun.txt": ROOT / "licenses/Wintun.txt", **modules}
    for file in src.rglob("*"):
        if file.is_file() and file.suffix != ".sys":
            inputs["source/" + file.relative_to(src).as_posix()] = file
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w") as kit:
        kit.writestr(zipfile.ZipInfo("README.txt"), source_note(),
                     compress_type=zipfile.ZIP_DEFLATED)
        for name, file in sorted(inputs.items()):
            method = zipfile.ZIP_STORED if name.endswith(".zip") else zipfile.ZIP_DEFLATED
            kit.writestr(zipfile.ZipInfo(name), file.read_bytes(), compress_type=method)


def verify_kit(path):
    fixed = {"README.txt", "scripts/bundle_core.py", "LICENSE",
             "licenses/GPL-3.0.txt", "licenses/Wintun.txt"}
    with zipfile.ZipFile(path) as kit:
        names = kit.namelist()
        require(len(names) == len(set(names)) and fixed.issubset(names)
                and all(name in fixed or name.startswith(("proxy/", "source/")) for name in names),
                "Unexpected entries in sing-box source kit")
        for prefix, expected in [("proxy/", MODULES_SHA256), ("source/", TREE_SHA256)]:
            manifest = hashlib.sha256()
            for name in sorted(n for n in names if n.startswith(prefix)):
                manifest.update(name.encode() + b"\0" + hashlib.sha256(kit.read(name)).digest())
            require(manifest.hexdigest() == expected, f"Unexpected {prefix} digest: {manifest.hexdigest()}")
        require(kit.read("scripts/bundle_core.py") == Path(__file__).read_bytes()
                and kit.read("README.txt") == source_note()
                and kit.read("licenses/GPL-3.0.txt") == (ROOT / "licenses/GPL-3.0.txt").read_bytes()
                and kit.read("licenses/Wintun.txt") == (ROOT / "licenses/Wintun.txt").read_bytes()
                and kit.read("LICENSE") == (ROOT / "LICENSE").read_bytes(),
                "Incorrect sing-box corresponding source kit")


def verify_notices(directory):
    for name in NOTICES:
        f = directory / name
        require(f.is_file() and not f.is_symlink() and f.stat().st_size, f"Missing notice: {f}")
    require((directory / "SOURCE.txt").read_bytes() == source_note() and
            (directory / "GPL-3.0.txt").read_bytes() == (ROOT / "licenses/GPL-3.0.txt").read_bytes()
            and (directory / "LICENSE-NodalRoute.txt").read_bytes() == (ROOT / "LICENSE").read_bytes()
            and digest(directory / "LICENSE-sing-box.txt") ==
            "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
            "Incorrect bundled licenses or source reference")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("macos", "windows", "verify"))
    parser.add_argument("--output", type=Path, default=RESOURCES)
    parser.add_argument("--kit", type=Path, help="write the combined macOS and Windows source ZIP here")
    args = parser.parse_args()
    out = args.output.absolute()
    if args.platform == "verify":
        verify_notices(out)
        if args.kit:
            verify_kit(args.kit)
        return
    windows = args.platform == "windows"
    exe = "sing-box.exe" if windows else "sing-box"
    require(not KIT or not args.kit, "Only pinned sources can be published")
    require(sys.version_info >= (3, 12), "Building the core requires Python 3.12+")
    if KIT and out == RESOURCES:
        out = ROOT / "out"
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        if KIT:
            src = ROOT / "source"
        else:
            archive = fetch()
            with tarfile.open(archive) as tar:
                tar.extractall(work, filter="data")
            src = work / f"sing-box-{COMMIT}"
            prepare_source(src)
        require(go(src, go_env(), "env", "GOVERSION") == GO, f"Use {GO}")
        platforms = TARGETS[2:] if windows else TARGETS[:2]
        modules, notices = dependencies(src, TARGETS if args.kit else platforms)
        if windows:
            build(src, TARGETS[2], work / exe)
            notices += b"\nWintun 0.14.1\n" + (ROOT / "licenses/Wintun.txt").read_bytes()
        else:
            for platform in TARGETS[:2]:
                build(src, platform, work / platform.split("/")[1])
            subprocess.run(["lipo", "-create", work / "arm64", work / "amd64",
                            "-output", work / exe], check=True)
            subprocess.run(["codesign", "--force", "--sign", "-", work / exe], check=True)
        (work / "Dependencies.txt").write_bytes(notices)
        (work / "SOURCE.txt").write_bytes(source_note())
        shutil.copyfile(ROOT / "LICENSE", work / "LICENSE-NodalRoute.txt")
        shutil.copyfile(src / "LICENSE", work / "LICENSE-sing-box.txt")
        shutil.copyfile(ROOT / "licenses/GPL-3.0.txt", work / "GPL-3.0.txt")
        if not KIT:
            verify_notices(work)
        if args.kit:
            source_kit(args.kit, src, modules)
            verify_kit(args.kit)
        out.mkdir(parents=True, exist_ok=True)
        if out == RESOURCES:
            require(not out.is_symlink() and not set(p.name for p in out.iterdir())
                    - {*NOTICES, exe, ".gitkeep"}, "Unexpected files in bundled resources")
        for name in (*NOTICES, exe):
            require(not (out / name).is_symlink(), f"Unexpected symlink: {name}")
            shutil.copy2(work / name, out / name)
        print(f"Built sing-box {VERSION}: {out / exe}")


if __name__ == "__main__":
    main()
