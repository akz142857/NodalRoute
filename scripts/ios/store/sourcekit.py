"""Create an iOS-only, unsigned source review kit, distinct from the desktop release."""
from collections import defaultdict
import difflib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from inventory import OUT, ROOT, sha, verify, command, proxy_base

HERE = Path(__file__).resolve().parent
KIT = OUT/"NodalRoute-iOS-source.zip"
CRATES = ("core-model", "singbox-compiler", "ios-bridge")


def check(ok, why):
    if not ok:
        raise ValueError(why)


def safe(name):
    path = PurePosixPath(name)
    return (name == path.as_posix() and not path.is_absolute() and bool(path.parts)
            and ".." not in path.parts and "\\" not in name and ":" not in name
            and all(ord(c) >= 32 for c in name))


def verify_kit(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        check(len(names) == len(set(names)) and all(safe(n) for n in names), "unsafe source paths")
        check(all((x.external_attr >> 16) & 0o170000 in (0, 0o100000)
                  for x in archive.infolist()), "unexpected special file")
        entries = json.loads(archive.read("manifest.json"))
        check(set(entries) == set(names)-{"manifest.json"}, "incomplete source manifest")
        for name, digest in entries.items():
            check(sha(archive.read(name)) == digest, "source file changed: " + name)
        return entries


def write_kit(files, dest):
    check("manifest.json" not in files and all(safe(n) for n in files), "unsafe source kit")
    entries = {}
    with zipfile.ZipFile(dest, "w") as archive:
        for name, item in sorted(files.items()):
            if isinstance(item, Path):
                check(not item.is_symlink() and item.is_file(), "Unexpected source type " + name)
                data = item.read_bytes()
            else:
                data = item
            entries[name] = sha(data)
            method = zipfile.ZIP_STORED if name.endswith((".gz", ".crate", ".zip")) else zipfile.ZIP_DEFLATED
            archive.writestr(zipfile.ZipInfo(name), data, compress_type=method)
        archive.writestr(zipfile.ZipInfo("manifest.json"), json.dumps(entries, sort_keys=True, indent=2)+"\n")
    check(verify_kit(dest) == entries, "source kit readback failed")


def collect_sources(files):
    # Source path allowlist. Never traverse build output, user schemes, signing
    # identities, submitted approvals, network profiles or diagnostic exports.
    for rel in ("LICENSE", "licenses/GPL-3.0.txt", "apps/desktop/src-tauri/icons/icon.png",
                "apps/ios/project.yml", "apps/ios/NodalRoute.entitlements", "apps/ios/PacketTunnel.entitlements",
                "scripts/ios/m0/verify.py", "scripts/ios/m0/minimal.py"):
        files[rel] = ROOT/rel
    for folder, suffixes in [
        ("apps/ios", {".swift", ".h", ".plist", ".strings", ".xcprivacy", ".svg", ".storekit"}),
        ("scripts/ios/m0", {".go", ".swift"}),
        *((f"crates/{name}", {".rs", ".h", ".toml"}) for name in CRATES)
    ]:
        for p in (ROOT/folder).rglob("*"):
            rel = p.relative_to(ROOT)
            if ("xcuserdata" in rel.parts or any(n.startswith(".") for n in rel.parts)
                    or "target" in rel.parts or "tests" in rel.parts):
                continue
            if p.suffix in suffixes and p.is_file():
                check(p.resolve() == p and b"/Users/" not in p.read_bytes(), "nonportable source " + str(rel))
                files[str(rel)] = p
    for rel in ("apps/ios/StoreResources/Route.icon/icon.json","crates/singbox-compiler/src/ios_profile.json"):
        files[rel] = ROOT/rel


def index_path(name):
    prefix = str(len(name)) if len(name) < 3 else ("3/"+name[0] if len(name) == 3 else name[:2]+"/"+name[2:4])
    return prefix+"/"+name


def rust_inputs(files, work, records):
    # Reduce the workspace in a disposable copy, retaining the original locks.
    workspace = (ROOT/"Cargo.toml").read_text()
    block = "members = " + json.dumps(["crates/"+x for x in CRATES])
    (work/"Cargo.toml").write_text(re.sub(r"members = \[.*?\]", block, workspace, count=1, flags=re.S))
    shutil.copyfile(ROOT/"Cargo.lock", work/"Cargo.lock")
    for name, source in files.items():
        if name.startswith("crates/"):
            (work/name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, work/name)
    subprocess.run(["cargo", "tree", "--offline", "-p", "ios-bridge", "--target", "aarch64-apple-ios",
                    "-e", "normal,build"], cwd=work, check=True, stdout=subprocess.DEVNULL)
    for name in ("Cargo.toml","Cargo.lock"):
        files["originals/"+name] = ROOT/name
        files[name] = work/name
    files[".cargo/config.toml"] = (b'[source.crates-io]\nreplace-with = "ios-offline"\n'
                                   b'[source.ios-offline]\nlocal-registry = "registry"\n')
    registry = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))/"registry"
    index = defaultdict(list)
    required = {(r["name"], r["version"]): r["sha256"] for r in records
                if r["ecosystem"] == "Rust" and r["sha256"]}
    for chunk in (work/"Cargo.lock").read_text().split("[[package]]")[1:]:
        obj = dict(re.findall(r'^(name|version|checksum) = "([^"]+)"$', chunk, re.M))
        name, version = obj["name"], obj["version"]
        if name in CRATES:
            continue
        key = index_path(name)
        cache = registry/"index/index.crates.io-1949cf8c6b5b557f/.cache"/key
        line, = [x for x in cache.read_bytes().split(b"\0") if x.startswith(b'{"name"')
                 and json.loads(x)["vers"] == version]
        check(json.loads(line)["cksum"] == obj["checksum"], "Cargo index drift")
        index[key].append(line)
        if (name, version) in required:
            filename = name+"-"+version+".crate"
            archive = registry/"cache/index.crates.io-1949cf8c6b5b557f"/filename
            check(required.pop((name,version)) == obj["checksum"] == sha(archive.read_bytes()), "crate drift")
            files["registry/"+filename] = archive
    check(not required, "missing locked build crates")
    for key, lines in index.items():
        files["registry/index/"+key] = b"\n".join(lines)+b"\n"


def change_log(files, work, records, cache):
    # Compare the actual mobile staging recipe against the unmodified sources.
    tree = work/"engine"
    tree.mkdir()
    env = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN=verify.GO, GOPROXY="off",
               GOFLAGS="-mod=readonly -buildvcs=false -trimpath")
    verify.prepare(tree, env)
    with tarfile.open(verify.ARCHIVE) as src:
        baseline = {m.name.split("/",1)[1]:src.extractfile(m).read() for m in src if m.isfile()}
    for item in records:
        name, version = item["name"], item["version"]
        if name not in ("github.com/sagernet/sing","github.com/sagernet/sing-tun"):
            continue
        with zipfile.ZipFile(cache/(proxy_base(name,version)+".zip")) as module:
            baseline.update({"deps/"+n:module.read(n) for n in module.namelist() if not n.endswith("/")})
    edited = {f.relative_to(tree).as_posix():f.read_bytes() for f in tree.rglob("*") if f.is_file()}
    changes = []
    for path in sorted(edited.keys() | baseline.keys()):
        before, after = baseline.get(path), edited.get(path)
        if before == after:
            continue
        changes.append(dict(file=path, original=sha(before) if before is not None else None,
                            staged=sha(after) if after is not None else None))
        if after is not None:
            files["changes/engine/"+path] = after
    check(changes and any(row["file"] == "mobilecore/resolver.go" for row in changes), "empty engine changes")
    files["changes/engine.json"] = json.dumps(changes, sort_keys=True, indent=2).encode()


def go_inputs(files, work, records):
    cache = Path(command("go", "env", "GOMODCACHE"))/"cache/download"
    check(sha(verify.ARCHIVE.read_bytes()) == verify.DIGEST, "upstream changed")
    files["upstream/"+verify.ARCHIVE.name] = verify.ARCHIVE
    with tarfile.open(verify.ARCHIVE) as archive:
        member, = [m for m in archive if m.name.count("/") == 1 and m.name.endswith("/go.sum")]
        pinned = {tuple(l.split()[:2]) for l in archive.extractfile(member).read().decode().splitlines()}
    for r in records:
        if r["ecosystem"] != "Go" or r["sha256"] in (None, verify.DIGEST):
            continue
        name, version = r["name"], r["version"]
        check((name,version) in pinned and (name,version+"/go.mod") in pinned, "unlocked module "+name)
        base = proxy_base(name,version)
        check(sha((cache/(base+".zip")).read_bytes()) == r["sha256"], "Go module drift")
        for suffix in (".zip", ".mod"):
            files["proxy/"+base+suffix] = cache/(base+suffix)
        info = json.loads((cache/(base+".info")).read_text())
        check(info["Version"] == version, "module version changed")
        files["proxy/"+base+".info"] = json.dumps(dict(Version=version, Time=info["Time"])).encode()
    change_log(files, work, records, cache)
    # Keep the original and the effective sources of every modified Go runtime binding.
    root = Path(command("go", "env", "GOROOT"))
    env = dict(os.environ, GOOS="ios", GOARCH="arm64", GOTOOLCHAIN=verify.GO, GOPROXY="off")
    verify.minimal.disable_process_exec(work, env)
    for name in ("syscall_darwin.go", *verify.minimal.METADATA_INPUTS):
        rel = "src/syscall/"+name
        original, edited = root/rel, work/"ios-go"/rel
        files["changes/go/original/"+rel] = original
        files["changes/go/modified/"+rel] = edited
        files["changes/go/"+name+".patch"] = "".join(difflib.unified_diff(
            original.read_text().splitlines(True), edited.read_text().splitlines(True),
            "a/"+rel, "b/"+rel)).encode()
    for name in ("LICENSE","PATENTS"):
        files["changes/go/"+name] = root/name


def generate(digest):
    report = json.loads((OUT/"inventory.json").read_text())
    modules = (verify.OUT/"iphoneos-modules.txt").read_text().splitlines()
    check(modules == (verify.OUT/"iphonesimulator-modules.txt").read_text().splitlines(), "mobile inputs differ")
    files = {"README.md":ROOT/"docs/ios/store/source.md", "rebuild.py":HERE/"rebuild.py"}
    collect_sources(files)
    for name in ("ThirdPartyNotices.txt", "SourceOffer.txt", "rights.json", "inventory.json"):
        files[name] = OUT/name
    files["build.json"] = (json.dumps(dict(source=digest, go=verify.GO, tags=verify.TAGS, modules=modules,
                         rust=command("rustc","--version"), xcode=command("xcodebuild","-version"),
                         xcodegen=command("xcodegen","--version")), indent=2, sort_keys=True)+"\n").encode()
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        work=Path(tmp)
        rust_inputs(files, work, report["components"])
        go_inputs(files, work, report["components"])
        write_kit(files, work/"kit.zip")
        os.replace(work/"kit.zip", KIT)
    print("Local source kit:",len(files),"inputs",sha(KIT.read_bytes()))


def rebuild():
    (OUT/"rebuild.json").unlink(missing_ok=True)
    digest = sha(KIT.read_bytes())
    candidate = json.loads((OUT/"candidate.json").read_text())
    check(candidate["kitSHA256"] == digest, "source kit does not match candidate")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        with zipfile.ZipFile(KIT) as archive:
            entries = verify_kit(KIT)
            check(entries["rebuild.py"] == sha((HERE/"rebuild.py").read_bytes()), "unexpected rebuild recipe")
            check(json.loads(archive.read("build.json"))["source"] == candidate["source"], "source mismatch")
            archive.extractall(tmp)
        subprocess.run([sys.executable,"-Bu","rebuild.py"],cwd=tmp,check=True)
        check(sha(KIT.read_bytes()) == digest, "source kit changed while rebuilding")
        (OUT/"rebuild.json").write_text(json.dumps(dict(kitSHA256=digest, unsigned=True))+"\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["rebuild"]:
        raise SystemExit("usage: python3 -B scripts/ios/store/sourcekit.py rebuild")
    rebuild()
