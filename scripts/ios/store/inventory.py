"""Build the iOS compile inventory and notice bundle entirely from locked local inputs."""
import hashlib
from datetime import date
import rights
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "target/ios-store"
sys.path.insert(0, str(ROOT / "scripts/ios/m0"))
import verify

def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args, **extra):
    return subprocess.check_output(args, cwd=ROOT, text=True, env=dict(os.environ, GOPROXY="off",
                                   GOTOOLCHAIN=verify.GO, CARGO_NET_OFFLINE="true", **extra)).strip()


def notice(path):
    parts = Path(path).parts[1:]
    return (len(parts) == 1 and re.match(r"^(licen[sc]e|copying|notice|copyright|patents|unlicense)([._-].*)?$",
                                         parts[0], re.I)) or (len(parts) == 2 and parts[0].lower() == "licenses")


def untar(path):
    with tarfile.open(path) as archive:
        return {m.name.split("/", 1)[1]: archive.extractfile(m).read()
                for m in archive if m.isfile() and notice(m.name)}


def proxy_base(module, version):
    escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), module)
    return escaped + "/@v/" + version


def go_files(module, version, cache):
    if module == "github.com/sagernet/sing-box":
        path = verify.ARCHIVE
        if sha(path.read_bytes()) != verify.DIGEST:
            raise ValueError("upstream digest mismatch")
        files = untar(path)
        with tarfile.open(path) as archive:
            file, = [m for m in archive if m.name.endswith("/common/ja3/LICENSE")]
            files["common/ja3/LICENSE"] = archive.extractfile(file).read()
        return verify.DIGEST, files
    path = cache / "cache/download" / (proxy_base(module, version) + ".zip")
    with zipfile.ZipFile(path) as archive:
        prefix = module + "@" + version + "/"
        licenses = {f[len(prefix):]: archive.read(f) for f in archive.namelist()
                    if f.startswith(prefix) and not f.endswith("/") and notice("mod/" + f[len(prefix):])}
    return sha(path.read_bytes()), licenses


def inventory():
    docs, records = {}, []

    def add(language, name, version, digest, files, declared=None):
        notices = {}
        for file, data in sorted(files.items()):
            text = data.decode("utf-8-sig").strip()
            if text:
                key = sha(text.encode())
                notices[file] = key
                docs[key] = text
        records.append(dict(ecosystem=language, name=name, version=version, sha256=digest,
                            declared=declared, notices=notices))
    cache = Path(command("go", "env", "GOMODCACHE"))
    goroot = Path(command("go", "env", "GOROOT"))
    add("Go", "Go runtime", verify.GO, None, {n: (goroot/n).read_bytes() for n in ("LICENSE", "PATENTS")})
    modules = (verify.OUT / "iphoneos-modules.txt").read_text().splitlines()
    if "github.com/sagernet/sing-box" not in modules:
        raise ValueError("missing mobile entry point")
    for row in modules:
        module, version = row.split() if " " in row else (row, "v" + verify.ARCHIVE.name[9:-7])
        if not re.fullmatch(r"[a-zA-Z0-9_./-]+", module) or ".." in module or module.startswith("/") or not re.fullmatch(r"v[0-9A-Za-z.+-]+", version):
            raise ValueError("invalid module row")
        digest, files = go_files(module, version, cache)
        declared = None
        if rights.gpl_notice(files.get("LICENSE", b"").decode("utf-8-sig")):
            declared = "GPL-3.0-or-later"
        elif module == "github.com/hashicorp/yamux" and b"Mozilla Public License" in files["LICENSE"]:
            declared = "MPL-2.0"
        add("Go", module, version, digest, files, declared)
    rust = Path(command("rustc", "--print", "sysroot")) / "share/doc/rust/licenses"
    add("Rust", "Rust runtime", command("rustc", "--version").split()[1], None,
        {name: (rust/name).read_bytes() for name in ("Apache-2.0.txt", "MIT.txt")})
    checksums = {}
    for block in (ROOT / "Cargo.lock").read_text().split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(name|version|checksum) = "([^"]+)"$', block, re.M))
        if "checksum" in fields:
            checksums[(fields["name"], fields["version"])] = fields["checksum"]
    base = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")) / "registry/cache"
    tree = command("cargo", "tree", "--offline", "--locked", "--target", "aarch64-apple-ios",
                   "-e", "normal,build", "-p", "ios-bridge", "--prefix", "none", "--format", "{p}|{l}", "--no-dedupe")
    for line in sorted(set(tree.splitlines())):
        package, declared = line.split("|", 1)
        name, version = package.split()[:2]
        version = version.removeprefix("v")
        if name in ("ios-bridge", "core-model", "singbox-compiler"):
            add("Rust", name, version, None, {"LICENSE": (ROOT/"LICENSE").read_bytes()}, declared)
            continue
        digest = checksums[name, version]
        path = next((f for f in base.glob("*/" + name + "-" + version + ".crate")
                     if sha(f.read_bytes()) == digest), None)
        if path is None:
            raise ValueError("missing verified crate " + name)
        add("Rust", name, version, digest, untar(path), declared)
    return records, docs


def main():
    records, texts = inventory()
    OUT.mkdir(parents=True, exist_ok=True)
    settings = json.loads((ROOT/"docs/ios/store/distribution.json").read_text())
    url = settings["sourceURL"]
    if not isinstance(url, str) or (url and not rights.valid_source_url(url)):
        raise ValueError("Expected a public source path without credentials or query")
    changed = date.fromisoformat(settings["modificationDate"]).isoformat()
    gpl = [r for r in records if r["declared"] == "GPL-3.0-or-later"]
    if not any(r["name"] == "github.com/sagernet/sing-box" for r in gpl):
        raise ValueError("Unrecognized upstream license")
    matrix = dict(gpl=gpl, sourceURL=url, modificationDate=changed,
                  review=[r["name"] for r in records if r["declared"] in ("MPL-2.0", None, "")],
                  linkage=["NodalRoute", "PacketTunnel"], go=verify.GO, tags=verify.TAGS,
                  scope="Root notices and locked packages. File-level review required.")
    (OUT/"rights.json").write_text(json.dumps(matrix, sort_keys=True, indent=2)+"\n")
    (OUT/"SourceOffer.txt").write_text(url+"\n")
    content = ["NodalRoute · iOS · Third-party notices",
               "Independent build. No endorsement by upstream projects.\n"
               "Original NodalRoute code only, subject to third-party rights and licenses:",
               (ROOT/"LICENSE").read_text(),
               f"Mobile changes by NodalRoute through {changed}: modified sing-box, sing and sing-tun "
               "for memory packet I/O, limited transports, system DNS bootstrap and removal of optional "
               "platform services. The private build of the Go runtime disables process replacement and "
               "file metadata operations. The engine is linked into the application and its extension.",
               "GNU GPL version 3 or later:\n" + "\n".join(r["name"]+" "+r["version"] for r in gpl),
               (ROOT/"licenses/GPL-3.0.txt").read_text()]
    if url:
        content.append("Source code and build instructions: " + url)
    for key, text in sorted(texts.items()):
        names = [r["name"] + " " + r["version"] for r in records if key in r["notices"].values()]
        content.extend([" · ".join(names), text])
    pending = [r["name"] for r in records if not r["notices"]]
    notices = "\n\n".join(content) + "\n"
    (OUT/"ThirdPartyNotices.txt").write_text(notices)
    report = dict(scope="iPhoneOS arm64 normal and build Rust dependencies and staged Go modules",
                  components=records, missingNotices=pending, noticeSHA256=sha(notices.encode()),
                  buildInputs={n: sha((ROOT/n).read_bytes()) for n in
                               ["Cargo.lock", "scripts/ios/m0/minimal.py", "scripts/ios/m0/verify.py"]})
    (OUT/"inventory.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(len(records), "entries,", len(pending), "notice gaps")


if __name__ == "__main__":
    main()
