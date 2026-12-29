"""Offline, recipient-facing Xray sources. Never distribute the private review kit."""
import json
import zipfile
from pathlib import Path

from run import check, inventory
from xray_scope import XRAY, VERSION, TOOLCHAIN, UPSTREAM
import sourcekit

NAME = "Xray-MPL.zip"
PREFIX = "source/"+XRAY+"@"+VERSION+"/"
sha = inventory.sha


def recipient_files(tmp):
    # Only files from the pinned, patched upstream tree may enter this package.
    # No first-party app sources, private approvals, diagnostics or credentials.
    archive = tmp/"xray-upstream.zip"
    check(sha(archive.read_bytes()) == UPSTREAM, "Xray source drift")
    tree = tmp/PREFIX
    upstream = XRAY+"@"+VERSION+"/"
    with zipfile.ZipFile(archive) as z:
        original = {n[len(upstream):]: sha(z.read(n)) for n in z.namelist()
                    if n.startswith(upstream) and not n.endswith("/")}
    files = {}
    for p in sorted(tree.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(tree).as_posix()
        check(rel in original and p.resolve()==p, "unexpected Xray input")
        files["xray-core/"+rel] = p
    changed = {k: sha(files["xray-core/"+k].read_bytes()) if "xray-core/"+k in files else None
               for k in original}
    changes = {k: v or "removed" for k, v in changed.items() if v != original[k]}
    check(changes and all(k.endswith(".go") for k in changes), "unexpected source changes")
    check(changed["LICENSE"] == original["LICENSE"], "license modified")
    files["mobile.patch"] = tmp/"mobile.patch"
    files["changes.json"] = json.dumps(dict(module=XRAY, version=VERSION,
        upstreamSHA256=UPSTREAM, changes=changes), sort_keys=True, indent=2).encode()
    files["README.txt"] = (
        "NodalRoute iOS · Xray-core source offer\n\n"
        "The modified Xray-core module is supplied in xray-core/ under Mozilla Public License 2.0.\n"
        "Read xray-core/LICENSE and the copyright notices in each file. You may use, modify and\n"
        "redistribute this source under those terms. No purchase or online access is required.\n"
        "Upstream https://github.com/XTLS/Xray-core/tree/cb0b20ee851d7fd68a903756b0c6ae3cd6486349\n"
        "Module "+XRAY+" "+VERSION+"\n"
        "changes.json identifies edits and client-only exclusions. mobile.patch is the corresponding diff.\n"
        "The directory already includes these edits. Do not reapply the patch.\n"
        "The iOS client links selected outbound packages only. To use this source in a Go module,\n"
        "with "+TOOLCHAIN+" run go mod edit -replace="+XRAY+"=./xray-core from the parent directory.\n"
        "This package contains the covered component, not the complete NodalRoute application.\n"
    ).encode()
    return files


def generate(tmp):
    files = recipient_files(tmp)
    sourcekit.write_kit(files, tmp/NAME)
    digest = sha((tmp/NAME).read_bytes())
    (tmp/"SourceOffer.txt").write_text(
        "Xray-core "+VERSION+" · MPL-2.0\n"
        "NodalRoute → Settings → Help and licenses → Share Xray source code\n"
        "Save the included "+NAME+" to Files. No connection or purchase is required.\n"
        "SHA-256 "+digest+"\n")
    return digest


def verify_package(package, review):
    entries = sourcekit.verify_kit(package)
    with zipfile.ZipFile(review) as internal, zipfile.ZipFile(package) as public:
        allowed = {"README.txt", "changes.json", "mobile.patch"}
        covered = {k[len(PREFIX):] for k in internal.namelist() if k.startswith(PREFIX)}
        check(covered and set(entries) == allowed | {"xray-core/"+k for k in covered},
              "unexpected or missing public source")
        check(sha(internal.read("xray-upstream.zip")) == UPSTREAM, "upstream mismatch")
        check(entries["mobile.patch"] == sha(internal.read("mobile.patch")), "patch mismatch")
        for rel in covered:
            check(entries["xray-core/"+rel] == sha(internal.read(PREFIX+rel)), "source mismatch: "+rel)
        check(b"Mozilla Public License" in public.read("xray-core/LICENSE"), "missing MPL")
        for sdk in ("iphoneos","iphonesimulator"):
            rows = json.loads(internal.read(sdk+"-packages.json"))
            for pkg, record in rows.items():
                if not pkg.startswith(XRAY+"/"):
                    continue
                for name, item in record["files"].items():
                    rel = "xray-core/"+pkg[len(XRAY)+1:]+"/"+name
                    check(entries.get(rel) == item["sha256"], "compiled file missing: "+rel)
    return sha(Path(package).read_bytes())
