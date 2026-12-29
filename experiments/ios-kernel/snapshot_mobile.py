"""Freeze the mobile build inputs when desktop and iOS development share a checkout."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mobile import ROOT, OUT, HERE, store, verify, sourcekit, run, check, sha, ENV, ENV_X, main, measure


def snapshot():
    OUT.mkdir(parents=True, exist_ok=True)
    # The shared project is a checked input as well as the simulator entry point.
    # Require the same generated project on disk and in the isolated build.
    paths = sorted(p for p in store.source_paths() if (ROOT/p).is_file() and not p.endswith(".pyc"))
    original = store.source_digest(paths)
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        tree = Path(directory)
        for name in paths:
            path = ROOT/name
            check(path.resolve()==path and sourcekit.safe(name), "unexpected source path")
            (tree/name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, tree/name)
        check(original == store.source_digest(paths) ==
              sha(json.dumps([(p, sha((tree/p).read_bytes())) for p in paths]).encode()), "inputs changed during snapshot")
        run("xcodegen", "generate", "--spec", "apps/ios/project.yml", cwd=tree)
        check(all((tree/p).read_bytes() == (ROOT/p).read_bytes() for p in paths if p.startswith("apps/ios/")),
              "iOS project drift: regenerate with xcodegen generate --spec apps/ios/project.yml")
        # Cargo reads all workspace manifests even for -p. Isolate the
        # three mobile members exactly as the source kit does.
        manifest = tree/"Cargo.toml"
        members = "members = "+json.dumps(["crates/"+name for name in sourcekit.CRATES])
        manifest.write_text(re.sub(r"members = \[.*?\]", members, manifest.read_text(), count=1, flags=re.S))
        run("cargo","tree","--offline","-p","ios-bridge","--target","aarch64-apple-ios",
            "-e","normal,build",cwd=tree,capture=True)
        (tree/"inputs.json").write_text(json.dumps(paths))
        driver = tree/"experiments/ios-kernel"/Path(__file__).name
        subprocess.run([sys.executable, "-Bu", driver, str(ROOT)], cwd=tree, check=True)
        result = tree/"target/ios-xray-mobile"
        for item in result.iterdir():
            if item.is_file() and item.name!="results.json":
                item.replace(OUT/item.name)
        for sdk in ["iphoneos","iphonesimulator","measurement-tools"]:
            (OUT/sdk).mkdir(exist_ok=True)
            for file in (result/sdk).iterdir():
                file.replace(OUT/sdk/file.name)
        record = json.loads((result/"results.json").read_text())
        record.update(workspaceSnapshot=original, liveSource=store.source_digest())
        (result/"results.json").write_text(json.dumps(record, indent=2, sort_keys=True))
        (result/"results.json").replace(OUT/"results.json")
        print("Workspace still matches snapshot:", record["liveSource"] == original)


if __name__ == "__main__":
    if len(sys.argv)==1:
        snapshot()
        measure()
    else:
        original = Path(sys.argv[1])
        check(ROOT.parent.parent == original/"target", "unexpected snapshot location")
        verify.ARCHIVE = original/"target/sing-box-cache"/verify.ARCHIVE.name
        for env in (ENV, ENV_X):
            env["GOCACHE"] = str(original/"target/ios-m0/go-cache")
        main(json.loads((ROOT/"inputs.json").read_text()))
