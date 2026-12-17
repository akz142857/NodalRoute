"""Exercise the release signer and native installer without a release key or network."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile

import update_package as updater

root = Path(__file__).resolve().parents[1]
config = json.loads((root / "apps/desktop/src-tauri/tauri.conf.json").read_text())
version = config["version"]

with tempfile.TemporaryDirectory() as directory:
    out = Path(directory)
    (out / "source").symlink_to(root, target_is_directory=True)
    app = out / "volume/NodalRoute.app/Contents"
    (app / "MacOS").mkdir(parents=True)
    binary = app / "MacOS/NodalRoute"
    binary.write_bytes(b"inert test payload")
    binary.chmod(0o755)
    helper = app / "MacOS/sing-box"
    helper.write_bytes(b"inert standalone helper")
    helper.chmod(0o755)
    notices = app / "Resources/cores"
    notices.mkdir(parents=True)
    (notices / "GPL-3.0.txt").write_bytes((root / "licenses/GPL-3.0.txt").read_bytes())
    (notices / "SOURCE.txt").write_bytes(updater.bundle_core.source_note())
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": config["identifier"], "CFBundleExecutable": binary.name,
        "CFBundleShortVersionString": version,
    }))
    notes = out / "notes.md"
    notes.write_text("Signed update smoke test\n")
    key = out / "test.key"
    cli = root / "apps/desktop/node_modules/.bin/tauri"
    subprocess.run([cli, "signer", "generate", "--ci", "-w", key],
                   check=True, stdout=subprocess.DEVNULL)
    os.environ["TAURI_SIGNING_PRIVATE_KEY_PATH"] = str(key)
    os.environ["TAURI_SIGNING_PRIVATE_KEY_PASSWORD"] = ""
    updater.build(out, version, notes, "akz142857/NodalRoute")
    manifest = json.loads((out / updater.MANIFEST).read_bytes())
    assert f"/releases/download/v{version}/{updater.bundle_core.SOURCE}" in manifest["notes"]
    binary.write_bytes(b"changed test payload")
    try:
        updater.compare(app.parent, out / updater.ARCHIVE)
    except SystemExit:
        pass
    else:
        raise AssertionError("Mismatch with mounted application was accepted")
    env = dict(os.environ, NODALROUTE_UPDATE_DIR=directory,
               NODALROUTE_TEST_PUBLIC_KEY=(out / "test.key.pub").read_text().strip())
    subprocess.run(["cargo", "test", "--locked", "--workspace", "updates::tests::signed_archive_round_trip",
                    "--", "--ignored", "--exact"], cwd=root, env=env, check=True)
