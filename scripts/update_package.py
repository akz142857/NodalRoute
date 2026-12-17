"""Build a Tauri macOS update from the exact stapled Universal app used in the DMG."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import bundle_core

ARCHIVE = "NodalRoute.app.tar.gz"
SIGNATURE = ARCHIVE + ".sig"
MANIFEST = "latest.json"


def release_notes(notes, version, repo):
    text = notes.read_text(encoding="utf-8").strip()
    if not text:
        raise SystemExit("Missing release notes")
    url = f"https://github.com/{repo}/releases/download/v{version}/{bundle_core.SOURCE}"
    return (text + f"\n\n内置 sing-box {bundle_core.VERSION}（GPL-3.0-or-later）。"
            f"对应源码、依赖及构建脚本\n{url}")


def manifest(directory, version, notes, repo):
    signature = (directory / SIGNATURE).read_text().strip()
    asset = {"url": f"https://github.com/{repo}/releases/download/v{version}/{ARCHIVE}",
             "signature": signature}
    data = {"version": version, "notes": release_notes(notes, version, repo),
            "platforms": {arch: asset for arch in ("darwin-aarch64", "darwin-x86_64")}}
    body = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    if not signature or not data["notes"] or len(body) > 256 * 1024:
        raise SystemExit("Invalid signature, missing notes or oversized update manifest")
    return body


def build(directory, version, notes, repo):
    app = directory / "volume/NodalRoute.app"
    cli = directory / "source/apps/desktop/node_modules/.bin/tauri"
    key = Path(os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PATH", "~/.tauri/nodalroute.key")).expanduser()
    if not key.is_file():
        raise SystemExit("Set TAURI_SIGNING_PRIVATE_KEY_PATH to the NodalRoute updater key")
    with tarfile.open(directory / ARCHIVE, "w:gz") as archive:
        archive.add(app, arcname=app.name)
    compare(app, directory / ARCHIVE)
    env = {k: os.environ[k] for k in ("HOME", "PATH")}
    env["TAURI_SIGNING_PRIVATE_KEY_PASSWORD"] = os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "")
    subprocess.run([cli, "signer", "sign", "--private-key-path", key, "--app-version", version,
                    directory / ARCHIVE], check=True, env=env, stdout=subprocess.DEVNULL)
    (directory / MANIFEST).write_bytes(manifest(directory, version, notes, repo))


def compare(app, archive):
    """Compare the entire archive to the mounted DMG without extracting or executing it."""
    expected = {p.relative_to(app.parent).as_posix(): p for p in (app, *app.rglob("*"))}
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            file = expected.pop(member.name, None)
            if file is None or file.is_symlink() or member.mode & 0o7777 != file.stat().st_mode & 0o7777:
                raise SystemExit(f"Unexpected updater entry or permissions: {member.name}")
            if member.isdir() and file.is_dir():
                continue
            if not member.isfile() or not file.is_file() or member.size != file.stat().st_size:
                raise SystemExit(f"Invalid updater file: {member.name}")
            with package.extractfile(member) as src, file.open("rb") as dest:
                while chunk := src.read(1024 * 1024):
                    if chunk != dest.read(len(chunk)):
                        raise SystemExit(f"Updater content differs from DMG: {member.name}")
    if expected:
        raise SystemExit("Update archive is incomplete")


if __name__ == "__main__":
    compare(Path(sys.argv[1]), Path(sys.argv[2]))
