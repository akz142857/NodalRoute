"""Sign a tested NSIS artifact and write the independent Windows update channel."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from update_package import release_notes

root = Path(__file__).resolve().parents[1]
desktop = root / "apps/desktop"
config = json.loads((desktop / "src-tauri/tauri.conf.json").read_text())
windows = json.loads((desktop / "src-tauri/tauri.windows.conf.json").read_text())
version = config["version"]
repo = "akz142857/NodalRoute"
releases = f"https://github.com/{repo}/releases"
out = Path(sys.argv[1]).resolve()
installer = out / f"NodalRoute_{version}_x64-setup.exe"
signature = out / (installer.name + ".sig")
manifest = out / "latest-windows.json"
notes = release_notes(root / f"docs/releases/{version}-windows.md", version, repo)
if (not re.fullmatch(r'\d+\.\d+\.\d+', version) or not notes
        or not config["plugins"]["updater"]["requireSignedVersion"]
        or windows["plugins"]["updater"]["endpoints"] != [f"{releases}/latest/download/{manifest.name}"]):
    raise SystemExit("Unexpected version, notes or Windows update settings")
if installer.is_symlink() or not 0 < installer.stat().st_size <= 256 * 1024 * 1024:
    raise SystemExit("Invalid installer")
with installer.open("rb") as exe:
    if exe.read(2) != b"MZ":
        raise SystemExit("Expected a PE installer")
    exe.seek(60)
    exe.seek(int.from_bytes(exe.read(4), "little"))
    if exe.read(4) != b"PE\0\0":
        raise SystemExit("Expected a PE installer")

key = Path(os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PATH", "~/.tauri/nodalroute.key")).expanduser()
if not key.is_file():
    raise SystemExit("Missing Tauri updater key")
cli = desktop / "node_modules/@tauri-apps/cli/tauri.js"
env = {k: os.environ[k] for k in ("HOME", "PATH", "SystemRoot", "TEMP", "USERPROFILE") if k in os.environ}
env["TAURI_SIGNING_PRIVATE_KEY_PASSWORD"] = os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "")
subprocess.run(["node", cli, "signer", "sign", "--private-key-path", key, "--app-version",
                version, installer], env=env, check=True, stdout=subprocess.DEVNULL)
entry = {"url": f"{releases}/download/v{version}/{installer.name}",
         "signature": signature.read_text().strip()}
doc = {"version": version, "notes": notes, "platforms": {"windows-x86_64": entry}}
data = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode()
if not entry["signature"] or len(data) > 256 * 1024:
    raise SystemExit("Invalid Windows update manifest")
manifest.write_bytes(data)
sums = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
               for path in (installer, signature, manifest))
(out / "SHA256SUMS-windows").write_bytes(sums.encode())
