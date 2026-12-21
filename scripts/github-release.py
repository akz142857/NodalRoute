"""Publish both desktop installers and signed updates in a single verified draft."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

import update_package as updater
import bundle_core

REPO = "akz142857/NodalRoute"
ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def api(endpoint, *args):
    return json.loads(command("gh", "api", f"repos/{REPO}/{endpoint}", *args))


def version_check():
    config = json.loads(Path("apps/desktop/src-tauri/tauri.conf.json").read_text())
    version = config["version"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", version), "Expected a stable version")
    package = json.loads(Path("apps/desktop/package.json").read_text())
    metadata = json.loads(command("cargo", "metadata", "--locked", "--no-deps", "--format-version=1"))
    require({p["version"] for p in metadata["packages"]} == {package["version"]} == {version},
            "Workspace, package.json and Tauri versions differ")
    require(config["identifier"] == "com.claycosmos.nodalroute", "Unexpected bundle ID")
    plugin = config["plugins"]["updater"]
    require(plugin["requireSignedVersion"] and plugin["pubkey"] and
            plugin["endpoints"] == [f"https://github.com/{REPO}/releases/latest/download/latest.json"],
            "Unexpected updater configuration")
    win = json.loads(Path("apps/desktop/src-tauri/tauri.windows.conf.json").read_text())
    require(win["plugins"]["updater"]["endpoints"] ==
            [f"https://github.com/{REPO}/releases/latest/download/latest-windows.json"],
            "Unexpected Windows updater configuration")
    for suffix in ("", "-windows"):
        path = ROOT / "docs/releases" / f"{version}{suffix}.md"
        require(path.is_file() and path.read_text(encoding="utf-8").strip(),
                f"Missing release notes: {path.name}")
    return version


def gate():
    require(api("git/ref/heads/main")["object"]["sha"] == revision, "main moved")
    def passed_run(workflow):
        runs = api(f"actions/workflows/{workflow}/runs?branch=main&event=push&head_sha={revision}")
        latest = next((r for r in runs["workflow_runs"] if r["head_sha"] == revision), None)
        require(latest and latest["conclusion"] == "success", f"{workflow} must pass on this commit")
        return latest["id"]

    passed_run("ci.yml")
    run_id = passed_run("windows.yml")
    refs = api(f"git/matching-refs/tags/{tag}")
    require(not any(r["ref"] == f"refs/tags/{tag}" for r in refs), f"Tag {tag} already exists")
    return run_id


def windows_artifact(run_id):
    artifacts = api(f"actions/runs/{run_id}/artifacts")["artifacts"]
    matches = [a for a in artifacts if a["name"] == "NodalRoute-windows-x64" and not a["expired"]]
    require(len(matches) == 1, "Expected one Windows installer artifact")
    artifact = matches[0]
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "windows.zip"
        with archive.open("wb") as dest:
            subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"],
                           stdout=dest, check=True)
        require(artifact.get("digest") == "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(),
                "Windows artifact digest mismatch")
        with zipfile.ZipFile(archive) as z:
            require(z.namelist() == [installer] and 0 < z.getinfo(installer).file_size <= 256 * 1024 * 1024,
                    "Unexpected Windows artifact contents")
            return z.read(installer)


def checksums(digests, names):
    return "".join(f"{digests[name]}  {name}\n" for name in names).encode()


def local_checksums(out, names):
    return checksums({name: hashlib.sha256((out / name).read_bytes()).hexdigest() for name in names}, names)


def check_files(out, names):
    bundle_core.verify_kit(out / bundle_core.SOURCE)
    sums = local_checksums(out, names)
    require((out / "SHA256SUMS").read_bytes() == sums, "Invalid release checksums")
    require((out / updater.MANIFEST).read_bytes() == updater.manifest(out, version, notes, REPO),
            "Update manifest does not match version, notes or signature")
    return hashlib.sha256(sums).hexdigest()


def check_windows(out, run_id):
    require((out / "SHA256SUMS-windows").read_bytes() == local_checksums(out, windows),
            "Invalid Windows checksums")
    require((out / installer).read_bytes() == windows_artifact(run_id),
            "Installer differs from tested Windows artifact")
    manifest = json.loads((out / "latest-windows.json").read_bytes())
    signature = (out / (installer + ".sig")).read_text().strip()
    expected = {"url": f"https://github.com/{REPO}/releases/download/{tag}/{installer}",
                "signature": signature}
    body = updater.release_notes(windows_notes, version, REPO)
    require(signature and manifest == {"version": version, "notes": body,
                                       "platforms": {"windows-x86_64": expected}},
            "Windows manifest mismatch")


def release_body():
    return updater.release_notes(notes, version, REPO)


def validate_draft(release_id, digest):
    require(re.fullmatch(r"[0-9]+", release_id) and re.fullmatch(r"[0-9a-f]{64}", digest),
            "Invalid release inputs")
    draft = api(f"releases/{release_id}")
    require(draft["draft"] and not draft["prerelease"] and draft["tag_name"] == tag
            and draft["target_commitish"] == revision, "Draft does not match the commit")
    return validate_assets(draft, digest)


def validate_assets(release, digest):
    assets = release["assets"]
    require(len(assets) == len(payloads) + 1 and {a["name"] for a in assets} == {*payloads, "SHA256SUMS"}
            and all(a["state"] == "uploaded" and re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest") or "")
                    for a in assets), "Unexpected release assets")
    digests = {a["name"]: a["digest"].split(":")[1] for a in assets}
    require(hashlib.sha256(checksums(digests, payloads)).hexdigest() == digests["SHA256SUMS"] == digest,
            "Release assets changed")
    require((release["body"] or "").replace("\r\n", "\n").strip() == release_body(),
            "Release notes changed")
    return {a["name"]: a["id"] for a in assets}


def published():
    """Read-only. Check GitHub's Latest selection and the URLs used by installed apps."""
    release = api("releases/latest")
    require(not release["draft"] and not release["prerelease"] and release["tag_name"] == tag
            and release["target_commitish"] == revision
            and api(f"git/ref/tags/{tag}")["object"]["sha"] == revision,
            "Latest release or tag does not match HEAD")
    validate_assets(release, check_files(out, payloads))
    for name in (updater.MANIFEST, "latest-windows.json", "SHA256SUMS"):
        url = f"https://github.com/{REPO}/releases/latest/download/{name}"
        data = subprocess.check_output(["curl", "-q", "-fsSL", "--proto", "=https",
                                        "--max-time", "60", "--retry", "3",
                                        "--max-filesize", "262144", url])
        require(data == (out / name).read_bytes(), f"Latest download mismatch: {name}")
        print(f"{name} OK")
    print(f"Verified {tag} at {revision} with {len(release['assets'])} assets")


def stage(run_id):
    dmg = out / filename
    # Signing writes macOS-only checksums. A retried stage may already have combined them.
    combined = local_checksums(out, payloads)
    if (out / "SHA256SUMS").read_bytes() != combined:
        check_files(out, mac)
    check_windows(out, run_id)
    env = dict(os.environ, NODALROUTE_UPDATE_DIR=str(out))
    env.pop("NODALROUTE_TEST_PUBLIC_KEY", None)
    subprocess.run(["cargo", "test", "--locked", "-p", "nodalroute-desktop",
                    "updates::tests::signed_windows_installer", "--", "--ignored", "--exact"],
                   env=env, check=True)
    subprocess.run(["scripts/verify-macos.sh", dmg, version, revision, out / updater.ARCHIVE], check=True)
    (out / "SHA256SUMS.tmp").write_bytes(combined)
    (out / "SHA256SUMS.tmp").replace(out / "SHA256SUMS")
    digest = check_files(out, payloads)
    subprocess.run(["gh", "release", "create", tag, *(out / name for name in payloads),
                    out / "SHA256SUMS", "--repo", REPO, "--draft",
                    "--target", revision, "--title", f"NodalRoute {version}",
                    "--notes-file", "-"], input=release_body(), text=True, check=True)
    rid = command("gh", "release", "view", tag, "--repo", REPO, "--json", "databaseId", "--jq", ".databaseId")
    print(f"Draft {rid}, SHA-256 of SHA256SUMS {digest}", flush=True)
    validate_draft(rid, digest)
    subprocess.run(["gh", "workflow", "run", "release.yml", "--repo", REPO, "--ref", "main",
                    "-f", f"release_id={rid}", "-f", f"sha256={digest}"], check=True)


def verify(assets, digest, run_id):
    with tempfile.TemporaryDirectory() as directory:
        for name, asset_id in assets.items():
            with (Path(directory) / name).open("wb") as dest:
                subprocess.run(["gh", "api", f"repos/{REPO}/releases/assets/{asset_id}",
                                "-H", "Accept: application/octet-stream"], stdout=dest, check=True)
        downloaded = Path(directory)
        require(check_files(downloaded, payloads) == digest, "Download mismatch")
        check_windows(downloaded, run_id)
        # The verifier never executes the mounted release or needs a GitHub token.
        env = {k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
        subprocess.run(["scripts/verify-macos.sh", downloaded / filename, version, revision,
                        downloaded / updater.ARCHIVE], env=env, check=True)


def publish(rid):
    release = api(f"releases/{rid}", "-X", "PATCH", "-F", "draft=false", "-F", "prerelease=false",
                  "-f", "make_latest=true")
    require(not release["draft"] and api(f"git/ref/tags/{tag}")["object"]["sha"] == revision,
            "Check published release and tag")
    print(release["html_url"])


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    require(mode == "cleanup" or not args, "Unexpected release arguments")
    version = version_check()
    if mode == "check":
        print(version)
        sys.exit(0)
    tag = f"v{version}"
    filename = f"NodalRoute_{version}_universal.dmg"
    revision = command("git", "rev-parse", "HEAD")
    out = ROOT / "target" / "distribution" / revision
    notes = ROOT / "docs" / "releases" / f"{version}.md"
    mac = (filename, updater.ARCHIVE, updater.SIGNATURE, updater.MANIFEST, bundle_core.SOURCE)
    installer = f"NodalRoute_{version}_x64-setup.exe"
    windows = (installer, installer + ".sig", "latest-windows.json")
    windows_notes = ROOT / "docs" / "releases" / f"{version}-windows.md"
    payloads = (*mac, *windows, "SHA256SUMS-windows")
    if mode == "updater":
        updater.build(out, version, notes, REPO)
        sys.exit(0)
    if mode == "checksums":
        bundle_core.verify_kit(out / bundle_core.SOURCE)
        sys.stdout.buffer.write(local_checksums(out, mac))
        sys.exit(0)
    if mode == "cleanup":
        from clean_build import clean_release
        require(args == [revision], "Release commit changed")
        check_files(out, mac if (out / "SHA256SUMS").read_bytes() == local_checksums(out, mac) else payloads)
        clean_release(revision)
        sys.exit(0)
    if mode == "published":
        published()
        sys.exit(0)
    run_id = gate()
    if mode == "windows":
        data = windows_artifact(run_id)
        out.mkdir(parents=True, exist_ok=True)
        with (out / installer).open("xb") as dest:
            dest.write(data)
    elif mode == "stage":
        stage(run_id)
    else:
        require(os.environ.get("GITHUB_SHA") == revision and os.environ.get("GITHUB_REPOSITORY") == REPO
                and os.environ.get("GITHUB_REF") == "refs/heads/main", "Expected Actions on main")
        rid, digest = os.environ["RELEASE_ID"], os.environ["SUMS_SHA256"]
        assets = validate_draft(rid, digest)
        if mode == "verify":
            verify(assets, digest, run_id)
        elif mode == "publish":
            publish(rid)
        else:
            raise SystemExit("Unknown operation")
