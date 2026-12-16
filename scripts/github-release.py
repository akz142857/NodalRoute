"""Release a signed Universal DMG via a private draft and two GitHub Actions jobs."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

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
    return version


def gate():
    require(api("git/ref/heads/main")["object"]["sha"] == revision, "main moved")
    runs = api(f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={revision}")
    latest = next((r for r in runs["workflow_runs"] if r["head_sha"] == revision), None)
    require(latest and latest["conclusion"] == "success", "CI must pass on this commit")
    refs = api(f"git/matching-refs/tags/{tag}")
    require(not any(r["ref"] == f"refs/tags/{tag}" for r in refs), f"Tag {tag} already exists")


def checksum(digest):
    return f"{digest}  {filename}\n".encode()


def validate_draft(release_id, digest):
    require(re.fullmatch(r"[0-9]+", release_id) and re.fullmatch(r"[0-9a-f]{64}", digest),
            "Invalid release inputs")
    draft = api(f"releases/{release_id}")
    require(draft["draft"] and not draft["prerelease"] and draft["tag_name"] == tag
            and draft["target_commitish"] == revision, "Draft does not match the commit")
    expected = {filename: digest, "SHA256SUMS": hashlib.sha256(checksum(digest)).hexdigest()}
    assets = draft["assets"]
    require(len(assets) == 2 and all(a["state"] == "uploaded" for a in assets)
            and {a["name"]: a["digest"] for a in assets} ==
            {name: f"sha256:{sha}" for name, sha in expected.items()}, "Unexpected release assets")
    return {a["name"]: a["id"] for a in assets}


def stage():
    out = ROOT / "target" / "distribution" / revision
    dmg = out / filename
    sums = out / "SHA256SUMS"
    digest = hashlib.sha256(dmg.read_bytes()).hexdigest()
    require(sums.read_bytes() == checksum(digest), "Invalid local checksum")
    subprocess.run(["scripts/verify-macos.sh", dmg, version, revision], check=True)
    subprocess.run(["gh", "release", "create", tag, dmg, sums, "--repo", REPO, "--draft",
                    "--target", revision, "--title", f"NodalRoute {version}",
                    "--notes-file", f"docs/releases/{version}.md"], check=True)
    rid = command("gh", "release", "view", tag, "--repo", REPO, "--json", "databaseId", "--jq", ".databaseId")
    print(f"Draft {rid}, SHA-256 {digest}", flush=True)
    validate_draft(rid, digest)
    subprocess.run(["gh", "workflow", "run", "release.yml", "--repo", REPO, "--ref", "main",
                    "-f", f"release_id={rid}", "-f", f"sha256={digest}"], check=True)


def verify(assets, digest):
    with tempfile.TemporaryDirectory() as directory:
        for name, asset_id in assets.items():
            with (Path(directory) / name).open("wb") as dest:
                subprocess.run(["gh", "api", f"repos/{REPO}/releases/assets/{asset_id}",
                                "-H", "Accept: application/octet-stream"], stdout=dest, check=True)
        dmg = Path(directory) / filename
        require(hashlib.sha256(dmg.read_bytes()).hexdigest() == digest and
                (Path(directory) / "SHA256SUMS").read_bytes() == checksum(digest), "Download mismatch")
        # The verifier never executes the mounted release or needs a GitHub token.
        env = {k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
        subprocess.run(["scripts/verify-macos.sh", dmg, version, revision], env=env, check=True)


def publish(rid):
    release = api(f"releases/{rid}", "-X", "PATCH", "-F", "draft=false", "-F", "prerelease=false",
                  "-f", "make_latest=true")
    require(not release["draft"] and api(f"git/ref/tags/{tag}")["object"]["sha"] == revision,
            "Check published release and tag")
    print(release["html_url"])


if __name__ == "__main__":
    mode, = sys.argv[1:]
    version = version_check()
    if mode == "check":
        print(version)
        sys.exit(0)
    tag = f"v{version}"
    filename = f"NodalRoute_{version}_universal.dmg"
    revision = command("git", "rev-parse", "HEAD")
    gate()
    if mode == "stage":
        stage()
    else:
        require(os.environ.get("GITHUB_SHA") == revision and os.environ.get("GITHUB_REPOSITORY") == REPO
                and os.environ.get("GITHUB_REF") == "refs/heads/main", "Expected Actions on main")
        rid, digest = os.environ["RELEASE_ID"], os.environ["DMG_SHA256"]
        assets = validate_draft(rid, digest)
        if mode == "verify":
            verify(assets, digest)
        elif mode == "publish":
            publish(rid)
        else:
            raise SystemExit("Unknown operation")
