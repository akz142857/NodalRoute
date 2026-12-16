"""Bound local Cargo caches and retire verified macOS release staging files."""
import argparse
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

TARGET = Path(__file__).resolve().parents[1] / "target"
DEBUG_LIMIT_KIB = 12 * 1024 * 1024
CHECK_INTERVAL = 24 * 60 * 60
DEBUG_DIRS = (".fingerprint", "build", "deps", "examples", "incremental")


def local(path):
    # Check every ancestor too. A checkout may redirect target to a shared cache.
    return path.resolve() == path and not path.is_mount()


def cargo_lock(stack, path):
    if not local(path) or not path.is_file():
        return False
    handle = stack.enter_context(path.open("rb"))
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def remove(paths, dry_run):
    for path in paths:
        if path.exists() and local(path):
            print("Would remove" if dry_run else "Removing", path, flush=True)
            if not dry_run:
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()


def clean_debug(dry_run=False):
    debug = TARGET / "debug"
    stamp = debug / ".nodalroute-cache-check"
    if not local(TARGET) or not local(debug) or not local(stamp):
        return
    with ExitStack() as stack:
        if not cargo_lock(stack, debug / ".cargo-lock"):
            return
        if not dry_run and stamp.exists() and time.time() - stamp.stat().st_mtime < CHECK_INTERVAL:
            return
        dirs = [name for name in DEBUG_DIRS if (debug / name).is_dir()]
        if not dirs or not all(local(debug / name) for name in dirs):
            return
        usage = subprocess.check_output(["du", "-sk", *dirs], cwd=debug, text=True)
        sizes = {name: int(size) for size, name in (line.split() for line in usage.splitlines())}
        total = sum(sizes.values())
        if total > DEBUG_LIMIT_KIB:
            # Keep dependency builds warm if dropping incremental state is sufficient.
            if total - sizes.get("incremental", 0) <= DEBUG_LIMIT_KIB:
                dirs = ["incremental"]
            remove([debug / name for name in dirs], dry_run)
        if not dry_run:
            stamp.touch()


def clean_release(revision):
    """Called by github-release.py only after verifying the release files."""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full commit SHA")
    out = TARGET / "distribution" / revision
    if not all(local(p) for p in (TARGET, out.parent, out, out / "target")):
        print("Skipping cleanup of redirected release directory", out)
        return
    if not (out / "built").is_file() or not (out / "SHA256SUMS").is_file():
        return
    with ExitStack() as stack:
        for pattern in ("*/.cargo-lock", "*/*/.cargo-lock"):
            for lock in (out / "target").glob(pattern):
                if not cargo_lock(stack, lock):
                    print("Skipping cleanup of busy release directory", out)
                    return
        staging = ("target", "source", "volume", "NodalRoute.zip", "icon.plist", "built")
        remove([out / name for name in staging], dry_run=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not os.environ.get("CARGO_TARGET_DIR"):
        clean_debug(args.dry_run)
