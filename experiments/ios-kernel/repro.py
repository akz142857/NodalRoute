"""Shared flags for independent unsigned Store builds from local inputs."""
import os
from pathlib import Path
import subprocess
import sys

EPOCH = "946684800"
GO_LINK = ["-ldflags=-buildid= -w"]


def environment(env):
    return dict(env, ZERO_AR_DATE="1", SOURCE_DATE_EPOCH=EPOCH, SWIFT_DETERMINISTIC_HASHING="1")


def rust_library(work, target):
    # Both passes compile the same reduced workspace from local .crate files.
    # Inject path remaps at rustc invocation time, after Cargo has computed
    # crate identities (otherwise temporary paths enter its metadata hashes).
    from run import run
    env = environment(os.environ)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    wrapper = work/"remap-rustc"
    wrapper.write_text("#!/bin/sh\nexec \"$NR_PYTHON\" -B \"$NR_WRAPPER\" \"$@\"\n")
    wrapper.chmod(0o700)
    env.update(CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(work/"target"),
               CARGO_HOME=str(work/"cargo"), RUSTC_WRAPPER=str(wrapper),
               NR_WRAPPER=str(Path(__file__).resolve()), NR_PYTHON=sys.executable,
               NR_WORK=str(work), NR_TOOLCHAIN=subprocess.check_output(
                   ["rustc","--print","sysroot"], text=True).strip())
    run("cargo", "build", "--offline", "--locked", "--release", "--target", target,
        "-p", "ios-bridge", cwd=work, env=env)
    return work/"target"/target/"release/libnr_ios.a"


if __name__ == "__main__":
    work = Path(os.environ["NR_WORK"])
    maps = [(work, "/nr"), (os.environ["NR_TOOLCHAIN"], "/rust")]
    # rustc uses the last matching prefix. The local registry directory
    # contains a hash of its absolute file URL, even with a locked graph.
    maps.extend((p, "/crates") for p in sorted((work/"cargo/registry/src").glob("*")))
    args = sys.argv[1:]
    if "--crate-name" in args:
        args.extend(f"--remap-path-prefix={source}={dest}" for source,dest in maps)
    os.execvp(args[0], args)
