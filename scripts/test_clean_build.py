"""Exercise cleanup only in disposable directories."""
import fcntl
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import clean_build as cleanup


class BuildCleanupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "target"
        self.debug = self.target / "debug"
        self.revision = "a" * 40
        self.out = self.target / "distribution" / self.revision
        target = patch.object(cleanup, "TARGET", self.target)
        target.start()
        self.addCleanup(target.stop)

    def write(self, path, data=b"keep"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_incremental_first_and_daily_check(self):
        self.write(self.debug / ".cargo-lock")
        deps = self.write(self.debug / "deps/lib.rlib")
        incremental = self.write(self.debug / "incremental/query-cache", b"x" * 65536)
        with patch.object(cleanup, "DEBUG_LIMIT_KIB", 32):
            cleanup.clean_debug(dry_run=True)
            self.assertTrue(incremental.exists())
            cleanup.clean_debug()
        self.assertFalse(incremental.exists())
        with patch.object(cleanup, "DEBUG_LIMIT_KIB", 0):
            cleanup.clean_debug()
        self.assertTrue(deps.exists())

    def test_busy_then_over_budget_preserves_non_cache_files(self):
        lock = self.write(self.debug / ".cargo-lock")
        deps = self.write(self.debug / "deps/lib.rlib")
        keep = [lock, self.write(self.debug / "nodalroute"), self.write(self.debug / "notes.md"),
                self.write(self.target / "acceptance/report.md"), self.write(self.out / "source/code")]
        with patch.object(cleanup, "DEBUG_LIMIT_KIB", 0):
            with lock.open("rb") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                cleanup.clean_debug()
                self.assertTrue(deps.exists())
            cleanup.clean_debug()
        self.assertFalse(deps.exists())
        for path in keep:
            self.assertEqual(path.read_bytes(), b"keep")

    def test_symlinked_cache_is_skipped(self):
        self.write(self.debug / ".cargo-lock")
        external = self.write(self.root / "other/deps/lib.rlib")
        (self.debug / "deps").symlink_to(external.parent)
        with patch.object(cleanup, "DEBUG_LIMIT_KIB", 0):
            cleanup.clean_debug()
        self.assertTrue((self.debug / "deps").is_symlink())
        self.assertTrue(external.exists())
        (self.target / "distribution").symlink_to(self.root / "releases")
        staging = self.write(self.root / "releases" / self.revision / "source/file")
        self.write(self.out / "built")
        self.write(self.out / "SHA256SUMS")
        cleanup.clean_release(self.revision)
        self.assertTrue(staging.exists())

    def test_release_requires_completion_and_idle_build(self):
        staging = [self.write(self.out / name) for name in (
            "source/Cargo.toml", "volume/NodalRoute.app/file", "target/debug/.cargo-lock",
            "target/aarch64-apple-darwin/release/.cargo-lock", "NodalRoute.zip", "icon.plist", "built")]
        keep = [self.write(self.out / name) for name in (
            "NodalRoute_1.0.7_universal.dmg", "NodalRoute.app.tar.gz", "NodalRoute.app.tar.gz.sig",
            "latest.json", "app.result.json", "windows/setup.exe", "notes.md")]
        (self.out / "volume/Applications").symlink_to(self.out / "windows")
        cleanup.clean_release(self.revision)
        self.assertTrue(all(p.exists() for p in staging))
        keep.append(self.write(self.out / "SHA256SUMS"))
        with (self.out / "target/aarch64-apple-darwin/release/.cargo-lock").open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            cleanup.clean_release(self.revision)
            self.assertTrue(all(p.exists() for p in staging))
        cleanup.clean_release(self.revision)
        cleanup.clean_release(self.revision)
        self.assertFalse(any(p.exists() for p in staging))
        for path in keep:
            self.assertEqual(path.read_bytes(), b"keep")
        with self.assertRaises(ValueError):
            cleanup.clean_release("../debug")


if __name__ == "__main__":
    unittest.main()
