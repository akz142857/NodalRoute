"""Exercise release checks offline, including stale Latest downloads."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


class PublishedTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("release", Path(__file__).with_name("github-release.py"))
        r = self.release = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(r)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        r.out = Path(temp.name)
        r.tag, r.revision = "v1.2.3", "a" * 40
        r.payloads = ("latest.json", "latest-windows.json")
        for name in r.payloads:
            (r.out / name).write_bytes(name.encode())
        (r.out / "SHA256SUMS").write_bytes(r.local_checksums(r.out, r.payloads))
        assets = [{"name": name, "id": i, "state": "uploaded",
                   "digest": "sha256:" + hashlib.sha256((r.out / name).read_bytes()).hexdigest()}
                  for i, name in enumerate((*r.payloads, "SHA256SUMS"))]
        self.latest = dict(draft=False, prerelease=False, tag_name=r.tag,
                           target_commitish=r.revision, assets=assets, body="notes")
        self.ref = {"object": {"sha": r.revision}}
        r.api = {"releases/latest": self.latest, f"git/ref/tags/{r.tag}": self.ref}.__getitem__
        r.release_body = lambda: "notes"
        r.check_files = lambda *_: assets[-1]["digest"].split(":")[1]
        self.public = {f"https://github.com/{r.REPO}/releases/latest/download/{a['name']}":
                       (r.out / a["name"]).read_bytes() for a in assets}
        r.subprocess = Mock()
        r.subprocess.check_output.side_effect = lambda args: self.public[args[-1]]

    def test_matching_release(self):
        self.release.published()
        self.assertEqual(self.release.subprocess.check_output.call_count, 3)

    def test_reject_moved_tag(self):
        self.ref["object"]["sha"] = "b" * 40
        with self.assertRaisesRegex(SystemExit, "tag"):
            self.release.published()

    def test_reject_asset_substitution(self):
        self.latest["assets"][0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(SystemExit, "assets changed"):
            self.release.published()

    def test_reject_stale_cdn(self):
        for url in self.public:
            with self.subTest(url=url):
                original = self.public[url]
                self.public[url] = b"stale"
                with self.assertRaisesRegex(SystemExit, "download mismatch"):
                    self.release.published()
                self.public[url] = original


if __name__ == "__main__":
    unittest.main()
