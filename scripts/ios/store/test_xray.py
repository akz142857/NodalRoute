from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]/"experiments/ios-kernel"))
import release_check as gate


class XrayTests(unittest.TestCase):
    def test_no_stale_rebuild(self):
        snap = dict(kitSHA256="a"*64, mplSHA256="b"*64)
        product = dict(archive=dict(sha256="c"*64), compiler="d"*64,
                       app=dict(sha256="e"*64), extension=dict(sha256="f"*64))
        report = dict(snap, identical=True, goIdentical=True, rustIdentical=True,
                      goSHA256="c"*64, rustSHA256="d"*64,
                      app=dict(identical=True,sha256="e"*64),extension=dict(identical=True,sha256="f"*64))
        self.assertTrue(gate.rebuilt(report,snap,product))
        for name in report:
            damaged = dict(report)
            damaged.pop(name)
            self.assertFalse(gate.rebuilt(damaged,snap,product), name)
        report["extension"]["sha256"]="0"*64
        self.assertFalse(gate.rebuilt(report,snap,product))

    def test_incomplete_candidate_overwrites_old_stage(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(gate, "OUT", Path(tmp)):
            path = Path(tmp)/"stage-release.json"
            path.write_text("old")
            self.assertEqual(gate.main(["release"]),1)
            self.assertEqual(gate.read(path)["status"],"BLOCKED")
