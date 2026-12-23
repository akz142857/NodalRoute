"""Negative tests for the project skill bridge and performance comparison."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest

check = run_path(str(Path(__file__).with_name("check-workflow.py")))["check"]
compare = run_path(str(Path(__file__).with_name("benchmark-traffic.py")))["compare"]


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "AGENTS.md").write_text("review-example", encoding="utf-8")
        (self.root / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
        self.source = self.root / ".agents/skills/review-example/SKILL.md"
        self.entry = self.root / ".claude/skills/review-example/SKILL.md"
        self.source.parent.mkdir(parents=True)
        self.text = "---\nname: review-example\ndescription: >-\n  Review changes\n---\n\nRead the diff.\n"
        self.source.write_text(self.text, encoding="utf-8")

    def test_check_is_read_only_and_write_is_idempotent(self):
        with self.assertRaises(ValueError):
            check(self.root)
        self.assertFalse(self.entry.exists())
        check(self.root, write=True)
        original = self.entry.read_bytes()
        check(self.root, write=True)
        self.assertEqual(original, self.entry.read_bytes())
        check(self.root)
        self.source.write_text(self.text.replace("Review changes", "Review sync"), encoding="utf-8")
        with self.assertRaises(ValueError):
            check(self.root)

    def test_broken_reference_and_mismatched_name(self):
        for content in (self.text + "[missing](gone.md)", self.text.replace("review-example", "wrong")):
            self.source.write_text(content, encoding="utf-8")
            with self.assertRaises(ValueError):
                check(self.root, write=True)
            self.assertFalse(self.entry.exists())

    def test_orphan_and_broken_import(self):
        check(self.root, write=True)
        extra = self.entry.parent.parent / "extra/SKILL.md"
        extra.parent.mkdir()
        extra.write_bytes(self.entry.read_bytes())
        with self.assertRaises(ValueError):
            check(self.root)
        extra.unlink()
        (self.root / "CLAUDE.md").write_text("@missing.md", encoding="utf-8")
        with self.assertRaises(ValueError):
            check(self.root)

    def test_redirected_output_is_not_overwritten(self):
        self.entry.parent.mkdir(parents=True)
        try:
            self.entry.symlink_to(self.source)
        except OSError:
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(ValueError):
            check(self.root, write=True)
        self.assertEqual(self.source.read_text(encoding="utf-8"), self.text)

    def test_performance_delta_requires_matching_environment(self):
        base = {"environment": {"fixture": "v1"}, "metrics": {"ingest_us_p50": 20}}
        current = {**base, "metrics": {"ingest_us_p50": 15}}
        self.assertEqual(compare(base, current), {"ingest_us_p50": -25.0})
        with self.assertRaises(ValueError):
            compare(base, {**current, "environment": {"fixture": "v2"}})


if __name__ == "__main__":
    unittest.main()
