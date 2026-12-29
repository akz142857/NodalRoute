import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
import check
from check import blockers, secure_url, STAGES, DOC, read


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        self.record = dict(candidate="matched", organization="Fixture", territories={"CA":"DOC-100"},
                           privacyURL="https://site.example.org/privacy", supportURL="https://site.example.org/help",
                           evidence={name:"DOC-101" for names in STAGES.values() for name in names})

    def test_template_blocks(self):
        result = blockers("release", read(DOC/"approvals.json"), "key", ["lib"], True)
        for key in ["uncommittedSource", "candidate", "organization", "missingNotices", "territories",
                    "privacyURL", "supportURL", "licenseAndSource", "appleApproval", "rollbackDrill"]:
            self.assertIn(key, result)

    def test_no_promotion(self):
        self.assertEqual(blockers("release", self.record, "matched", [], False), [])
        del self.record["evidence"]["internalBetaResults"]
        for stage in ("external", "review", "release"):
            self.assertIn("internalBetaResults", blockers(stage, self.record, "matched", [], False))
        self.assertEqual(blockers("beta", self.record, "matched", [], False), [])
        self.assertIn("candidate", blockers("beta", self.record, "changed", [], False))

    def test_stage_outputs_never_overwrite_evidence(self):
        obj = {"kitSHA256":"a"*64, "source":"fixture", "product":{"privacy":{"PacketTunnel":{"FileTimestamp":{"reasons":[]}}}}}
        with tempfile.TemporaryDirectory() as temp, patch.object(check, "OUT", Path(temp)), \
                patch.object(check, "snapshot", return_value=obj), patch.object(check, "command", return_value=""), \
                patch("builtins.print"):
            out = Path(temp)
            check.save(out/"candidate.json", obj)
            check.save(out/"inventory.json", {"missingNotices":[]})
            check.save(out/"rights.json", {"gpl":[]})
            check.save(out/"rebuild.json", {"kitSHA256":obj["kitSHA256"]})
            check.save(out/"simulator.json", {"source":"fixture"})
            for local in (False, True):
                if local:
                    self.record["candidate"] = check.fingerprint(obj)
                    check.save(out/"approvals.json", self.record)
                for stage in [*STAGES, "review", "release"]:
                    self.assertEqual(check.audit(stage), 1)
                    report = read(out/("stage-"+stage+".json"))
                    self.assertEqual(report["stage"], stage)
                    self.assertIn("PacketTunnel.FileTimestamp", report["blockers"])
                    if local:
                        self.assertEqual(report["blockers"], ["distribution", "PacketTunnel.FileTimestamp"])
                        self.assertEqual(read(out/"approvals.json"), self.record)
                    else:
                        self.assertFalse((out/"approvals.json").exists())

    def test_missing_approvals_and_invalid_records(self):
        self.assertIn("invalidEvidence", blockers("beta", {"evidence":None}, "key", [], False))
        for stage in STAGES:
            needed = blockers(stage, read(DOC/"approvals.json"), "matched", [], False)
            for name in self.record["evidence"].keys() & set(needed):
                evidence = dict(self.record["evidence"])
                del evidence[name]
                self.assertEqual(blockers(stage, dict(self.record, evidence=evidence), "matched", [], False), [name])
            self.assertIn("uncommittedSource", blockers(stage, self.record, "matched", [], True))
            self.assertIn("missingNotices", blockers(stage, self.record, "matched", ["lib"], False))
            self.assertIn("candidate", blockers(stage, self.record, "changed", [], False))

    def test_regions(self):
        for bad in ({}, {"CN":"DOC-100"}, {"us":"DOC-100"}, {"US":True}):
            self.record["territories"] = bad
            self.assertIn("territories", blockers("release", self.record, "matched", [], False))

    def test_links(self):
        for value in ("", "http://x.org", "https://user@x.org", "https://x.org/?token", "https://x.test"):
            self.assertFalse(secure_url(value))


if __name__ == "__main__":
    unittest.main()
