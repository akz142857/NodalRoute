from datetime import date
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile
import rights
import sourcekit
import verify


class PrivacyTests(unittest.TestCase):
    def test_metadata_bindings(self):
        for symbol in verify.METADATA | verify.DISK_SPACE:
            for form in (symbol, symbol+"$INODE64", "call.o: U "+symbol):
                with self.assertRaises(ValueError):
                    verify.check_kernel_imports([form])
        verify.check_kernel_imports(["_getaddrinfo", "_mach_absolute_time", "_status", "_swift_getTypeByMangledNameInContext2"])

    def test_toolchain_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            for name in verify.minimal.METADATA_INPUTS:
                (Path(temp)/name).write_text("unknown toolchain")
            with self.assertRaises(ValueError):
                verify.minimal.deny_metadata(Path(temp))


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.digest = "b"*64
        self.matrix = dict(gpl=[dict(name="core",version="v1"),dict(name="helper",version="v2")],sourceURL="")
        self.grant = dict(route="additionalPermission", kitSHA256=self.digest, validThrough="2027-01-01",
            organization="Fixture", territories=["CA"], combinedWork="R-1001", appleSigningAndTerms="R-1002",
            thirdPartyAudit="R-1003", brandReview="R-1004", rightsChain="R-1005", storeAndBetaPermission="R-1006",
            modules={"core@v1":"R-1007","helper@v2":"R-1008"})
        self.record = dict(organization="Fixture", territories={"CA":"DOC-101"}, distribution=self.grant)

    def issues(self):
        return rights.blockers(self.record,self.matrix,self.digest,date(2026,12,28))

    def test_mpl_scope_and_offer(self):
        self.matrix = dict(mpl=[dict(name="core",version="v1")], mplSHA256="c"*64)
        self.grant.update(modules={"core@v1":"R-1007"}, sourceRights="R-1009", sourceDelivery="R-1010")
        self.assertIn("distribution.route", self.issues())
        self.grant.update(route="mpl", mplSHA256="c"*64)
        self.assertEqual(self.issues(), [])
        self.grant["mplSHA256"] = "f"*64
        self.assertIn("distribution.mplSource", self.issues())
        self.matrix["gpl"] = [dict(name="other",version="v2")]
        self.assertIn("distribution.route", self.issues())
        del self.grant["sourceRights"]
        self.assertIn("distribution.sourceRights", self.issues())

    def test_expiry_and_scope(self):
        self.assertEqual(self.issues(), [])
        for key, value, error in [("kitSHA256","a"*64,"kit"),("validThrough","2026-12-27","expired"),
                                  ("organization","Other","scope"),("territories",["CA","US"],"scope"),
                                  ("modules",{"core@v1":"R-1007"},"modules"),("route","paid","route")]:
            before=self.grant[key]
            self.grant[key]=value
            self.assertIn("distribution."+error,self.issues())
            self.grant[key]=before

    def test_gpl_path_not_satisfied_by_permission_or_url_alone(self):
        self.grant["route"]="gpl"
        self.assertIn("distribution.sourceURL",self.issues())
        self.matrix["sourceURL"]="https://software.fixture.org/source/v1"
        self.assertIn("distribution.noAdditionalRestrictions",self.issues())
        for k in ("wholeWorkLicense","sourceDelivery","installationReview","noAdditionalRestrictions"):
            self.grant[k]="DOC-100"
        self.assertEqual(self.issues(),[])
        self.matrix["gpl"][1]["version"]="v3"
        self.assertIn("distribution.modules",self.issues())

    def test_source_urls(self):
        for url in ["http://site.org/x","https://u:p@site.org/x","https://site.org/x?key=123",
                    "https://site.org/x#fragment","https://127.0.0.1/x","https://example.com/x","https://host.local/x"]:
            self.assertFalse(rights.valid_source_url(url))

    def test_package_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"kit.zip"
            with self.assertRaises(ValueError):
                sourcekit.write_kit({"../a": b"abc"},path)
            sourcekit.write_kit({"source/a": b"abc"},path)
            self.assertIn("source/a",sourcekit.verify_kit(path))
            with ZipFile(path,"a") as kit:
                kit.writestr("extra",b"abc")
            with self.assertRaises(ValueError):
                sourcekit.verify_kit(path)


if __name__ == "__main__":
    unittest.main()
