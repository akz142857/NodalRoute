"""Local-only candidate build and fail-closed review checklist. No distribution API."""
import argparse
import html
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys
from urllib.parse import urlsplit

import inventory
import rights
import sourcekit
from inventory import ROOT, OUT, verify, sha, command

APP = ROOT / "apps/ios"
DOC = ROOT / "docs/ios/store"
BUNDLE = "com.claycosmos.nodalroute.ios"
STAGES = {
    "beta": ("licenseAndSource", "organizationAndContracts", "vpnPurpose", "privacyAndDNS",
             "exportClassification", "regionsAndLicenses", "m3DeviceAcceptance", "signedArchive",
             "sandboxPurchaseAndRestore", "appStoreRecords", "internalBetaAuthorization"),
    "external": ("internalBetaResults", "betaReview", "externalBetaAuthorization"),
    "review": ("betaAcceptance", "bilingualScreenshots", "reviewEndpoint", "iapSubmission",
               "supportAndPrivacyLive", "submissionAuthorization"),
    "release": ("appleApproval", "approvedBuildMatch", "rollbackDrill", "releaseAuthorization"),
}


def read(file):
    return json.loads(file.read_text())


def save(file, obj):
    file.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_paths():
    return command("git", "ls-files", "-co", "--exclude-standard", "--", "apps/ios", "experiments/ios-kernel",
                    "scripts/ios", "crates/ios-bridge", "crates/core-model", "crates/singbox-compiler",
                    "Cargo.toml", "Cargo.lock", "LICENSE", "licenses/GPL-3.0.txt", "apps/desktop/src-tauri/icons/icon.png",
                    "docs/ios/store").splitlines()


def source_digest(paths=None):
    paths = source_paths() if paths is None else paths
    return sha(json.dumps([(p, sha((ROOT/p).read_bytes())) for p in sorted(paths)
                           if (ROOT/p).is_file() and not p.endswith(".pyc")]).encode())


def strings(path):
    return json.loads(command("plutil", "-convert", "json", "-o", "-", str(path)))


def listing(output=OUT):
    data = read(DOC/"listing.json")
    require(set(data) == {"en-US", "zh-Hans"}, "missing storefront localization")
    product, = read(APP/"StoreResources/Unlock.storekit")["products"]
    require(product["productID"] == BUNDLE+".unlock" and product["type"] == "NonConsumable"
            and not product["familyShareable"], "unexpected IAP")
    for locale, fields in data.items():
        for key, limit in [("name", 30), ("subtitle", 30), ("description", 4000), ("beta", 4000)]:
            require(0 < len(fields[key].strip()) <= limit, locale + " " + key)
        require(0 < len(fields["keywords"].encode()) <= 100, "keyword bytes")
        item, = [v for v in product["localizations"] if v["locale"].replace("_", "-") == locale]
        require(0 < len(item["displayName"]) <= 30 and 0 < len(item["description"]) <= 45, "IAP text")
        fields["iap"] = dict(item, productID=product["productID"], type=product["type"])
        for page, titles in [("privacy", ("Privacy", "隐私政策")), ("support", ("Support", "支持"))]:
            require(len(fields[page]) >= 3 and all(fields[page]), "incomplete policy or help")
            title = "NodalRoute · " + titles[locale == "zh-Hans"]
            body = "".join("<p>"+html.escape(x)+"</p>" for x in fields[page])
            (output/(locale+"-"+page+".html")).write_text(
                f'<!doctype html><html lang="{locale}"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                f'<title>{title}</title><style>body{{font:18px/1.6 system-ui;max-width:40em;margin:auto;padding:2em;color-scheme:light dark}}</style>'
                f'<h1>{title}</h1>{body}<footer>Draft · 待核实运营主体、联系方式及生效日期</footer></html>')
    save(output/"metadata.json", data)
    (output/"notes.txt").write_text((DOC/"reviewer.md").read_text().split("## Operator")[0].strip()+"\n")


def digest_tree(path):
    return sha(json.dumps([(str(p.relative_to(path)), sha(p.read_bytes()))
                           for p in sorted(path.rglob("*")) if p.is_file()]).encode())


def inspect(sdk, mobile=None):
    app = (mobile or verify.OUT) / f"Derived/Build/Products/Store-{sdk}/NodalRoute.app"
    plugin = app / "PlugIns/PacketTunnel.appex"
    info = plistlib.loads((app/"Info.plist").read_bytes())
    require(info["CFBundleIdentifier"] == BUNDLE and info.get("CFBundleIcons")
            and (app/"Assets.car").is_file(), "missing Store icon or identity")
    require(not any(app.rglob("*.storekit")) and not any(app.rglob("*.xctest")), "test resources in app")
    require(BUNDLE.encode()+b".unlock" in (app/"NodalRoute").read_bytes(), "missing StoreKit path")
    privacy = {}
    for bundle, source in [(app, "NodalRouteApp"), (plugin, "PacketTunnel")]:
        data = plistlib.loads((bundle/"PrivacyInfo.xcprivacy").read_bytes())
        require(data == plistlib.loads((APP/source/"PrivacyInfo.xcprivacy").read_bytes())
                and data["NSPrivacyTracking"] is False and not data["NSPrivacyCollectedDataTypes"],
                "privacy declaration changed")
        reasons = {r["NSPrivacyAccessedAPIType"]: r["NSPrivacyAccessedAPITypeReasons"]
                   for r in data["NSPrivacyAccessedAPITypes"]}
        expected = {"NSPrivacyAccessedAPICategorySystemBootTime": ["35F9.1"]}
        if bundle == app:
            expected["NSPrivacyAccessedAPICategoryUserDefaults"] = ["CA92.1"]
            expected["NSPrivacyAccessedAPICategoryFileTimestamp"] = ["C617.1", "3B52.1"]
        require(reasons == expected, "unexpected required reason API declaration")
        executable = bundle / plistlib.loads((bundle/"Info.plist").read_bytes())["CFBundleExecutable"]
        compiled = executable.read_bytes()
        forbidden = (b"m0b.owner", b"m1.disabledOwner", b"NR_DELIVERY_CHECK", b"m3.trial.1",
                     b"SKTestSession", b"test.nodalroute.", b"com.claycosmos.nodalroute.ios.m0")
        require(not any(token in compiled for token in forbidden), "test marker in " + source)
        symbols = set(command("xcrun", "nm", "-u", str(executable)).splitlines())
        symbols |= verify.privacy_imports(symbols)
        if bundle == plugin:
            verify.check_kernel_imports(symbols)
        categories = {
            "FileTimestamp": verify.METADATA,
            "SystemBootTime": {"_mach_absolute_time"},
            "DiskSpace": verify.DISK_SPACE,
            "UserDefaults": {"_OBJC_CLASS_$_NSUserDefaults"}
        }
        privacy[source] = {category: {"imports": sorted(symbols & items),
                                     "reasons": reasons.get("NSPrivacyAccessedAPICategory"+category, [])}
                           for category, items in categories.items() if symbols & items}
    count = 0
    for file in ["Localizable.strings", "InfoPlist.strings"]:
        en, zh = [strings(app/(locale+".lproj")/file) for locale in ("en", "zh-Hans")]
        require(en.keys() == zh.keys() and en and all(x.strip() for x in [*en.values(), *zh.values()]),
                "unpaired localization " + file)
        for key in en:
            formats = lambda s: sorted(re.findall(r'%(?:\d+\$)?(?:lld|ld|d|@|u|f)', s))
            require(formats(en[key]) == formats(zh[key]), "localization format mismatch " + key)
        count += len(en)
        if file == "Localizable.strings":
            for key in ("Privacy and data use", "Try Rule Lab", "One-time unlock", "Restore purchases"):
                require(key in en and en[key] != zh[key], "missing translation " + key)
    if mobile:
        require([p.relative_to(app).as_posix() for p in app.rglob("*.zip")] == ["Xray-MPL.zip"],
                "unexpected archive in Store app")
        for name in ["ThirdPartyNotices.txt", "SourceOffer.txt", "Xray-MPL.zip"]:
            require((app/name).read_bytes() == (mobile/name).read_bytes(), "Xray " + name + " mismatch")
    else:
        report = read(OUT/"inventory.json")
        require(sha((app/"ThirdPartyNotices.txt").read_bytes()) == report["noticeSHA256"], "notice mismatch")
        url = read(DOC/"distribution.json")["sourceURL"]
        require((app/"SourceOffer.txt").read_text() == url+"\n"
                and (ROOT/"licenses/GPL-3.0.txt").read_bytes() in (app/"ThirdPartyNotices.txt").read_bytes(),
                "source offer or license mismatch")
    return dict(privacy=privacy, version=info["CFBundleShortVersionString"], build=info["CFBundleVersion"],
                sdk=info["DTSDKName"], strings=count, artifact=digest_tree(app))


def snapshot():
    return dict(commit=command("git", "rev-parse", "HEAD"), source=source_digest(),
                product=inspect("iphoneos"), inventory=sha((OUT/"inventory.json").read_bytes()),
                kitSHA256=sha(sourcekit.KIT.read_bytes()) if sourcekit.KIT.is_file() else "",
                rights=sha((OUT/"rights.json").read_bytes()),
                metadata=sha((OUT/"metadata.json").read_bytes()), notes=sha((OUT/"notes.txt").read_bytes()))


def fingerprint(obj):
    return sha(json.dumps(obj, sort_keys=True).encode())


def secure_url(value):
    if not isinstance(value, str) or any(char.isspace() for char in value):
        return False
    try:
        u = urlsplit(value)
        return (u.scheme == "https" and u.hostname and "." in u.hostname and not u.username
                and not u.password and not u.query and not u.fragment
                and not u.hostname.endswith((".test", ".invalid", ".example", ".local"))
                and u.hostname not in ("example.com", "example.org", "example.net"))
    except (ValueError, TypeError):
        return False


def blockers(stage, record, key, gaps, dirty):
    problems = []
    if dirty:
        problems.append("uncommittedSource")
    if record.get("candidate") != key:
        problems.append("candidate")
    if gaps:
        problems.append("missingNotices")
    if not isinstance(record.get("organization"), str) or not record["organization"].strip():
        problems.append("organization")
    for name in ("privacyURL", "supportURL"):
        if not secure_url(record.get(name, "")):
            problems.append(name)
    def ref(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._-]{6,96}", value) and any(c.isdigit() for c in value)
    regions = record.get("territories")
    if not isinstance(regions, dict) or not regions or any(
            not re.fullmatch("[A-Z]{2}", code) or code == "CN" or not ref(value)
            for code, value in regions.items()):
        problems.append("territories")
    # External beta is optional. App Review still requires internal beta evidence.
    required = list(STAGES["beta"])
    if stage == "external":
        required.extend(STAGES["external"])
    if stage in ("review", "release"):
        required += ["internalBetaResults", *STAGES["review"]]
    if stage == "release":
        required.extend(STAGES["release"])
    evidence = record.get("evidence")
    if not isinstance(evidence, dict):
        problems.append("invalidEvidence")
        evidence = {}
    problems.extend(name for name in required if not ref(evidence.get(name)))
    return problems


def audit(stage):
    local = OUT/"approvals.json"
    record = read(local if local.exists() else DOC/"approvals.json")
    obj = snapshot()
    key = fingerprint(obj)
    problems = blockers(stage, record, key, read(OUT/"inventory.json")["missingNotices"],
                        bool(command("git", "status", "--porcelain")))
    kit = obj["kitSHA256"]
    problems += rights.blockers(record, read(OUT/"rights.json"), kit)
    if not kit or not (OUT/"rebuild.json").is_file() or read(OUT/"rebuild.json").get("kitSHA256") != kit:
        problems.append("sourceRebuild")
    if not (OUT/"candidate.json").is_file() or obj != read(OUT/"candidate.json"):
        problems.append("staleCandidate")
    if not (OUT/"simulator.json").is_file() or read(OUT/"simulator.json").get("source") != obj["source"]:
        problems.append("simulatorTests")
    for bundle, entries in obj["product"]["privacy"].items():
        for category, entry in entries.items():
            if not entry["reasons"]:
                problems.append(bundle+"."+category)
    status = "BLOCKED" if problems else "CHECKLIST_ONLY"
    save(OUT/("stage-"+stage+".json"), dict(stage=stage, status=status, candidate=key, blockers=problems))
    print(status, stage, key, ", ".join(problems))
    return 1 if problems else 0


def build(full):
    (OUT/"candidate.json").unlink(missing_ok=True)
    subprocess.run(["xcodegen", "generate", "--spec", "apps/ios/project.yml"], cwd=ROOT, check=True)
    before = source_digest()
    if full:
        subprocess.run([sys.executable, "-Bu", "scripts/ios/m0/verify.py", "--apps"], cwd=ROOT, check=True)
    inventory.main()
    listing()
    for sdk, expected, destination in [("iphoneos", "IOS", "iOS"), ("iphonesimulator", "IOSSIMULATOR", "iOS Simulator")]:
        verify.build_app(sdk, expected, "Store", destination)
        product = inspect(sdk)
        print(sdk, product["strings"], "localized fields", product["artifact"])
    require(source_digest() == before, "source changed while building")
    if full:
        sourcekit.generate(before)
        obj = snapshot()
        require(obj["source"] == before, "source changed during packaging")
        save(OUT/"candidate.json", obj)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "rebuild", *STAGES])
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.action in STAGES:
        sys.exit(audit(args.action))
    build(args.action == "build")
