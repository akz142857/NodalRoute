"""Read back unsigned Xray artifacts. This command never signs, uploads or promotes."""
import argparse
import json
from pathlib import Path
import tempfile
import zipfile

from mobile import OUT, MATRIX, XRAY, VERSION, store, sha, check, mpl, sourcekit
import rights

read = store.read
KIT = "NodalRoute-Xray-source.zip"


def rebuilt(r, snapshot, product):
    return (r.get("identical") is True and r.get("goIdentical") is True and r.get("rustIdentical") is True
            and all(r.get(k) == snapshot[k] for k in ("kitSHA256", "mplSHA256"))
            and r.get("goSHA256") == product["archive"]["sha256"]
            and r.get("rustSHA256") == product["compiler"]
            and all(r.get(k, {}).get("identical") is True and
                    r[k].get("sha256") == product[k]["sha256"] for k in ("app", "extension")))


def bundle(sdk, product, entries):
    with zipfile.ZipFile(OUT/("Store-"+sdk+".zip")) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        check(len(names)==len(set(names)) and all(n.startswith("NodalRoute.app/") and sourcekit.safe(n)
                                                  for n in names), "bundle paths")
        files = {n.split("/",1)[1]: sha(z.read(n)) for n in names}
    tree = [(n, files[n]) for n in sorted(files, key=Path)]
    check(sha(json.dumps(tree).encode()) == product["artifact"], "bundle changed")
    check(files["NodalRoute"] == product["app"]["sha256"]
          and files["PlugIns/PacketTunnel.appex/PacketTunnel"] == product["extension"]["sha256"],
          "binary changed")
    for name in (mpl.NAME, "ThirdPartyNotices.txt", "SourceOffer.txt"):
        check(files[name] == entries[name] == sha((OUT/name).read_bytes()), "offer or notices changed")
    for name, expected in (("libNRMobile.a",product["archive"]["sha256"]), ("libnr_ios.a",product["compiler"])):
        check(sha((OUT/sdk/name).read_bytes()) == expected, "library changed")
    check(product["privacy"] and all(row["reasons"] for categories in product["privacy"].values()
                                     for row in categories.values()), "privacy coverage")


def candidate():
    result = read(OUT/"results.json")
    product = read(OUT/"product.json")
    source = result.get("workspaceSnapshot", result["source"])
    snapshot = dict(commit=result["commit"], source=source, product=product,
                    kitSHA256=result["kitSHA256"], mplSHA256=result["mplSHA256"])
    issues = []
    if source != store.source_digest() or snapshot["commit"] != store.command("git","rev-parse","HEAD"):
        issues.append("staleSource")
    if (result["cases"] != list(MATRIX) or any(name+" passed" not in result[name][-1]
                                               for name in ("recovery","soak"))):
        issues.append("acceptance")
    for group, labels, count, size in (
            ("remoteDNS", ("candidate","baseline","piped"), 12, 250),
            ("benchmark", ("candidate","baseline"), 4, 1000)):
        samples = result.get(group, {}).get("samples", {})
        if any(len(samples.get(label, [])) != count or any(len(r["pairNS"]) != size
               for r in samples[label]) for label in labels):
            issues.append(group)
    check(sha((OUT/KIT).read_bytes()) == snapshot["kitSHA256"], "kit changed")
    entries = sourcekit.verify_kit(OUT/KIT)
    check(entries["product.json"] == sha((OUT/"product.json").read_bytes()), "product mismatch")
    with tempfile.TemporaryDirectory(dir=OUT) as temp, zipfile.ZipFile(OUT/KIT) as kit:
        review = Path(temp)/"review.zip"
        review.write_bytes(kit.read("source-review.zip"))
        check(mpl.verify_package(OUT/mpl.NAME, review) == snapshot["mplSHA256"] == entries[mpl.NAME],
              "MPL digest mismatch")
        with zipfile.ZipFile(review) as z:
            for name in ("audit.json","rust-audit.json","mobile.patch"):
                check(z.read(name) == (OUT/name).read_bytes(), "inventory changed")
    check(snapshot["mplSHA256"] in (OUT/"SourceOffer.txt").read_text(), "missing offer digest")
    lock = read(OUT/"audit.json")
    covered = [dict(name=k,version=v["version"]) for k,v in lock.items()
               if v["compiled"] and v["license"]=="MPL-2.0"]
    check(covered == [dict(name=XRAY,version=VERSION)], "MPL scope changed")
    for sdk in ("iphoneos","iphonesimulator"):
        bundle(sdk, product[sdk], entries)
    matrix = dict(mpl=covered, mplSHA256=snapshot["mplSHA256"])
    return store.fingerprint(snapshot), snapshot, matrix, source, issues


def main(stages):
    OUT.mkdir(parents=True, exist_ok=True)
    key = None
    failures = {}
    try:
        key, snapshot, matrix, source, issues = candidate()
        store.listing(OUT)
        store.save(OUT/"candidate.json", dict(snapshot, candidate=key))
        local = OUT/"approvals.json"
        record = read(local if local.exists() else store.DOC/"approvals.json")
        dirty = bool(store.command("git","status","--porcelain"))
        issues += rights.blockers(record, matrix, snapshot["kitSHA256"])
        if not (OUT/"rebuild.json").is_file() or not rebuilt(read(OUT/"rebuild.json"), snapshot, snapshot["product"]["iphoneos"]):
            issues.append("sourceRebuild")
        sim = read(OUT/"simulator.json") if (OUT/"simulator.json").is_file() else {}
        if sim.get("candidate") != key or sim.get("source") != source or sim.get("tests",0)<5:
            issues.append("simulatorTests")
        for stage in stages:
            failures[stage] = issues + store.blockers(stage, record, key, [], dirty)
    except Exception as error:
        # Never treat a missing, malformed or stale artifact as acceptance.
        failures = {stage:["invalidEvidence."+type(error).__name__] for stage in stages}
    for stage, problems in failures.items():
        status = "BLOCKED" if problems else "CHECKLIST_ONLY"
        store.save(OUT/("stage-"+stage+".json"), dict(stage=stage,status=status,candidate=key,blockers=problems))
        print(status, stage, key, ", ".join(problems))
    return int(any(failures.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", nargs="?", choices=["all",*store.STAGES], default="all")
    request = parser.parse_args().stage
    raise SystemExit(main(list(store.STAGES) if request=="all" else [request]))
