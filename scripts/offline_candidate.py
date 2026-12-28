"""Generate a reviewable monthly snapshot. No publishing or workspace replacements."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import build_rule_seeds as rules
import build_offline_ip as ip


def download(url, dest):
    subprocess.run(["curl", "--proto", "=https", "--fail", "--silent", "--show-error",
                    "--max-filesize", "33554432", "--max-time", "120", "--retry", "3",
                    "--location", "--output", dest, url], check=True)


_ENGLISH_MONTHS = (
    "", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)


def csv_digest(path):
    limit = 128 * 1024 * 1024
    digest = hashlib.sha256()
    total = 0
    lines = 0
    with gzip.open(path) as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("invalid DB-IP snapshot size")
            lines += chunk.count(b"\n")
            digest.update(chunk)
    if lines < 300000:
        raise ValueError("invalid DB-IP snapshot size")
    return digest.hexdigest()


def verify(binary, path):
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) < rules.PINS["rules"] * 0.9 or not {
                "geoip-cn.srs", "geosite-cn.srs", "geosite-category-ads-all.srs"}.issubset(names):
            raise ValueError("missing baseline rules")
        seen = set()
        rows = []
        for name in names:
            if Path(name).name != name or not name.endswith(".srs") or name in seen:
                raise ValueError(f"invalid rule seed archive entry: {name}")
            seen.add(name)
            dest = Path(tmp) / name
            dest.write_bytes(archive.read(name))
            rows.append(dict(tag=dest.stem, type="local", format="binary", path=str(dest)))
        config = Path(tmp) / "check.json"
        config.write_text(json.dumps({"route": {"rule_set": rows}}))
        subprocess.run([binary, "check", "-c", config], cwd=tmp, check=True, timeout=90)


def generate(binary, month, revision, inputs, output):
    if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month) or not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("invalid source revision")
    pins = dict(month=month, geosite=revision, country=csv_digest(inputs/"country.csv.gz"),
                asn=csv_digest(inputs/"asn.csv.gz"))
    assets = output/"crates/orchestrator/assets"
    assets.mkdir(parents=True, exist_ok=True)
    count = rules.build(binary, inputs/"geosite.tar.gz", inputs/"country.csv.gz", pins, assets)
    ip.build(inputs/"country.csv.gz", inputs/"asn.csv.gz", month, assets/"offline-ip.zip")
    verify(binary, assets/"rule-seeds.zip")
    pins.update(archives={name: hashlib.sha256((assets/name).read_bytes()).hexdigest()
                          for name in ("rule-seeds.zip", "offline-ip.zip")}, rules=count)
    text = (rules.ROOT/"licenses/RuleSets.txt").read_text()
    for old, new in ((rules.PINS["geosite"], revision), (rules.PINS["month"], month)):
        text = text.replace(old, new)
    def label(value):
        year, mon = value.split("-")
        return f"{_ENGLISH_MONTHS[int(mon)]} {year}"

    (output/"licenses").mkdir(exist_ok=True)
    (output/"licenses/RuleSets.txt").write_text(text.replace(label(rules.PINS["month"]), label(month)))
    (assets/"offline-sources.json").write_text(json.dumps(pins, indent=2)+"\n")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("--inputs", type=Path, help="Reproduce pinned inputs without network")
    cli.add_argument("--output", type=Path, default=rules.ROOT/"target/offline-candidate")
    args = cli.parse_args()
    if args.output.exists():
        raise ValueError("Choose a new candidate directory")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)
        if args.inputs:
            source = args.inputs
            for name in ("country", "asn"):
                if csv_digest(source/f"{name}.csv.gz") != rules.PINS[name]:
                    raise ValueError(f"Unexpected DB-IP {name} digest")
            month, revision = rules.PINS["month"], rules.PINS["geosite"]
        else:
            month = datetime.now(timezone.utc).strftime("%Y-%m")
            download("https://api.github.com/repos/SagerNet/sing-geosite/commits/rule-set", source/"head")
            revision = json.loads((source/"head").read_text())["sha"]
            if not re.fullmatch("[a-f0-9]{40}", revision):
                raise ValueError("invalid GeoSite revision")
            download(f"https://codeload.github.com/SagerNet/sing-geosite/tar.gz/{revision}", source/"geosite.tar.gz")
            for name in ("country", "asn"):
                download(f"https://download.db-ip.com/free/dbip-{name}-lite-{month}.csv.gz", source/f"{name}.csv.gz")
        generate(args.binary.resolve(), month, revision, source, args.output)


if __name__ == "__main__":
    main()
