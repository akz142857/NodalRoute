"""Rebuild the offline desktop seed archive from local public inputs, never at launch.

Download the two sources in licenses/RuleSets.txt (GitHub tar.gz and DB-IP CSV.gz).
Run python3 scripts/build_rule_seeds.py /path/to/sing-box geosite.tar.gz country.csv.gz
with the desktop's pinned sing-box. Review the input revisions and refresh the license
notice and offline-sources.json together using offline_candidate.py.
"""
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "crates/orchestrator/assets"
PINS = json.loads((ASSETS / "offline-sources.json").read_text())


def build(binary, sites, countries, pins=PINS, destination=ASSETS):
    rules = {}
    with tarfile.open(sites, "r:gz") as archive:
        if archive.pax_headers.get("comment") != pins["geosite"]:
            raise ValueError("Unexpected GeoSite revision")
        for entry in archive:
            name = Path(entry.name).name
            if not entry.isfile():
                continue
            if not re.fullmatch(r"geosite-[a-z0-9.!_@-]+\.srs", name) or name in rules:
                raise ValueError(f"Invalid GeoSite entry: {name}")
            if not 4 <= entry.size <= 4 * 1024 * 1024 or len(rules) >= 8000:
                raise ValueError("GeoSite file limit exceeded")
            rules[name] = archive.extractfile(entry).read()

    data = gzip.decompress(Path(countries).read_bytes())
    if hashlib.sha256(data).hexdigest() != pins["country"]:
        raise ValueError("Unexpected DB-IP CSV")
    ranges = {}
    for start, end, country in csv.reader(io.StringIO(data.decode("ascii"))):
        if country == "ZZ":  # unassigned, including private/special-use space
            continue
        if not re.fullmatch("[A-Z]{2}", country):
            raise ValueError("Invalid country")
        blocks = ipaddress.summarize_address_range(
            ipaddress.ip_address(start), ipaddress.ip_address(end))
        ranges.setdefault(country, []).extend(map(str, blocks))
    with tempfile.TemporaryDirectory() as directory:
        workdir = Path(directory)

        def compile_country(item):
            code, blocks = item
            source = workdir / f"{code}.json"
            output = workdir / f"{code}.srs"
            source.write_text(json.dumps({"version": 1, "rules": [{"ip_cidr": blocks}]}))
            subprocess.run([binary, "rule-set", "compile", "-o", output, source], check=True)
            return f"geoip-{code.lower()}.srs", output.read_bytes()

        workers = min(8, os.cpu_count() or 1)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for name, payload in pool.map(compile_country, sorted(ranges.items())):
                rules[name] = payload

    # SRS already compresses its payload. Store it directly for random access.
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as archive:
        for name, content in sorted(rules.items()):
            if not content.startswith(b"SRS"):
                raise ValueError(f"Invalid rule: {name}")
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            archive.writestr(info, content)
    path = destination / "rule-seeds.zip"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(result.getvalue())
    print(len(ranges), "GeoIP,", len(rules) - len(ranges), "GeoSite, SHA256",
          hashlib.sha256(result.getvalue()).hexdigest())
    return len(rules)


if __name__ == "__main__":
    build(*sys.argv[1:])
