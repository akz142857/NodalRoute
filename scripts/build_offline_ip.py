"""Build local-only, indexed address ranges from DB-IP Lite CSV.gz inputs."""
import csv
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def tables(path, asn, owners):
    # Inclusive bounds preserve holes. Do not infer an ASN from a neighbouring block.
    output = {4: bytearray(), 6: bytearray()}
    last = {4: -1, 6: -1}
    with gzip.open(path, "rt", encoding="utf8", newline="") as stream:
        for start, end, code, *extra in csv.reader(stream):
            low, high = ipaddress.ip_address(start), ipaddress.ip_address(end)
            version = low.version
            if low > high or int(low) <= last[version]:
                raise ValueError("unordered or overlapping ranges")
            last[version] = int(high)
            if asn:
                number = int(code)
                if not number:
                    continue
                owners.setdefault(number, extra[0].strip()[:160])
                value = number.to_bytes(4, "big")
            elif code == "ZZ":
                continue
            else:
                if len(code) != 2 or not code.isalpha() or not code.isupper():
                    raise ValueError("invalid country")
                value = code.encode("ascii")
            output[version].extend(low.packed + high.packed + value)
    return output


def build(country, asn, month, output):
    owners = {}
    with zipfile.ZipFile(output, "w") as archive:
        def store(name, data):
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        for name, path in (("country", country), ("asn", asn)):
            for version, data in tables(path, name == "asn", owners).items():
                if not data:
                    raise ValueError("empty IP database")
                store(f"{name}{version}", data)
        store("owners", json.dumps(owners, sort_keys=True, separators=(",", ":")))
        store("month", month)


if __name__ == "__main__":
    from build_rule_seeds import PINS
    country, asn = sys.argv[1:]
    for path, expected in ((country, PINS["country"]), (asn, PINS["asn"])):
        if hashlib.sha256(gzip.decompress(Path(path).read_bytes())).hexdigest() != expected:
            raise ValueError("unexpected DB-IP input")
    build(country, asn, PINS["month"], ROOT / "crates/orchestrator/assets/offline-ip.zip")
