"""Collect licensing evidence. Only local record IDs are accepted, never contracts or keys."""
from datetime import date
import re
from urllib.parse import urlsplit


def gpl_notice(text):
    text = " ".join(text.split())
    return ("GNU General Public License as published by" in text and
            "either version 3 of the License, or (at your option) any later version" in text)


def reference(value):
    return bool(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._-]{6,96}", value)
                and any(c.isdigit() for c in value))


def valid_source_url(value):
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\s\\\x00-\x1f?#@]", value):
        return False
    try:
        url = urlsplit(value)
        host = url.hostname
        return bool(url.scheme == "https" and host and "." in host and url.path.strip("/")
                    and re.fullmatch("[a-z0-9.-]+", host) and url.port in (None, 443)
                    and not host.endswith((".local", ".invalid", ".test", ".example", ".localhost"))
                    and not re.search(r"(^|\.)example\.(com|net|org)$", host)
                    and not re.fullmatch("[0-9.]+", host))
    except ValueError:
        return False


def blockers(record, matrix, kit, today=None):
    # Rights are specific to this source kit, candidate, entity, channel and regions.
    approval = record.get("distribution")
    if not isinstance(approval, dict):
        return ["distribution"]
    problems = []
    if approval.get("kitSHA256") != kit or not re.fullmatch("[a-f0-9]{64}", kit):
        problems.append("distribution.kit")
    if (not record.get("organization") or approval.get("organization") != record.get("organization")
            or not isinstance(record.get("territories"), dict)
            or approval.get("territories") != sorted(record["territories"])):
        problems.append("distribution.scope")
    try:
        valid = date.fromisoformat(approval.get("validThrough")) >= (today or date.today())
    except (ValueError, TypeError):
        valid = False
    if not valid:
        problems.append("distribution.expired")
    required = ["combinedWork", "appleSigningAndTerms", "thirdPartyAudit", "brandReview"]
    if "mpl" in matrix:
        if approval.get("route") != "mpl" or matrix.get("gpl"):
            problems.append("distribution.route")
        public = approval.get("mplSHA256")
        if public != matrix.get("mplSHA256") or not isinstance(public, str) or not re.fullmatch("[a-f0-9]{64}", public):
            problems.append("distribution.mplSource")
        required += ["sourceDelivery", "sourceRights"]
    elif approval.get("route") == "gpl":
        required += ["wholeWorkLicense", "sourceDelivery", "installationReview", "noAdditionalRestrictions"]
        if not valid_source_url(matrix.get("sourceURL")):
            problems.append("distribution.sourceURL")
    elif approval.get("route") == "additionalPermission":
        required += ["rightsChain", "storeAndBetaPermission"]
    else:
        problems.append("distribution.route")
    for item in required:
        if not reference(approval.get(item)):
            problems.append("distribution." + item)
    covered = approval.get("modules")
    if not isinstance(covered, dict):
        covered = {}
    expected = {i["name"] + "@" + i["version"] for i in matrix.get("mpl", matrix.get("gpl", []))}
    if not expected or set(covered) != expected or not all(reference(r) for r in covered.values()):
        problems.append("distribution.modules")
    return problems
