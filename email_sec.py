"""Zero-dependency SPF & DMARC DNS TXT record parser/validator (RFC 7208 / RFC 7489).

Web apps:
  - https://dmarc.moersbergerit.de/
  - https://sealedinbox.eu/
  - https://mailcheck.moersbergerit.de/
"""
from __future__ import annotations

from typing import Any

SPF_LOOKUP_MECHANISMS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def parse_dmarc(record: str) -> dict[str, Any]:
    raw = (record or "").strip().strip('"')
    tags: dict[str, str] = {}
    warnings: list[str] = []

    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            warnings.append(f"Ungültiges Tag ohne '=': {part}")
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    valid = tags.get("v") == "DMARC1" and tags.get("p") in ("none", "quarantine", "reject")
    if tags.get("v") != "DMARC1":
        warnings.append("DMARC-Record muss mit v=DMARC1 beginnen.")
    policy = tags.get("p")
    if policy not in ("none", "quarantine", "reject"):
        warnings.append("Pflicht-Tag p= fehlt oder ist ungültig (erlaubt: none, quarantine, reject).")
    elif policy == "none":
        warnings.append("Policy p=none überwacht nur und blockiert kein Spoofing (Empfehlung: quarantine oder reject).")
    if "rua" not in tags:
        warnings.append("Kein rua=-Reporting-Ziel konfiguriert.")

    return {
        "valid": valid,
        "policy": policy,
        "subdomain_policy": tags.get("sp", policy),
        "pct": int(tags["pct"]) if tags.get("pct", "").isdigit() else 100,
        "tags": tags,
        "warnings": warnings,
    }


def parse_spf(record: str) -> dict[str, Any]:
    raw = (record or "").strip().strip('"')
    tokens = raw.split()
    warnings: list[str] = []

    if not tokens or tokens[0].lower() != "v=spf1":
        return {"valid": False, "dns_lookups": 0, "all_qualifier": None, "warnings": ["SPF-Record muss mit v=spf1 beginnen."]}

    lookups = 0
    all_qual: str | None = None
    for tok in tokens[1:]:
        clean = tok.lstrip("+-~?").lower()
        if clean == "all":
            all_qual = tok[0] if tok[0] in "+-~?" else "+"
            continue
        if (
            clean.startswith("include:")
            or clean.startswith("exists:")
            or clean.startswith("redirect=")
            or clean == "a"
            or clean.startswith("a:")
            or clean.startswith("a/")
            or clean == "mx"
            or clean.startswith("mx:")
            or clean.startswith("mx/")
            or clean == "ptr"
            or clean.startswith("ptr:")
        ):
            lookups += 1

    if lookups > 10:
        warnings.append(f"SPF überschreitet das RFC-7208-Limit von 10 DNS-Lookups ({lookups} gezählt).")
    if all_qual == "+":
        warnings.append("+all erlaubt jedem Server weltweit das Versenden (unsicher).")
    elif all_qual is None:
        warnings.append("Kein abschließender all-Mechanismus (-all oder ~all) gefunden.")

    return {
        "valid": lookups <= 10 and all_qual != "+",
        "dns_lookups": lookups,
        "all_qualifier": all_qual,
        "warnings": warnings,
    }
