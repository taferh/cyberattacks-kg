"""Open Source Vulnerabilities (OSV and GitHub Advisory Database) → packages and CVE links (ADR 0047, CQ10).

Reads trimmed OSV advisory records produced by `feeds.osv_advisories` and emits:
- `cy:Package` nodes identified by Package URL (`cy:purl`), `cy:ecosystem`, `cy:advisoryId`, and
  `cy:isMaliciousPackage` (for OpenSSF `MAL-*` malicious-package advisories).
- `cy:affectsPackage` claims linking `cy:Vulnerability` (ONLY valid `CVE-YYYY-NNNN+` IDs, never GHSA/MAL
  IDs, so `VulnerabilityShape` holds) to the affected `cy:Package`.

All claims come from `sources.OSV`, graded `confirmed`, speaker `vendor` (publisher advisory database).
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Iterable
from typing import Any

from .. import ns
from ..model import IRI, Batch, Claim, Literal
from ..sources import OSV

EXTRACTOR = "converter:osv@0.1"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_PURL_RE = re.compile(r"^pkg:[a-z0-9+.-]+/.+")
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)

_ECO_TO_PURL = {
    "github actions": "githubactions",
    "pypi": "pypi",
    "crates.io": "cargo",
    "go": "golang",
    "maven": "maven",
    "npm": "npm",
    "nuget": "nuget",
    "packagist": "composer",
    "rubygems": "gem",
}


def make_purl(ecosystem: str, name: str, raw_purl: str | None = None) -> str:
    """Build a canonical Package URL (purl) matching `^pkg:[a-z0-9+.-]+/.+`."""
    if raw_purl and _PURL_RE.match(raw_purl.strip()):
        return raw_purl.strip()
    eco_key = ecosystem.strip().lower()
    ptype = _ECO_TO_PURL.get(eco_key) or ns.slug(eco_key)
    clean_name = name.strip()
    if ptype == "maven" and ":" in clean_name and "/" not in clean_name:
        group, artifact = clean_name.split(":", 1)
        path = f"{urllib.parse.quote(group, safe='._-')}/{urllib.parse.quote(artifact, safe='._-')}"
    else:
        path = "/".join(urllib.parse.quote(seg, safe="@._-") for seg in clean_name.split("/") if seg)
    if not path:
        path = ns.slug(clean_name)
    return f"pkg:{ptype}/{path}"


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = OSV
    batch = Batch()
    src.describe(batch)
    stats = {"advisories": 0, "packages": 0, "malicious": 0, "cve_links": 0, "skipped": 0}
    seen_pkgs: set[str] = set()
    seen_mal: set[str] = set()

    for rec in records:
        if not isinstance(rec, dict):
            continue
        adv_id = (rec.get("id") or "").strip()
        if not adv_id or _LEAK.search(adv_id):
            stats["skipped"] += 1
            continue
        affected = rec.get("affected") or []
        if not isinstance(affected, list) or not affected:
            stats["skipped"] += 1
            continue

        record_ref = f"https://osv.dev/vulnerability/{adv_id}"
        raw_summary = re.sub(r"\s+", " ", str(rec.get("summary") or "")).strip()
        quote = raw_summary[:300] if raw_summary and not _LEAK.search(raw_summary) else None

        cves = sorted({
            x.strip().upper()
            for x in [adv_id, *(rec.get("aliases") or [])]
            if isinstance(x, str) and _CVE_RE.match(x.strip().upper())
        })
        is_mal = adv_id.upper().startswith("MAL-")

        def claim(s: IRI, p: str, o) -> None:
            batch.claim(Claim(
                s, IRI(ns.cy(p)), o, src.iri, "confirmed", EXTRACTOR,
                speaker="vendor", record=record_ref, quote=quote, retrieved=retrieved,
            ))

        emitted_any = False
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            pkg_obj = aff.get("package") or {}
            eco = str(pkg_obj.get("ecosystem") or "").strip()
            pkg_name = str(pkg_obj.get("name") or "").strip()
            raw_purl = str(pkg_obj.get("purl") or "").strip() or None
            if not eco or not pkg_name or _LEAK.search(eco) or _LEAK.search(pkg_name):
                continue
            if raw_purl and _LEAK.search(raw_purl):
                raw_purl = None

            purl = make_purl(eco, pkg_name, raw_purl)
            if not _PURL_RE.match(purl):
                continue

            pkg_iri = ns.package_iri(eco, pkg_name)
            pkg = IRI(pkg_iri)
            if pkg_iri not in seen_pkgs:
                seen_pkgs.add(pkg_iri)
                stats["packages"] += 1
            batch.typed(pkg, "Package")
            batch.label(pkg, f"{eco}:{pkg_name}"[:200])
            batch.state(pkg, ns.cy("purl"), Literal(purl))
            batch.state(pkg, ns.cy("ecosystem"), Literal(eco))
            claim(pkg, "advisoryId", Literal(adv_id))
            if is_mal:
                claim(pkg, "isMaliciousPackage", Literal("true", ns.XSD + "boolean"))
                if pkg_iri not in seen_mal:
                    seen_mal.add(pkg_iri)
                    stats["malicious"] += 1
            for cve in cves:
                v = IRI(ns.vulnerability_iri(cve))
                batch.typed(v, "Vulnerability")
                batch.state(v, ns.cy("cveId"), Literal(cve))
                claim(v, "affectsPackage", pkg)
                stats["cve_links"] += 1
            emitted_any = True

        if emitted_any:
            stats["advisories"] += 1
        else:
            stats["skipped"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
