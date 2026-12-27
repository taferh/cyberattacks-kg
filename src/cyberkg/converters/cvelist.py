"""CVE List records (CVE Program, JSON 5) → publication dates, severity, weaknesses and products (ADR 0036).

Only the CVEs the graph already mentions are read (feeds.cve_records), about 2,000, not the 300,000 of the list.
The CNA, usually the vendor, describes its own vulnerability, so its statements are graded 'confirmed' with
speaker 'vendor'. CISA's enrichment container ("CISA ADP Vulnrichment") adds severity where the CNA gave none
and the SSVC decision point "Automatable"; those are graded 'confirmed' with speaker 'government'. Read:
  cveMetadata.datePublished → publishedDate;  cna.title → label;
  CVSS base score and severity, preferring the CNA's v3.1, then v4.0, v3.0, v2.0, then CISA's;
  problemTypes CWE IDs → weakness (a Weakness node labelled with the CWE name);
  cna.affected vendor and product (up to five) → affectsProduct, with a product category by rule;
  CISA ADP SSVC "Automatable" → automatable.
Rejected and reserved records are skipped.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from .. import ns
from ..categories import EXTRACTOR as CATEGORY_EXTRACTOR, RULE, category
from ..infer import RULES
from ..model import IRI, Batch, Claim, Literal, date_lit, lit
from ..sources import CVE_LIST

EXTRACTOR = "converter:cvelist@0.1"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE = re.compile(r"^CWE-\d+$")
CVSS_ORDER = ("cvssV3_1", "cvssV4_0", "cvssV3_0", "cvssV2_0")


def cvss(metrics: list[dict] | None) -> tuple[float, str] | None:
    """(base score, severity) from a container's metrics, by CVSS_ORDER."""
    for key in CVSS_ORDER:
        for m in metrics or []:
            v = m.get(key)
            if isinstance(v, dict) and isinstance(v.get("baseScore"), (int, float)):
                sev = (v.get("baseSeverity") or "").upper()
                if not sev:
                    s = float(v["baseScore"])
                    sev = "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW" if s > 0 else "NONE"
                return float(v["baseScore"]), sev
    return None


def _cisa_adp(containers: dict) -> dict:
    for adp in containers.get("adp") or []:
        if "CISA" in ((adp.get("providerMetadata") or {}).get("shortName") or "").upper() or "CISA" in (adp.get("title") or ""):
            return adp
    return {}


def _ssvc(adp: dict) -> dict[str, str]:
    for m in adp.get("metrics") or []:
        other = m.get("other") or {}
        if other.get("type") == "ssvc":
            return {k: v for opt in (other.get("content") or {}).get("options", []) for k, v in opt.items()}
    return {}


def trim(record: dict) -> dict:
    """The parts of a CVE record the converter reads (the download keeps only these)."""
    meta = record.get("cveMetadata") or {}
    cont = record.get("containers") or {}
    cna = cont.get("cna") or {}
    adp = _cisa_adp(cont)
    return {
        "cveMetadata": {k: meta.get(k) for k in ("cveId", "state", "datePublished")},
        "containers": {
            "cna": {"title": cna.get("title"), "metrics": cna.get("metrics"),
                    "problemTypes": cna.get("problemTypes"),
                    "affected": [{k: a.get(k) for k in ("vendor", "product")} for a in (cna.get("affected") or [])
                                 if any(v.get("status") == "affected" for v in a.get("versions") or [{"status": "affected"}])
                                 or a.get("defaultStatus") == "affected"]},
            "adp": [{"title": adp.get("title"), "providerMetadata": {"shortName": (adp.get("providerMetadata") or {}).get("shortName")},
                     "metrics": adp.get("metrics")}] if adp else [],
        },
    }


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = CVE_LIST
    batch = Batch()
    src.describe(batch)
    RULES.describe(batch)
    stats = {"records": 0, "skipped": 0, "with severity": 0, "with weakness": 0, "products": 0}

    for rec in records:
        meta = rec.get("cveMetadata") or {}
        cve = (meta.get("cveId") or "").upper()
        if not _CVE.match(cve) or meta.get("state") != "PUBLISHED":
            stats["skipped"] += 1
            continue
        cont = rec.get("containers") or {}
        cna, adp = cont.get("cna") or {}, _cisa_adp(cont)
        vi = IRI(ns.vulnerability_iri(cve))
        batch.typed(vi, "Vulnerability")
        batch.state(vi, ns.cy("cveId"), Literal(cve))
        if (cna.get("title") or "").strip():
            batch.label(vi, cna["title"].strip()[:300])

        def claim(s: IRI, p: str, o, speaker: str = "vendor") -> Claim:
            c = Claim(s, IRI(ns.cy(p)), o, src.iri, "confirmed", EXTRACTOR, speaker=speaker, record=cve,
                      retrieved=retrieved)
            batch.claim(c)
            return c

        if re.match(r"\d{4}-\d{2}-\d{2}", meta.get("datePublished") or ""):
            claim(vi, "publishedDate", date_lit(meta["datePublished"][:10]))
        score, speaker = cvss(cna.get("metrics")), "vendor"
        if score is None:
            score, speaker = cvss(adp.get("metrics")), "government"
        if score is not None:
            claim(vi, "cvssScore", Literal(f"{score[0]:.1f}", ns.XSD + "decimal"), speaker)
            claim(vi, "cvssSeverity", Literal(score[1]), speaker)
            stats["with severity"] += 1
        cwes = {}
        for pt in cna.get("problemTypes") or []:
            for d in pt.get("descriptions") or []:
                cid = (d.get("cweId") or "").upper()
                if _CWE.match(cid):
                    cwes[cid] = re.sub(r"^CWE-\d+:?\s*", "", d.get("description") or "").strip() or cid
        for cid, name in cwes.items():
            w = IRI(ns.weakness_iri(cid))
            batch.typed(w, "Weakness")
            batch.state(w, ns.cy("cweId"), Literal(cid))
            batch.label(w, name[:200])
            claim(vi, "weakness", w)
        stats["with weakness"] += bool(cwes)
        auto = (_ssvc(adp).get("Automatable") or "").lower()
        if auto in ("yes", "no"):
            claim(vi, "automatable", lit(auto == "yes"), "government")
        seen = set()
        for a in cna.get("affected") or []:
            vendor, product = (a.get("vendor") or "").strip(), (a.get("product") or "").strip()
            if not vendor or not product or "n/a" in (vendor.lower(), product.lower()) or (vendor, product) in seen:
                continue
            seen.add((vendor, product))
            if len(seen) > 5:
                break
            pi = IRI(ns.product_iri(vendor, product))
            batch.typed(pi, "Product")
            batch.label(pi, product[:200])
            batch.state(pi, ns.cy("vendor"), Literal(vendor[:200]))
            affects = claim(vi, "affectsProduct", pi)
            batch.claim(Claim(pi, IRI(ns.cy("productCategory")),
                              IRI(ns.vocab("product-category", category(vendor, product))), RULES.iri, "inferred",
                              CATEGORY_EXTRACTOR, record=f"rule:{RULE}", retrieved=retrieved, rule=RULE,
                              rests_on=(affects.iri.value,)))
            stats["products"] += 1
        stats["records"] += 1
    batch.stats = stats  # type: ignore[attr-defined]
    return batch
