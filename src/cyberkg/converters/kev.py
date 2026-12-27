"""CISA Known Exploited Vulnerabilities → vulnerabilities, products and exploitation dates.

A government agency states these, so the claims are graded 'confirmed' (ADR 0006). Each product also gets a
category (VPN, firewall, file transfer…) by keyword rule (categories.py), an inferred fact resting on the
catalogue's claim that the vulnerability affects the product (ADR 0036).
"""

from __future__ import annotations

import re
from typing import Any

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit, lit
from ..categories import EXTRACTOR as CATEGORY_EXTRACTOR, RULE, category
from ..infer import RULES
from ..sources import CISA_KEV

EXTRACTOR = "converter:kev@0.2"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def convert(catalogue: dict[str, Any], retrieved: str | None = None) -> Batch:
    if "vulnerabilities" not in catalogue:
        raise ValueError("expected the KEV catalogue JSON with 'vulnerabilities'")
    src = CISA_KEV
    batch = Batch()
    src.describe(batch)
    RULES.describe(batch)

    for v in catalogue["vulnerabilities"]:
        cve = (v.get("cveID") or "").strip().upper()
        if not _CVE.match(cve):
            continue
        vi = IRI(ns.vulnerability_iri(cve))
        batch.typed(vi, "Vulnerability")
        batch.state(vi, ns.cy("cveId"), Literal(cve))
        if v.get("vulnerabilityName"):
            batch.label(vi, v["vulnerabilityName"])

        def claim(p: str, o) -> Claim:
            c = Claim(vi, IRI(ns.cy(p)), o, src.iri, "confirmed", EXTRACTOR,
                      speaker="government", record=cve, retrieved=retrieved)
            batch.claim(c)
            return c

        if v.get("dateAdded"):
            claim("knownExploitedSince", date_lit(v["dateAdded"]))
        use = (v.get("knownRansomwareCampaignUse") or "").strip().lower()
        if use == "known":
            claim("usedInRansomware", lit(True))
        vendor, product = (v.get("vendorProject") or "").strip(), (v.get("product") or "").strip()
        if vendor and product:
            pi = IRI(ns.product_iri(vendor, product))
            batch.typed(pi, "Product")
            batch.label(pi, product)
            batch.state(pi, ns.cy("vendor"), Literal(vendor))
            affects = claim("affectsProduct", pi)
            batch.claim(Claim(pi, IRI(ns.cy("productCategory")), IRI(ns.vocab("product-category", category(vendor, product))),
                              RULES.iri, "inferred", CATEGORY_EXTRACTOR, record=f"rule:{RULE}", retrieved=retrieved,
                              rule=RULE, rests_on=(affects.iri.value,)))
    return batch
