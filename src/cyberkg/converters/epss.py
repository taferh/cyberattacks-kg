"""FIRST EPSS scores → estimated probability that a vulnerability is exploited in the next 30 days (ADR 0036, CQ4).

The daily file covers every published CVE; only the CVEs the graph mentions are kept (feeds.epss_scores). EPSS is a
model's estimate by FIRST, a forum of incident-response teams, with a published method: graded 'attributed',
speaker 'threat-intel'. The score date is part of the source record, since scores change daily.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal
from ..sources import FIRST_EPSS

EXTRACTOR = "converter:epss@0.1"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _unit(text: Any) -> str | None:
    try:
        x = float(text)
    except (TypeError, ValueError):
        return None
    return f"{x:.5f}" if 0 <= x <= 1 else None


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = FIRST_EPSS
    batch = Batch()
    src.describe(batch)
    stats = {"scores": 0, "skipped": 0}
    for rec in records:
        cve = (rec.get("cve") or "").strip().upper()
        score, pct = _unit(rec.get("epss")), _unit(rec.get("percentile"))
        if not _CVE.match(cve) or score is None or pct is None:
            stats["skipped"] += 1
            continue
        vi = IRI(ns.vulnerability_iri(cve))
        batch.typed(vi, "Vulnerability")
        batch.state(vi, ns.cy("cveId"), Literal(cve))
        record = f"epss|{cve}|{rec.get('date') or 'undated'}"
        for p, v in (("epssScore", score), ("epssPercentile", pct)):
            batch.claim(Claim(vi, IRI(ns.cy(p)), Literal(v, ns.XSD + "decimal"), src.iri, "attributed", EXTRACTOR,
                              speaker="threat-intel", record=record, retrieved=retrieved))
        stats["scores"] += 1
    batch.stats = stats  # type: ignore[attr-defined]
    return batch
