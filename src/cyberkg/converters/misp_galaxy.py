"""MISP galaxy threat actors → attacker groups with aliases, suspected state and MITRE links.

The MITRE link (skos:closeMatch to the ATT&CK group) is taken only when the MISP entry itself cites
the ATT&CK group page; it is a claim by MISP, not a match the pipeline guesses (ADR 0017).
"""

from __future__ import annotations

import re
from typing import Any

from .. import ns
from ..model import IRI, Batch, Claim, Literal
from ..sources import MISP_THREAT_ACTOR

EXTRACTOR = "converter:misp-threat-actor@0.1"
_MITRE_GROUP = re.compile(r"attack\.mitre\.org/groups/(G\d{4})", re.I)


def convert(galaxy: dict[str, Any], retrieved: str | None = None) -> Batch:
    if "values" not in galaxy:
        raise ValueError("expected a MISP galaxy cluster file with 'values'")
    src = MISP_THREAT_ACTOR
    batch = Batch()
    src.describe(batch)

    for entry in galaxy["values"]:
        name = entry.get("value")
        if not name:
            continue
        record = entry.get("uuid") or name
        g = IRI(ns.group_iri(name))
        batch.typed(g, "AttackerGroup")
        batch.label(g, name)
        meta = entry.get("meta", {}) or {}

        def claim(p: str, o) -> None:
            batch.claim(Claim(g, IRI(p), o, src.iri, "attributed", EXTRACTOR,
                              speaker="threat-intel", record=record, retrieved=retrieved))

        for alias in meta.get("synonyms", []) or []:
            if alias and alias != name:
                claim(ns.cy("alias"), Literal(alias))
        country = meta.get("country")
        if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country):
            claim(ns.cy("suspectedState"), Literal(country.upper()))
        mitre_ids = {m.group(1).upper() for ref in meta.get("refs", []) or [] for m in [_MITRE_GROUP.search(ref)] if m}
        for mid in sorted(mitre_ids):
            claim(ns.SKOS_CLOSE_MATCH, IRI(ns.mitre_group_iri(mid)))
    return batch
