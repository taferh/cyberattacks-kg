"""MISP galaxy threat actors & ransomware → attacker groups, aliases, lineage (`cy:rebrandOf`) and MITRE links.

The MITRE link (`skos:closeMatch` to the ATT&CK group) is taken only when the MISP entry itself cites
the ATT&CK group page; it is a claim by MISP, not a match the pipeline guesses (ADR 0017).
Source-stated `successor-of` / `derived-from` links and verified lineage sentences emit `cy:rebrandOf`
claims (kept distinct from `cy:alias`, ADR 0047, CQ8).
"""

from __future__ import annotations

import re
from typing import Any

from .. import ns
from ..model import IRI, Batch, Claim, Literal
from ..sources import MISP_RANSOMWARE, MISP_THREAT_ACTOR, Source

EXTRACTOR = "converter:misp-threat-actor@0.1"
EXTRACTOR_RANSOMWARE = "converter:misp-ransomware@0.1"
_MITRE_GROUP = re.compile(r"attack\.mitre\.org/groups/(G\d{4})", re.I)
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_BAD_SYNONYMS = {"none", "null", "unknown", "ransomware", "crypto", "malware"}
_REBRAND_DESC = re.compile(
    r"\b(?:rebrand(?:ed|ing)?\s+(?:of|from)|successor\s+(?:to|of)|continuation\s+of|evolved\s+from)"
    r"\s+(?:the\s+|infamous\s+)?([A-Z][A-Za-z0-9._ -]{2,35}?)"
    r"(?:\s+(?:APT|ransomware|group|gang|team|operation))?(?:[.,;()\s]|$)"
)


def _convert_cluster(
    galaxy: dict[str, Any],
    src: Source,
    extractor: str,
    retrieved: str | None = None,
    *,
    filter_synonyms: bool = False,
) -> Batch:
    if "values" not in galaxy:
        raise ValueError("expected a MISP galaxy cluster file with 'values'")
    batch = Batch()
    src.describe(batch)
    entries = [e for e in galaxy["values"] if isinstance(e, dict) and e.get("value")]

    by_uuid = {e["uuid"]: e["value"] for e in entries if e.get("uuid")}
    name_candidates: dict[str, set[str]] = {}
    for e in entries:
        val = e["value"].strip()
        name_candidates.setdefault(val.lower(), set()).add(val)
        for syn in (e.get("meta") or {}).get("synonyms") or []:
            if isinstance(syn, str) and syn.strip():
                s = syn.strip()
                name_candidates.setdefault(s.lower(), set()).add(val)
    known_names = {k: next(iter(v)) for k, v in name_candidates.items() if len(v) == 1}
    stats = {"groups": 0, "aliases": 0, "rebrands": 0}

    for entry in entries:
        name = entry["value"].strip()
        if _LEAK.search(name):
            continue
        record = entry.get("uuid") or name
        g_iri = ns.group_iri(name)
        g = IRI(g_iri)
        batch.typed(g, "AttackerGroup")
        batch.label(g, name)
        stats["groups"] += 1
        meta = entry.get("meta", {}) or {}

        def claim(p: str, o, rec: str = record, quote: str | None = None) -> None:
            batch.claim(Claim(
                g, IRI(p), o, src.iri, "attributed", extractor,
                speaker="threat-intel", record=rec, quote=quote, retrieved=retrieved,
            ))

        for alias in meta.get("synonyms", []) or []:
            if not isinstance(alias, str):
                continue
            al = alias.strip()
            if not al or al == name or _LEAK.search(al):
                continue
            if filter_synonyms and (len(al) < 3 or al.lower() in _BAD_SYNONYMS):
                continue
            claim(ns.cy("alias"), Literal(al))
            stats["aliases"] += 1

        country = meta.get("country")
        if isinstance(country, str) and re.fullmatch(r"[A-Za-z]{2}", country):
            claim(ns.cy("suspectedState"), Literal(country.upper()))

        mitre_ids = {m.group(1).upper() for ref in meta.get("refs", []) or [] for m in [_MITRE_GROUP.search(ref)] if m}
        for mid in sorted(mitre_ids):
            claim(ns.SKOS_CLOSE_MATCH, IRI(ns.mitre_group_iri(mid)))

        seen_rebrands: set[str] = set()
        for rel in entry.get("related") or []:
            if not isinstance(rel, dict) or rel.get("type") not in ("successor-of", "derived-from"):
                continue
            dest_uuid = rel.get("dest-uuid")
            dest_name = by_uuid.get(dest_uuid) if dest_uuid else None
            if not dest_name or _LEAK.search(dest_name):
                continue
            dest_iri = ns.group_iri(dest_name)
            if dest_iri == g_iri or dest_iri in seen_rebrands:
                continue
            seen_rebrands.add(dest_iri)
            dest = IRI(dest_iri)
            batch.typed(dest, "AttackerGroup")
            batch.label(dest, dest_name)
            claim(ns.cy("rebrandOf"), dest, rec=f"{record}#related:{dest_uuid}")
            stats["rebrands"] += 1

        desc = entry.get("description") or ""
        if isinstance(desc, str) and desc:
            for sent in re.split(r"(?<=[.!?])\s+", desc):
                clean_sent = re.sub(r"\s+", " ", sent).strip()
                if _LEAK.search(clean_sent):
                    continue
                for m in _REBRAND_DESC.finditer(clean_sent):
                    cand = m.group(1).strip()
                    target_name = known_names.get(cand.lower())
                    if not target_name or _LEAK.search(target_name):
                        continue
                    dest_iri = ns.group_iri(target_name)
                    if dest_iri == g_iri or dest_iri in seen_rebrands:
                        continue
                    seen_rebrands.add(dest_iri)
                    dest = IRI(dest_iri)
                    batch.typed(dest, "AttackerGroup")
                    batch.label(dest, target_name)
                    claim(ns.cy("rebrandOf"), dest, rec=record, quote=clean_sent[:300])
                    stats["rebrands"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch


def convert(galaxy: dict[str, Any], retrieved: str | None = None) -> Batch:
    return _convert_cluster(galaxy, MISP_THREAT_ACTOR, EXTRACTOR, retrieved=retrieved, filter_synonyms=False)


def convert_ransomware(galaxy: dict[str, Any], retrieved: str | None = None) -> Batch:
    return _convert_cluster(galaxy, MISP_RANSOMWARE, EXTRACTOR_RANSOMWARE, retrieved=retrieved, filter_synonyms=True)
