"""MITRE ATT&CK (STIX 2.1 bundle) → techniques, attacker groups, campaigns, software and mitigations, and the
links between them (ADR 0036).

Labels, types and identifiers are plain statements. Everything MITRE says about a group or campaign (aliases,
techniques, software, the group a campaign is attributed to, its dates) is a claim graded 'attributed': a credible
threat-intelligence source that gives reasons. Read:
  intrusion-set → AttackerGroup;  campaign → Campaign (first and last seen, attributed to a group);
  malware, tool → Software (keyed by name, so a tracker's record of the same tool meets it);
  course-of-action (M IDs) → Mitigation, and its 'mitigates' links;  sub-techniques → subTechniqueOf;
  'uses' from groups and campaigns to techniques and software;
  CVE IDs named in the description of a group, campaign or piece of software, or of one of its 'uses' links →
  `exploits`, with the sentence quoted (markup and citation marks removed).
Revoked and deprecated objects are skipped. Software → technique links are not read (about 11,000; no question
needs them yet).
"""

from __future__ import annotations

import re
from typing import Any

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..sources import MITRE_ATTACK

EXTRACTOR = "converter:attack-stix@0.2"
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_CITE = re.compile(r"\s*\(Citation:[^)]*\)")


def plain(text: str) -> str:
    """Description text without Markdown links and citation marks."""
    return re.sub(r"\s+", " ", _CITE.sub("", _LINK.sub(r"\1", text or ""))).strip()


def cve_passages(text: str, limit: int = 400) -> dict[str, str]:
    """CVE ID → the sentence of `text` that names it (first one), shortened to `limit` characters."""
    out: dict[str, str] = {}
    for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z\[])", plain(text)):
        for cve in CVE.findall(sentence):
            out.setdefault(cve.upper(), sentence if len(sentence) <= limit else sentence[:limit - 1] + "…")
    return out


_AI_TERM = re.compile(r"\b(artificial intelligence|ai agents?|autonomous[^.]*\bagents?\b|large language models?|\bllm\b)\b", re.I)
_AI_ESCAPE = re.compile(r"\b(escaped|broke out|break\s*out|evaluation environment|outside[^.]*sandbox)\b", re.I)
_AI_WEAPON = re.compile(r"\b(ai-orchestrated|ai-assisted|manipulated claude|used claude code|used [^.]*\bgpt-[\w.]+\b[^.]*to perform)\b", re.I)
_REBRAND_SENT = re.compile(
    r"(?:is\s+(?:a|the)\s+(?:possible\s+)?successor\s+(?:to|of)|rebranded\s+resources\s+from)"
    r"\s+([A-Z][A-Za-z0-9._ -]{2,35}?)(?:\s+(?:Ransomware|\(formerly[^)]*\)))?(?:[.,;()\s]|$)"
)


def ai_role_passages(text: str, limit: int = 400) -> dict[str, str]:
    """AI role → the first sentence of `text` that supports it, clipped to `limit` characters."""
    out: dict[str, str] = {}
    for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z\[])", plain(text)):
        clipped = sentence if len(sentence) <= limit else sentence[:limit - 1] + "…"
        if _AI_TERM.search(sentence) and _AI_ESCAPE.search(sentence):
            out.setdefault("unsanctioned-agent", clipped)
        elif _AI_WEAPON.search(sentence):
            out.setdefault("weapon", clipped)
    return out


def _day(stamp: str | None) -> str | None:
    return stamp[:10] if stamp and re.match(r"\d{4}-\d{2}-\d{2}", stamp) else None


def _mitre_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def _live(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def convert(bundle: dict[str, Any], retrieved: str | None = None) -> Batch:
    if bundle.get("type") != "bundle":
        raise ValueError("expected a STIX 2.1 bundle")
    src = MITRE_ATTACK
    batch = Batch()
    src.describe(batch)
    by_stix_id: dict[str, IRI] = {}
    kind_of: dict[str, str] = {}
    stats = {"groups": 0, "campaigns": 0, "software": 0, "mitigations": 0, "techniques": 0, "cve links": 0, "rebrands": 0}

    def claim(s: IRI, p: str, o, record: str, quote: str | None = None) -> None:
        batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "attributed", EXTRACTOR,
                          speaker="threat-intel", record=record, quote=quote, retrieved=retrieved))

    def exploits(s: IRI, text: str, record: str) -> None:
        for cve, passage in cve_passages(text).items():
            v = IRI(ns.vulnerability_iri(cve))
            batch.typed(v, "Vulnerability")
            batch.state(v, ns.cy("cveId"), Literal(cve))
            claim(s, "exploits", v, record, passage)
            stats["cve links"] += 1

    objects = bundle.get("objects", [])
    for obj in objects:
        kind, mid = obj.get("type"), _mitre_id(obj)
        if not mid or not _live(obj):
            continue
        if kind == "attack-pattern":
            t = IRI(ns.technique_iri(mid))
            by_stix_id[obj["id"]], kind_of[obj["id"]] = t, "technique"
            batch.typed(t, "Technique")
            batch.label(t, obj["name"])
            batch.state(t, ns.cy("mitreId"), Literal(mid))
            batch.state(t, ns.cy("stixId"), Literal(obj["id"]))
            for phase in obj.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "mitre-attack":
                    batch.state(t, ns.cy("tactic"), Literal(phase["phase_name"]))
            stats["techniques"] += 1
        elif kind == "intrusion-set":
            g = IRI(ns.mitre_group_iri(mid))
            by_stix_id[obj["id"]], kind_of[obj["id"]] = g, "group"
            batch.typed(g, "AttackerGroup")
            batch.label(g, obj["name"])
            batch.state(g, ns.cy("mitreId"), Literal(mid))
            batch.state(g, ns.cy("stixId"), Literal(obj["id"]))
            for alias in obj.get("aliases", []):
                if alias != obj["name"]:
                    claim(g, "alias", Literal(alias), mid)
            exploits(g, obj.get("description", ""), mid)
            stats["groups"] += 1
        elif kind == "campaign":
            c = IRI(ns.mitre_campaign_iri(mid))
            by_stix_id[obj["id"]], kind_of[obj["id"]] = c, "campaign"
            batch.typed(c, "Campaign")
            batch.label(c, obj["name"])
            batch.state(c, ns.cy("mitreId"), Literal(mid))
            batch.state(c, ns.cy("stixId"), Literal(obj["id"]))
            for p, key in (("firstSeen", "first_seen"), ("lastSeen", "last_seen")):
                if _day(obj.get(key)):
                    claim(c, p, date_lit(_day(obj[key])), mid)
            for role, passage in ai_role_passages(obj.get("description", "")).items():
                claim(c, "aiRole", IRI(ns.vocab("ai-role", role)), mid, passage)
            exploits(c, obj.get("description", ""), mid)
            stats["campaigns"] += 1
        elif kind in ("malware", "tool"):
            s = IRI(ns.software_iri(obj["name"]))
            by_stix_id[obj["id"]], kind_of[obj["id"]] = s, "software"
            batch.typed(s, "Software")
            batch.label(s, obj["name"])
            batch.state(s, ns.cy("mitreId"), Literal(mid))
            batch.state(s, ns.cy("softwareKind"), Literal(kind))
            exploits(s, obj.get("description", ""), mid)
            stats["software"] += 1
        elif kind == "course-of-action" and re.fullmatch(r"M\d{4}", mid):
            m = IRI(ns.mitigation_iri(mid))
            by_stix_id[obj["id"]], kind_of[obj["id"]] = m, "mitigation"
            batch.typed(m, "Mitigation")
            batch.label(m, obj["name"])
            batch.state(m, ns.cy("mitreId"), Literal(mid))
            stats["mitigations"] += 1

    from ..merge import group_key

    live_entities: dict[str, tuple[str, str, IRI]] = {}
    for obj in objects:
        kind, mid = obj.get("type"), _mitre_id(obj)
        if not mid or not _live(obj) or kind not in ("intrusion-set", "malware"):
            continue
        nm = (obj.get("name") or "").strip()
        if not nm:
            continue
        grp_iri = IRI(ns.mitre_group_iri(mid)) if kind == "intrusion-set" else IRI(ns.group_iri(nm))
        live_entities[nm.lower()] = (kind, nm, grp_iri)

    for obj in objects:
        kind, mid = obj.get("type"), _mitre_id(obj)
        if not mid or not _live(obj) or kind not in ("intrusion-set", "malware"):
            continue
        src_name = (obj.get("name") or "").strip()
        desc = obj.get("description") or ""
        if not src_name or not desc:
            continue
        src_grp = IRI(ns.mitre_group_iri(mid)) if kind == "intrusion-set" else IRI(ns.group_iri(src_name))
        seen_tgt: set[str] = set()
        for sent in re.split(r"(?<=[.!?])\s+(?=[A-Z\[])", plain(desc)):
            clipped = sent if len(sent) <= 300 else sent[:299] + "…"
            for m in _REBRAND_SENT.finditer(sent):
                cand = m.group(1).strip()
                hit = live_entities.get(cand.lower())
                if not hit:
                    continue
                _, tgt_name, tgt_grp = hit
                if ns.slug(src_name) == ns.slug(tgt_name) or group_key(src_name) == group_key(tgt_name):
                    continue
                if tgt_grp.value in seen_tgt:
                    continue
                seen_tgt.add(tgt_grp.value)
                batch.typed(src_grp, "AttackerGroup")
                batch.label(src_grp, src_name)
                batch.typed(tgt_grp, "AttackerGroup")
                batch.label(tgt_grp, tgt_name)
                claim(src_grp, "rebrandOf", tgt_grp, mid, clipped)
                stats["rebrands"] += 1

    for obj in objects:
        if obj.get("type") != "relationship" or not _live(obj):
            continue
        rel, a, b = obj.get("relationship_type"), obj.get("source_ref", ""), obj.get("target_ref", "")
        s, o = by_stix_id.get(a), by_stix_id.get(b)
        if not (s and o):
            continue
        ka, kb = kind_of[a], kind_of[b]
        if rel == "uses" and ka in ("group", "campaign"):
            if kb == "technique":
                claim(s, "usesTechnique", o, obj["id"])
            elif kb == "software":
                claim(s, "usesSoftware", o, obj["id"])
            exploits(s, obj.get("description", ""), obj["id"])
        elif rel == "uses" and ka == "software":
            exploits(s, obj.get("description", ""), obj["id"])
        elif rel == "attributed-to" and ka == "campaign" and kb == "group":
            claim(s, "attributedTo", o, obj["id"])
        elif rel == "mitigates" and ka == "mitigation" and kb == "technique":
            claim(s, "mitigates", o, obj["id"])
        elif rel == "subtechnique-of" and ka == kb == "technique":
            batch.state(s, ns.cy("subTechniqueOf"), o)
    batch.stats = stats  # type: ignore[attr-defined]
    return batch
