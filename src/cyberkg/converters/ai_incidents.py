"""Structured AI, LLM and agent security incident datasets → claims with cy:aiRole (ADR 0044).

Two Creative Commons Attribution 4.0 datasets:
1. `convert_orca`: Continuum-AI-Corp/Orca-AI-Incident-Archive (`dist/incidents.json`). Keeps real incidents
   (`kind == "incident"`, `real_harm` not false, `ai_involvement != "not-applicable"`) since 2020. Because
   Orca has no structured victim-organisation column, its victim organisations stay unnamed (carrying country
   and sector where known) rather than guessing a company name from the title.
2. `convert_ai_agent_incidents`: basitalisandhu/ai-agent-incidents (`incidents.json`). Keeps real incidents
   and threat reports (`type` in `incident` / `threat-report`, excluding `none-demo`) since 2020. Maps its
   `lens` directly to `vocab:ai-role` (`weapon`, `target`, `surface`), attaches named affected vendors when
   present and not person-like, extracts CVEs, and links MITRE ATLAS technique IDs (`AML.T…`).

Both are secondary curated incident datasets: claims are graded at most `attributed` (speaker `threat-intel`)
when backed by primary source links, `claimed` when unverified, and `speculative` when disputed.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..publish import looks_like_person
from ..sources import AI_AGENT_INCIDENTS, ORCA_AI_ARCHIVE

EXTRACTOR_ORCA = "converter:orca-ai@0.1"
EXTRACTOR_AGENT = "converter:ai-agent-incidents@0.1"
SINCE = date(2020, 1, 1)  # ADR 0002

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_ATLAS = re.compile(r"^AML\.T\d{4}(?:\.\d{3})?$", re.I)
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_ISO_CC = re.compile(r"^[A-Z]{2}$")
_SKIP_REGIONS = {"EU", "UN", "XA", "XB"}  # multi-country / non-ISO codes used by Orca (EU, GLOBAL, SEA, ...)
_CC_ALIAS = {"UK": "GB"}

_ORCA_ROLE = {
    "WEAPON": "weapon",
    "ROGUE": "unsanctioned-agent",
    "EVAL": "unsanctioned-agent",
    "SANDBOX": "unsanctioned-agent",
    "IPI": "surface",
    "MCP": "surface",
    "SUPPLY": "surface",
    "CRED": "target",
    "EXFIL": "target",
    "INFRA": "target",
}
_ORCA_AI_SECTOR_TYPES = {"INFRA", "MCP", "EVAL", "SANDBOX", "IPI"}
_WEAPON_TEXT = re.compile(r"\b(deepfake|voice[- ]clon\w*|phishing|scam|fraud|impersonat\w*|malware|ransomware)\b", re.I)

_AGENT_LENS = {"weapon": "weapon", "target": "target", "surface": "surface"}
_AGENT_ENTRY = {
    "social-engineering": "phishing",
    "exposure/misconfig": "exposed-service",
    "nhi-secrets": "stolen-credentials",
    "supply-chain": "compromised-supplier",
}
_AGENT_OUTCOME = {
    "data-exfiltration": "data-theft",
    "information-disclosure": "data-theft",
    "fraud": "fraud",
    "financial-loss": "fraud",
    "data-destruction": "destruction",
    "service-disruption": "disruption",
}


def _parse_date(raw: str | None) -> date | None:
    s = (raw or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        part = s
    elif re.fullmatch(r"\d{4}-\d{2}", s):
        part = s + "-01"
    elif re.fullmatch(r"\d{4}", s):
        part = s + "-01-01"
    else:
        return None
    try:
        return date.fromisoformat(part)
    except ValueError:
        return None


def _clean_text(text: str | None, limit: int = 550) -> str | None:
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", text or "")
    s = re.sub(r"\s+", " ", s).strip()
    if not s or _LEAK.search(s):
        return None
    return s[:limit]


def _first_url(sources: Any) -> str | None:
    if not isinstance(sources, list):
        return None
    for s in sources:
        url = (s.get("url") if isinstance(s, dict) else s if isinstance(s, str) else "") or ""
        url = url.strip()
        if url.startswith(("http://", "https://")) and not _LEAK.search(url):
            return url[:500]
    return None


def _orca_grade(rec: dict[str, Any], has_source: bool) -> str:
    inv = (rec.get("ai_involvement") or "").lower()
    conf = (rec.get("confidence") or "").upper()
    if rec.get("disputed") or inv == "disputed" or conf == "D":
        return "speculative"
    if inv == "unverified" or conf == "C" or not has_source:
        return "claimed"
    return "attributed"


def convert_orca(data: Iterable[dict[str, Any]] | dict[str, Any], retrieved: str | None = None) -> Batch:
    """Convert Orca AI Incident Archive (`dist/incidents.json`) into claims."""
    records = data.get("incidents", []) if isinstance(data, dict) else data
    src = ORCA_AI_ARCHIVE
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "not_incident": 0, "no_real_harm": 0, "not_ai": 0, "too_old": 0, "incomplete": 0, "cves": 0}

    for rec in records:
        if not isinstance(rec, dict):
            continue
        if (rec.get("kind") or "").lower() != "incident":
            stats["not_incident"] += 1
            continue
        if rec.get("real_harm") is False:
            stats["no_real_harm"] += 1
            continue
        if (rec.get("ai_involvement") or "").lower() == "not-applicable":
            stats["not_ai"] += 1
            continue
        rid = (rec.get("id") or "").strip()
        day = _parse_date(rec.get("date"))
        if not (rid and day):
            stats["incomplete"] += 1
            continue
        if day < SINCE:
            stats["too_old"] += 1
            continue

        title = _clean_text(rec.get("title"), 240)
        summary = _clean_text(rec.get("summary"), 550)
        quote = summary or title
        primary_url = _first_url(rec.get("sources"))
        record = primary_url or f"https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive/blob/main/{rec.get('path') or rid}"
        grade = _orca_grade(rec, has_source=bool(primary_url))

        org = IRI(ns.org_iri(name=f"orca-victim-{rid}"))
        atk = IRI(ns.attack_iri("orca-ai", rid))

        def claim(s: IRI, p: str, o, g: str = grade) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, g, EXTRACTOR_ORCA, speaker="threat-intel",
                              quote=quote, record=record, retrieved=retrieved))

        types = {str(t).upper() for t in (rec.get("type") or []) if t}
        roles = sorted({_ORCA_ROLE[t] for t in types if t in _ORCA_ROLE})
        blob = f"{title or ''} {summary or ''}"
        if not roles:
            roles = ["weapon" if _WEAPON_TEXT.search(blob) else "target"]

        batch.typed(org, "Organisation")
        if types & _ORCA_AI_SECTOR_TYPES:
            claim(org, "sector", IRI(ns.vocab("sector", "ai-research")))
        for reg in rec.get("region") or []:
            cc = _CC_ALIAS.get(str(reg).strip().upper(), str(reg).strip().upper())
            if _ISO_CC.fullmatch(cc) and cc not in _SKIP_REGIONS:
                claim(org, "country", Literal(cc))

        batch.typed(atk, "Attack")
        if title:
            batch.label(atk, title)
        claim(atk, "victim", org)
        claim(atk, "attackDate", date_lit(day.isoformat()))
        for role in roles:
            claim(atk, "aiRole", IRI(ns.vocab("ai-role", role)))

        if "unsanctioned-agent" in roles and (types & {"EVAL", "SANDBOX", "ROGUE"} or "weapon" not in roles):
            claim(atk, "directedBy", IRI(ns.vocab("directing-party", "unsanctioned-ai-agents")))
        if "EXFIL" in types or "CRED" in types:
            claim(atk, "attackType", IRI(ns.vocab("attack-type", "data-theft")))
        if re.search(r"\b(fraud|scam)\b", blob, re.I):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", "fraud")))
        if re.search(r"\bransomware\b", blob, re.I):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", "encryption")))
        if re.search(r"\b(ddos|outage|halts signups|disrupt\w*)\b", blob, re.I):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", "disruption")))
        if re.search(r"\bespionage\b", blob, re.I):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", "espionage-access")))

        for cve in sorted({m.upper() for m in _CVE.findall(blob)}):
            v = IRI(ns.vulnerability_iri(cve))
            batch.typed(v, "Vulnerability")
            batch.state(v, ns.cy("cveId"), Literal(cve))
            claim(atk, "exploits", v)
            stats["cves"] += 1

        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch


def convert_ai_agent_incidents(data: Iterable[dict[str, Any]] | dict[str, Any], retrieved: str | None = None) -> Batch:
    """Convert basitalisandhu/ai-agent-incidents (`incidents.json`) into claims."""
    records = data.get("incidents", []) if isinstance(data, dict) else data
    src = AI_AGENT_INCIDENTS
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "skipped_type": 0, "skipped_demo": 0, "too_old": 0, "incomplete": 0, "cves": 0, "atlas": 0}

    for rec in records:
        if not isinstance(rec, dict):
            continue
        kind = (rec.get("type") or "").strip().lower()
        if kind not in ("incident", "threat-report"):
            stats["skipped_type"] += 1
            continue
        outcome = (rec.get("outcome") or "").strip().lower()
        if outcome == "none-demo":
            stats["skipped_demo"] += 1
            continue
        rid = str(rec.get("id") or "").strip()
        day = _parse_date(rec.get("date"))
        if not (rid and day):
            stats["incomplete"] += 1
            continue
        if day < SINCE:
            stats["too_old"] += 1
            continue

        title = _clean_text(rec.get("name"), 240)
        summary = _clean_text(rec.get("summary"), 550)
        quote = summary or title
        primary_url = _first_url(rec.get("sources"))
        record = primary_url or f"https://basitalisandhu.github.io/ai-agent-incidents/incidents/{rid}.html"
        status = (rec.get("status") or "").strip().lower()
        grade = "attributed" if status == "confirmed" and primary_url else "claimed"

        affected = rec.get("affected") or {}
        vendors = [v.strip() for v in (affected.get("vendors") or []) if isinstance(v, str) and v.strip()]
        clean_vendors = [v for v in vendors if not looks_like_person(v) and not _LEAK.search(v)]

        lens = (rec.get("lens") or "").strip().lower()
        vector = (rec.get("vector") or "").strip().lower()
        tags = {str(t).strip().lower() for t in (rec.get("tags") or []) if t}
        adversarial = rec.get("adversarial")
        is_unsanctioned = (
            bool(tags & {"sandbox-escape", "rogue-agent", "autonomous-escape", "evaluation-escape"})
            or (adversarial is False and (vector == "autonomous-ops" or "no-adversary" in tags))
        )
        roles: set[str] = set()
        if lens in _AGENT_LENS and not (is_unsanctioned and adversarial is False and lens == "weapon"):
            roles.add(_AGENT_LENS[lens])
        if is_unsanctioned:
            roles.add("unsanctioned-agent")

        operator_vendor: str | None = None
        vendor: str | None = clean_vendors[0] if clean_vendors else None
        if (
            "unsanctioned-agent" in roles
            and len(clean_vendors) >= 2
            and title
            and re.search(
                re.escape(clean_vendors[0])
                + r"\b.*\b(?:breach\w*|hack\w*|hit\w*|intrus\w*|compromis\w*|access\w*|attack\w*)\b.*"
                + re.escape(clean_vendors[1]),
                title,
                re.I,
            )
        ):
            operator_vendor = clean_vendors[0]
            vendor = clean_vendors[1]

        org = IRI(ns.org_iri(name=vendor)) if vendor else IRI(ns.org_iri(name=f"ai-agent-incident-victim-{rid}"))
        atk = IRI(ns.attack_iri("ai-agent-incidents", rid))

        def claim(s: IRI, p: str, o, g: str = grade) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, g, EXTRACTOR_AGENT, speaker="threat-intel",
                              quote=quote, record=record, retrieved=retrieved))

        batch.typed(org, "Organisation")
        if vendor:
            claim(org, "nameMentioned", Literal(vendor[:200]))

        batch.typed(atk, "Attack")
        if title:
            batch.label(atk, title)
        claim(atk, "victim", org)
        claim(atk, "attackDate", date_lit(day.isoformat()))

        if operator_vendor:
            grp = IRI(ns.group_iri(operator_vendor))
            batch.typed(grp, "AttackerGroup")
            batch.label(grp, operator_vendor)
            claim(atk, "attackedBy", grp)

        for role in sorted(roles):
            claim(atk, "aiRole", IRI(ns.vocab("ai-role", role)))
        if "unsanctioned-agent" in roles and "weapon" not in roles:
            claim(atk, "directedBy", IRI(ns.vocab("directing-party", "unsanctioned-ai-agents")))
        if not vendor and roles & {"target", "surface"}:
            claim(org, "sector", IRI(ns.vocab("sector", "ai-research")))

        if vector in _AGENT_ENTRY:
            claim(atk, "entryPoint", IRI(ns.vocab("entry-point", _AGENT_ENTRY[vector])))
        if vector == "autonomous-ops":
            blob = f"{title or ''} {summary or ''}"
            if "swarm" in tags or re.search(r"\bswarm\b|\b\d{2,}\s+(?:ai\s+)?agents\b", blob, re.I):
                claim(atk, "aiAgentCount", IRI(ns.vocab("agent-count", "swarm")))
            elif re.search(r"\b(?:an|one|single)\s+(?:ai\s+)?agent\b", blob, re.I) and not re.search(r"\b(?:agents|models)\b", blob, re.I):
                claim(atk, "aiAgentCount", IRI(ns.vocab("agent-count", "single")))
            claim(atk, "humanRole", IRI(ns.vocab("human-role", "autonomous")))

        if outcome in _AGENT_OUTCOME:
            claim(atk, "attackType", IRI(ns.vocab("attack-type", _AGENT_OUTCOME[outcome])))

        for raw_cve in rec.get("cve") or []:
            for cve in _CVE.findall(str(raw_cve)):
                cve = cve.upper()
                v = IRI(ns.vulnerability_iri(cve))
                batch.typed(v, "Vulnerability")
                batch.state(v, ns.cy("cveId"), Literal(cve))
                claim(atk, "exploits", v)
                stats["cves"] += 1

        mappings = rec.get("mappings") or {}
        for tid in mappings.get("mitre_atlas") or []:
            tid = str(tid).strip().upper()
            if not _ATLAS.fullmatch(tid):
                continue
            t = IRI(ns.technique_iri(tid))
            batch.typed(t, "Technique")
            batch.label(t, tid)
            batch.state(t, ns.cy("mitreId"), Literal(tid))
            claim(atk, "usedTechnique", t)
            stats["atlas"] += 1

        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
