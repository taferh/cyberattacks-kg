"""EuRepoC Global Dataset of Cyber Incidents (Zenodo, CC BY-NC 4.0) → claims (ADR 0023, ADR 0043).

Maps the European Repository of Cyber Incidents global CSV export (`eurepoc_global_dataset_*.csv`)
for incidents starting from 2020-01-01 (ADR 0002). EuRepoC is a peer-reviewed secondary incident dataset:
claims are graded `attributed` when backed by a primary URL and attribution or disclosure metadata,
and `claimed` otherwise — never `confirmed` until corroborated by a primary source.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..publish import looks_like_person
from ..sources import EUREPOC

EXTRACTOR = "converter:eurepoc@0.1"
SINCE = date(2020, 1, 1)

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_ISO_CC = re.compile(r"^[A-Z]{2}$")
_CC_ALIAS = {"UK": "GB"}
_SKIP_CC = {"EU", "UN", "NA", "XA", "XB"}
_UNKNOWN = {"", "unknown", "not available", "not attributed", "na", "n/a", "none", "undetermined", "unspecified"}

_SECTOR_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"health|hospital|pharma|medical", re.I), "healthcare"),
    (re.compile(r"government|ministr|parliam|state institution|political|military|defence|defense|diplomat|police|law enforcement|public admin|intelligence", re.I), "government"),
    (re.compile(r"financ|bank|insur|payment|crypto", re.I), "finance"),
    (re.compile(r"energy|oil|gas|power|electric|nuclear|water|utilit", re.I), "energy"),
    (re.compile(r"transport|aviation|airline|maritime|rail|shipping|logistics|postal", re.I), "transport"),
    (re.compile(r"telecom|isp|internet service|mobile operator|satellite", re.I), "telecom"),
    (re.compile(r"educat|universit|school|research|academic|science", re.I), "education"),
    (re.compile(r"manufactur|chemical|automotive|aerospace|industrial|defence industry|defense industry|steel|mining", re.I), "manufacturing"),
    (re.compile(r"media|broadcast|journal|news|publish|entertainment|sport", re.I), "media"),
    (re.compile(r"retail|e-commerce|wholesale|consumer|food|beverage", re.I), "retail"),
    (re.compile(r"tech|software|it-service|cloud|semiconductor|cyber|digital|hosting", re.I), "technology"),
    (re.compile(r"legal|law firm|consult|account|professional", re.I), "legal-professional"),
    (re.compile(r"construct|engineering", re.I), "construction"),
    (re.compile(r"agricult|farm|fish", re.I), "agriculture"),
    (re.compile(r"hospitalit|hotel|travel|tourism|restaurant", re.I), "hospitality"),
    (re.compile(r"real estate|property", re.I), "real-estate"),
    (re.compile(r"non-profit|ngo|charity|humanitarian|international org|civil society|think tank", re.I), "non-profit"),
]

_ENTRY_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"phishing|spearphishing", re.I), "phishing"),
    (re.compile(r"public-facing|exploit|external remote|drive-by", re.I), "exposed-service"),
    (re.compile(r"valid account|credential|brute force", re.I), "stolen-credentials"),
    (re.compile(r"supply chain|trusted relationship", re.I), "compromised-supplier"),
    (re.compile(r"insider", re.I), "insider"),
]


def _split(raw: str | None) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    for part in str(raw).split(";"):
        p = part.strip()
        if p and p.lower() not in _UNKNOWN and p not in out:
            out.append(p)
    return out


def _parse_date(raw: str | None) -> date | None:
    s = (raw or "").strip()
    if not s or s.lower() in _UNKNOWN:
        return None
    m = re.fullmatch(r"(\d{2})\.(\d{2})\.(\d{4})", s)
    if m:
        part = f"{m[3]}-{m[2]}-{m[1]}"
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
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
    s = re.sub(r"\s+", " ", (text or "")).strip()
    if not s or s.lower() in _UNKNOWN or _LEAK.search(s):
        return None
    return s[:limit]


def _first_url(*fields: str | None) -> str | None:
    for raw in fields:
        for part in _split(raw):
            if part.startswith(("http://", "https://")) and not _LEAK.search(part):
                return part[:500]
    return None


def _sector(cat: str | None, subcat: str | None) -> str | None:
    text = f"{subcat or ''} {cat or ''}"
    for rx, sector in _SECTOR_RULES:
        if rx.search(text):
            return sector
    return None


def _directing(cat: str | None) -> str | None:
    low = (cat or "").lower()
    if not low or low in _UNKNOWN:
        return None
    if "state" in low and "non-state" not in low:
        return "state-linked"
    if "state-affiliated" in low or "state-sponsored" in low or "proxy" in low:
        return "state-linked"
    if "criminal" in low or "financ" in low:
        return "criminal"
    if "hacktiv" in low or "ideolog" in low or "political" in low:
        return "hacktivist"
    if "insider" in low:
        return "insider"
    return None


def _attack_types(rec: dict[str, Any], blob: str) -> list[str]:
    found: set[str] = set()
    itype = (rec.get("incident_type") or "").lower()
    impact = (rec.get("mitre_impact") or "").lower()
    data_theft = (rec.get("data_theft") or "").lower()
    has_disr = (rec.get("has_disruption") or "").lower()

    if "data theft" in itype or (data_theft and data_theft not in _UNKNOWN and "no data" not in data_theft):
        found.add("data-theft")
    if "disruption" in itype or has_disr == "true" or "denial of service" in impact or "service stop" in impact:
        found.add("disruption")
    if "ransomware" in itype or "ransomware" in blob.lower() or "data encrypted" in impact:
        found.add("encryption")
    if "extortion" in itype or "ransom" in blob.lower():
        found.add("extortion")
    if "destruction" in impact or "wiper" in blob.lower() or "data destruction" in itype:
        found.add("destruction")
    if "defacement" in impact or "defacement" in itype or "defaced" in blob.lower():
        found.add("defacement")
    if "espionage" in itype or "espionage" in blob.lower():
        found.add("espionage-access")
    if "fraud" in itype or "financial theft" in impact:
        found.add("fraud")
    return sorted(found)


def _grade_and_speaker(rec: dict[str, Any], has_url: bool) -> tuple[str, str]:
    basis = (rec.get("attribution_basis") or "").lower()
    disc = (rec.get("source_disclosure") or "").lower()
    if any(k in basis for k in ("government", "state entity", "intelligence", "law enforcement", "court")):
        return ("attributed" if has_url else "claimed"), "government"
    if "it-security" in basis or "it-security" in disc or "security company" in basis:
        return ("attributed" if has_url else "claimed"), "threat-intel"
    if "victim" in disc or "authorities of victim" in disc:
        return ("attributed" if has_url else "claimed"), "government" if "authorities" in disc else "victim"
    return ("attributed" if has_url and (rec.get("settled_initiator") or "").lower() == "true" else "claimed"), "threat-intel"


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    """Convert EuRepoC global dataset rows into claims."""
    src = EUREPOC
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "too_old": 0, "incomplete": 0, "cves": 0}

    for rec in records:
        if not isinstance(rec, dict):
            continue
        rid = str(rec.get("incident_id") or "").strip()
        day = _parse_date(rec.get("start_date"))
        if not (rid and day):
            stats["incomplete"] += 1
            continue
        if day < SINCE:
            stats["too_old"] += 1
            continue

        title = _clean_text(rec.get("name"), 240)
        desc = _clean_text(rec.get("description"), 550)
        quote = desc or title
        primary_url = _first_url(rec.get("source_url"), rec.get("attribution_source_url"))
        record = primary_url or f"https://eurepoc.eu/database-table/?incident_id={rid}"
        grade, speaker = _grade_and_speaker(rec, has_url=bool(primary_url))

        receivers = _split(rec.get("receiver_name"))
        victim_name = receivers[0] if len(receivers) == 1 and not looks_like_person(receivers[0]) and not _LEAK.search(receivers[0]) else None

        countries: list[str] = []
        for raw_cc in _split(rec.get("receiver_country_alpha_2_code")):
            cc = _CC_ALIAS.get(raw_cc.upper(), raw_cc.upper())
            if _ISO_CC.fullmatch(cc) and cc not in _SKIP_CC and cc not in countries:
                countries.append(cc)

        primary_cc = countries[0] if countries else None
        org = (IRI(ns.org_iri(name=victim_name, country=primary_cc)) if victim_name
               else IRI(ns.org_iri(name=f"eurepoc-victim-{rid}", country=primary_cc)))
        atk = IRI(ns.attack_iri("eurepoc", rid))

        def claim(s: IRI, p: str, o, g: str = grade, sp: str = speaker) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, g, EXTRACTOR, speaker=sp,
                              quote=quote, record=record, retrieved=retrieved))

        batch.typed(org, "Organisation")
        if victim_name:
            claim(org, "nameMentioned", Literal(victim_name[:200]))
        for cc in countries[:5]:
            claim(org, "country", Literal(cc))
        sec = _sector(rec.get("receiver_category"), rec.get("receiver_subcategory"))
        if sec:
            claim(org, "sector", IRI(ns.vocab("sector", sec)))

        batch.typed(atk, "Attack")
        if title:
            batch.label(atk, title)
        claim(atk, "victim", org)
        claim(atk, "attackDate", date_lit(day.isoformat()))

        for init_name in _split(rec.get("initiator_name"))[:3]:
            if len(init_name) > 120 or _LEAK.search(init_name):
                continue
            grp = IRI(ns.group_iri(init_name))
            batch.typed(grp, "AttackerGroup")
            batch.label(grp, init_name)
            claim(atk, "attackedBy", grp)

        dp = _directing(rec.get("initiator_category"))
        if dp:
            claim(atk, "directedBy", IRI(ns.vocab("directing-party", dp)))

        blob = f"{title or ''} {desc or ''}"
        for at in _attack_types(rec, blob):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", at)))

        ia = rec.get("mitre_initial_access") or ""
        for rx, ep in _ENTRY_RULES:
            if rx.search(ia):
                claim(atk, "entryPoint", IRI(ns.vocab("entry-point", ep)))

        for cve in sorted({m.upper() for m in _CVE.findall(blob)}):
            v = IRI(ns.vulnerability_iri(cve))
            batch.typed(v, "Vulnerability")
            batch.state(v, ns.cy("cveId"), Literal(cve))
            claim(atk, "exploits", v)
            stats["cves"] += 1

        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
