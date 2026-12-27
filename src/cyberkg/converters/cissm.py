"""CISSM / GoTech Cyber Events Database (University of Maryland) → claims (ADR 0023).

Accepts both the GoTech/CISSM XLSX schema (`slug`, `event_date`, `actor`, `actor_type`, `organization`,
`industry_code`, `industry`, `motive`, `event_type`, `event_subtype`, `description`, `source_url`, `country`)
and the older CSV export schema (`evtDate` like "2023 Jan"). Filters to events since 2020-01-01 (ADR 0002).
Secondary curated dataset: claims are graded `attributed` when a clean primary `source_url` is present and
`claimed` otherwise, never `confirmed`.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date, timedelta
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..publish import looks_like_person
from ..sources import CISSM

EXTRACTOR = "converter:cissm@0.1"
SINCE = date(2020, 1, 1)

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_UNKNOWN = {"", "undetermined", "unknown", "not available", "na", "n/a", "none", "multiple", "various", "unspecified"}
_GENERIC_VICTIM = _UNKNOWN | {"individual", "individuals", "citizens", "consumers", "general public", "users", "patients"}

_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
           "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

# Fallback ISO-2 table so country mapping works even in environments without pycountry.
_COUNTRIES = {
    "united states": "US", "united states of america": "US", "usa": "US", "us": "US",
    "united kingdom": "GB", "uk": "GB", "great britain": "GB",
    "canada": "CA", "australia": "AU", "new zealand": "NZ", "ireland": "IE",
    "germany": "DE", "france": "FR", "italy": "IT", "spain": "ES", "netherlands": "NL",
    "belgium": "BE", "switzerland": "CH", "austria": "AT", "sweden": "SE", "norway": "NO",
    "denmark": "DK", "finland": "FI", "poland": "PL", "portugal": "PT", "greece": "GR",
    "czech republic": "CZ", "czechia": "CZ", "romania": "RO", "hungary": "HU", "bulgaria": "BG",
    "croatia": "HR", "slovakia": "SK", "slovenia": "SI", "estonia": "EE", "latvia": "LV", "lithuania": "LT",
    "ukraine": "UA", "russia": "RU", "russian federation": "RU", "belarus": "BY",
    "china": "CN", "japan": "JP", "south korea": "KR", "korea, republic of": "KR", "north korea": "KP",
    "taiwan": "TW", "hong kong": "HK", "singapore": "SG", "india": "IN", "pakistan": "PK",
    "indonesia": "ID", "malaysia": "MY", "thailand": "TH", "vietnam": "VN", "philippines": "PH",
    "israel": "IL", "iran": "IR", "iran, islamic republic of": "IR", "turkey": "TR", "turkiye": "TR",
    "saudi arabia": "SA", "united arab emirates": "AE", "qatar": "QA", "egypt": "EG",
    "south africa": "ZA", "nigeria": "NG", "kenya": "KE", "brazil": "BR", "mexico": "MX",
    "argentina": "AR", "chile": "CL", "colombia": "CO", "peru": "PE", "venezuela": "VE",
}

_NAICS_SECTOR = {
    "11": "agriculture",
    "21": "energy",
    "22": "energy",
    "23": "construction",
    "31": "manufacturing",
    "32": "manufacturing",
    "33": "manufacturing",
    "42": "retail",
    "44": "retail",
    "45": "retail",
    "48": "transport",
    "49": "transport",
    "51": "media",
    "52": "finance",
    "53": "real-estate",
    "54": "legal-professional",
    "55": "other",
    "56": "other",
    "61": "education",
    "62": "healthcare",
    "71": "media",
    "72": "hospitality",
    "81": "other",
    "92": "government",
}

_ACTOR_TYPE = {
    "criminal": "criminal",
    "nation-state": "state-linked",
    "state-sponsored": "state-linked",
    "hacktivist": "hacktivist",
    "insider": "insider",
}


def _country(raw: str | None) -> str | None:
    s = (raw or "").strip()
    if not s or s.lower() in _UNKNOWN:
        return None
    if re.fullmatch(r"[A-Za-z]{2}", s):
        return "GB" if s.upper() == "UK" else s.upper()
    hit = _COUNTRIES.get(s.lower())
    if hit:
        return hit
    try:
        import pycountry  # type: ignore
        c = pycountry.countries.lookup(s)
        return c.alpha_2
    except Exception:
        return None


def _parse_date(rec: dict[str, Any]) -> date | None:
    raw = str(rec.get("event_date") or rec.get("evtDate") or "").strip()
    if not raw or raw.lower() in _UNKNOWN:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            return date.fromisoformat(raw)
        except ValueError:
            return None
    if re.fullmatch(r"\d{5}", raw):  # Excel serial date
        try:
            d = date(1899, 12, 30) + timedelta(days=int(raw))
            if date(2000, 1, 1) <= d <= date(2035, 1, 1):
                return d
        except ValueError:
            return None
    m = re.fullmatch(r"(\d{4})\s+([A-Za-z]{3,9})", raw)
    if m and m[2][:3].lower() in _MONTHS:
        return date(int(m[1]), _MONTHS[m[2][:3].lower()], 1)
    if re.fullmatch(r"\d{4}-\d{2}", raw):
        try:
            return date.fromisoformat(raw + "-01")
        except ValueError:
            return None
    return None


def _sector(code: str | None, industry: str | None) -> str | None:
    c = re.sub(r"\D", "", str(code or ""))[:2]
    ind = (industry or "").lower()
    if c == "51":
        if "telecomm" in ind:
            return "telecom"
        if "software" in ind or "computing" in ind or "data processing" in ind:
            return "technology"
        return "media"
    if c in _NAICS_SECTOR:
        return _NAICS_SECTOR[c]
    if "health" in ind:
        return "healthcare"
    if "public admin" in ind or "government" in ind:
        return "government"
    if "finance" in ind or "insurance" in ind:
        return "finance"
    if "education" in ind:
        return "education"
    if "manufactur" in ind:
        return "manufacturing"
    if "utilit" in ind or "mining" in ind or "oil" in ind:
        return "energy"
    if "transport" in ind:
        return "transport"
    if "retail" in ind or "wholesale" in ind:
        return "retail"
    if "professional" in ind or "scientific" in ind:
        return "legal-professional"
    return None


def _attack_types(etype: str, subtype: str, desc: str) -> list[str]:
    found: set[str] = set()
    low = f"{etype} {subtype} {desc}".lower()
    sub = subtype.lower()
    if "ransomware" in low or "encrypt" in low:
        found.add("encryption")
    if "ransom" in low or "extortion" in low:
        found.add("extortion")
    if "denial of service" in sub or "ddos" in low or "service disruption" in low or "disrupt" in etype.lower():
        found.add("disruption")
    if "message manipulation" in sub or "defac" in low:
        found.add("defacement")
    if "data attack" in sub or "wiper" in low or "destruct" in low:
        found.add("destruction")
    if "exploitation" in sub or "data breach" in low or "stolen" in low or "exfiltrat" in low or "exposed" in low or "compromis" in low:
        found.add("data-theft")
    if "espionage" in low:
        found.add("espionage-access")
    if "fraud" in low or "phishing scam" in low or "business email compromise" in low:
        found.add("fraud")
    return sorted(found)


def _entry_point(subtype: str, desc: str) -> str | None:
    low = f"{subtype} {desc}".lower()
    if "phish" in low or "social engineering" in low:
        return "phishing"
    if "supply chain" in low or "third-party" in low or "third party" in low:
        return "compromised-supplier"
    if "credential" in low or "stolen password" in low or "brute force" in low:
        return "stolen-credentials"
    if "application server" in subtype.lower() or "vulnerability" in low or "cve-" in low:
        return "exposed-service"
    return None


def _clean(text: str | None, limit: int = 550) -> str | None:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    if not s or s.lower() in _UNKNOWN or _LEAK.search(s):
        return None
    return s[:limit]


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    """Convert CISSM / GoTech Cyber Events Database rows into claims."""
    src = CISSM
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "too_old": 0, "incomplete": 0, "cves": 0}

    for rec in records:
        if not isinstance(rec, dict):
            continue
        day = _parse_date(rec)
        if not day:
            stats["incomplete"] += 1
            continue
        if day < SINCE:
            stats["too_old"] += 1
            continue

        org_raw = _clean(rec.get("organization"), 200)
        desc = _clean(rec.get("description"), 550)
        url_raw = str(rec.get("source_url") or "").strip()
        primary_url = url_raw[:500] if url_raw.startswith(("http://", "https://")) and not _LEAK.search(url_raw) else None
        slug = str(rec.get("slug") or "").strip()
        if not slug:
            slug = hashlib.sha256(f"{day.isoformat()}|{org_raw or ''}|{primary_url or ''}|{desc or ''}".encode()).hexdigest()[:16]

        record = primary_url or f"https://cybereventsdatabase.org/#event-{slug}"
        grade = "attributed" if primary_url else "claimed"
        quote = desc or (f"Cyber event affecting {org_raw}." if org_raw else None)

        cc = _country(rec.get("country"))
        victim_name = (org_raw if org_raw and org_raw.lower() not in _GENERIC_VICTIM
                       and not looks_like_person(org_raw) else None)
        org = (IRI(ns.org_iri(name=victim_name, country=cc)) if victim_name
               else IRI(ns.org_iri(name=f"cissm-victim-{slug}", country=cc)))
        atk = IRI(ns.attack_iri("cissm", slug))

        def claim(s: IRI, p: str, o, g: str = grade) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, g, EXTRACTOR, speaker="threat-intel",
                              quote=quote, record=record, retrieved=retrieved))

        batch.typed(org, "Organisation")
        if victim_name:
            claim(org, "nameMentioned", Literal(victim_name))
        if cc:
            claim(org, "country", Literal(cc))
        sec = _sector(rec.get("industry_code"), rec.get("industry"))
        if sec:
            claim(org, "sector", IRI(ns.vocab("sector", sec)))

        batch.typed(atk, "Attack")
        if victim_name:
            batch.label(atk, f"Cyber event affecting {victim_name} ({day.isoformat()})")
        claim(atk, "victim", org)
        claim(atk, "attackDate", date_lit(day.isoformat()))

        actor = _clean(rec.get("actor"), 120)
        if actor and actor.lower() not in _UNKNOWN:
            grp = IRI(ns.group_iri(actor))
            batch.typed(grp, "AttackerGroup")
            batch.label(grp, actor)
            claim(atk, "attackedBy", grp)

        dp = _ACTOR_TYPE.get(str(rec.get("actor_type") or "").strip().lower())
        if dp:
            claim(atk, "directedBy", IRI(ns.vocab("directing-party", dp)))

        etype = str(rec.get("event_type") or "")
        subtype = str(rec.get("event_subtype") or "")
        for at in _attack_types(etype, subtype, desc or ""):
            claim(atk, "attackType", IRI(ns.vocab("attack-type", at)))

        ep = _entry_point(subtype, desc or "")
        if ep:
            claim(atk, "entryPoint", IRI(ns.vocab("entry-point", ep)))

        for cve in sorted({m.upper() for m in _CVE.findall(desc or "")}):
            v = IRI(ns.vulnerability_iri(cve))
            batch.typed(v, "Vulnerability")
            batch.state(v, ns.cy("cveId"), Literal(cve))
            claim(atk, "exploits", v)
            stats["cves"] += 1

        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
