"""Leak-site tracker listings → anonymous-by-default attacks (ADR 0021).

A listing is the attackers' own claim, relayed by a tracker. Every claim from it is graded
'claimed' with the attacker as speaker, so a listing alone never names a victim publicly. Only
listing metadata is read: victim name or domain, group, date, country and sector. Links to leak
sites, descriptions and any leaked material are dropped and never stored.

Accepted record shapes (fields are matched by name, missing ones are skipped):
  victim name:  post_title | victim | name
  group:        group_name | group
  listing date: published | discovered | date | attackdate  (the post date first; a tracker can find a post late)
  country:      country (ISO 3166-1 alpha-2)
  sector:       activity | sector
  domain:       website | domain | (post_title when it is a domain)
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..sources import leak_site_tracker

EXTRACTOR = "converter:leaksite@0.1"
SINCE = date(2020, 1, 1)  # ADR 0002

_SECTORS = [
    (r"health|hospital|medic|pharma|clinic|dental", "healthcare"),
    (r"educat|school|universit|college", "education"),
    (r"government|public sector|municipal|council|ministry", "government"),
    (r"financ|bank|insur|credit|invest", "finance"),
    (r"manufactur|industrial|automotive|chemical", "manufacturing"),
    (r"construct|engineering|architect", "construction"),
    (r"energy|utilit|oil|gas|power|water", "energy"),
    (r"transport|logistic|shipping|aviation|airline", "transport"),
    (r"retail|consumer|e-?commerce|wholesale", "retail"),
    (r"hospitality|hotel|tourism|restaurant|travel", "hospitality"),
    (r"telecom", "telecom"),
    (r"technolog|software|it services|information technology", "technology"),
    (r"legal|law firm|accounting|business services|professional|consult", "legal-professional"),
    (r"agricult|food|farm", "agriculture"),
    (r"media|entertain|publish|broadcast", "media"),
    (r"non-?profit|charity|ngo|religio", "non-profit"),
    (r"real estate|property", "real-estate"),
]


def map_sector(text: str | None) -> str | None:
    if not text or text.strip().lower() in {"not found", "unknown", "n/a", ""}:
        return None
    t = text.lower()
    for pattern, sector in _SECTORS:
        if re.search(pattern, t):
            return sector
    return "other"


_LEAK_ADDRESS = re.compile(r"\.onion\b|\.i2p\b|^[a-z2-7]{56}$", re.I)


def _first(rec: dict, *keys: str) -> str | None:
    """The first non-empty field. A value that is a leak-site address or a link (some listings carry no victim
    name, only the post's address) counts as empty: such addresses are never stored (ADR 0021)."""
    for k in keys:
        v = rec.get(k)
        if isinstance(v, str) and v.strip() and not _LEAK_ADDRESS.search(v.strip()):
            return v.strip()
    return None


def _listing_date(text: str | None) -> date | None:
    if not text:
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def rec_name(rec: dict) -> str:
    return _first(rec, "post_title", "victim", "name") or ""


def redacted(name: str) -> bool:
    """A masked or meaningless name: asterisks or block characters, or fewer than three letters or digits
    (leak sites hide some victims' names until a deadline passes: "C*****", "****", "A", ".com")."""
    core = re.sub(r"\.(com|net|org|co|io)$", "", name.strip().lower())
    n = len(re.findall(r"[^\W_]", core))
    return bool(re.search(r"[*█■●]|x{4,}|\?{2,}", name)) or n < 2 or (n == 2 and not re.fullmatch(r"[A-Z0-9]{2}", name.strip()))


def convert(records: Iterable[dict[str, Any]] | dict[str, Any], tracker: str = "tracker",
            tracker_url: str | None = None, retrieved: str | None = None) -> Batch:
    if isinstance(records, dict):  # some trackers wrap the list
        records = records.get("victims") or records.get("posts") or records.get("data") or []
    src = leak_site_tracker(tracker, tracker_url)
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "too_old": 0, "incomplete": 0, "name redacted": 0}

    for rec in records:
        name = _first(rec, "post_title", "victim", "name")
        group = _first(rec, "group_name", "group")
        listed = _listing_date(_first(rec, "published", "discovered", "date", "attackdate"))
        if not (name and group and listed):
            stats["incomplete"] += 1
            continue
        if listed < SINCE:
            stats["too_old"] += 1
            continue
        country = _first(rec, "country")
        country = country.upper() if country and re.fullmatch(r"[A-Za-z]{2}", country) else None
        hidden = redacted(name)
        domain = ns.normalise_domain(_first(rec, "website", "domain")) or (None if hidden else ns.normalise_domain(name))
        if hidden:  # a name the leak site masks ("C*****", "****") is no name: one organisation per listing
            stats["name redacted"] += 1
            name = None
        org = IRI(ns.org_iri(domain=domain, name=name or "unnamed " + ns.short_hash(tracker, group, rec_name(rec), str(listed)),
                             country=country))
        grp = IRI(ns.group_iri(group))
        atk = IRI(ns.attack_iri(org.value, grp.value, listed.isoformat()))
        record = f"{tracker}|{group}|{name or 'name redacted'}|{listed.isoformat()}"

        def claim(s: IRI, p: str, o) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "claimed", EXTRACTOR,
                              speaker="attacker", record=record, retrieved=retrieved))

        batch.typed(org, "Organisation")
        if domain:
            batch.state(org, ns.cy("domain"), Literal(domain))
        if name:
            claim(org, "nameMentioned", Literal(name))
        if country:
            claim(org, "country", Literal(country))
        sector = map_sector(_first(rec, "activity", "sector"))
        if sector:
            claim(org, "sector", IRI(ns.vocab("sector", sector)))

        batch.typed(grp, "AttackerGroup")
        batch.label(grp, group)

        batch.typed(atk, "Attack")
        claim(atk, "victim", org)
        claim(atk, "attackedBy", grp)
        claim(atk, "listedDate", date_lit(listed.isoformat()))
        claim(atk, "attackType", IRI(ns.vocab("attack-type", "extortion")))
        claim(atk, "attackType", IRI(ns.vocab("attack-type", "data-theft")))
        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
