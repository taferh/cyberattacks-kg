"""ransomware.live's free API → group profiles and attacks reported in the press (ADR 0036).

Group profiles (`/v2/groups`): for each leak-site group, the ATT&CK techniques it uses (often with a sentence of
detail), the tools it uses by purpose, and other names. The group is the same node as the leak-site listings'
(ns.group_iri on the tracker's group name), so profiles attach to the attacks. Grades, from the detail text:
'attributed' when it cites a source (a citation, MITRE, CISA or an advisory), 'speculative' when it hedges
("plausible", "unconfirmed", "single-source"), else 'claimed'. CVE IDs in a technique's detail become `exploits`,
with the detail quoted. The profile's leak-site addresses ("locations") and description are never read: the
download drops them (feeds.ransomware_live_groups).

Press-reported attacks (`/v2/recentcyberattacks`, the latest 100; the download accumulates them): victim, web
domain, country, date and the news article's URL; the group when the report names one. A journalist's report
without detail: 'claimed', speaker 'journalist', the article URL as source record. Summaries are not read.
"""

from __future__ import annotations

import ast
import re
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit
from ..sources import RANSOMWARE_LIVE_PRESS, RANSOMWARE_LIVE_PROFILES
from .attack_stix import cve_passages

EXTRACTOR = "converter:ransomware-live@0.1"
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
_CITED = re.compile(r"citation|attack\.mitre\.org|\bcisa\b|advisory|\bfbi\b|according to|reported by", re.I)
_HEDGED = re.compile(r"plausib|unconfirm|single-source|possibl|allegedly|may have|unverified|suspected", re.I)
_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)


def _parse(value: Any) -> Any:
    """The API returns some lists as Python-literal strings."""
    if isinstance(value, str) and value[:1] in "[{":
        try:
            return ast.literal_eval(value)
        except (ValueError, SyntaxError):
            return None
    return value


def grade(detail: str) -> str:
    if _HEDGED.search(detail or ""):
        return "speculative"
    if _CITED.search(detail or ""):
        return "attributed"
    return "claimed"


def convert_groups(groups: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = RANSOMWARE_LIVE_PROFILES
    batch = Batch()
    src.describe(batch)
    stats = {"groups": 0, "with techniques": 0, "technique links": 0, "tool links": 0, "cve links": 0}
    for g in groups:
        name = (g.get("name") or "").strip()
        if not name:
            continue
        grp = IRI(ns.group_iri(name))
        record = f"https://www.ransomware.live/group/{name}"

        def claim(s: IRI, p: str, o, grade_: str = "claimed", quote: str | None = None, rec: str = record) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, grade_, EXTRACTOR, speaker="threat-intel",
                              record=rec, quote=quote, retrieved=retrieved))

        batch.typed(grp, "AttackerGroup")
        batch.label(grp, name)
        for alt in re.split(r"[,;]", str(g.get("altname") or "")):
            alt = alt.strip()
            if alt and alt.lower() not in ("none", "null", name.lower()) and not _LEAK.search(alt):
                claim(grp, "alias", Literal(alt))
        ttps = _parse(g.get("ttps")) or []
        n = 0
        for tactic in ttps if isinstance(ttps, list) else []:
            for t in tactic.get("techniques") or []:
                tid = (t.get("technique_id") or "").strip().upper()
                if not _TECH.match(tid):
                    continue
                detail = re.sub(r"\s+", " ", (t.get("technique_details") or "")).strip()[:600] or None
                ti = IRI(ns.technique_iri(tid))
                batch.typed(ti, "Technique")
                batch.label(ti, (t.get("technique_name") or tid).strip())
                batch.state(ti, ns.cy("mitreId"), Literal(tid))
                claim(grp, "usesTechnique", ti, grade(detail or ""), detail, f"{record}#{tid}")
                n += 1
                for cve, passage in cve_passages(detail or "").items():
                    v = IRI(ns.vulnerability_iri(cve))
                    batch.typed(v, "Vulnerability")
                    batch.state(v, ns.cy("cveId"), Literal(cve))
                    claim(grp, "exploits", v, grade(detail or ""), passage, f"{record}#{tid}")
                    stats["cve links"] += 1
        stats["technique links"] += n
        stats["with techniques"] += bool(n)
        tools = _parse(g.get("tools")) or []
        for block in tools if isinstance(tools, list) else []:
            for purpose, names in (block.items() if isinstance(block, dict) else []):
                for tool in names if isinstance(names, list) else []:
                    tool = str(tool).strip()
                    if not tool or _LEAK.search(tool):
                        continue
                    sw = IRI(ns.software_iri(tool))
                    batch.typed(sw, "Software")
                    batch.label(sw, tool[:200])
                    batch.state(sw, ns.cy("toolCategory"), Literal(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", purpose)))
                    claim(grp, "usesSoftware", sw, rec=f"{record}#tools")
                    stats["tool links"] += 1
        stats["groups"] += 1
    batch.stats = stats  # type: ignore[attr-defined]
    return batch


def convert_press(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = RANSOMWARE_LIVE_PRESS
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "incomplete": 0, "with group": 0}
    for r in records:
        victim = (r.get("victim") or "").strip()
        url = (r.get("url") or "").strip()
        day = (r.get("date") or r.get("added") or "")[:10]
        domain = ns.normalise_domain(r.get("domain") or "")
        country = (r.get("country") or "").strip().upper()
        if not (victim and url.startswith("http") and re.match(r"\d{4}-\d{2}-\d{2}$", day)) or _LEAK.search(url):
            stats["incomplete"] += 1
            continue
        country = country if re.fullmatch(r"[A-Z]{2}", country) else None
        org = IRI(ns.org_iri(domain=domain, name=victim, country=country))
        atk = IRI(ns.attack_iri(org.value, "press", day))

        def claim(s: IRI, p: str, o) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "claimed", EXTRACTOR, speaker="journalist",
                              record=url[:500], retrieved=retrieved))

        batch.typed(org, "Organisation")
        if domain:
            batch.state(org, ns.cy("domain"), Literal(domain))
        claim(org, "nameMentioned", Literal(victim[:200]))
        if country:
            claim(org, "country", Literal(country))
        batch.typed(atk, "Attack")
        claim(atk, "victim", org)
        claim(atk, "disclosureDate", date_lit(day))
        gang = r.get("claim_gang")
        if isinstance(gang, str) and gang.strip() and gang.strip().lower() not in ("false", "none", "null"):
            claim(atk, "attackedBy", IRI(ns.group_iri(gang.strip())))
            grp = IRI(ns.group_iri(gang.strip()))
            batch.typed(grp, "AttackerGroup")
            batch.label(grp, gang.strip())
            stats["with group"] += 1
        stats["kept"] += 1
    batch.stats = stats  # type: ignore[attr-defined]
    return batch
