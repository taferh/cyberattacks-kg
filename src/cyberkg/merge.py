"""When two reports describe the same attack (ADR 0011).

Three foldings, each recorded and reversible:

1. Organisations. Records keyed by name are folded into the domain-keyed record with the same name, when
   the countries agree or one is unknown. A name that fits several records goes to the review queue.
2. Attacker groups. Groups whose names or aliases normalise to the same key (so "LockBit 3.0", "lockbit3"
   and "LockBit" meet) are folded, preferring the MITRE record. A key shared by two MITRE groups goes to review.
3. Attacks. Attacks on the same (folded) organisation are folded when their dates are within 60 days and they
   name no conflicting groups. Close in time but naming different groups, or with no date at all: review.

The source files are not changed. The merge writes a rename map (applied when the graph is loaded),
`cy:mergedInto` statements for every folded record, and the review queue.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date

from . import ns
from .model import IRI, Batch
from .quotes import normalise
from .rdf12 import TripleTerm, read_ntriples12

WINDOW_DAYS = 60

_P = {k: f"<{ns.cy(k)}>" for k in (
    "victim", "attackedBy", "attackDate", "discoveryDate", "disclosureDate", "listedDate", "nameMentioned",
    "domain", "country", "sector", "alias", "mitreId", "source", "publishedDate")}
_TYPE, _LABEL, _REIFIES = f"<{ns.RDF_TYPE}>", f"<{ns.RDFS_LABEL}>", f"<{ns.RDF_REIFIES}>"
_CLOSE = f"<{ns.SKOS_CLOSE_MATCH}>"
_WANTED = set(_P.values()) | {_TYPE, _LABEL, _REIFIES, _CLOSE}

_LEGAL = re.compile(r"\b(inc|llc|ltd|limited|gmbh|ag|sa|plc|bv|spa|oy|ab|co|corp|corporation|company|srl|sarl|sas|"
                    r"kg|nv|pty|pte|group|holding|holdings|the)\b")
_GROUP_WORDS = re.compile(r"\b(ransomware|group|gang|team|crew|the|apt group)\b")
_GENERIC_ORG_KEYS = frozenset({
    "egov", "egovernment", "gov", "government", "ministry", "municipality", "city", "county", "council",
    "state", "parliament", "police", "court", "courts", "hospital", "hospitals", "clinic", "clinics",
    "health", "healthcare", "university", "college", "school", "schools", "bank", "post", "telecom",
    "water", "energy", "airport", "railway", "metro", "port", "library", "museum", "department", "agency",
})


def org_key(name: str) -> str:
    n = normalise(name)
    n = _LEGAL.sub(" ", re.sub(r"[^\w\s]", " ", n))
    return re.sub(r"\s+", "", n)


def domain_key(domain: str) -> str:
    """The registrable name of a domain, roughly: kmart.com.au → kmart."""
    parts = [p for p in domain.split(".") if p != "www"]
    while len(parts) > 1 and (len(parts[-1]) <= 3 or parts[-1] in ("co", "com", "org", "net", "gov", "edu", "ac")):
        parts = parts[:-1]
    return parts[0] if parts else domain


_VERSION = re.compile(r"(?<=[a-z])[\s._-]*v?\d(?:\.\d+)?$")  # "lockbit3", "LockBit 3.0"; not "APT28"
_AGENT_GROUP_WORDS = re.compile(r"\b(?:autonomous|evaluation|test)?\s*(?:ai\s+agents?|agents?)\b")


def group_key(name: str) -> str:
    n = _GROUP_WORDS.sub(" ", normalise(name)).strip()
    n = _VERSION.sub("", n) or n
    stripped = _AGENT_GROUP_WORDS.sub(" ", n).strip()
    if re.sub(r"[^\w]", "", stripped):
        n = stripped
    return re.sub(r"[^\w]", "", n)


@dataclass
class Graph:
    """The parts of the graph the merge needs, read from N-Triples 1.2 lines."""

    types: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    names: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # org or group → names
    domain: dict[str, str] = field(default_factory=dict)
    country: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    sector: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    mitre: dict[str, str] = field(default_factory=dict)
    close: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    victims: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    groups: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    dates: dict[str, list[date]] = field(default_factory=lambda: defaultdict(list))
    claim_subject: dict[str, str] = field(default_factory=dict)
    claim_source: dict[str, str] = field(default_factory=dict)
    published: dict[str, date] = field(default_factory=dict)


def _d(text: str) -> date | None:
    m = re.match(r'"(\d{4})-(\d{2})-(\d{2})"', text)
    try:
        return date(int(m[1]), int(m[2]), int(m[3])) if m else None
    except ValueError:
        return None


def read_graph(lines: Iterable[str]) -> Graph:
    g = Graph()
    wanted = [line for line in lines if line.split(" ", 2)[1:2] and line.split(" ", 2)[1] in _WANTED]
    for s, p, o in read_ntriples12(wanted):
        sv, pv = s.value, f"<{p.value}>"
        if pv == _REIFIES:
            if isinstance(o, TripleTerm):
                g.claim_subject[sv] = o.s.value
            continue
        ov = getattr(o, "value", None)
        if pv == _TYPE:
            g.types[sv].add(ov)
        elif pv in (_LABEL, _P["nameMentioned"], _P["alias"]):
            g.names[sv].add(ov)
        elif pv == _P["domain"]:
            g.domain[sv] = ov
        elif pv == _P["country"]:
            g.country[sv].add(ov)
        elif pv == _P["sector"]:
            g.sector[sv].add(ov)
        elif pv == _P["mitreId"]:
            g.mitre[sv] = ov
        elif pv == _CLOSE:
            g.close[sv].add(ov)
        elif pv == _P["victim"]:
            g.victims[sv].add(ov)
        elif pv == _P["attackedBy"]:
            g.groups[sv].add(ov)
        elif pv in (_P["attackDate"], _P["discoveryDate"], _P["disclosureDate"], _P["listedDate"]):
            d = _d(f'"{ov}"')
            if d:
                g.dates[sv].append(d)
        elif pv == _P["source"]:
            g.claim_source[sv] = ov
        elif pv == _P["publishedDate"]:
            d = _d(f'"{ov}"')
            if d:
                g.published[sv] = d
    return g


@dataclass
class Result:
    rename: dict[str, str] = field(default_factory=dict)
    review: list[dict] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def statements(self) -> Batch:
        b = Batch()
        for member, canonical in sorted(self.rename.items()):
            b.state(IRI(member), ns.cy("mergedInto"), IRI(canonical))
        return b


def _fold(rename: dict[str, str], member: str, canonical: str) -> None:
    while canonical in rename:  # keep the map flat
        canonical = rename[canonical]
    if member != canonical:
        rename[member] = canonical


def _can_fold_org_to_domain(g: Graph, o: str, c: str, matched_keys: set[str]) -> tuple[bool, str | None]:
    both_cc = bool(g.country.get(o) and g.country.get(c) and (g.country[o] & g.country[c]))
    dkey = domain_key(g.domain[c])
    if all(k in _GENERIC_ORG_KEYS for k in matched_keys) and not both_cc:
        return False, "generic organisation name without matching country"
    if not g.country.get(o) and g.country.get(c) and max((len(k) for k in matched_keys), default=0) <= 4:
        return False, "short organisation name without country"
    if all(len(k) <= 3 and k != dkey for k in matched_keys):
        return False, "short acronym does not match domain root"
    if (max((len(k) for k in matched_keys), default=0) <= 4
            and g.sector.get(o) and g.sector.get(c) and not (g.sector[o] & g.sector[c])):
        return False, "short organisation name with conflicting sector"
    return True, None


ORG, GROUP, ATTACK = ns.cy("Organisation"), ns.cy("AttackerGroup"), ns.cy("Attack")


def merge(lines_or_open: Iterable[str] | Callable[[], Iterable[str]]) -> Result:
    lines = lines_or_open() if callable(lines_or_open) else lines_or_open
    g = read_graph(lines)
    res = Result()

    # 1. organisations
    by_key: dict[str, list[str]] = defaultdict(list)
    cand_keys: dict[str, set[str]] = defaultdict(set)
    for o, ts in g.types.items():
        if ORG in ts and o in g.domain:
            keys = {org_key(n) for n in g.names.get(o, ())} | {domain_key(g.domain[o])}
            for k in keys:
                if k:
                    by_key[k].append(o)
                    cand_keys[o].add(k)
    for o, ts in sorted(g.types.items()):
        if ORG not in ts or o in g.domain:
            continue
        keys = {k for k in (org_key(n) for n in g.names.get(o, ())) if k}
        cands = {c for k in keys for c in by_key.get(k, ())}
        cands = {c for c in cands if not g.country.get(o) or not g.country.get(c) or g.country[o] & g.country[c]}
        if len(cands) == 1:
            c = cands.pop()
            ok, why = _can_fold_org_to_domain(g, o, c, keys & cand_keys[c])
            if ok:
                _fold(res.rename, o, c)
                res.stats["organisations folded"] += 1
            else:
                res.review.append({"kind": "organisation", "record": o, "names": sorted(g.names.get(o, ())),
                                   "candidates": [c], "why": why})
        elif len(cands) > 1:
            res.review.append({"kind": "organisation", "record": o, "names": sorted(g.names.get(o, ())),
                               "candidates": sorted(cands), "why": "name fits several organisations"})
    # name-keyed records with the same name and compatible countries fold together
    same: dict[str, list[str]] = defaultdict(list)
    for o, ts in g.types.items():
        if ORG in ts and o not in g.domain and o not in res.rename:
            for k in {org_key(n) for n in g.names.get(o, ())}:
                if k:
                    same[k].append(o)
    for k, os_ in sorted(same.items()):
        os_ = sorted(set(os_))
        by_cc: dict[str, list[str]] = defaultdict(list)
        for o in os_:
            for cc in g.country.get(o) or {""}:
                by_cc[cc].append(o)
        for cc, group in by_cc.items():
            if cc and len(group) > 1:
                canonical = min(group, key=lambda x: (len(x), x))
                for o in group:
                    if o != canonical and o not in res.rename:
                        _fold(res.rename, o, canonical)
                        res.stats["organisations folded"] += 1
    # name-keyed records without a country fold into the single same-name record with one
    no_cc: dict[str, list[str]] = defaultdict(list)
    for o, ts in g.types.items():
        if ORG in ts and o not in g.domain and o not in res.rename:
            for n in g.names.get(o, ()):
                no_cc[org_key(n)].append(o)
    for k, os_ in no_cc.items():
        if not k:
            continue
        os_ = sorted(set(os_))
        os_ = sorted({res.rename.get(o, o) for o in os_})
        with_cc = [o for o in os_ if g.country.get(o)]
        without = [o for o in os_ if not g.country.get(o)]
        if k in _GENERIC_ORG_KEYS or len(k) <= 3:
            if without and with_cc:
                for o in without:
                    res.review.append({"kind": "organisation", "record": o, "names": sorted(g.names.get(o, ())),
                                       "candidates": with_cc, "why": "generic or short name without country"})
            continue
        if len(with_cc) == 1:
            for o in without:
                _fold(res.rename, o, with_cc[0])
                res.stats["organisations folded"] += 1

    # 2. attacker groups
    gkeys: dict[str, set[str]] = defaultdict(set)
    for grp, ts in g.types.items():
        if GROUP in ts:
            for n in g.names.get(grp, ()):
                if group_key(n):
                    gkeys[group_key(n)].add(grp)
    for grp, targets in g.close.items():  # MISP's own link to the MITRE record
        for t in targets:
            if t in g.types and GROUP in g.types[t]:
                _fold(res.rename, grp, t)
    for k, grps in sorted(gkeys.items()):
        grps = {res.rename.get(x, x) for x in grps}
        mitre = sorted(x for x in grps if x in g.mitre)
        if len(mitre) > 1:
            res.review.append({"kind": "group", "key": k, "candidates": sorted(grps), "why": "name fits several MITRE groups"})
            continue
        canonical = mitre[0] if mitre else min(grps, key=lambda x: (-len(g.names.get(x, ())), x))
        for x in grps:
            if x != canonical:
                _fold(res.rename, x, canonical)
                res.stats["groups folded"] += 1

    def grp_of(a: str) -> set[str]:
        return {res.rename.get(x, x) for x in g.groups.get(a, ())}

    # 3. attacks
    own_date: dict[str, date | None] = {}
    pub_date: dict[str, date | None] = {}
    sources: dict[str, set[str]] = defaultdict(set)
    for c, s in g.claim_subject.items():
        if c in g.claim_source:
            sources[s].add(g.claim_source[c])
    for a, ts in g.types.items():
        if ATTACK in ts:
            own_date[a] = min(g.dates[a]) if g.dates.get(a) else None
            pds = [g.published[s] for s in sources.get(a, ()) if s in g.published]
            pub_date[a] = min(pds) if pds else None
    by_org: dict[str, list[str]] = defaultdict(list)
    for a in own_date:
        for v in g.victims.get(a, ()):
            by_org[res.rename.get(v, v)].append(a)

    def _place_in_cluster(a: str, day: date, clusters: list[dict]) -> None:
        placed = False
        for cl in reversed(clusters):
            if (day - cl["last"]).days > WINDOW_DAYS:
                break
            if cl["groups"] and grp_of(a) and not (cl["groups"] & grp_of(a)):
                res.review.append({"kind": "attack", "records": [cl["canonical"], a], "organisation": org,
                                   "why": "close in time but naming different attacker groups"})
                continue
            _fold(res.rename, a, cl["canonical"])
            cl["first"] = min(cl["first"], day)
            cl["last"] = max(cl["last"], day)
            cl["groups"] |= grp_of(a)
            res.stats["attacks folded"] += 1
            placed = True
            break
        if not placed:
            clusters.append({"canonical": a, "first": day, "last": day, "groups": set(grp_of(a))})

    for org, attacks in sorted(by_org.items()):
        dated = sorted((a for a in attacks if own_date[a]), key=lambda a: (own_date[a], a))
        clusters: list[dict] = []
        for a in dated:
            _place_in_cluster(a, own_date[a], clusters)
        undated = sorted((a for a in attacks if not own_date[a]), key=lambda a: (pub_date[a] or date.max, a))
        for a in undated:
            ag = grp_of(a)
            if ag:
                matching = [
                    cl for cl in clusters
                    if cl["groups"] & ag and (pub_date[a] is None or (pub_date[a] - cl["first"]).days >= -7)
                ]
                if len(matching) == 1:
                    _fold(res.rename, a, matching[0]["canonical"])
                    matching[0]["groups"] |= ag
                    res.stats["attacks folded"] += 1
                    continue
            if pub_date[a] is not None:
                _place_in_cluster(a, pub_date[a], clusters)
            elif clusters:
                res.review.append({"kind": "attack", "records": [a], "organisation": org,
                                   "candidates": [c["canonical"] for c in clusters], "why": "no date to compare"})
    res.stats["review"] = len(res.review)
    return res
