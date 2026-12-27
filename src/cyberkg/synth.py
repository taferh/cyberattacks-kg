"""A synthetic graph with the shape the real one is expected to have, for load and query tests (ADR 0020).

Nothing here is real: organisation names, domains, groups and quotes are generated. The shape follows the
plan: a few groups behind most attacks (Zipf), several sources per attack, news claims with quotes,
structured claims with records, grades spread as in practice. Output is N-Triples 1.2, written in chunks
so memory stays flat whatever the size.
"""

from __future__ import annotations

import random
from datetime import date, timedelta
from typing import TextIO

from . import ns
from .model import IRI, Batch, Claim, Literal, date_lit, lit
from .rdf12 import write_ntriples12

_A = ("North", "South", "Blue", "Red", "Green", "Silver", "Golden", "Alpine", "Coastal", "Prime", "United", "Global",
      "Central", "Eastern", "Western", "Summit", "River", "Lake", "Iron", "Bright", "Clear", "Rapid", "Swiss", "Nordic")
_B = ("wind", "stone", "field", "bridge", "gate", "point", "line", "wave", "peak", "harbor", "vale", "crest",
      "light", "path", "works", "forge", "mark", "port", "brook", "ridge")
_C = ("Logistics", "Health", "Clinic", "Bank", "Insurance", "Manufacturing", "Energy", "Telecom", "School District",
      "University", "Hotels", "Retail", "Foods", "Law", "Engineering", "Software", "Media", "Water", "Transit",
      "Pharma", "Builders", "Council", "Credit Union", "Airlines")
_S = ("Inc", "LLC", "GmbH", "AG", "SA", "Ltd", "plc", "BV", "SpA", "Oy", "", "")
_TLD = {"US": "com", "DE": "de", "GB": "co.uk", "FR": "fr", "IT": "it", "CH": "ch", "CA": "ca", "AU": "com.au",
        "BR": "com.br", "JP": "jp", "IN": "in", "ES": "es", "NL": "nl", "SE": "se", "MX": "mx"}
_COUNTRY_W = (40, 7, 7, 4, 4, 2, 5, 4, 3, 3, 4, 3, 2, 2, 2)
_SECTORS = ("healthcare", "education", "government", "finance", "manufacturing", "construction", "energy",
            "transport", "retail", "hospitality", "telecom", "technology", "legal-professional", "agriculture",
            "media", "non-profit", "real-estate", "other")
_SECTOR_W = (12, 9, 8, 8, 14, 7, 3, 4, 6, 3, 2, 9, 7, 2, 2, 2, 2, 5)
_TYPES = ("encryption", "data-theft", "extortion", "disruption", "espionage-access", "fraud", "defacement",
          "destruction")
_TYPE_W = (30, 30, 25, 6, 4, 2, 2, 1)
_ENTRY = ("phishing", "exposed-service", "stolen-credentials", "compromised-supplier", "insider", "unknown")
_GROUP_ROOTS = ("Lock", "Black", "Cyber", "Night", "Dark", "Ghost", "Iron", "Shadow", "Hydra", "Raven", "Spider",
                "Wolf", "Viper", "Storm", "Cobalt", "Onyx", "Crimson", "Void", "Frost", "Ember")
_GROUP_TAILS = ("Bit", "Cat", "Basta", "Hunters", "Byte", "Kitty", "Panda", "Bear", "Tempest", "Locker", "Lynx",
                "Crew", "Hive", "Fang", "Mantis", "Owl", "Jackal", "Moth")

GRADES_NEWS = (("confirmed", 15), ("attributed", 15), ("claimed", 45), ("speculative", 25))


def _w(rng: random.Random, items, weights):
    return rng.choices(items, weights=weights, k=1)[0]


class Universe:
    def __init__(self, rng: random.Random, attacks: int):
        self.rng = rng
        n_orgs = max(50, int(attacks * 0.9))
        countries = list(_TLD)
        self.orgs = []
        seen = set()
        while len(self.orgs) < n_orgs:
            a, b, c, s = rng.choice(_A), rng.choice(_B), rng.choice(_C), rng.choice(_S)
            cc = _w(rng, countries, _COUNTRY_W)
            n = rng.randint(1, 999)
            name = f"{a}{b} {c} {s}".strip() if rng.random() < 0.6 else f"{a}{b} {c} {n} {s}".strip()
            if (name, cc) in seen:
                continue
            seen.add((name, cc))
            domain = f"{ns.slug(name.replace(' ' + s, '') if s else name)}.{_TLD[cc]}" if rng.random() < 0.85 else None
            self.orgs.append({"name": name, "cc": cc, "domain": domain,
                              "sector": _w(rng, _SECTORS, _SECTOR_W),
                              "iri": IRI(ns.org_iri(domain=domain, name=name, country=cc))})
        self.groups = []
        names = {f"{r}{t}" for r in _GROUP_ROOTS for t in _GROUP_TAILS}
        for i, name in enumerate(sorted(names)[:320]):
            mitre = f"G{1000 + i:04d}" if i % 4 == 0 else None
            iri = IRI(ns.mitre_group_iri(mitre) if mitre else ns.group_iri(name))
            self.groups.append({"name": name, "iri": iri, "mitre": mitre,
                                "aliases": [f"{name} Team", f"UNC{rng.randint(1000, 5999)}"]})
        rng.shuffle(self.groups)
        self.group_w = [1 / (k + 1) ** 1.1 for k in range(len(self.groups))]  # Zipf: few groups, most attacks
        self.techniques = [{"id": f"T{1000 + i:04d}", "iri": IRI(ns.technique_iri(f"T{1000 + i:04d}")),
                            "name": f"Technique {rng.choice(_A)} {rng.choice(_B)} {i}"} for i in range(650)]
        self.vulns = [{"id": f"CVE-{rng.randint(2018, 2026)}-{10000 + i}"} for i in range(1600)]
        for v in self.vulns:
            v["iri"] = IRI(ns.vulnerability_iri(v["id"]))
        self.news = [ns.source_iri(f"news-{i}") for i in range(max(100, attacks * 2))]
        self.trackers = [ns.source_iri(f"leak-tracker-{t}") for t in ("one", "two", "three")]
        self.structured = ns.source_iri("incident-dataset")

    def describe(self, b: Batch) -> None:
        for i, s in enumerate(self.news):
            b.typed(s, "Source")
            b.label(s, f"News article {i}")
            b.state(s, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "news")))
            b.state(s, ns.cy("publishedDate"), date_lit((date(2020, 1, 1) + timedelta(days=i % 2500)).isoformat()))
        for s in self.trackers:
            b.typed(s, "Source")
            b.label(s, f"Leak-site tracker {s.rsplit('-', 1)[-1]}")
            b.state(s, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "leak-site-tracker")))
        b.typed(self.structured, "Source")
        b.label(self.structured, "Incident dataset")
        b.state(self.structured, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "incident-dataset")))
        for o in self.orgs:
            b.typed(o["iri"], "Organisation")
            if o["domain"]:
                b.state(o["iri"], ns.cy("domain"), Literal(o["domain"]))
        for g in self.groups:
            b.typed(g["iri"], "AttackerGroup")
            b.label(g["iri"], g["name"])
            if g["mitre"]:
                b.state(g["iri"], ns.cy("mitreId"), Literal(g["mitre"]))
        for t in self.techniques:
            b.typed(t["iri"], "Technique")
            b.label(t["iri"], t["name"])
            b.state(t["iri"], ns.cy("mitreId"), Literal(t["id"]))
        for v in self.vulns:
            b.typed(v["iri"], "Vulnerability")
            b.state(v["iri"], ns.cy("cveId"), Literal(v["id"]))


def generate(out: TextIO, claims: int = 1_000_000, seed: int = 7) -> dict[str, int]:
    rng = random.Random(seed)
    attacks = max(10, claims // 24)  # about 24 claims per attack, as measured
    u = Universe(rng, attacks)
    head = Batch()
    u.describe(head)
    lines = write_ntriples12(head, out)
    total, n_attacks, chunk = 0, 0, Batch()
    start = date(2020, 1, 1)

    while total < claims:
        org = rng.choice(u.orgs)
        grp = rng.choices(u.groups, weights=u.group_w, k=1)[0]
        day = start + timedelta(days=rng.randrange(0, 2540))
        atk = IRI(ns.attack_iri(org["iri"].value, grp["iri"].value, day.isoformat()))
        chunk.typed(atk, "Attack")
        chunk.label(atk, f"{org['name']} attack, {day:%B %Y}")  # the merge step labels attacks like this
        n_attacks += 1
        types = {_w(rng, _TYPES, _TYPE_W) for _ in range(rng.randint(1, 3))}
        techs = rng.sample(u.techniques, rng.randint(0, 4))
        vuln = rng.choice(u.vulns) if rng.random() < 0.25 else None
        leaked = rng.randint(1_000, 50_000_000) if rng.random() < 0.3 else None

        def add(s, p, o, src, grade, speaker, quote=None, record=None):
            nonlocal total
            chunk.claim(Claim(s, IRI(ns.cy(p)), o, IRI(src), grade, "synthetic@0", speaker=speaker,
                              quote=quote, record=record, retrieved="2026-12-18",
                              prompt_version="p0" if quote else None))
            total += 1

        # the leak-site listing (most extortion attacks have one)
        if "extortion" in types or rng.random() < 0.5:
            tr = rng.choice(u.trackers)
            rec = f"{tr.rsplit('/', 1)[-1]}|{grp['name']}|{org['name']}|{day.isoformat()}"
            for p, o in (("victim", org["iri"]), ("attackedBy", grp["iri"]), ("listedDate", date_lit(day.isoformat()))):
                add(atk, p, o, tr, "claimed", "attacker", record=rec)
            add(org["iri"], "nameMentioned", Literal(org["name"]), tr, "claimed", "attacker", record=rec)

        # news reports, each with quotes
        for _ in range(rng.choices((1, 2, 3, 4, 6), weights=(35, 30, 18, 10, 7))[0]):
            src = rng.choice(u.news)
            grade = _w(rng, *zip(*GRADES_NEWS))
            speaker = rng.choice(("journalist", "victim", "investigator", "threat-intel", "regulator"))
            q = f"{org['name']} said it was hit by a cyberattack that {grp['name']} has since claimed."
            add(atk, "victim", org["iri"], src, "confirmed" if speaker == "victim" else grade, speaker, quote=q)
            add(atk, "attackedBy", grp["iri"], src, grade, speaker,
                quote=f"Researchers linked the intrusion at {org['name']} to {grp['name']}.")
            add(atk, "attackDate", date_lit(day.isoformat()), src, grade, speaker,
                quote=f"The attack on {org['name']} began on {day:%d %B %Y}.")
            for t in types:
                add(atk, "attackType", IRI(ns.vocab("attack-type", t)), src, grade, speaker,
                    quote=f"Systems at {org['name']} were affected ({t.replace('-', ' ')}).")
            add(org["iri"], "nameMentioned", Literal(org["name"]), src, "confirmed", speaker,
                quote=f"{org['name']}, a {org['sector'].replace('-', ' ')} organisation based in {org['cc']}, ...")
            add(org["iri"], "country", Literal(org["cc"]), src, "confirmed", speaker,
                quote=f"{org['name']} is headquartered in {org['cc']}.")
            add(org["iri"], "sector", IRI(ns.vocab("sector", org["sector"])), src, "confirmed", speaker,
                quote=f"{org['name']} operates in {org['sector'].replace('-', ' ')}.")
            for t in techs[: rng.randint(0, len(techs))]:
                add(atk, "usedTechnique", t["iri"], src, grade, speaker,
                    quote=f"The attackers used {t['name']} against {org['name']}.")
            if vuln and rng.random() < 0.7:
                add(atk, "exploits", vuln["iri"], src, grade, speaker,
                    quote=f"Access was gained through {vuln['id']}.")
            if leaked and rng.random() < 0.6:
                add(atk, "recordsLeaked", lit(leaked), src, grade, speaker,
                    quote=f"About {leaked:,} records were exposed.")
            if rng.random() < 0.3:
                ep = rng.choice(_ENTRY)
                add(atk, "entryPoint", IRI(ns.vocab("entry-point", ep)), src, grade, speaker,
                    quote=f"Initial access came through {ep.replace('-', ' ')}.")

        if len(chunk.claims) > 20_000:
            lines += write_ntriples12(chunk, out)
            chunk = Batch()

    lines += write_ntriples12(chunk, out)
    return {"claims": total, "attacks": n_attacks, "organisations": len(u.orgs), "groups": len(u.groups),
            "lines": lines}
