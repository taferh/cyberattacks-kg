"""The prepared views: the public graph exported as small JSON files for the dashboard (ADR 0024).

    python -m cyberkg views --endpoint http://localhost:7002 --out site/data

Runs fixed queries against the publication-filtered graph only, so nothing the dashboard shows can name an
anonymous victim. One row per attack, with its facts and how well each is supported; the page filters and
counts in the browser, so every chart and table agrees with the same filters.

Files:
- attacks.json   one row per attack (columns listed in the file), plus `dict`: labels of the IRIs used
- campaigns.json proposed campaigns (inferred; never reported facts) with their attacks and the rule
- entities.json  what reference sources say about the groups, techniques and vulnerabilities (ADR 0036): group
                 aliases, suspected state, techniques, software and the CVEs a source says they exploit; technique
                 tactics and mitigations; CVE dates, severity, EPSS, weakness, product, vendor and product
                 category; MITRE campaigns; software and mitigations. Every CVE in KEV is included, whether or not
                 an attack here is linked to it. The dashboard's question sections and the explorer
                 (site/explore.js) navigate attacks and these links together
- meta.json      when it was made, counts, and which fields are known for how many attacks
"""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import ns, tools
from .checks import PREFIXES

GRADES = ["confirmed", "attributed", "claimed", "speculative", "inferred"]
CLAIM_SHARDS = 64
P = PREFIXES + "PREFIX schema: <https://schema.org/>\n"

SINCE = "2020-01-01"  # ADR 0002: attacks since 2020; an older one a news article mentions stays in the graph only

ATTACKS = P + """
SELECT ?a ?date ?listed ?disclosed ?discovered ?v ?vname ?vmention ?sector ?country ?size ?logo
       ?records ?down ?ransom ?paid ?agents ?human ?directed WHERE {
  ?a a cy:Attack .
  OPTIONAL { ?a cy:attackDate ?date } OPTIONAL { ?a cy:listedDate ?listed }
  OPTIONAL { ?a cy:disclosureDate ?disclosed } OPTIONAL { ?a cy:discoveryDate ?discovered }
  OPTIONAL { ?a cy:victim ?v .
    OPTIONAL { ?v rdfs:label ?vname } OPTIONAL { ?v cy:nameMentioned ?vmention } OPTIONAL { ?v cy:sector ?sector } OPTIONAL { ?v cy:country ?country }
    OPTIONAL { ?v cy:sizeBand ?size } OPTIONAL { ?v schema:logo ?logo } }
  OPTIONAL { ?a cy:recordsLeaked ?records } OPTIONAL { ?a cy:downtimeDays ?down }
  OPTIONAL { ?a cy:ransomDemandedUSD ?ransom } OPTIONAL { ?a cy:ransomPaidUSD ?paid }
  OPTIONAL { ?a cy:aiAgentCount ?agents } OPTIONAL { ?a cy:humanRole ?human } OPTIONAL { ?a cy:directedBy ?directed }
}"""

MULTI = {  # column → predicate, one query each: attacks have several of these
    "types": "cy:attackType", "groups": "cy:attackedBy", "techniques": "cy:usedTechnique",
    "campaigns": "cy:partOf", "entry": "cy:entryPoint", "ai_roles": "cy:aiRole", "swarm": "cy:swarmSign",
}
# column → predicate, split by grade: stated by a source, or inferred by a rule (ADR 0036)
STATED_OR_INFERRED = {"vulns": "cy:exploits", "later_reported": "cy:laterReportedAs"}

GRADE_OF = {  # column → the fact whose best grade is kept
    "victim_grade": "cy:victim", "group_grade": "cy:attackedBy", "ai_grade": ("cy:aiRole", "cy:aiAgentCount"),
}

SOURCES = P + """
SELECT ?a (COUNT(DISTINCT ?src) AS ?n) WHERE { ?a a cy:Attack . GRAPH ?c { ?a ?p ?o } ?c cy:source ?src } GROUP BY ?a"""

SOURCES_META = P + """
SELECT ?src ?name ?url ?kind WHERE {
  ?src a cy:Source .
  OPTIONAL { ?src rdfs:label ?name } OPTIONAL { ?src cy:url ?url } OPTIONAL { ?src cy:sourceKind ?kind }
}"""

ATTACK_CLAIMS = P + """
SELECT ?a ?p ?o ?grade ?speaker ?src ?quote ?record ?date ?rule WHERE {
  ?a a cy:Attack .
  GRAPH ?c { ?a ?p ?o }
  ?c cy:evidenceGrade ?grade ; cy:source ?src .
  OPTIONAL { ?c cy:speaker ?speaker } OPTIONAL { ?c cy:quote ?quote }
  OPTIONAL { ?c cy:sourceRecord ?record } OPTIONAL { ?c cy:retrieved ?date } OPTIONAL { ?c cy:rule ?rule }
}"""

ENTITY_CLAIMS = P + """
SELECT ?x ?p ?o ?grade ?speaker ?src ?quote ?record ?date ?rule WHERE {
  VALUES ?p { cy:exploits cy:usesTechnique cy:usesSoftware cy:attributedTo cy:aiRole cy:affectsPackage cy:rebrandOf }
  GRAPH ?c { ?x ?p ?o }
  FILTER NOT EXISTS { ?x a cy:Attack }
  ?c cy:evidenceGrade ?grade ; cy:source ?src .
  OPTIONAL { ?c cy:speaker ?speaker } OPTIONAL { ?c cy:quote ?quote }
  OPTIONAL { ?c cy:sourceRecord ?record } OPTIONAL { ?c cy:retrieved ?date } OPTIONAL { ?c cy:rule ?rule }
}"""

ATTACK_CONFLICTS = P + """
SELECT DISTINCT ?a ?p WHERE {
  VALUES ?p { cy:attackDate cy:recordsLeaked cy:ransomDemandedUSD cy:attackedBy cy:directedBy }
  ?a a cy:Attack .
  GRAPH ?c1 { ?a ?p ?v1 }
  GRAPH ?c2 { ?a ?p ?v2 }
  FILTER (?v1 != ?v2)
}"""

SOURCE_KINDS = P + """
SELECT DISTINCT ?a ?kind WHERE { ?a a cy:Attack . GRAPH ?c { ?a ?p ?o } ?c cy:source ?src . ?src cy:sourceKind ?kind }"""

GROUPS = P + """
SELECT ?g ?name ?alias ?state WHERE { ?g a cy:AttackerGroup .
  OPTIONAL { ?g rdfs:label ?name } OPTIONAL { ?g cy:alias ?alias } OPTIONAL { ?g cy:suspectedState ?state } }"""
GROUP_TECHNIQUES = P + "SELECT DISTINCT ?g ?t WHERE { ?g a cy:AttackerGroup ; cy:usesTechnique ?t }"
TECHNIQUES = P + """
SELECT ?t ?name ?id ?tactic WHERE { ?t a cy:Technique .
  OPTIONAL { ?t rdfs:label ?name } OPTIONAL { ?t cy:mitreId ?id } OPTIONAL { ?t cy:tactic ?tactic } }"""
VULNS = P + """
SELECT ?v ?cve ?product ?vendor ?kev ?ransomware WHERE { ?v a cy:Vulnerability .
  OPTIONAL { ?v cy:cveId ?cve } OPTIONAL { ?v cy:knownExploitedSince ?kev } OPTIONAL { ?v cy:usedInRansomware ?ransomware }
  OPTIONAL { ?v cy:affectsProduct ?p . OPTIONAL { ?p rdfs:label ?product } OPTIONAL { ?p cy:vendor ?vendor } } }"""

LABELS = P + """
SELECT ?x ?name ?extra WHERE {
  { ?x a cy:AttackerGroup ; rdfs:label ?name }
  UNION { ?x a cy:Technique ; rdfs:label ?name OPTIONAL { ?x cy:mitreId ?extra } }
  UNION { ?x a cy:Vulnerability . OPTIONAL { ?x cy:cveId ?name } OPTIONAL { ?x cy:publishedDate ?extra } }
  UNION { ?x a skos:Concept ; skos:prefLabel ?name FILTER (LANG(?name) = "en") }
  UNION { ?x a cy:Campaign . OPTIONAL { ?x rdfs:label ?name } }
  UNION { ?x a cy:Package . OPTIONAL { ?x rdfs:label ?name } OPTIONAL { ?x cy:purl ?extra } }
}"""

CAMPAIGNS = P + """
SELECT ?campaign ?name ?a ?grade ?rule WHERE {
  ?campaign a cy:Campaign . OPTIONAL { ?campaign rdfs:label ?name }
  GRAPH ?c { ?a cy:partOf ?campaign } ?c cy:evidenceGrade ?grade . OPTIONAL { ?c cy:rule ?rule }
}"""

COLUMNS = ["id", "date", "date_kind", "victim", "named", "sector", "country", "size", "logo", "disclosed",
           "records", "downtime_days", "ransom_usd", "ransom_paid_usd", "ai_agents", "human_role", "directed_by",
           *MULTI, "vulns", "vulns_inferred", "later_reported", "disputed", *GRADE_OF, "sources", "source_kinds"]


def _short(iri: str | None) -> str | None:
    """A vocabulary IRI as `scheme/value` (sector/healthcare); other IRIs unchanged."""
    if iri is None:
        return None
    for base in (ns.VOCAB, ns.ID):
        if iri.startswith(base):
            return iri.removeprefix(base)
    return iri


def _num(x: str | None):
    if x is None:
        return None
    try:
        f = float(x)
    except ValueError:
        return None
    return int(f) if f.is_integer() else round(f, 2)


def display_name(names: list[str]) -> str | None:
    """The name to show: the most often given, preferring a real name to a bare domain (leak sites often
    give only the domain)."""
    if not names:
        return None
    counts: dict[str, int] = defaultdict(int)
    for n in names:
        counts[n] += 1
    return min(counts, key=lambda n: (_DOMAIN.match(n) is not None, -counts[n], len(n), n))


_DOMAIN = re.compile(r"^[\w-]+(\.[\w-]+)+$")


def group_name(names: list[str]) -> str:
    """One name for a group that sources call several ways once merged ("akira", "Akira", "Storm-1567"): the
    spelling most sources share, capitalised if any source capitalises it."""
    by_key: dict[str, list[str]] = defaultdict(list)
    for n in names:
        by_key[re.sub(r"[^a-z0-9]", "", n.lower())].append(n)
    best = max(by_key.values(), key=lambda v: (len(v), -min(len(x) for x in v)))
    return min(best, key=lambda n: (n == n.lower(), len(n), n))


def best_grade(grades) -> str | None:
    ranks = [GRADES.index(g) for g in grades if g in GRADES]
    return GRADES[min(ranks)] if ranks else None


def claim_shard(short_id: str) -> str:
    """Deterministic 2-hex shard key (FNV-1a 32-bit mod CLAIM_SHARDS), matched in site/app.js."""
    h = 2166136261
    for b in short_id.encode("utf-8"):
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return f"{h % CLAIM_SHARDS:02x}"


def _clean_claim_text(text: str | None, limit: int = 400) -> str | None:
    if not text or ".onion" in text.lower() or ".i2p" in text.lower():
        return None
    return text.strip()[:limit] or None


def _claims_export(execute: tools.Execute, rows: dict[str, dict], labels: dict[str, dict]) -> dict[str, object]:
    src_meta: dict[str, dict] = {}
    for r in execute(SOURCES_META):
        k = _short(r["src"])
        e = src_meta.setdefault(k, {})
        if r.get("name") and not e.get("name"):
            e["name"] = r["name"]
        url = r.get("url") or ""
        if url.startswith(("http://", "https://")) and ".onion" not in url.lower() and not e.get("url"):
            e["url"] = url
        if r.get("kind") and not e.get("kind"):
            e["kind"] = _short(r["kind"])

    def pack(r: dict[str, str], oname: str | None = None) -> tuple[str, dict]:
        skey = _short(r["src"])
        p = r["p"].rsplit("#", 1)[-1].rsplit("/", 1)[-1]
        o = _short(r["o"])
        item: dict[str, object] = {"p": p, "o": o, "g": r["grade"].rsplit("/", 1)[-1], "s": skey}
        if oname and oname != o:
            item["oname"] = oname
        if r.get("speaker"):
            item["sp"] = r["speaker"].rsplit("/", 1)[-1]
        q = _clean_claim_text(r.get("quote"), 400)
        if q:
            item["q"] = q
        rec = _clean_claim_text(r.get("record"), 500)
        if rec and rec.startswith(("http://", "https://")) and rec != (src_meta.get(skey) or {}).get("url"):
            item["r"] = rec
        if r.get("date"):
            item["d"] = r["date"][:10]
        if r.get("rule"):
            item["rule"] = r["rule"]
        return skey, item

    shards_attacks: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    shards_sources: dict[str, set[str]] = defaultdict(set)
    seen_attack_claims: set[tuple] = set()
    for r in execute(ATTACK_CLAIMS):
        a_iri = r["a"]
        row = rows.get(a_iri)
        if row is None:
            continue
        short_a = row["id"]
        o_short = _short(r["o"])
        p_short = r["p"].rsplit("#", 1)[-1].rsplit("/", 1)[-1]
        oname = (row["victim"] if p_short == "victim" and row["named"]
                 else (labels.get(o_short) or {}).get("name"))
        skey, item = pack(r, oname=oname)
        dedup = (short_a, item["p"], item["o"], item["g"], skey, item.get("q"), item.get("r"))
        if dedup in seen_attack_claims:
            continue
        seen_attack_claims.add(dedup)
        sh = claim_shard(short_a)
        shards_attacks[sh][short_a].append(item)
        shards_sources[sh].add(skey)

    out: dict[str, object] = {}
    for sh, by_attack in sorted(shards_attacks.items()):
        out[f"claims/{sh}.json"] = {
            "sources": {k: src_meta.get(k, {"name": k}) for k in sorted(shards_sources[sh])},
            "attacks": {k: v for k, v in sorted(by_attack.items())},
        }

    ent_claims: dict[str, list[dict]] = defaultdict(list)
    ent_sources: set[str] = set()
    seen_ent: set[tuple] = set()
    for r in execute(ENTITY_CLAIMS):
        short_x = _short(r["x"])
        o_short = _short(r["o"])
        oname = (labels.get(o_short) or {}).get("name")
        skey, item = pack(r, oname=oname)
        dedup = (short_x, item["p"], item["o"], item["g"], skey, item.get("q"), item.get("r"))
        if dedup in seen_ent:
            continue
        seen_ent.add(dedup)
        ent_claims[short_x].append(item)
        ent_sources.add(skey)
    out["claims/entities.json"] = {
        "sources": {k: src_meta.get(k, {"name": k}) for k in sorted(ent_sources)},
        "entities": {k: v for k, v in sorted(ent_claims.items())},
    }
    return out


_AGENT_RANK = ["agent-count/swarm", "agent-count/single", "agent-count/tool-only", "agent-count/none", "agent-count/unknown"]
_HUMAN_RANK = ["human-role/autonomous", "human-role/on-the-loop", "human-role/in-the-loop"]


def _best_ranked(cur: str | None, cand: str | None, rank: list[str]) -> str | None:
    if not cand:
        return cur
    if not cur:
        return cand
    ci = rank.index(cur) if cur in rank else len(rank)
    ni = rank.index(cand) if cand in rank else len(rank)
    if ni != ci:
        return cand if ni < ci else cur
    return min(cur, cand)


def _best_directed(cur: str | None, cand: str | None) -> str | None:
    if not cand:
        return cur
    if not cur:
        return cand
    if cur == "directing-party/unknown" and cand != "directing-party/unknown":
        return cand
    if cand == "directing-party/unknown" and cur != "directing-party/unknown":
        return cur
    return min(cur, cand)


def _earliest(cur: str | None, cand: str | None) -> str | None:
    if not cand:
        return cur
    return min(cur, cand) if cur else cand


def _largest(cur, cand):
    if cand is None:
        return cur
    return max(cur, cand) if cur is not None else cand


def _pick_str(cur: str | None, cand: str | None) -> str | None:
    if not cand:
        return cur
    return min(cur, cand) if cur else cand


def build(execute: tools.Execute) -> dict[str, object]:
    rows: dict[str, dict] = {}
    names: dict[str, list[str]] = defaultdict(list)
    dates_by_kind: dict[str, dict[str, str]] = defaultdict(dict)
    for r in execute(ATTACKS):
        a = r["a"]
        names[a] += [x for x in (r.get("vname"), r.get("vmention")) if x]
        dk = dates_by_kind[a]
        for kind, col in (("attack", "date"), ("listed", "listed"), ("disclosed", "disclosed"), ("discovered", "discovered")):
            d = (r.get(col) or "")[:10]
            if d:
                dk[kind] = min(dk[kind], d) if kind in dk else d
        # publication (publish.py) already decided who is named: anonymous victims have /anon/ IRIs and no names
        named = "/anon/" not in (r.get("v") or "")
        if a not in rows:
            rows[a] = {  # keyed by full IRI; the row's id is short (attack/..., prefix ns.ID)
                "id": _short(a), "date": None, "date_kind": None,
                "victim": None, "named": named and bool(r.get("v")),
                "sector": _short(r.get("sector")), "country": r.get("country"), "size": _short(r.get("size")),
                "logo": r.get("logo") if named else None, "disclosed": dk.get("disclosed"),
                "records": _num(r.get("records")), "downtime_days": _num(r.get("down")),
                "ransom_usd": _num(r.get("ransom")), "ransom_paid_usd": _num(r.get("paid")),
                "ai_agents": _short(r.get("agents")), "human_role": _short(r.get("human")),
                "directed_by": _short(r.get("directed")),
            }
        else:
            row = rows[a]
            row["named"] = row["named"] or (named and bool(r.get("v")))
            row["sector"] = _pick_str(row["sector"], _short(r.get("sector")))
            row["country"] = _pick_str(row["country"], r.get("country"))
            row["size"] = _pick_str(row["size"], _short(r.get("size")))
            if named:
                row["logo"] = _pick_str(row["logo"], r.get("logo"))
            row["disclosed"] = _earliest(row["disclosed"], dk.get("disclosed"))
            row["records"] = _largest(row["records"], _num(r.get("records")))
            row["downtime_days"] = _largest(row["downtime_days"], _num(r.get("down")))
            row["ransom_usd"] = _largest(row["ransom_usd"], _num(r.get("ransom")))
            row["ransom_paid_usd"] = _largest(row["ransom_paid_usd"], _num(r.get("paid")))
            row["ai_agents"] = _best_ranked(row["ai_agents"], _short(r.get("agents")), _AGENT_RANK)
            row["human_role"] = _best_ranked(row["human_role"], _short(r.get("human")), _HUMAN_RANK)
            row["directed_by"] = _best_directed(row["directed_by"], _short(r.get("directed")))
    for a, row in rows.items():
        dk = dates_by_kind[a]
        for kind in ("attack", "listed", "disclosed", "discovered"):
            if kind in dk:
                row["date"], row["date_kind"] = dk[kind], kind
                break
    before = [a for a, row in rows.items() if row["date"] and row["date"] < SINCE]
    for a in before:
        del rows[a]
    for a, row in rows.items():
        row["victim"] = display_name(names[a]) if row["named"] else None
        row["named"] = row["victim"] is not None
        if not row["named"]:
            row["logo"] = None
    for col, pred in MULTI.items():
        values: dict[str, set] = defaultdict(set)
        for r in execute(P + f"SELECT ?a ?x WHERE {{ ?a a cy:Attack ; {pred} ?x }}"):
            values[r["a"]].add(_short(r["x"]))
        for a, row in rows.items():
            row[col] = sorted(values.get(a, ()))
    for col, pred in STATED_OR_INFERRED.items():
        stated: dict[str, set] = defaultdict(set)
        inferred: dict[str, set] = defaultdict(set)
        for r in execute(P + f"SELECT DISTINCT ?a ?x ?g WHERE {{ ?a a cy:Attack . GRAPH ?c {{ ?a {pred} ?x }} "
                             f"?c cy:evidenceGrade ?g }}"):
            (inferred if r["g"].endswith("/inferred") else stated)[r["a"]].add(_short(r["x"]))
        for a, row in rows.items():
            if col == "vulns":
                row["vulns"] = sorted(stated.get(a, ()))
                row["vulns_inferred"] = sorted(inferred.get(a, set()) - stated.get(a, set()))
            else:  # only a rule links a claim to its later report
                row[col] = sorted(stated.get(a, set()) | inferred.get(a, set()))
    for col, pred in GRADE_OF.items():
        grades: dict[str, set] = defaultdict(set)
        preds = pred if isinstance(pred, tuple) else (pred,)
        pat = (f"VALUES ?p {{ {' '.join(preds)} }} GRAPH ?c {{ ?a ?p ?o }}"
               if len(preds) > 1 else f"GRAPH ?c {{ ?a {preds[0]} ?o }}")
        for r in execute(P + f"SELECT DISTINCT ?a ?g WHERE {{ ?a a cy:Attack . {pat} "
                             f"?c cy:evidenceGrade ?g }}"):
            grades[r["a"]].add(r["g"].rsplit("/", 1)[-1])
        for a, row in rows.items():
            row[col] = best_grade(grades.get(a, ()))
    sources = {r["a"]: int(r["n"]) for r in execute(SOURCES)}
    for a, row in rows.items():
        row["sources"] = sources.get(a, 0)
    kinds: dict[str, set] = defaultdict(set)
    for r in execute(SOURCE_KINDS):
        kinds[r["a"]].add(_short(r["kind"]))
    for a, row in rows.items():
        row["source_kinds"] = sorted(kinds.get(a, ()))
    disputed: dict[str, set] = defaultdict(set)
    for r in execute(ATTACK_CONFLICTS):
        disputed[r["a"]].add(r["p"].removeprefix(ns.CY))
    for a, row in rows.items():
        row["disputed"] = sorted(disputed.get(a, ()))

    labels: dict[str, dict] = {}
    all_names: dict[str, list[str]] = defaultdict(list)
    for r in execute(LABELS):
        key = _short(r["x"])
        e = labels.setdefault(key, {})
        if r.get("name"):
            all_names[key].append(r["name"])
        if r.get("extra") and "extra" not in e:
            e["extra"] = r["extra"][:10] if r["extra"][:4].isdigit() else r["extra"]
    for key, e in labels.items():
        if all_names.get(key):
            e["name"] = group_name(all_names[key]) if key.startswith("group/") else sorted(all_names[key])[0]
    used = {v for row in rows.values() for c in (*MULTI, "vulns", "vulns_inferred", "sector", "size", "ai_agents",
                                                 "human_role", "directed_by", "source_kinds")
            for v in (row[c] if isinstance(row[c], list) else [row[c]]) if v}

    camps: dict[str, dict] = {}
    for r in execute(CAMPAIGNS):
        c = camps.setdefault(r["campaign"], {"id": r["campaign"], "name": r.get("name"), "attacks": set(),
                                             "grades": set(), "rules": set()})
        c["attacks"].add(r["a"])
        c["grades"].add(r["grade"].rsplit("/", 1)[-1])
        if r.get("rule"):
            c["rules"].add(r["rule"])
    campaigns = [{"id": _short(c["id"]), "name": c["name"], "attacks": sorted(_short(a) for a in c["attacks"]), "grade": best_grade(c["grades"]),
                  "rules": sorted(c["rules"])} for c in sorted(camps.values(), key=lambda c: -len(c["attacks"]))]

    ordered = sorted(rows.values(), key=lambda r: (r["date"] or "", r["id"]), reverse=True)
    known = {c: sum(1 for r in ordered if r[c] not in (None, [], False)) for c in COLUMNS if c not in ("id", "named")}
    meta = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "attacks": len(ordered), "named_victims": sum(r["named"] for r in ordered),
        "first_date": min((r["date"] for r in ordered if r["date"]), default=None),
        "last_date": max((r["date"] for r in ordered if r["date"]), default=None),
        "known": known, "before_2020_left_out": len(before), "campaigns": len(campaigns), "grades": GRADES,
        "claim_shards": CLAIM_SHARDS, "id_base": ns.ID, "vocab_base": ns.VOCAB,
    }
    out: dict[str, object] = {
        "attacks.json": {**encode(ordered), "dict": {k: v for k, v in sorted(labels.items()) if k in used}},
        "campaigns.json": campaigns,
        "entities.json": entities(execute, rows.values()),
        "meta.json": meta,
    }
    out.update(_claims_export(execute, rows, labels))
    return out


GROUP_SOFTWARE = P + "SELECT DISTINCT ?g ?s WHERE { ?g a cy:AttackerGroup ; cy:usesSoftware ?s }"
EXPLOITS = P + """SELECT DISTINCT ?x ?v ?grade WHERE {
  GRAPH ?c { ?x cy:exploits ?v } ?c cy:evidenceGrade ?grade . FILTER NOT EXISTS { ?x a cy:Attack } }"""
SOFTWARE = P + """SELECT ?s ?name ?kind ?category ?id WHERE { ?s a cy:Software .
  OPTIONAL { ?s rdfs:label ?name } OPTIONAL { ?s cy:softwareKind ?kind } OPTIONAL { ?s cy:toolCategory ?category }
  OPTIONAL { ?s cy:mitreId ?id } }"""
MITIGATIONS = P + """SELECT ?m ?name ?id ?t WHERE { ?m a cy:Mitigation .
  OPTIONAL { ?m rdfs:label ?name } OPTIONAL { ?m cy:mitreId ?id } OPTIONAL { ?m cy:mitigates ?t } }"""
CAMPAIGN_REF = P + """SELECT ?c ?name ?id ?first ?last ?group WHERE { ?c a cy:Campaign ; cy:mitreId ?id .
  OPTIONAL { ?c rdfs:label ?name } OPTIONAL { ?c cy:firstSeen ?first } OPTIONAL { ?c cy:lastSeen ?last }
  OPTIONAL { ?c cy:attributedTo ?group } }"""
CAMPAIGN_TECHNIQUES = P + "SELECT DISTINCT ?c ?t WHERE { ?c a cy:Campaign ; cy:mitreId ?id ; cy:usesTechnique ?t }"
CAMPAIGN_SOFTWARE = P + "SELECT DISTINCT ?c ?s WHERE { ?c a cy:Campaign ; cy:mitreId ?id ; cy:usesSoftware ?s }"
CAMPAIGN_AI_ROLES = P + "SELECT DISTINCT ?c ?r WHERE { ?c a cy:Campaign ; cy:mitreId ?id ; cy:aiRole ?r }"
VULN_FACTS = P + """SELECT ?v ?cve ?name ?published ?kev ?ransomware ?cvss ?severity ?epss ?pct ?auto WHERE {
  ?v a cy:Vulnerability . OPTIONAL { ?v cy:cveId ?cve } OPTIONAL { ?v rdfs:label ?name }
  OPTIONAL { ?v cy:publishedDate ?published } OPTIONAL { ?v cy:knownExploitedSince ?kev }
  OPTIONAL { ?v cy:usedInRansomware ?ransomware } OPTIONAL { ?v cy:cvssScore ?cvss } OPTIONAL { ?v cy:cvssSeverity ?severity }
  OPTIONAL { ?v cy:epssScore ?epss } OPTIONAL { ?v cy:epssPercentile ?pct } OPTIONAL { ?v cy:automatable ?auto } }"""
VULN_PRODUCTS = P + """SELECT ?v ?product ?vendor ?category ?kevp WHERE { ?v a cy:Vulnerability .
  GRAPH ?c { ?v cy:affectsProduct ?p } ?c cy:source ?src . BIND (?src = <%s> AS ?kevp)
  OPTIONAL { ?p rdfs:label ?product } OPTIONAL { ?p cy:vendor ?vendor } OPTIONAL { ?p cy:productCategory ?category } }""" % (ns.ID + "source/cisa-kev")
VULN_WEAKNESS = P + "SELECT DISTINCT ?v ?w ?name WHERE { ?v cy:weakness ?w . OPTIONAL { ?w rdfs:label ?name } }"
CATEGORIES = P + """SELECT ?x ?name WHERE { ?x skos:inScheme <%sproduct-category> ; skos:prefLabel ?name
  FILTER (LANG(?name) = "en") }""" % ns.VOCAB
GROUP_REBRANDS = P + "SELECT DISTINCT ?g ?prev WHERE { ?g a cy:AttackerGroup ; cy:rebrandOf ?prev }"
GROUP_DATES = P + """SELECT ?g (MIN(?f) AS ?first) (MAX(?l) AS ?last) WHERE {
  ?g a cy:AttackerGroup . OPTIONAL { ?g cy:firstSeen ?f } OPTIONAL { ?g cy:lastSeen ?l }
} GROUP BY ?g"""
PACKAGES = P + """SELECT ?pkg ?name ?purl ?eco ?adv ?mal ?v WHERE {
  ?pkg a cy:Package .
  OPTIONAL { ?pkg rdfs:label ?name } OPTIONAL { ?pkg cy:purl ?purl }
  OPTIONAL { ?pkg cy:ecosystem ?eco } OPTIONAL { ?pkg cy:advisoryId ?adv }
  OPTIONAL { ?pkg cy:isMaliciousPackage ?mal } OPTIONAL { ?v cy:affectsPackage ?pkg }
}"""


def entities(execute: tools.Execute, rows) -> dict:
    """Reference facts behind the competency questions (docs/competency-questions.md), small enough for the
    browser: groups (and the CVEs sources say they exploit, with the grade), techniques and their mitigations,
    vulnerabilities (all of KEV, and any linked to a group, campaign or attack here), MITRE campaigns, software."""
    rows = list(rows)
    used_groups = {g for r in rows for g in r["groups"]}
    exploits: dict[str, dict[str, str]] = defaultdict(dict)  # group or campaign → {vuln: best grade}
    for r in execute(EXPLOITS):
        x, v, g = _short(r["x"]), _short(r["v"]), r["grade"].rsplit("/", 1)[-1]
        exploits[x][v] = best_grade([g, exploits[x].get(v)])
    campaign_rows = execute(CAMPAIGN_REF)
    campaign_groups = {_short(r["group"]) for r in campaign_rows if r.get("group")}
    rebrand_rows = execute(GROUP_REBRANDS)
    rebrand_groups = {x for r in rebrand_rows for x in (_short(r["g"]), _short(r["prev"])) if x}
    groups: dict[str, dict] = {}
    names: dict[str, list[str]] = defaultdict(list)
    for r in execute(GROUPS):
        k = _short(r["g"])
        if k not in used_groups and k not in exploits and k not in campaign_groups and k not in rebrand_groups:
            continue
        g = groups.setdefault(k, {"name": None, "aliases": set(), "state": None, "techniques": set(),
                                  "software": set(), "rebrand_of": set(), "first": None, "last": None})
        if r.get("name"):
            names[k].append(r["name"])
        if r.get("alias"):
            g["aliases"].add(r["alias"])
        g["state"] = g["state"] or r.get("state")
    for r in rebrand_rows:
        gk, pk = _short(r["g"]), _short(r["prev"])
        if gk in groups and pk:
            groups[gk]["rebrand_of"].add(pk)
    for r in execute(GROUP_DATES):
        gk = _short(r["g"])
        if gk in groups:
            if r.get("first") and not groups[gk]["first"]:
                groups[gk]["first"] = r["first"][:10]
            if r.get("last") and not groups[gk]["last"]:
                groups[gk]["last"] = r["last"][:10]
    for k, g in groups.items():
        g["name"] = group_name(names[k]) if names.get(k) else None
        g["aliases"] = {a for a in g["aliases"] if a != g["name"]} | {n for n in names.get(k, ()) if n.lower() != (g["name"] or "").lower()}
        g["cves"] = dict(sorted(exploits.get(k, {}).items()))
    for r in execute(GROUP_TECHNIQUES):
        k = _short(r["g"])
        if k in groups:
            groups[k]["techniques"].add(_short(r["t"]))
    for r in execute(GROUP_SOFTWARE):
        k = _short(r["g"])
        if k in groups:
            groups[k]["software"].add(_short(r["s"]))

    campaigns: dict[str, dict] = {}
    for r in campaign_rows:
        k = _short(r["c"])
        c = campaigns.setdefault(k, {"name": r.get("name"), "id": r.get("id"), "first": (r.get("first") or "")[:10] or None,
                                     "last": (r.get("last") or "")[:10] or None, "groups": set(),
                                     "techniques": set(), "software": set(), "ai_roles": set()})
        if r.get("group"):
            c["groups"].add(_short(r["group"]))
    for r in execute(CAMPAIGN_TECHNIQUES):
        k = _short(r["c"])
        if k in campaigns:
            campaigns[k]["techniques"].add(_short(r["t"]))
    for r in execute(CAMPAIGN_SOFTWARE):
        k = _short(r["c"])
        if k in campaigns:
            campaigns[k]["software"].add(_short(r["s"]))
    for r in execute(CAMPAIGN_AI_ROLES):
        k = _short(r["c"])
        if k in campaigns:
            campaigns[k]["ai_roles"].add(_short(r["r"]))
    for k, c in campaigns.items():
        c["cves"] = dict(sorted(exploits.get(k, {}).items()))

    wanted = ({t for r in rows for t in r["techniques"]}
              | {t for g in groups.values() for t in g["techniques"]}
              | {t for c in campaigns.values() for t in c["techniques"]})
    techniques: dict[str, dict] = {}
    for r in execute(TECHNIQUES):
        k = _short(r["t"])
        if k not in wanted:
            continue
        t = techniques.setdefault(k, {"name": None, "id": None, "tactics": set(), "mitigations": set()})
        t["name"] = t["name"] or r.get("name")
        t["id"] = t["id"] or r.get("id")
        if r.get("tactic"):
            t["tactics"].add(r["tactic"])
    mitigations: dict[str, dict] = {}
    for r in execute(MITIGATIONS):
        k = _short(r["m"])
        mitigations.setdefault(k, {"name": r.get("name"), "id": r.get("id")})
        if r.get("t") and _short(r["t"]) in techniques:
            techniques[_short(r["t"])]["mitigations"].add(k)

    soft_wanted = ({s for g in groups.values() for s in g["software"]}
                   | {s for c in campaigns.values() for s in c["software"]})
    software: dict[str, dict] = {}
    for r in execute(SOFTWARE):
        k = _short(r["s"])
        if k not in soft_wanted:
            continue
        s = software.setdefault(k, {"name": r.get("name"), "kind": r.get("kind"), "id": r.get("id"), "categories": set()})
        if r.get("category"):
            s["categories"].add(r["category"])
        s["kind"] = s["kind"] or r.get("kind")
        s["id"] = s["id"] or r.get("id")

    vuln_wanted = ({v for r in rows for v in (*r["vulns"], *r["vulns_inferred"])}
                   | {v for x in exploits.values() for v in x})
    vulns: dict[str, dict] = {}
    for r in execute(VULN_FACTS):
        k = _short(r["v"])
        if k not in vuln_wanted and not r.get("kev"):
            continue
        v = vulns.setdefault(k, {"cve": None, "name": None, "published": None, "kev": None, "ransomware": None,
                                 "cvss": None, "severity": None, "epss": None, "epss_pct": None, "automatable": None})
        for f, col in (("cve", "cve"), ("name", "name"), ("severity", "severity")):
            v[f] = v[f] or r.get(col)
        for f, col in (("published", "published"), ("kev", "kev")):
            v[f] = v[f] or (r.get(col) or "")[:10] or None
        for f, col in (("cvss", "cvss"), ("epss", "epss"), ("epss_pct", "pct")):
            if v[f] is None and r.get(col) is not None:
                v[f] = _num(r[col]) if f == "cvss" else round(float(r[col]), 4)
        for f, col in (("ransomware", "ransomware"), ("automatable", "auto")):
            if r.get(col) is not None:
                v[f] = v[f] or r[col] in ("true", "1")
    products: dict[str, list] = defaultdict(list)
    for r in execute(VULN_PRODUCTS):
        k = _short(r["v"])
        if k in vulns:
            products[k].append((r.get("kevp") not in ("true", "1"), r.get("vendor") or "", r.get("product") or "",
                                _short(r.get("category"))))
    for k, ps in products.items():
        kevp, vendor, product, cat = sorted(ps)[0]  # KEV's naming first, then alphabetical
        vulns[k].update({"vendor": vendor or None, "product": product or None, "category": cat})
    weaknesses: dict[str, str] = {}
    for r in execute(VULN_WEAKNESS):
        k = _short(r["v"])
        if k in vulns:
            vulns[k].setdefault("cwe", set()).add(_short(r["w"]))
            weaknesses[_short(r["w"])] = r.get("name") or _short(r["w"]).split("/")[-1]
    packages: dict[str, dict] = {}
    for r in execute(PACKAGES):
        pk = _short(r["pkg"])
        p = packages.setdefault(pk, {"name": None, "purl": None, "ecosystem": None,
                                     "advisories": set(), "malicious": False, "vulns": set()})
        for f, col in (("name", "name"), ("purl", "purl"), ("ecosystem", "eco")):
            p[f] = p[f] or r.get(col)
        if r.get("adv"):
            p["advisories"].add(r["adv"])
        if r.get("mal") in ("true", "1"):
            p["malicious"] = True
        if r.get("v"):
            vk = _short(r["v"])
            p["vulns"].add(vk)
            if vk in vulns:
                vulns[vk].setdefault("packages", set()).add(pk)

    def plain(d):
        return {k: (sorted(v) if isinstance(v, set) else v) for k, v in d.items() if v not in (None, set(), "", {})}
    return {"groups": {k: plain(v) for k, v in sorted(groups.items())},
            "techniques": {k: plain(v) for k, v in sorted(techniques.items())},
            "mitigations": {k: plain(v) for k, v in sorted(mitigations.items())
                            if any(k in t["mitigations"] for t in techniques.values())},
            "software": {k: plain(v) for k, v in sorted(software.items())},
            "campaigns": {k: plain(v) for k, v in sorted(campaigns.items())},
            "vulns": {k: plain(v) for k, v in sorted(vulns.items())},
            "packages": {k: plain(v) for k, v in sorted(packages.items())},
            "weaknesses": dict(sorted(weaknesses.items())),
            "categories": {_short(r["x"]): r["name"] for r in execute(CATEGORIES)}}


def encode(rows: list[dict]) -> dict:
    """Column by column, so a value repeated in thousands of rows is written once (format 2):
      {"c": value}                       every row has this value;
      {"v": [values], "i": [indexes]}    a column with few distinct values: each row's index into the values;
      {"a": [values], "prefix": text}    any other column, with a prefix all its values share left out.
    About a fifth of the row-by-row size for 40,000 attacks. `decode` (and site/app.js) read it back."""
    cols = {}
    for c in COLUMNS:
        vals = [r[c] for r in rows]
        keys = [json.dumps(v, sort_keys=True) for v in vals]
        distinct = list(dict.fromkeys(keys))
        if len(distinct) <= 1:
            cols[c] = {"c": vals[0] if vals else None}
        elif len(distinct) <= max(16, len(vals) // 4):
            index = {k: i for i, k in enumerate(distinct)}
            cols[c] = {"v": [json.loads(k) for k in distinct], "i": [index[k] for k in keys]}
        else:
            strs = [v for v in vals if isinstance(v, str)]
            prefix = os.path.commonprefix(strs) if len(strs) == len(vals) else ""
            cols[c] = {"a": [v[len(prefix):] for v in vals] if prefix else vals, **({"prefix": prefix} if prefix else {})}
    return {"format": 2, "n": len(rows), "columns": cols}


def decode(attacks: dict) -> list[dict]:
    n, out = attacks["n"], {}
    for c, e in attacks["columns"].items():
        if "c" in e:
            out[c] = [e["c"]] * n
        elif "v" in e:
            out[c] = [e["v"][i] for i in e["i"]]
        else:
            out[c] = [e.get("prefix", "") + v for v in e["a"]] if e.get("prefix") else e["a"]
    return [{c: out[c][k] for c in out} for k in range(n)]


def write(files: dict[str, object], out: Path) -> dict[str, int]:
    out.mkdir(parents=True, exist_ok=True)
    sizes = {}
    for name, data in files.items():
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        sizes[name] = len(text)
    return sizes
