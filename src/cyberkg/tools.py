"""The graph tools of setup 3 (ADR 0018): search, neighbours, count.

Each tool builds SPARQL for the QLever layout (ADR 0020) and runs it through `execute(query) -> rows`,
so the same code runs on QLever (`checks.sparql_endpoint`) and, in tests, on rdflib.

- `search(words)`: nodes whose label, alias or mentioned name contains the words, ranked by BM25.
- `neighbours(node, type, query)`: one step out and in, each fact with its claims' grades, speakers,
  quotes and sources. `type` keeps neighbours of one class (filtered in the store); `query` ranks the
  neighbourhood by BM25 of the words against each neighbour's label and aliases.
- `count(name, **params)`: fixed, parameterised aggregate queries, shared with setup 2.

Counts deduplicate with COUNT(DISTINCT ...), since a fact stated by several sources sits in several
claim graphs (ADR 0020).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable

from . import ns
from .checks import PREFIXES

Execute = Callable[[str], list[dict[str, str]]]

NAME_PROPS = ("rdfs:label", "cy:alias", "cy:nameMentioned", "cy:cveId", "cy:mitreId", "cy:cweId", "cy:vendor", "cy:purl", "cy:advisoryId", "skos:prefLabel")
CLASSES = {"Attack", "Campaign", "AttackerGroup", "Technique", "Vulnerability", "Product", "Organisation", "Source",
           "Software", "Mitigation", "Weakness", "Package"}

_WORD = re.compile(r"[\w.-]+", re.U)
_STOPWORDS = {"the", "and", "for", "of", "in", "by", "to", "on", "with", "from"}


def _check_iri(iri: str, label: str = "node") -> str:
    if not isinstance(iri, str) or not iri.startswith(("http://", "https://")) or re.search(r'[\s<>"]', iri):
        raise ValueError(f"invalid {label} IRI {iri!r}")
    return iri


def words(text: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(text) if len(w) > 1]


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _regex_any(ws: list[str]) -> str:
    parts = []
    for w in ws:
        esc = re.escape(w).replace("\\", "\\\\")
        parts.append(rf"\\b{esc}\\b" if len(w) <= 3 else esc)
    return "|".join(parts)


def bm25(query: list[str], docs: dict[str, str], k1: float = 1.2, b: float = 0.75) -> list[tuple[str, float]]:
    """Rank documents (id → text) by BM25 against the query words."""
    toks = {d: words(t) for d, t in docs.items()}
    if not toks:
        return []
    avg = sum(len(t) for t in toks.values()) / len(toks) or 1
    df = Counter(w for t in toks.values() for w in set(t))
    n = len(toks)
    out = []
    for d, t in toks.items():
        tf = Counter(t)
        s = 0.0
        for w in set(query):
            if w in tf:
                idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                s += idf * tf[w] * (k1 + 1) / (tf[w] + k1 * (1 - b + b * len(t) / avg))
        if s > 0:
            out.append((d, s))
    return sorted(out, key=lambda x: (-x[1], x[0]))


# ---------------------------------------------------------------- search

def search_query(text: str, type_: str | None = None, limit: int = 500) -> str:
    ws = words(text)
    if not ws:
        raise ValueError("search needs at least one word")
    names = " UNION ".join(f"{{ ?node {p} ?name }}" for p in NAME_PROPS)
    typ = f"?node a cy:{type_} ." if type_ else ""
    return PREFIXES + f"""SELECT DISTINCT ?node ?name ?type WHERE {{
  {names}
  FILTER (REGEX(STR(?name), "{_regex_any(ws)}", "i"))
  {typ}
  OPTIONAL {{ ?node a ?type . FILTER (STRSTARTS(STR(?type), "{ns.CY}")) }}
}} LIMIT {limit}"""


def _search_and_query(ws: list[str], type_: str | None = None, limit: int = 250) -> str:
    parts = []
    for i, w in enumerate(ws):
        names = " UNION ".join(f"{{ ?node {p} ?nm{i} }}" for p in NAME_PROPS)
        parts.append(f'{names} FILTER (REGEX(STR(?nm{i}), "{_regex_any([w])}", "i"))')
    typ = f"?node a cy:{type_} ." if type_ else ""
    names_out = " UNION ".join(f"{{ ?node {p} ?name }}" for p in NAME_PROPS)
    return PREFIXES + f"""SELECT DISTINCT ?node ?name ?type WHERE {{
  {' '.join(parts)}
  {names_out}
  {typ}
  OPTIONAL {{ ?node a ?type . FILTER (STRSTARTS(STR(?type), "{ns.CY}")) }}
}} LIMIT {limit}"""


def search(execute: Execute, text: str, type_: str | None = None, top: int = 10) -> list[dict]:
    ws = words(text)
    if not ws:
        raise ValueError("search needs at least one word")
    rows: list[dict[str, str]] = []
    if 2 <= len(ws) <= 4:
        kept = list(dict.fromkeys(w for w in ws if w not in _STOPWORDS)) or list(dict.fromkeys(ws))
        if len(kept) >= 2:
            rows = list(execute(_search_and_query(kept, type_)))
    if len({r["node"] for r in rows}) < top:
        rows.extend(execute(search_query(text, type_)))
    names: dict[str, list[str]] = defaultdict(list)
    types: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        names[r["node"]].append(r["name"])
        if r.get("type"):
            types[r["node"]].add(r["type"].removeprefix(ns.CY))
    ranked = bm25(ws, {n: " ".join(dict.fromkeys(v)) for n, v in names.items()})
    return [{"node": n, "names": list(dict.fromkeys(names[n])), "types": sorted(types[n]), "score": round(s, 3)}
            for n, s in ranked[:top]]


# ---------------------------------------------------------------- neighbours

def neighbours_query(node: str, type_: str | None = None, query: str | None = None,
                     limit: int = 5000, inferred: bool | None = None) -> str:
    _check_iri(node, "node")
    if type_ and type_ not in CLASSES:
        raise ValueError(f"unknown class {type_!r}")
    typ = f"?n a cy:{type_} ." if type_ else ""
    flt = ""
    if query:
        ws = words(query)
        names = " UNION ".join(f"{{ ?n {p} ?nm }}" for p in NAME_PROPS)
        flt = f'FILTER EXISTS {{ {names} FILTER (REGEX(STR(?nm), "{_regex_any(ws)}", "i")) }}'
    inf_flt = ""
    if inferred is False:
        inf_flt = "FILTER (?grade != grade:inferred)"
    elif inferred is True:
        inf_flt = "FILTER (?grade = grade:inferred)"
    return PREFIXES + f"""SELECT ?dir ?p ?n ?claim ?grade ?speaker ?quote ?source WHERE {{
  {{ GRAPH ?claim {{ <{node}> ?p ?n }} BIND ("out" AS ?dir) }}
  UNION
  {{ GRAPH ?claim {{ ?n ?p <{node}> }} BIND ("in" AS ?dir) }}
  ?claim cy:evidenceGrade ?grade ; cy:source ?source .
  {inf_flt}
  OPTIONAL {{ ?claim cy:speaker ?speaker }}
  OPTIONAL {{ ?claim cy:quote ?quote }}
  {typ}
  {flt}
}} LIMIT {limit}"""


def labels_query(nodes: list[str]) -> str:
    values = " ".join(f"<{n}>" for n in nodes)
    names = " UNION ".join(f"{{ ?n {p} ?name }}" for p in NAME_PROPS)
    return PREFIXES + f"SELECT ?n ?name WHERE {{ VALUES ?n {{ {values} }} {names} }}"


GRADE_ORDER = ["confirmed", "attributed", "claimed", "speculative", "inferred"]


def summary_query(node: str) -> str:
    return PREFIXES + f"""SELECT ?dir ?p ?t (COUNT(DISTINCT ?n) AS ?count) WHERE {{
  {{ GRAPH ?claim {{ <{node}> ?p ?n }} BIND ("out" AS ?dir) }}
  UNION
  {{ GRAPH ?claim {{ ?n ?p <{node}> }} BIND ("in" AS ?dir) }}
  ?claim cy:evidenceGrade ?g .
  OPTIONAL {{ ?n a ?t0 . FILTER (STRSTARTS(STR(?t0), "{ns.CY}")) }}
  BIND (COALESCE(?t0, "value") AS ?t)
}} GROUP BY ?dir ?p ?t ORDER BY DESC(?count)"""


def neighbours(execute: Execute, node: str, type_: str | None = None, query: str | None = None,
               top: int = 25, limit: int = 5000) -> dict:
    """One step from `node`: a summary of every relation, and the top facts with all their claims.

    Facts are ranked by `query` (BM25 over the neighbours' names) if given, else by how well supported
    they are (best grade, then number of sources). When the neighbourhood is larger than what was read,
    `truncated` is set and `hint` says how to narrow it.
    """
    summary = [{"direction": r["dir"], "predicate": r["p"].removeprefix(ns.CY).removeprefix(ns.RDFS),
                "type": r["t"].removeprefix(ns.CY), "count": int(r["count"])} for r in execute(summary_query(node))]
    rows = list(execute(neighbours_query(node, type_, query, limit=limit, inferred=False)))
    if len(rows) < limit:
        rows.extend(execute(neighbours_query(node, type_, query, limit=limit - len(rows), inferred=True)))
    facts: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        grade = r["grade"].rsplit("/", 1)[-1]
        facts[(r["dir"], r["p"], r["n"])].append(
            {"grade": grade, "speaker": (r.get("speaker") or "").rsplit("/", 1)[-1] or None,
             "quote": (r.get("quote") or "")[:300] or None, "source": r["source"], "claim": r["claim"],
             **({"inferred": True} if grade == "inferred" else {})})
    iris = sorted({n for (_, _, n) in facts if n.startswith("http")})
    names: dict[str, list[str]] = defaultdict(list)
    for i in range(0, len(iris), 500):
        for r in execute(labels_query(iris[i:i + 500])):
            names[r["n"]].append(r["name"])

    def best(k):
        return min(GRADE_ORDER.index(c["grade"]) if c["grade"] in GRADE_ORDER else 9 for c in facts[k])

    if query:
        ranked = dict(bm25(words(query), {f"{k[0]} {k[1]} {k[2]}": " ".join(names.get(k[2], [k[2]])) for k in facts}))
        order = sorted(facts, key=lambda k: (-ranked.get(f"{k[0]} {k[1]} {k[2]}", 0), best(k), k))
    else:
        order = sorted(facts, key=lambda k: (best(k), -len({c["source"] for c in facts[k]}), k))
    total = sum(s["count"] for s in summary if (not type_ or s["type"] == type_))
    truncated = len(rows) >= limit or len(order) > top
    out = {
        "node": node,
        "names": list(dict.fromkeys(names.get(node, []))) or None,
        "summary": summary,
        "facts": [{"direction": d, "predicate": p.removeprefix(ns.CY), "node": n,
                   "names": list(dict.fromkeys(names.get(n, []))) or None,
                   "best_grade": GRADE_ORDER[best((d, p, n))] if best((d, p, n)) < 9 else None,
                   "sources": len({c["source"] for c in facts[(d, p, n)]}), "claims": facts[(d, p, n)][:5]}
                  for d, p, n in order[:top]],
        "shown": min(top, len(order)),
        "matching": total if not query else len(order),
        "truncated": truncated,
    }
    if truncated:
        out["hint"] = ("Only part of this neighbourhood is shown. Narrow it with `type` (one class, e.g. Attack) "
                       "and `query` (words to rank neighbours by name), or use `count` for totals.")
    if not out["names"]:
        r = execute(labels_query([node]))
        out["names"] = list(dict.fromkeys(x["name"] for x in r)) or None
    return out


# ---------------------------------------------------------------- count

def _years(f: int | None, t: int | None, var: str = "?date") -> str:
    out = []
    if f:
        out.append(f"YEAR({var}) >= {int(f)}")
    if t:
        out.append(f"YEAR({var}) <= {int(t)}")
    return f"FILTER ({' && '.join(out)})" if out else ""


def _grade_filter(min_grade: str | None) -> str:
    order = ["confirmed", "attributed", "claimed", "speculative", "inferred"]
    if not min_grade:
        return ""
    ok = ", ".join(f"grade:{g}" for g in order[: order.index(min_grade) + 1])
    return f"""FILTER EXISTS {{ GRAPH ?vc {{ ?a cy:victim ?v }} ?vc cy:evidenceGrade ?vg FILTER (?vg IN ({ok})) }}"""


def _attack_date(var: str = "?a", date_var: str = "?date") -> str:
    return f"""{{ SELECT {var} (MIN(?_d) AS {date_var}) WHERE {{
    {var} a cy:Attack .
    {{ {var} cy:attackDate ?_d }}
    UNION {{ {var} cy:listedDate ?_d . FILTER NOT EXISTS {{ {var} cy:attackDate ?_a1 }} }}
    UNION {{ {var} cy:disclosureDate ?_d . FILTER NOT EXISTS {{ {var} cy:attackDate ?_a2 }} FILTER NOT EXISTS {{ {var} cy:listedDate ?_l2 }} }}
    UNION {{ {var} cy:discoveryDate ?_d . FILTER NOT EXISTS {{ {var} cy:attackDate ?_a3 }} FILTER NOT EXISTS {{ {var} cy:listedDate ?_l3 }} FILTER NOT EXISTS {{ {var} cy:disclosureDate ?_d3 }} }}
  }} GROUP BY {var} }}"""


def _proposed_campaigns(limit=20, rule=None) -> str:
    rule_pat = f'?pc cy:rule "{_esc(str(rule))}" .' if rule else "OPTIONAL { ?pc cy:rule ?_rule }"
    rule_sel = f'("{_esc(str(rule))}" AS ?rule)' if rule else "(SAMPLE(?_rule) AS ?rule)"
    return f"""
SELECT ?campaign (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) (SAMPLE(?_grade) AS ?grade) {rule_sel} WHERE {{
  ?campaign a cy:Campaign . GRAPH ?pc {{ ?a cy:partOf ?campaign }} ?pc cy:evidenceGrade ?_grade . {rule_pat}
  OPTIONAL {{ ?campaign rdfs:label ?label }}
}} GROUP BY ?campaign ORDER BY DESC(?attacks) LIMIT {int(limit)}"""


def _confirmation_by_group(from_year=None, to_year=None, limit=20, group=None) -> str:
    grp_pat = f"VALUES ?group {{ <{_check_iri(group, 'group')}> }}" if group else ""
    return f"""
SELECT ?group (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks)
       (COUNT(DISTINCT ?conf) AS ?victim_confirmed)
       (COUNT(DISTINCT ?ok) AS ?victim_confirmed_or_attributed) WHERE {{
  {grp_pat}
  ?a cy:attackedBy ?group . {_attack_date("?a", "?date")} OPTIONAL {{ ?group rdfs:label ?label }}
  OPTIONAL {{ GRAPH ?vc {{ ?a cy:victim ?v }} ?vc cy:evidenceGrade ?vg FILTER (?vg IN (grade:confirmed, grade:attributed)) BIND (?a AS ?ok) }}
  OPTIONAL {{ GRAPH ?vc2 {{ ?a cy:victim ?v2 }} ?vc2 cy:evidenceGrade grade:confirmed BIND (?a AS ?conf) }}
  {_years(from_year, to_year)}
}} GROUP BY ?group ORDER BY DESC(?attacks) LIMIT {int(limit)}"""


def _vocab_slug(value: str, scheme: str) -> str:
    s = str(value).strip()
    prefix = f"{ns.VOCAB}{scheme}/"
    if s.startswith(prefix):
        s = s.removeprefix(prefix)
    elif s.startswith(f"{scheme}/"):
        s = s.removeprefix(f"{scheme}/")
    if not s or re.search(r'[\s<>"/]', s):
        raise ValueError(f"invalid {scheme} value {value!r}")
    return s


def _group_attacks(group, from_year=None, to_year=None, limit=50, sector=None) -> str:
    g = _check_iri(group, "group")
    sec = f"?attack cy:victim ?v . ?v cy:sector <{ns.vocab('sector', _vocab_slug(sector, 'sector'))}> ." if sector else ""
    return f"""
SELECT ?attack (SAMPLE(?label) AS ?name) (SAMPLE(?vname) AS ?victim) (MIN(?_date) AS ?date)
       (SAMPLE(?_sec) AS ?sector) (SAMPLE(?_cc) AS ?country) WHERE {{
  ?attack cy:attackedBy <{g}> . {_attack_date("?attack", "?_date")} {sec}
  OPTIONAL {{ ?attack rdfs:label ?label }}
  OPTIONAL {{ ?attack cy:victim ?v .
    OPTIONAL {{ {{ ?v rdfs:label ?vname }} UNION {{ ?v cy:nameMentioned ?vname }} }}
    OPTIONAL {{ ?v cy:sector ?_sec }} OPTIONAL {{ ?v cy:country ?_cc }} }}
  {_years(from_year, to_year, "?_date")}
}} GROUP BY ?attack ORDER BY DESC(?date) LIMIT {int(limit)}"""


def _impact_by_sector(from_year=None, to_year=None) -> str:
    yrs = _years(from_year, to_year)
    return f"""
SELECT ?sector ?attacks ?records_leaked ?average_downtime_days ?largest_ransom_demand_usd WHERE {{
  {{ SELECT ?sector (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
      {_attack_date("?a", "?date")} {yrs}
      ?a cy:victim ?v . ?v cy:sector ?sector .
    }} GROUP BY ?sector }}
  OPTIONAL {{ {{ SELECT ?sector (SUM(?rec) AS ?records_leaked) WHERE {{
      {{ SELECT ?a (MAX(?r) AS ?rec) WHERE {{
          {_attack_date("?a", "?date")} {yrs}
          ?a cy:recordsLeaked ?r .
        }} GROUP BY ?a }}
      ?a cy:victim ?v . ?v cy:sector ?sector .
    }} GROUP BY ?sector }} }}
  OPTIONAL {{ {{ SELECT ?sector (AVG(?dn) AS ?average_downtime_days) WHERE {{
      {{ SELECT ?a (MAX(?d) AS ?dn) WHERE {{
          {_attack_date("?a", "?date")} {yrs}
          ?a cy:downtimeDays ?d .
        }} GROUP BY ?a }}
      ?a cy:victim ?v . ?v cy:sector ?sector .
    }} GROUP BY ?sector }} }}
  OPTIONAL {{ {{ SELECT ?sector (MAX(?rn) AS ?largest_ransom_demand_usd) WHERE {{
      {{ SELECT ?a (MAX(?r0) AS ?rn) WHERE {{
          {_attack_date("?a", "?date")} {yrs}
          ?a cy:ransomDemandedUSD ?r0 .
        }} GROUP BY ?a }}
      ?a cy:victim ?v . ?v cy:sector ?sector .
    }} GROUP BY ?sector }} }}
}} ORDER BY DESC(?attacks)"""


COUNTS: dict[str, Callable[..., str]] = {
    "attacks_per_year": lambda from_year=None, to_year=None, min_grade=None: f"""
SELECT ?year (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} {_years(from_year, to_year)} {_grade_filter(min_grade)}
  BIND (YEAR(?date) AS ?year)
}} GROUP BY ?year ORDER BY ?year""",
    "attacks_per_sector": lambda from_year=None, to_year=None, min_grade=None: f"""
SELECT ?sector (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} ?a cy:victim ?v . ?v cy:sector ?sector .
  {_years(from_year, to_year)} {_grade_filter(min_grade)}
}} GROUP BY ?sector ORDER BY DESC(?attacks)""",
    "top_groups": lambda from_year=None, to_year=None, sector=None, limit=10: f"""
SELECT ?group (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} ?a cy:attackedBy ?group . OPTIONAL {{ ?group rdfs:label ?label }}
  {f"?a cy:victim ?v . ?v cy:sector <{ns.vocab('sector', _vocab_slug(sector, 'sector'))}> ." if sector else ""}
  {_years(from_year, to_year)}
}} GROUP BY ?group ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "group_techniques": lambda group, limit=15: f"""
SELECT ?technique (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  ?a cy:attackedBy <{_check_iri(group, 'group')}> ; cy:usedTechnique ?technique . OPTIONAL {{ ?technique rdfs:label ?label }}
}} GROUP BY ?technique ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "attacks_per_type": lambda from_year=None, to_year=None: f"""
SELECT ?type (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} ?a cy:attackType ?type . {_years(from_year, to_year)}
}} GROUP BY ?type ORDER BY DESC(?attacks)""",
    "attacks_per_country": lambda from_year=None, to_year=None, limit=20: f"""
SELECT ?country (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} ?a cy:victim ?v . ?v cy:country ?country . {_years(from_year, to_year)}
}} GROUP BY ?country ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "vulnerability_attacks": lambda limit=15: f"""
SELECT ?vuln (SAMPLE(?cve) AS ?id) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  ?a a cy:Attack . GRAPH ?ec {{ ?a cy:exploits ?vuln }} ?ec cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
  OPTIONAL {{ ?vuln cy:cveId ?cve }}
}} GROUP BY ?vuln ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "disclosure_delay_by_country": lambda from_year=None, to_year=None, limit=20: f"""
SELECT ?country (COUNT(DISTINCT ?a) AS ?attacks) (AVG(?days) AS ?average_days) (MAX(?days) AS ?longest_days) WHERE {{
  ?a cy:victim ?v ; cy:attackDate ?date ; cy:disclosureDate ?disclosed . ?v cy:country ?country .
  BIND ((YEAR(?disclosed) - YEAR(?date)) * 365 + (MONTH(?disclosed) - MONTH(?date)) * 30 + DAY(?disclosed) - DAY(?date) AS ?days)
  FILTER (?days >= 0) {_years(from_year, to_year)}
}} GROUP BY ?country ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "impact_by_sector": _impact_by_sector,
    "techniques_by_attack_type": lambda attack_type="encryption", limit=10: f"""
SELECT ?technique (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  ?a cy:attackType <{ns.vocab('attack-type', _vocab_slug(attack_type, 'attack-type'))}> ; cy:usedTechnique ?technique .
  OPTIONAL {{ ?technique rdfs:label ?label }}
}} GROUP BY ?technique ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "proposed_campaigns": _proposed_campaigns,
    "ai_involvement": lambda from_year=None, to_year=None: f"""
SELECT ?ai_role ?agents ?human_role (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")}
  {{ ?a cy:aiRole ?ai_role }} UNION {{ ?a cy:aiAgentCount ?agents }}
  OPTIONAL {{ ?a cy:aiRole ?ai_role }} OPTIONAL {{ ?a cy:aiAgentCount ?agents }} OPTIONAL {{ ?a cy:humanRole ?human_role }}
  {_years(from_year, to_year)}
}} GROUP BY ?ai_role ?agents ?human_role ORDER BY DESC(?attacks)""",
    "group_known_techniques": lambda group, limit=200: f"""
SELECT ?technique (SAMPLE(?id) AS ?mitre_id) (SAMPLE(?label) AS ?name) WHERE {{
  <{_check_iri(group, 'group')}> cy:usesTechnique ?technique . OPTIONAL {{ ?technique cy:mitreId ?id }} OPTIONAL {{ ?technique rdfs:label ?label }}
}} GROUP BY ?technique ORDER BY ?mitre_id LIMIT {int(limit)}""",
    "group_attacks": _group_attacks,
    "group_sector_country": lambda from_year=None, to_year=None, limit=30: f"""
SELECT ?group (SAMPLE(?label) AS ?name) ?sector ?country (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")} ?a cy:attackedBy ?group ; cy:victim ?v . ?v cy:sector ?sector ; cy:country ?country .
  OPTIONAL {{ ?group rdfs:label ?label }} {_years(from_year, to_year)}
}} GROUP BY ?group ?sector ?country ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "time_to_exploit": lambda limit=20: f"""
SELECT ?vuln (SAMPLE(?cve) AS ?id) (SAMPLE(?_pub) AS ?published) (MIN(?date) AS ?first_attack) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  {_attack_date("?a", "?date")}
  GRAPH ?ec {{ ?a cy:exploits ?vuln }} ?ec cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
  ?vuln cy:publishedDate ?_pub . OPTIONAL {{ ?vuln cy:cveId ?cve }}
}} GROUP BY ?vuln ORDER BY DESC(?attacks) LIMIT {int(limit)}""",
    "group_aliases": lambda group: f"""
SELECT ?name ?alias WHERE {{ <{_check_iri(group, 'group')}> rdfs:label ?name . OPTIONAL {{ <{_check_iri(group, 'group')}> cy:alias ?alias }} }} ORDER BY ?alias""",
    "confirmation_by_group": _confirmation_by_group,
    "conflicting_claims": lambda: """
SELECT ?predicate (COUNT(DISTINCT ?a) AS ?attacks_with_disagreement) WHERE {
  VALUES ?predicate { cy:attackDate cy:recordsLeaked cy:ransomDemandedUSD cy:attackedBy cy:directedBy }
  ?a a cy:Attack .
  GRAPH ?c1 { ?a ?predicate ?v1 }
  GRAPH ?c2 { ?a ?predicate ?v2 }
  FILTER (?v1 != ?v2)
} GROUP BY ?predicate ORDER BY DESC(?attacks_with_disagreement)""",
    "vulnerable_packages": lambda limit=50: f"""
SELECT ?pkg (SAMPLE(?p) AS ?purl) (SAMPLE(?eco) AS ?ecosystem) (SAMPLE(?mal) AS ?malicious) (COUNT(DISTINCT ?v) AS ?cves) (COUNT(DISTINCT ?adv) AS ?advisories) WHERE {{
  ?pkg a cy:Package .
  OPTIONAL {{ ?pkg cy:purl ?p }}
  OPTIONAL {{ ?pkg cy:ecosystem ?eco }}
  OPTIONAL {{ ?pkg cy:isMaliciousPackage ?mal }}
  OPTIONAL {{ ?pkg cy:advisoryId ?adv }}
  OPTIONAL {{ ?v cy:affectsPackage ?pkg }}
}} GROUP BY ?pkg ORDER BY DESC(?cves) DESC(?advisories) ?purl LIMIT {int(limit)}""",
    "group_rebrands": lambda limit=50: f"""
SELECT ?group (SAMPLE(?gn) AS ?name) ?predecessor (SAMPLE(?pn) AS ?predecessor_name) (SAMPLE(?src) AS ?source) (SAMPLE(?g) AS ?grade) WHERE {{
  GRAPH ?c {{ ?group cy:rebrandOf ?predecessor }}
  ?c cy:source ?src ; cy:evidenceGrade ?g .
  OPTIONAL {{ ?group rdfs:label ?gn }}
  OPTIONAL {{ ?predecessor rdfs:label ?pn }}
}} GROUP BY ?group ?predecessor ORDER BY ?name LIMIT {int(limit)}""",
}


def count_query(name: str, **params) -> str:
    if name not in COUNTS:
        raise ValueError(f"unknown count {name!r}; one of {sorted(COUNTS)}")
    return PREFIXES + COUNTS[name](**params)


def count(execute: Execute, name: str, **params) -> list[dict[str, str]]:
    return execute(count_query(name, **params))


# ---------------------------------------------------------------- schema (OptimusKG)

_VOCABS: dict[str, list[str]] = {
    "sector": ["agriculture", "construction", "education", "energy", "finance", "government", "healthcare",
               "hospitality", "legal-professional", "manufacturing", "media", "non-profit", "real-estate",
               "retail", "technology", "telecom", "transport", "ai-research", "other", "unknown"],
    "attack-type": ["encryption", "data-theft", "extortion", "disruption", "destruction", "fraud",
                    "espionage-access", "defacement", "unknown"],
    "directing-party": ["criminal", "state-linked", "hacktivist", "insider", "unsanctioned-ai-agents", "unknown"],
    "evidence-grade": ["confirmed", "attributed", "claimed", "speculative", "inferred"],
    "speaker": ["victim", "regulator", "government", "ai-provider", "investigator", "threat-intel",
                "journalist", "attacker", "vendor"],
    "source-kind": ["reference-dataset", "government-catalogue", "leak-site-tracker", "incident-dataset",
                    "news", "advisory", "vendor-report", "victim-statement", "regulator-notice", "pipeline-rule"],
    "ai-role": ["weapon", "unsanctioned-agent", "target", "surface"],
    "agent-count": ["unknown", "none", "tool-only", "single", "swarm"],
    "human-role": ["in-the-loop", "on-the-loop", "autonomous"],
    "entry-point": ["phishing", "stolen-credentials", "compromised-supplier", "exposed-service", "insider", "unknown"],
    "product-category": ["vpn-remote-access", "firewall-network", "file-transfer", "email-server",
                         "collaboration", "web-server-app", "remote-management", "virtualisation",
                         "operating-system", "browser", "office-documents", "identity-access",
                         "backup-storage", "database", "developer-tools", "security-product",
                         "iot-ot", "ai-ml", "other"],
}

_PROPS_BY_CLASS: dict[str, list[str]] = {
    "Attack": ["rdfs:label", "cy:victim", "cy:attackedBy", "cy:directedBy", "cy:attackType",
               "cy:attackDate", "cy:listedDate", "cy:disclosureDate", "cy:discoveryDate",
               "cy:entryPoint", "cy:exploits", "cy:usedTechnique", "cy:partOf", "cy:laterReportedAs",
               "cy:recordsLeaked", "cy:downtimeDays", "cy:ransomDemandedUSD", "cy:ransomPaidUSD",
               "cy:aiRole", "cy:aiAgentCount", "cy:humanRole", "cy:swarmSign"],
    "Organisation": ["rdfs:label", "cy:nameMentioned", "cy:domain", "cy:country", "cy:sector",
                     "cy:sizeBand", "cy:parentOrganisation", "cy:isIndividual"],
    "AttackerGroup": ["rdfs:label", "cy:alias", "cy:mitreId", "cy:suspectedState", "cy:rebrandOf",
                      "cy:firstSeen", "cy:lastSeen", "cy:usesTechnique", "cy:usesSoftware", "cy:exploits"],
    "Campaign": ["rdfs:label", "cy:mitreId", "cy:firstSeen", "cy:lastSeen", "cy:attributedTo",
                 "cy:exploits", "cy:usesTechnique", "cy:usesSoftware", "cy:aiRole"],
    "Vulnerability": ["rdfs:label", "cy:cveId", "cy:affectsProduct", "cy:affectsPackage", "cy:knownExploitedSince",
                      "cy:usedInRansomware", "cy:publishedDate", "cy:cvssScore", "cy:cvssSeverity",
                      "cy:weakness", "cy:automatable", "cy:epssScore", "cy:epssPercentile"],
    "Product": ["rdfs:label", "cy:vendor", "cy:productCategory"],
    "Package": ["rdfs:label", "cy:purl", "cy:ecosystem", "cy:advisoryId", "cy:isMaliciousPackage"],
    "Technique": ["rdfs:label", "cy:mitreId", "cy:tactic", "cy:subTechniqueOf"],
    "Software": ["rdfs:label", "cy:mitreId", "cy:softwareKind", "cy:toolCategory"],
    "Mitigation": ["rdfs:label", "cy:mitreId", "cy:mitigates"],
    "Weakness": ["rdfs:label", "cy:cweId"],
    "Source": ["rdfs:label", "cy:sourceKind", "cy:url", "cy:licence"],
    "Claim": ["cy:source", "cy:evidenceGrade", "cy:speaker", "cy:quote", "cy:sourceRecord",
              "cy:rule", "cy:restsOn", "cy:retrieved"],
}

_KEY_SOURCE_IRIS: dict[str, str] = {
    "mitre-attack-enterprise": ns.source_iri("mitre-attack-enterprise"),
    "cisa-kev": ns.source_iri("cisa-kev"),
    "hhs-ocr-breach-portal": ns.source_iri("hhs-ocr-breach-portal"),
    "ransomware-live-groups": ns.source_iri("ransomware-live-groups"),
    "orca-ai-incident-archive": ns.source_iri("orca-ai-incident-archive"),
    "ai-agent-incidents": ns.source_iri("ai-agent-incidents"),
    "osv-advisories": ns.source_iri("osv-advisories"),
    "misp-galaxy-ransomware": ns.source_iri("misp-galaxy-ransomware"),
}

_LOZE_SUMMARY: dict[str, object] = {
    "namespace": ns.LOZE,
    "eventuality": ["Attack", "Campaign", "Technique"],
    "schematic_particular": ["Product", "Software", "Vulnerability", "Weakness", "Technique", "Mitigation", "Package"],
    "information_artefact": ["Software", "Mitigation", "Package"],
    "social": ["Organisation", "AttackerGroup"],
    "properties": {
        "cy:victim": "loze:hasAffected",
        "cy:attackedBy": "loze:hasAgent",
        "cy:usesSoftware": "loze:hasInstrument",
        "cy:partOf": "loze:isStageOf",
        "cy:firstSeen": "loze:fromTime",
        "cy:lastSeen": "loze:untilTime",
        "cy:rebrandOf": "loze:succeeds",
    },
    "note": "Unsanctioned AI agent swarms sit outside loze:Person and loze:Organisation (ADR 0045).",
}


def schema_summary(topic: str | None = None) -> dict:
    """Compact ontology and QLever layout reference (OptimusKG list_schema style)."""
    t = (topic or "").strip().lower()
    if t == "loze":
        return {"loze_alignment": _LOZE_SUMMARY}
    if t and t != "all":
        if t in _VOCABS:
            return {"scheme": t, "iri_pattern": f"<{ns.VOCAB}{t}/{{value}}>", "values": _VOCABS[t]}
        return {"error": f"unknown schema topic {topic!r}; choose 'all', 'loze', or one of {sorted(_VOCABS)}"}
    return {
        "prefixes": {
            "cy": ns.CY, "rdf": ns.RDF, "rdfs": ns.RDFS, "skos": ns.SKOS,
            "grade": f"{ns.VOCAB}evidence-grade/", "kind": f"{ns.VOCAB}source-kind/",
            "vocab": ns.VOCAB, "loze": ns.LOZE,
        },
        "classes": sorted(CLASSES),
        "properties_by_class": _PROPS_BY_CLASS,
        "loze_alignment": _LOZE_SUMMARY,
        "named_graph_layout": (
            "Each claimed statement sits in its own named graph: "
            "GRAPH ?c { ?s ?p ?o } ?c cy:evidenceGrade ?g ; cy:source ?src . "
            "OPTIONAL { ?c cy:speaker ?sp } OPTIONAL { ?c cy:quote ?q } OPTIONAL { ?c cy:rule ?rule } . "
            "Queries without GRAPH read the union of all graphs. "
            "Filter inferred facts with FILTER (?g != grade:inferred). "
            "Canonical attack date priority: cy:attackDate > cy:listedDate > cy:disclosureDate > cy:discoveryDate."
        ),
        "key_source_iris": _KEY_SOURCE_IRIS,
        "qlever_rules": [
            "Do not reuse a variable name as its own aggregate alias (for example, write (MIN(?_d) AS ?date) instead of aliasing ?date to ?date).",
            "Do not pass unbound OPTIONAL variables into SUM() or AVG(); compute each aggregate in its own OPTIONAL { { SELECT ... } } subquery.",
            "Match vocabulary values with full angle-bracket IRIs such as <https://taferh.github.io/cyberattack-dashboard/vocab/sector/healthcare>.",
        ],
        "vocabulary_schemes": sorted(_VOCABS),
    }


# ---------------------------------------------------------------- conflict adjudication & derivation audit (ADR 0047)

_DEFAULT_CONFLICT_PREDS = ("attackDate", "recordsLeaked", "ransomDemandedUSD", "attackedBy", "directedBy")
_NON_INFERRED_ORDER = ["confirmed", "attributed", "claimed", "speculative"]


def _weakest(grades: list[str | None], order: list[str] = GRADE_ORDER) -> str | None:
    known = [g for g in grades if g in order]
    if not known:
        return next((g for g in grades if g), None)
    return max(known, key=lambda g: order.index(g))


def _norm_pred(predicate: str) -> str:
    p = predicate.strip()
    if p.startswith(ns.CY):
        p = p.removeprefix(ns.CY)
    elif p.startswith("cy:"):
        p = p.removeprefix("cy:")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", p):
        raise ValueError(f"invalid predicate {predicate!r}")
    return p


def conflicts(execute: Execute, node: str | None = None, predicate: str | None = None, limit: int = 25) -> dict:
    """Find competing source claims on one entity or across the graph (ADR 0047)."""
    preds = (_norm_pred(predicate),) if predicate else _DEFAULT_CONFLICT_PREDS
    lim = max(1, min(100, int(limit)))
    pred_vals = " ".join(f"cy:{p}" for p in preds)

    def _grade_key(c: dict) -> tuple:
        g = c.get("grade") or ""
        return (GRADE_ORDER.index(g) if g in GRADE_ORDER else 9, c.get("source_label") or "", c.get("claim") or "")

    if node:
        n_iri = _check_iri(node, "node")
        rows = execute(PREFIXES + f"""SELECT ?p ?v ?vlabel ?claim ?grade ?speaker ?src ?slabel ?quote ?record WHERE {{
          VALUES ?p {{ {pred_vals} }}
          GRAPH ?claim {{ <{n_iri}> ?p ?v }}
          ?claim cy:evidenceGrade ?grade ; cy:source ?src .
          OPTIONAL {{ ?claim cy:speaker ?speaker }}
          OPTIONAL {{ ?claim cy:quote ?quote }}
          OPTIONAL {{ ?claim cy:sourceRecord ?record }}
          OPTIONAL {{ ?src rdfs:label ?slabel }}
          OPTIONAL {{ ?v rdfs:label ?vlabel }}
        }} LIMIT 500""")
        by_p: dict[str, dict[str, dict]] = defaultdict(dict)
        for r in rows:
            pl = r["p"].removeprefix(ns.CY)
            vv = r["v"]
            bucket = by_p[pl].setdefault(vv, {"value": vv, "label": r.get("vlabel") or None, "claims": []})
            bucket["claims"].append({
                "claim": r["claim"],
                "grade": r["grade"].rsplit("/", 1)[-1],
                "speaker": (r.get("speaker") or "").rsplit("/", 1)[-1] or None,
                "source": r["src"],
                "source_label": r.get("slabel") or None,
                "quote": (r.get("quote") or "")[:300] or None,
                "record": (r.get("record") or "")[:200] or None,
            })
        out_conflicts = []
        for pl, vals in sorted(by_p.items()):
            if len(vals) < 2:
                continue
            competing = []
            for entry in vals.values():
                entry["claims"].sort(key=_grade_key)
                entry["best_grade"] = entry["claims"][0]["grade"]
                competing.append(entry)
            competing.sort(key=lambda e: (GRADE_ORDER.index(e["best_grade"]) if e["best_grade"] in GRADE_ORDER else 9, e["value"]))
            out_conflicts.append({"predicate": pl, "distinct_values": len(competing), "values": competing})
        return {"node": n_iri, "conflicts": out_conflicts}

    summary_rows = execute(PREFIXES + f"""SELECT ?p (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
      VALUES ?p {{ {pred_vals} }}
      ?a a cy:Attack .
      GRAPH ?c1 {{ ?a ?p ?v1 }}
      GRAPH ?c2 {{ ?a ?p ?v2 }}
      FILTER (?v1 != ?v2)
    }} GROUP BY ?p ORDER BY DESC(?attacks)""")
    summary = [{"predicate": r["p"].removeprefix(ns.CY), "entities_with_disagreement": int(r["attacks"])} for r in summary_rows]

    sample_rows = execute(PREFIXES + f"""SELECT DISTINCT ?a ?p ?vname WHERE {{
      VALUES ?p {{ {pred_vals} }}
      ?a a cy:Attack .
      GRAPH ?c1 {{ ?a ?p ?v1 }}
      GRAPH ?c2 {{ ?a ?p ?v2 }}
      FILTER (STR(?v1) < STR(?v2))
      OPTIONAL {{ ?a cy:victim ?org . {{ ?org rdfs:label ?vname }} UNION {{ ?org cy:nameMentioned ?vname }} }}
    }} LIMIT {lim * 3}""")
    chosen: list[tuple[str, str, str | None]] = []
    seen_pairs: set[tuple[str, str]] = set()
    ordered_samples = sorted(sample_rows, key=lambda r: (0 if r.get("vname") else 1, r["p"], r["a"]))
    for r in ordered_samples:
        key = (r["a"], r["p"].removeprefix(ns.CY))
        if key in seen_pairs:
            continue
        seen_pairs.add(key)
        chosen.append((r["a"], key[1], r.get("vname") or None))
        if len(chosen) >= lim:
            break

    examples: list[dict] = []
    if chosen:
        ent_vals = " ".join(f"<{a}>" for a in sorted({a for a, _, _ in chosen}))
        detail_rows = execute(PREFIXES + f"""SELECT ?a ?p ?v ?vlabel ?claim ?grade ?speaker ?src ?slabel ?quote WHERE {{
          VALUES ?a {{ {ent_vals} }}
          VALUES ?p {{ {pred_vals} }}
          GRAPH ?claim {{ ?a ?p ?v }}
          ?claim cy:evidenceGrade ?grade ; cy:source ?src .
          OPTIONAL {{ ?claim cy:speaker ?speaker }}
          OPTIONAL {{ ?claim cy:quote ?quote }}
          OPTIONAL {{ ?src rdfs:label ?slabel }}
          OPTIONAL {{ ?v rdfs:label ?vlabel }}
        }} LIMIT 1000""")
        grouped: dict[tuple[str, str], dict[str, dict]] = defaultdict(dict)
        for r in detail_rows:
            key = (r["a"], r["p"].removeprefix(ns.CY))
            if key not in seen_pairs:
                continue
            bucket = grouped[key].setdefault(r["v"], {"value": r["v"], "label": r.get("vlabel") or None, "claims": []})
            bucket["claims"].append({
                "claim": r["claim"],
                "grade": r["grade"].rsplit("/", 1)[-1],
                "speaker": (r.get("speaker") or "").rsplit("/", 1)[-1] or None,
                "source_label": r.get("slabel") or None,
                "quote": (r.get("quote") or "")[:200] or None,
            })
        for a, pl, vname in chosen:
            vals = grouped.get((a, pl), {})
            if len(vals) < 2:
                continue
            comp = []
            for entry in vals.values():
                entry["claims"].sort(key=_grade_key)
                entry["best_grade"] = entry["claims"][0]["grade"]
                comp.append({"value": entry["value"], "label": entry["label"],
                             "best_grade": entry["best_grade"], "claims": entry["claims"][:3]})
            comp.sort(key=lambda e: (GRADE_ORDER.index(e["best_grade"]) if e["best_grade"] in GRADE_ORDER else 9, e["value"]))
            examples.append({"node": a, "victim": vname, "predicate": pl, "distinct_values": len(comp), "values": comp})
    return {"summary": summary, "examples": examples}


def _fetch_claims_meta(execute: Execute, claim_iris: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for i in range(0, len(claim_iris), 80):
        vals = " ".join(f"<{c}>" for c in claim_iris[i:i + 80])
        rows = execute(PREFIXES + f"""SELECT ?c ?s ?p ?o ?grade ?rule ?src ?slabel ?speaker ?quote ?rests WHERE {{
          VALUES ?c {{ {vals} }}
          OPTIONAL {{ GRAPH ?c {{ ?s ?p ?o }} }}
          OPTIONAL {{ ?c cy:evidenceGrade ?grade }}
          OPTIONAL {{ ?c cy:rule ?rule }}
          OPTIONAL {{ ?c cy:source ?src . OPTIONAL {{ ?src rdfs:label ?slabel }} }}
          OPTIONAL {{ ?c cy:speaker ?speaker }}
          OPTIONAL {{ ?c cy:quote ?quote }}
          OPTIONAL {{ ?c cy:restsOn ?rests }}
        }}""")
        for r in rows:
            c = r["c"]
            entry = out.setdefault(c, {
                "claim": c, "subject": r.get("s"), "predicate": r["p"].removeprefix(ns.CY) if r.get("p") else None,
                "object": r.get("o"), "grade": (r.get("grade") or "").rsplit("/", 1)[-1] or None,
                "rule": r.get("rule"), "source": r.get("src"), "source_label": r.get("slabel"),
                "speaker": (r.get("speaker") or "").rsplit("/", 1)[-1] or None,
                "quote": (r.get("quote") or "")[:300] or None, "rests_on": [],
            })
            if r.get("rests") and r["rests"] not in entry["rests_on"]:
                entry["rests_on"].append(r["rests"])
    return out


def _walk_premises(execute: Execute, roots: list[str], max_depth: int = 5) -> dict[str, dict]:
    all_meta: dict[str, dict] = {}
    frontier = sorted(set(roots))
    for _ in range(max_depth + 1):
        todo = [c for c in frontier if c not in all_meta]
        if not todo:
            break
        fetched = _fetch_claims_meta(execute, todo)
        all_meta.update(fetched)
        frontier = sorted({p for m in fetched.values() for p in m["rests_on"] if p not in all_meta})
    return all_meta


def _leaf_grades(root: str, meta: dict[str, dict]) -> list[str]:
    seen: set[str] = set()
    stack = [root]
    leaves: list[str] = []
    while stack:
        c = stack.pop()
        if c in seen:
            continue
        seen.add(c)
        m = meta.get(c)
        if not m:
            continue
        if m["rests_on"] and (m["grade"] == "inferred" or c == root):
            stack.extend(m["rests_on"])
        elif m["grade"] and m["grade"] != "inferred":
            leaves.append(m["grade"])
    return leaves


def audit_claim(execute: Execute, target: str | None = None, rule: str | None = None, limit: int = 25) -> dict:
    """Audit `cy:restsOn` premise chains of `cy:InferredFact` claims and report weakest premise grades (ADR 0047)."""
    lim = max(1, min(100, int(limit)))
    if not target or target.strip().lower() == "summary":
        rule_flt = f'FILTER (?rule = "{_esc(rule.strip())}")' if rule else ""
        sum_rows = execute(PREFIXES + f"""SELECT ?rule ?pg (COUNT(DISTINCT ?inf) AS ?inferred_claims) WHERE {{
          ?inf a cy:InferredFact ; cy:rule ?rule ; cy:restsOn ?prem .
          ?prem cy:evidenceGrade ?pg .
          {rule_flt}
        }} GROUP BY ?rule ?pg ORDER BY ?rule DESC(?inferred_claims)""")
        by_rule: dict[str, dict[str, int]] = defaultdict(dict)
        for r in sum_rows:
            by_rule[r["rule"]][r["pg"].rsplit("/", 1)[-1]] = int(r["inferred_claims"])
        sample_rows = execute(PREFIXES + f"""SELECT DISTINCT ?inf ?rule ?pg WHERE {{
          ?inf a cy:InferredFact ; cy:rule ?rule ; cy:restsOn ?prem .
          ?prem cy:evidenceGrade ?pg .
          VALUES ?pg {{ grade:speculative grade:claimed }}
          {rule_flt}
        }} LIMIT {lim * 3}""")
        picked = sorted(sample_rows, key=lambda r: (0 if r["pg"].endswith("/speculative") else 1, r["rule"], r["inf"]))
        roots: list[str] = []
        seen_roots: set[str] = set()
        for r in picked:
            if r["inf"] not in seen_roots:
                seen_roots.add(r["inf"])
                roots.append(r["inf"])
                if len(roots) >= lim:
                    break
        meta = _walk_premises(execute, roots, max_depth=3) if roots else {}
        examples = []
        for cid in roots:
            m = meta.get(cid)
            if not m:
                continue
            lgs = _leaf_grades(cid, meta)
            examples.append({
                "claim": cid, "rule": m["rule"], "subject": m["subject"], "predicate": m["predicate"],
                "object": m["object"], "weakest_premise_grade": _weakest(lgs, _NON_INFERRED_ORDER) or m["grade"],
                "premises": [meta[p] for p in m["rests_on"] if p in meta][:6],
            })
        return {
            "summary_by_rule": [{"rule": k, "by_premise_grade": v} for k, v in sorted(by_rule.items())],
            "weak_premise_examples": examples,
        }

    t_iri = _check_iri(target, "target")
    is_claim = bool(execute(PREFIXES + f"SELECT ?t WHERE {{ VALUES ?t {{ cy:Claim cy:InferredFact }} <{t_iri}> a ?t }} LIMIT 1"))
    if is_claim:
        meta = _walk_premises(execute, [t_iri], max_depth=5)
        lgs = _leaf_grades(t_iri, meta)
        return {
            "target": t_iri,
            "kind": "claim",
            "weakest_premise_grade": _weakest(lgs, _NON_INFERRED_ORDER) or (meta.get(t_iri) or {}).get("grade"),
            "root": meta.get(t_iri),
            "premises": [meta[k] for k in sorted(meta) if k != t_iri],
        }

    inf_rows = execute(PREFIXES + f"""SELECT DISTINCT ?inf WHERE {{
      {{ GRAPH ?inf {{ <{t_iri}> ?p ?o }} }}
      UNION
      {{ GRAPH ?inf {{ ?s ?p <{t_iri}> }} }}
      ?inf a cy:InferredFact .
    }} LIMIT {lim}""")
    roots = [r["inf"] for r in inf_rows]
    meta = _walk_premises(execute, roots, max_depth=5) if roots else {}
    out_items = []
    for cid in roots:
        m = meta.get(cid)
        if not m:
            continue
        lgs = _leaf_grades(cid, meta)
        out_items.append({
            "claim": cid, "rule": m["rule"], "subject": m["subject"], "predicate": m["predicate"],
            "object": m["object"], "weakest_premise_grade": _weakest(lgs, _NON_INFERRED_ORDER) or m["grade"],
            "premises": [meta[p] for p in m["rests_on"] if p in meta],
        })
    return {"target": t_iri, "kind": "entity", "inferred_facts": out_items}


# ---------------------------------------------------------------- connect (Prospector / OptimusKG, 1-5 hops)

_SKIP_PREDS = {ns.RDF_TYPE, ns.cy("source"), ns.cy("evidenceGrade"), ns.cy("speaker")}
_CORE_PATH_PREDS = (
    "victim", "victimRollUp", "parentOrganisation", "attackedBy", "rebrandOf", "exploits",
    "affectsProduct", "affectsPackage", "usesTechnique", "subTechniqueOf", "usesSoftware",
    "mitigates", "partOf", "attributedTo", "laterReportedAs", "aiRole", "sector",
    "productCategory", "weakness",
)


def _expand_frontier(
    execute: Execute,
    frontier: list[str],
    visited: set[str],
    max_frontier: int = 220,
) -> dict[str, list[tuple[str, str, str]]]:
    """Return {next_node: [(prev_node, direction, pred_iri), ...]} for one bidirectional BFS step."""
    core = " ".join(f"cy:{p}" for p in _CORE_PATH_PREDS)
    next_edges: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    non_attack: list[str] = []
    attacks: list[str] = []
    seen_next: set[str] = set()
    for i in range(0, len(frontier), 35):
        vals = " ".join(f"<{x}>" for x in frontier[i:i + 35])
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?x ?d ?p ?y WHERE {{
          VALUES ?x {{ {vals} }}
          VALUES ?p {{ {core} }}
          {{ ?x ?p ?y . BIND ("out" AS ?d) }}
          UNION
          {{ ?y ?p ?x . BIND ("in" AS ?d) }}
          FILTER (isIRI(?y) && ?y != ?x)
        }} LIMIT 1500""")
        for r in rows:
            y = r["y"]
            if y in visited:
                continue
            next_edges[y].append((r["x"], r["d"], r["p"]))
            if y not in seen_next:
                seen_next.add(y)
                if "/attack/" in y:
                    attacks.append(y)
                else:
                    non_attack.append(y)
    # Keep non-Attack schema/entity nodes ahead of high-degree Attack hubs so 4-5 hop paths do not starve.
    keep = set(non_attack[:max_frontier])
    rem = max_frontier - len(keep)
    if rem > 0:
        keep.update(attacks[:rem])
    return {k: next_edges[k] for k in keep}


def _reconstruct_edge_claims(execute: Execute, edges: list[tuple[str, str, str, str]]) -> dict[tuple[str, str, str, str], tuple[str, str]]:
    """Map (src, direction, pred_iri, dst) -> (best_claim_iri, best_grade) for winning path edges."""
    if not edges:
        return {}
    out: dict[tuple[str, str, str, str], tuple[str, str]] = {}
    for src, direction, pred, dst in edges:
        key = (src, direction, pred, dst)
        if key in out:
            continue
        pat = f"<{src}> <{pred}> <{dst}>" if direction == "out" else f"<{dst}> <{pred}> <{src}>"
        rows = execute(PREFIXES + f"""SELECT ?c ?g WHERE {{
          GRAPH ?c {{ {pat} }}
          ?c cy:evidenceGrade ?g .
        }} LIMIT 20""")
        if rows:
            ranked = sorted(
                ((r["c"], r["g"].rsplit("/", 1)[-1]) for r in rows),
                key=lambda x: GRADE_ORDER.index(x[1]) if x[1] in GRADE_ORDER else 9,
            )
            out[key] = ranked[0]
    return out


def connect(execute: Execute, source: str, target: str, max_hops: int = 5, max_paths: int = 5) -> dict:
    """Find shortest paths (1 to 5 hops) between two node IRIs with per-hop claim grades (ADR 0047)."""
    s_iri = _check_iri(source, "source")
    t_iri = _check_iri(target, "target")
    mh = max(1, min(5, int(max_hops)))
    mp = max(1, min(20, int(max_paths)))
    skip = ", ".join(f"<{p}>" for p in sorted(_SKIP_PREDS))
    paths: list[dict] = []
    hops = 0

    rows1 = execute(PREFIXES + f"""SELECT ?d1 ?p1 ?c1 ?g1 WHERE {{
      {{ GRAPH ?c1 {{ <{s_iri}> ?p1 <{t_iri}> }} BIND ("out" AS ?d1) }}
      UNION
      {{ GRAPH ?c1 {{ <{t_iri}> ?p1 <{s_iri}> }} BIND ("in" AS ?d1) }}
      ?c1 cy:evidenceGrade ?g1 .
      FILTER (?p1 NOT IN ({skip}))
    }} LIMIT {mp}""")
    if rows1:
        hops = 1
        paths = [{"steps": [{"from": s_iri, "direction": r["d1"], "predicate": r["p1"].removeprefix(ns.CY),
                             "to": t_iri, "grade": r["g1"].rsplit("/", 1)[-1], "claim": r["c1"]}]}
                 for r in rows1]
    elif mh >= 2:
        rows2 = execute(PREFIXES + f"""SELECT ?d1 ?p1 ?m1 ?c1 ?g1 ?d2 ?p2 ?c2 ?g2 WHERE {{
          {{ GRAPH ?c1 {{ <{s_iri}> ?p1 ?m1 }} BIND ("out" AS ?d1) }}
          UNION
          {{ GRAPH ?c1 {{ ?m1 ?p1 <{s_iri}> }} BIND ("in" AS ?d1) }}
          {{ GRAPH ?c2 {{ ?m1 ?p2 <{t_iri}> }} BIND ("out" AS ?d2) }}
          UNION
          {{ GRAPH ?c2 {{ <{t_iri}> ?p2 ?m1 }} BIND ("in" AS ?d2) }}
          ?c1 cy:evidenceGrade ?g1 . ?c2 cy:evidenceGrade ?g2 .
          FILTER (?m1 != <{s_iri}> && ?m1 != <{t_iri}> && isIRI(?m1))
          FILTER (?p1 NOT IN ({skip}) && ?p2 NOT IN ({skip}))
        }} LIMIT 25""")
        if rows2:
            hops = 2
            seen = set()
            for r in rows2:
                key = (r["d1"], r["p1"], r["m1"], r["d2"], r["p2"])
                if key in seen:
                    continue
                seen.add(key)
                paths.append({"steps": [
                    {"from": s_iri, "direction": r["d1"], "predicate": r["p1"].removeprefix(ns.CY),
                     "to": r["m1"], "grade": r["g1"].rsplit("/", 1)[-1], "claim": r["c1"]},
                    {"from": r["m1"], "direction": r["d2"], "predicate": r["p2"].removeprefix(ns.CY),
                     "to": t_iri, "grade": r["g2"].rsplit("/", 1)[-1], "claim": r["c2"]},
                ]})
                if len(paths) >= mp:
                    break
        elif mh >= 3:
            # Bidirectional BFS up to `mh` hops (default 5) over `_CORE_PATH_PREDS`.
            fwd_parent: dict[str, tuple[str, str, str] | None] = {s_iri: None}
            bwd_parent: dict[str, tuple[str, str, str] | None] = {t_iri: None}
            fwd_depth: dict[str, int] = {s_iri: 0}
            bwd_depth: dict[str, int] = {t_iri: 0}
            fwd_frontier = [s_iri]
            bwd_frontier = [t_iri]
            fwd_layers = 0
            bwd_layers = 0
            meets: list[tuple[int, str]] = []

            def _flip(d: str) -> str:
                return "in" if d == "out" else "out"

            def _trace_fwd(node: str) -> list[tuple[str, str, str, str]]:
                segs = []
                cur = node
                while fwd_parent[cur] is not None:
                    prev, d, p = fwd_parent[cur]  # type: ignore[misc]
                    segs.append((prev, d, p, cur))
                    cur = prev
                segs.reverse()
                return segs

            def _trace_bwd(node: str) -> list[tuple[str, str, str, str]]:
                segs = []
                cur = node
                while bwd_parent[cur] is not None:
                    nxt, d, p = bwd_parent[cur]  # type: ignore[misc]
                    segs.append((cur, _flip(d), p, nxt))
                    cur = nxt
                return segs

            while fwd_frontier and bwd_frontier and (fwd_layers + bwd_layers) < mh:
                expand_fwd = len(fwd_frontier) <= len(bwd_frontier)
                if expand_fwd:
                    step_edges = _expand_frontier(execute, fwd_frontier, set(fwd_parent))
                    fwd_layers += 1
                    new_front = []
                    for y, edgelist in sorted(step_edges.items()):
                        fwd_parent[y] = edgelist[0]
                        fwd_depth[y] = fwd_layers
                        new_front.append(y)
                        if y in bwd_parent:
                            total = fwd_layers + bwd_depth[y]
                            if total <= mh:
                                meets.append((total, y))
                    fwd_frontier = new_front
                else:
                    step_edges = _expand_frontier(execute, bwd_frontier, set(bwd_parent))
                    bwd_layers += 1
                    new_front = []
                    for y, edgelist in sorted(step_edges.items()):
                        bwd_parent[y] = edgelist[0]
                        bwd_depth[y] = bwd_layers
                        new_front.append(y)
                        if y in fwd_parent:
                            total = fwd_depth[y] + bwd_layers
                            if total <= mh:
                                meets.append((total, y))
                    bwd_frontier = new_front
                if meets:
                    min_found = min(d for d, _ in meets)
                    if min_found <= fwd_layers + bwd_layers:
                        break

            if meets:
                meets.sort(key=lambda x: (x[0], x[1]))
                min_h = meets[0][0]
                raw_paths: list[list[tuple[str, str, str, str]]] = []
                seen_seqs: set[tuple] = set()
                for dist, mid in meets:
                    if dist > min_h + 1:
                        continue
                    seq = _trace_fwd(mid) + _trace_bwd(mid)
                    nodes_on_path = [seq[0][0]] + [s[3] for s in seq]
                    if len(nodes_on_path) != len(set(nodes_on_path)):
                        continue
                    key = tuple(seq)
                    if key in seen_seqs:
                        continue
                    seen_seqs.add(key)
                    raw_paths.append(seq)
                    if len(raw_paths) >= mp:
                        break
                if raw_paths:
                    hops = min(len(p) for p in raw_paths)
                    edge_claims = _reconstruct_edge_claims(execute, [st for p in raw_paths for st in p])
                    for seq in raw_paths:
                        steps = []
                        for u, d, pred, v in seq:
                            cid, gr = edge_claims.get((u, d, pred, v), (None, None))
                            steps.append({
                                "from": u, "direction": d, "predicate": pred.removeprefix(ns.CY),
                                "to": v, "grade": gr, "claim": cid,
                            })
                        paths.append({"steps": steps})

    iris = sorted({s_iri, t_iri} | {st[k] for p in paths for st in p["steps"] for k in ("from", "to")})
    lbls: dict[str, list[str]] = defaultdict(list)
    if iris:
        for r in execute(labels_query(iris[:100])):
            lbls[r["n"]].append(r["name"])
    for p in paths:
        for st in p["steps"]:
            st["from_name"] = lbls[st["from"]][0] if lbls.get(st["from"]) else None
            st["to_name"] = lbls[st["to"]][0] if lbls.get(st["to"]) else None
        p["weakest_grade"] = _weakest([st.get("grade") for st in p["steps"]])
    return {"source": s_iri, "source_name": lbls[s_iri][0] if lbls.get(s_iri) else None,
            "target": t_iri, "target_name": lbls[t_iri][0] if lbls.get(t_iri) else None,
            "hops": hops, "paths": paths[:mp]}


# ---------------------------------------------------------------- read-only SPARQL (SPINACH)

_FORBIDDEN_SPARQL = re.compile(
    r"\b(INSERT|DELETE|LOAD|CLEAR|DROP|CREATE|COPY|MOVE|ADD|SERVICE|CONSTRUCT|DESCRIBE|UPDATE)\b",
    re.I,
)
_STD_PREFIXES = {
    "cy": ns.CY, "rdf": ns.RDF, "rdfs": ns.RDFS, "skos": ns.SKOS,
    "grade": f"{ns.VOCAB}evidence-grade/", "kind": f"{ns.VOCAB}source-kind/",
    "vocab": ns.VOCAB, "loze": ns.LOZE,
}


def _strip_comments_and_strings(query: str) -> str:
    out = re.sub(r"#[^\n]*", " ", query)
    out = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'', '""', out)
    out = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', out)
    return out


def run_sparql(execute: Execute, query: str, max_rows: int = 100) -> dict:
    """Validate and execute a read-only SELECT or ASK SPARQL query (SPINACH execute_sparql style)."""
    if not isinstance(query, str) or not query.strip():
        raise ValueError("sparql query must be a non-empty string")
    cleaned = _strip_comments_and_strings(query)
    if _FORBIDDEN_SPARQL.search(cleaned):
        raise ValueError("only read-only SELECT or ASK SPARQL queries without SERVICE are allowed")
    lead = re.sub(r"^\s*(?:(?:PREFIX\s+[\w.-]*:\s*<[^>]*>|BASE\s+<[^>]*>)\s*)*", "", cleaned, flags=re.I)
    m = re.match(r"^(SELECT|ASK)\b", lead, re.I)
    if not m:
        raise ValueError("query must start with SELECT or ASK (after optional PREFIX/BASE declarations)")
    kind = m.group(1).upper()

    declared = {p.lower() for p in re.findall(r"\bPREFIX\s+([\w.-]*):", cleaned, re.I)}
    add_prefixes = "".join(f"PREFIX {k}: <{v}>\n" for k, v in _STD_PREFIXES.items() if k not in declared)
    full_query = add_prefixes + query.strip()
    if kind == "SELECT" and not re.search(r"\bLIMIT\s+\d+\b", cleaned, re.I):
        full_query = f"{full_query}\nLIMIT {int(max_rows)}"
    rows = execute(full_query)
    return {"rows": rows[:max_rows], "row_count": len(rows), "truncated": kind == "SELECT" and len(rows) >= max_rows}
