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

NAME_PROPS = ("rdfs:label", "cy:alias", "cy:nameMentioned", "cy:cveId", "cy:mitreId", "cy:cweId", "cy:vendor", "skos:prefLabel")
CLASSES = {"Attack", "Campaign", "AttackerGroup", "Technique", "Vulnerability", "Product", "Organisation", "Source",
           "Software", "Mitigation", "Weakness"}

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


def _group_attacks(group, from_year=None, to_year=None, limit=50, sector=None) -> str:
    g = _check_iri(group, "group")
    sec = f"?attack cy:victim ?v . ?v cy:sector <{ns.vocab('sector', sector)}> ." if sector else ""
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
  {f"?a cy:victim ?v . ?v cy:sector <{ns.vocab('sector', sector)}> ." if sector else ""}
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
    "impact_by_sector": lambda from_year=None, to_year=None: f"""
SELECT ?sector (COUNT(DISTINCT ?a) AS ?attacks) (SUM(?records) AS ?records_leaked) (AVG(?down) AS ?average_downtime_days)
       (MAX(?ransom) AS ?largest_ransom_demand_usd) WHERE {{
  {{ SELECT ?a (MAX(?r) AS ?records) (MAX(?d) AS ?down) (MAX(?rn) AS ?ransom) WHERE {{
    {_attack_date("?a", "?date")} {_years(from_year, to_year)}
    OPTIONAL {{ ?a cy:recordsLeaked ?r }} OPTIONAL {{ ?a cy:downtimeDays ?d }} OPTIONAL {{ ?a cy:ransomDemandedUSD ?rn }}
  }} GROUP BY ?a }}
  ?a cy:victim ?v . ?v cy:sector ?sector .
}} GROUP BY ?sector ORDER BY DESC(?attacks)""",
    "techniques_by_attack_type": lambda attack_type="encryption", limit=10: f"""
SELECT ?technique (SAMPLE(?label) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
  ?a cy:attackType <{ns.vocab('attack-type', attack_type)}> ; cy:usedTechnique ?technique .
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
}


def count_query(name: str, **params) -> str:
    if name not in COUNTS:
        raise ValueError(f"unknown count {name!r}; one of {sorted(COUNTS)}")
    return PREFIXES + COUNTS[name](**params)


def count(execute: Execute, name: str, **params) -> list[dict[str, str]]:
    return execute(count_query(name, **params))
