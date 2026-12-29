"""Whole-graph checks as SPARQL queries (the SHACL shapes, restated for the loaded graph).

pySHACL is too slow for the full graph (about 160 s for 20,000 claims), so the full graph is checked
here, with one query per rule, on the QLever index (ADR 0019, ADR 0020) after each rebuild. Each query
returns violations as ?focus and ?detail; an empty result passes. SHACL itself still runs on each
converter's output and on a random sample of the full graph (`validate --sample`).

The queries assume the QLever layout: plain statements and the ontology in their own graphs, each
claimed statement in the claim's graph, claim provenance in the claims-metadata graph. Queries without
GRAPH read the union of all graphs (pinned by tests/test_checks.py and the QLever test).
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from dataclasses import dataclass

from . import ns

PREFIXES = f"""PREFIX cy: <{ns.CY}>
PREFIX rdf: <{ns.RDF}>
PREFIX rdfs: <{ns.RDFS}>
PREFIX skos: <{ns.SKOS}>
PREFIX grade: <{ns.VOCAB}evidence-grade/>
PREFIX kind: <{ns.VOCAB}source-kind/>
PREFIX vocab: <{ns.VOCAB}>
PREFIX loze: <{ns.LOZE}>
"""


@dataclass(frozen=True)
class Check:
    name: str
    rule: str  # what must hold, with the ADR
    query: str  # SELECT ?focus ?detail ... (violations)


def _vocab_check(name: str, prop: str, scheme: str) -> Check:
    return Check(
        name, f"cy:{prop} values come from vocab:{scheme}",
        f"""SELECT ?focus ?detail WHERE {{
  ?focus cy:{prop} ?detail .
  FILTER NOT EXISTS {{ ?detail skos:inScheme <{ns.VOCAB}{scheme}> }}
}}""")


CHECKS: list[Check] = [
    Check("claim-source", "a claim has exactly one source, described as a cy:Source (ADR 0012)", """
SELECT ?focus (COUNT(DISTINCT ?s) AS ?detail) WHERE {
  VALUES ?ct { cy:Claim cy:InferredFact } ?focus a ?ct . OPTIONAL { ?focus cy:source ?s . ?s a cy:Source }
} GROUP BY ?focus HAVING (COUNT(DISTINCT ?s) != 1)"""),
    Check("claim-grade", "a claim has exactly one evidence grade from the list (ADR 0006)", """
SELECT ?focus (COUNT(DISTINCT ?g) AS ?detail) WHERE {
  VALUES ?ct { cy:Claim cy:InferredFact } ?focus a ?ct . OPTIONAL { ?focus cy:evidenceGrade ?g . ?g skos:inScheme vocab:evidence-grade }
} GROUP BY ?focus HAVING (COUNT(DISTINCT ?g) != 1)"""),
    Check("claim-extractor", "a claim names its extractor (ADR 0012)", """
SELECT ?focus ?detail WHERE {
  VALUES ?ct { cy:Claim cy:InferredFact } ?focus a ?ct . FILTER NOT EXISTS { ?focus cy:extractor ?e } BIND("no extractor" AS ?detail)
}"""),
    Check("claim-evidence", "a claim has a quote or a source record (ADR 0012)", """
SELECT ?focus ?detail WHERE {
  VALUES ?ct { cy:Claim cy:InferredFact } ?focus a ?ct .
  FILTER NOT EXISTS { ?focus cy:quote ?q } FILTER NOT EXISTS { ?focus cy:sourceRecord ?r }
  BIND("no quote or record" AS ?detail)
}"""),
    Check("claim-graph", "each claim's statement is in the claim's own graph (ADR 0020)", """
SELECT ?focus ?detail WHERE {
  VALUES ?ct { cy:Claim cy:InferredFact } ?focus a ?ct . FILTER NOT EXISTS { GRAPH ?focus { ?s ?p ?o } } BIND("empty claim graph" AS ?detail)
}"""),
    Check("no-leak-links", "no source record or URL points at a leak site (ADR 0021)", """
SELECT ?focus ?detail WHERE {
  { ?focus cy:sourceRecord ?detail } UNION { ?focus cy:url ?detail }
  FILTER (CONTAINS(LCASE(STR(?detail)), ".onion"))
}"""),
    Check("leak-site-grade", "a leak-site tracker claim is never confirmed or attributed (ADR 0021)", """
SELECT ?focus ?detail WHERE {
  ?focus cy:source ?s ; cy:evidenceGrade ?detail . ?s cy:sourceKind kind:leak-site-tracker .
  FILTER (?detail = grade:confirmed || ?detail = grade:attributed)
}"""),
    Check("inferred-fact", "an inferred fact has a rule, rests on claims, and is graded inferred (ADR 0017)", """
SELECT ?focus ?detail WHERE {
  ?focus a cy:InferredFact .
  { FILTER NOT EXISTS { ?focus cy:rule ?r } BIND("no rule" AS ?detail) }
  UNION { FILTER NOT EXISTS { ?focus cy:restsOn ?c } BIND("rests on nothing" AS ?detail) }
  UNION { ?focus cy:evidenceGrade ?g FILTER (?g != grade:inferred) BIND(?g AS ?detail) }
}"""),
    Check("source", "a source has a label and one source kind (ADR 0023)", """
SELECT ?focus ?detail WHERE {
  ?focus a cy:Source .
  { FILTER NOT EXISTS { ?focus rdfs:label ?l } BIND("no label" AS ?detail) }
  UNION { FILTER NOT EXISTS { ?focus cy:sourceKind ?k } BIND("no source kind" AS ?detail) }
}"""),
    Check("attack-victim", "an attack has a victim organisation (ADR 0007)", """
SELECT ?focus ?detail WHERE {
  ?focus a cy:Attack .
  FILTER NOT EXISTS { ?focus cy:victim ?v . ?v a cy:Organisation } BIND("no victim organisation" AS ?detail)
}"""),
    Check("identifiers", "countries, domains, ATT&CK and CVE identifiers are well formed", """
SELECT ?focus ?detail WHERE {
  { ?focus cy:country ?detail FILTER (!REGEX(STR(?detail), "^[A-Z]{2}$")) }
  UNION { ?focus cy:domain ?detail FILTER (!REGEX(STR(?detail), "^[a-z0-9-]+(\\\\.[a-z0-9-]+)+$")) }
  UNION { ?focus a cy:AttackerGroup ; cy:mitreId ?detail FILTER (!REGEX(STR(?detail), "^G[0-9]{4}$")) }
  UNION { ?focus a cy:Technique ; cy:mitreId ?detail FILTER (!REGEX(STR(?detail), "^(T[0-9]{4}(\\\\.[0-9]{3})?|AML\\\\.T[0-9]{4}(\\\\.[0-9]{3})?)$")) }
  UNION { ?focus cy:cveId ?detail FILTER (!REGEX(STR(?detail), "^CVE-[0-9]{4}-[0-9]{4,}$")) }
}"""),
    _vocab_check("attack-type", "attackType", "attack-type"),
    _vocab_check("sector", "sector", "sector"),
    _vocab_check("speaker", "speaker", "speaker"),
    _vocab_check("source-kind", "sourceKind", "source-kind"),
    _vocab_check("entry-point", "entryPoint", "entry-point"),
    _vocab_check("ai-role", "aiRole", "ai-role"),
    Check("package", "a package has a label, ecosystem and well-formed purl (ADR 0047)", """
SELECT ?focus ?detail WHERE {
  ?focus a cy:Package .
  { FILTER NOT EXISTS { ?focus rdfs:label ?l } BIND("no label" AS ?detail) }
  UNION { FILTER NOT EXISTS { ?focus cy:ecosystem ?e } BIND("no ecosystem" AS ?detail) }
  UNION { FILTER NOT EXISTS { ?focus cy:purl ?p } BIND("no purl" AS ?detail) }
  UNION { ?focus cy:purl ?detail FILTER (!REGEX(STR(?detail), "^pkg:[a-z0-9+.-]+/.+")) }
}"""),
]


def sparql_endpoint(url: str, query: str, timeout: float = 600) -> list[dict[str, str]]:
    """Run a SELECT on a SPARQL endpoint (QLever) and return rows as {var: value}."""
    import urllib.error
    data = urllib.parse.urlencode({"query": query}).encode()
    req = urllib.request.Request(url, data=data, headers={
        "Accept": "application/sparql-results+json",
        "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            res = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace").strip()[:600]
        except Exception:
            body = ""
        raise RuntimeError(f"SPARQL HTTP {e.code}: {body or e.reason}") from e
    if "boolean" in res:
        return [{"boolean": str(res["boolean"]).lower()}]
    return [{k: v["value"] for k, v in b.items()} for b in res["results"]["bindings"]]


def run(execute, limit: int = 20) -> list[tuple[Check, list[dict[str, str]]]]:
    """Run every check with `execute(query) -> rows`. Returns (check, violations) per check."""
    out = []
    for c in CHECKS:
        out.append((c, execute(PREFIXES + c.query + f"\nLIMIT {limit}")))
    return out
