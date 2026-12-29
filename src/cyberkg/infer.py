"""Inferred facts (ADR 0017): rules kept in this repository, run as SPARQL on the loaded graph.

Each rule is a SELECT that returns the premises with the claims they come from; Python turns every
result into an inferred fact: its own claim, graded 'inferred', naming the rule and the claims it rests on.
The output is a normal N-Triples 1.2 file, loaded with the rest on the next rebuild.

Rules:
- `rollup-parent` (roll-up): an attack on an organisation with a parent also rolls up to the parent
  (cy:victimRollUp), so counts can be shown per parent. Never a second victim.
- `campaign-cve-group` (candidate link): attacks by the same group exploiting the same vulnerability,
  each within 30 days of the previous one, are proposed as one campaign. Shown as a proposal until a source or a
  reviewer confirms it.
- `campaign-cve-wave` (candidate link): 2 or more attacks exploiting the same stated vulnerability within
  30 days, when not already grouped by `campaign-cve-group`.
- `campaign-group-sector` (candidate link): 3 or more attacks by the same stated attacker group against
  distinct victims in the same sector and country within 14 days, when not already grouped by `campaign-cve-group`.
- `group-exploits-cve` (candidate link, ADR 0036): an attack by a group that a source says exploits a CVE, dated
  from the CVE's publication (or, without one, its addition to KEV) to two years after, possibly went through
  that CVE (cy:exploits, graded inferred). Speculative group claims are not used.
- `claim-later-reported` (candidate link, ADR 0036): a leak-site claim against an organisation that the
  organisation itself reports to a regulator from 60 days before to 365 days after the listing is probably the
  same incident (cy:laterReportedAs). Each claim and each report is paired at most once, nearest first.

Attacker identity is never inferred (ADR 0017). Group aliases are folded by the merge step (ADR 0011),
where every fold is recorded.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from datetime import date

from . import ns
from .checks import PREFIXES
from .model import IRI, Batch, Claim, date_lit
from .sources import Source

Execute = Callable[[str], list[dict[str, str]]]
CAMPAIGN_WINDOW_DAYS = 30
GROUP_SECTOR_WINDOW_DAYS = 14
GROUP_SECTOR_MIN_ATTACKS = 3
EXTRACTOR = "rules:infer@0.1"

RULES = Source("pipeline-rules", "Rules of the cyberattacks-kg pipeline", "pipeline-rule",
               "https://github.com/taferh/cyberattacks-kg/blob/main/src/cyberkg/infer.py", "code: see repository")

ROLLUP = PREFIXES + """SELECT ?a ?parent (SAMPLE(?c1) AS ?victimClaim) (SAMPLE(?c2) AS ?parentClaim) WHERE {
  GRAPH ?c1 { ?a cy:victim ?v }
  GRAPH ?c2 { ?v cy:parentOrganisation ?parent }
  ?c1 cy:evidenceGrade ?g1 . ?c2 cy:evidenceGrade ?g2 .
  FILTER (?g1 != grade:inferred && ?g2 != grade:inferred && ?parent != ?v)
} GROUP BY ?a ?parent"""

CAMPAIGN = PREFIXES + """SELECT ?group ?vuln ?a (MIN(?date) AS ?first) (SAMPLE(?cg) AS ?groupClaim)
       (SAMPLE(?cv) AS ?vulnClaim) (SAMPLE(?cveId) AS ?cve) (SAMPLE(?gl) AS ?groupLabel) WHERE {
  GRAPH ?cg { ?a cy:attackedBy ?group }
  GRAPH ?cv { ?a cy:exploits ?vuln }
  ?a cy:attackDate|cy:discoveryDate|cy:listedDate|cy:disclosureDate ?date .
  ?cg cy:evidenceGrade ?gg . ?cv cy:evidenceGrade ?gv .
  FILTER (?gg != grade:inferred && ?gv != grade:inferred)
  OPTIONAL { ?vuln cy:cveId ?cveId } OPTIONAL { ?group rdfs:label ?gl }
} GROUP BY ?group ?vuln ?a"""

CAMPAIGN_CVE_WAVE = PREFIXES + """SELECT ?vuln ?a (MIN(?date) AS ?first) (SAMPLE(?cv) AS ?vulnClaim)
       (SAMPLE(?cveId) AS ?cve) WHERE {
  GRAPH ?cv { ?a cy:exploits ?vuln }
  ?a cy:attackDate|cy:discoveryDate|cy:listedDate|cy:disclosureDate ?date .
  ?cv cy:evidenceGrade ?gv .
  FILTER (?gv != grade:inferred && ?gv != grade:speculative)
  OPTIONAL { ?vuln cy:cveId ?cveId }
} GROUP BY ?vuln ?a"""

CAMPAIGN_GROUP_ATTACKS = PREFIXES + """SELECT ?a ?group (MIN(?date) AS ?first)
       (SAMPLE(?cg) AS ?groupClaim) (SAMPLE(?gl) AS ?groupLabel) WHERE {
  GRAPH ?cg { ?a cy:attackedBy ?group }
  ?cg cy:evidenceGrade ?gg .
  FILTER (?gg != grade:inferred && ?gg != grade:speculative)
  ?a cy:attackDate|cy:discoveryDate|cy:listedDate|cy:disclosureDate ?date .
  OPTIONAL { ?group rdfs:label ?gl }
} GROUP BY ?a ?group"""

CAMPAIGN_ATTACK_VICTIM = PREFIXES + """SELECT ?a ?v (SAMPLE(?cv) AS ?victimClaim) WHERE {
  GRAPH ?cv { ?a cy:victim ?v }
  ?cv cy:evidenceGrade ?gv .
  FILTER (?gv != grade:inferred)
} GROUP BY ?a ?v"""

CAMPAIGN_ORG_SECTOR = PREFIXES + """SELECT ?v ?sector (SAMPLE(?cs) AS ?sectorClaim) (SAMPLE(?sl) AS ?sectorLabel) WHERE {
  GRAPH ?cs { ?v cy:sector ?sector }
  ?cs cy:evidenceGrade ?gs .
  FILTER (?gs != grade:inferred)
  OPTIONAL { ?sector skos:prefLabel ?sl FILTER (LANG(?sl) = "en") }
} GROUP BY ?v ?sector"""

CAMPAIGN_ORG_COUNTRY = PREFIXES + """SELECT ?v ?country (SAMPLE(?cc) AS ?countryClaim) WHERE {
  GRAPH ?cc { ?v cy:country ?country }
  ?cc cy:evidenceGrade ?gc .
  FILTER (?gc != grade:inferred)
} GROUP BY ?v ?country"""


GROUP_CVE_WINDOW_DAYS = 730
GROUP_CVE = PREFIXES + """SELECT ?a ?vuln (SAMPLE(?cg) AS ?groupClaim) (SAMPLE(?ce) AS ?vulnClaim) (MIN(?date) AS ?first)
       (MIN(?pub) AS ?published) (MIN(?kev) AS ?known) WHERE {
  GRAPH ?cg { ?a cy:attackedBy ?group }
  GRAPH ?ce { ?group cy:exploits ?vuln }
  ?cg cy:evidenceGrade ?gg . ?ce cy:evidenceGrade ?ge .
  FILTER (?gg != grade:inferred && ?ge != grade:inferred && ?ge != grade:speculative)
  ?a cy:attackDate|cy:discoveryDate|cy:listedDate|cy:disclosureDate ?date .
  OPTIONAL { ?vuln cy:publishedDate ?pub } OPTIONAL { ?vuln cy:knownExploitedSince ?kev }
} GROUP BY ?a ?vuln"""

REPORT_BEFORE_DAYS, REPORT_AFTER_DAYS = 60, 365
LATER_REPORTED = PREFIXES + """SELECT ?leak ?report (SAMPLE(?cl) AS ?leakClaim) (SAMPLE(?cr) AS ?reportClaim)
       (MIN(?ld) AS ?listed) (MIN(?rd) AS ?reported) WHERE {
  GRAPH ?cl { ?leak cy:victim ?org }
  ?cl cy:source ?sl . ?sl cy:sourceKind kind:leak-site-tracker .
  GRAPH ?cr { ?report cy:victim ?org }
  ?cr cy:source ?sr . ?sr cy:sourceKind kind:regulator-notice .
  FILTER (?leak != ?report)
  ?leak cy:listedDate ?ld . ?report cy:disclosureDate ?rd .
} GROUP BY ?leak ?report"""


GROUP_ACTIVE_PERIOD = PREFIXES + """SELECT ?group ?a ?date ?cg ?cd WHERE {
  GRAPH ?cg { ?a cy:attackedBy ?group }
  ?cg cy:evidenceGrade ?gg .
  FILTER (?gg != grade:inferred)
  VALUES ?dp { cy:attackDate cy:listedDate cy:disclosureDate cy:discoveryDate }
  GRAPH ?cd { ?a ?dp ?date }
  ?cd cy:evidenceGrade ?gd .
  FILTER (?gd != grade:inferred)
}"""


def _d(text: str) -> date:
    return date.fromisoformat(text[:10])


def _cluster(rows: list[dict], window_days: int) -> list[list[dict]]:
    rows = sorted(rows, key=lambda r: (r["first"], r["a"]))
    clusters: list[list[dict]] = []
    for r in rows:
        if clusters and (_d(r["first"]) - _d(clusters[-1][-1]["first"])).days <= window_days:
            clusters[-1].append(r)
        else:
            clusters.append([r])
    return clusters


def run(execute: Execute, retrieved: str | None = None) -> tuple[Batch, dict[str, int]]:
    b = Batch()
    RULES.describe(b)
    stats: dict[str, int] = defaultdict(int)

    def infer(s: IRI, p: str, o, rule: str, rests_on: list[str]) -> None:
        b.claim(Claim(s, IRI(ns.cy(p)), o, RULES.iri, "inferred", EXTRACTOR, record=f"rule:{rule}",
                      retrieved=retrieved, rule=rule, rests_on=tuple(sorted(set(rests_on)))))
        stats[rule] += 1

    for r in execute(ROLLUP):
        infer(IRI(r["a"]), "victimRollUp", IRI(r["parent"]), "rollup-parent", [r["victimClaim"], r["parentClaim"]])

    cve_group_covered: set[str] = set()
    by_pair: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN):
        by_pair[(r["group"], r["vuln"])].append(r)
    for (group, vuln), rs in sorted(by_pair.items()):
        for cl in _cluster(rs, CAMPAIGN_WINDOW_DAYS):
            if len(cl) < 2:
                continue
            first = cl[0]
            camp = IRI(ns.ID + "campaign/" + ns.short_hash(group, vuln, first["a"]))
            b.typed(camp, "Campaign")
            label = f"Proposed campaign: {first.get('groupLabel') or 'one group'} exploiting {first.get('cve') or 'one vulnerability'}, from {first['first'][:7]}"
            b.label(camp, label)
            for r in cl:
                cve_group_covered.add(r["a"])
                infer(IRI(r["a"]), "partOf", camp, "campaign-cve-group", [r["groupClaim"], r["vulnClaim"]])
            stats["campaigns proposed"] += 1

    by_vuln: dict[str, list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN_CVE_WAVE):
        by_vuln[r["vuln"]].append(r)
    for vuln, rs in sorted(by_vuln.items()):
        for cl in _cluster(rs, CAMPAIGN_WINDOW_DAYS):
            if len(cl) < 2 or all(r["a"] in cve_group_covered for r in cl):
                continue
            first = cl[0]
            camp = IRI(ns.ID + "campaign/" + ns.short_hash("cve-wave", vuln, first["a"]))
            b.typed(camp, "Campaign")
            label = f"Proposed campaign: exploitation wave of {first.get('cve') or 'one vulnerability'}, from {first['first'][:7]}"
            b.label(camp, label)
            for r in cl:
                infer(IRI(r["a"]), "partOf", camp, "campaign-cve-wave", [r["vulnClaim"]])
            stats["campaigns proposed"] += 1

    attack_victim: dict[str, list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN_ATTACK_VICTIM):
        attack_victim[r["a"]].append(r)
    org_sector: dict[str, list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN_ORG_SECTOR):
        org_sector[r["v"]].append(r)
    org_country: dict[str, list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN_ORG_COUNTRY):
        org_country[r["v"]].append(r)

    by_gs: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for r in execute(CAMPAIGN_GROUP_ATTACKS):
        for vr in attack_victim.get(r["a"], ()):
            v = vr["v"]
            secs = org_sector.get(v)
            ccs = org_country.get(v)
            if not (secs and ccs):
                continue
            for sr in secs:
                for cr in ccs:
                    by_gs[(r["group"], sr["sector"], cr["country"])].append({
                        **r, "v": v, "victimClaim": vr["victimClaim"],
                        "sectorClaim": sr["sectorClaim"], "sectorLabel": sr.get("sectorLabel"),
                        "countryClaim": cr["countryClaim"],
                    })
    for (group, sector, country), rs in sorted(by_gs.items()):
        for cl in _cluster(rs, GROUP_SECTOR_WINDOW_DAYS):
            distinct_victims = {r["v"] for r in cl}
            if len(distinct_victims) < GROUP_SECTOR_MIN_ATTACKS or all(r["a"] in cve_group_covered for r in cl):
                continue
            first = cl[0]
            camp = IRI(ns.ID + "campaign/" + ns.short_hash("group-sector", group, sector, country, first["a"]))
            b.typed(camp, "Campaign")
            sec_name = first.get("sectorLabel") or sector.rsplit("/", 1)[-1]
            label = f"Proposed campaign: {first.get('groupLabel') or 'one group'} targeting {sec_name} in {country}, from {first['first'][:7]}"
            b.label(camp, label)
            for r in cl:
                infer(IRI(r["a"]), "partOf", camp, "campaign-group-sector",
                      [r["groupClaim"], r["victimClaim"], r["sectorClaim"], r["countryClaim"]])
            stats["campaigns proposed"] += 1

    for r in execute(GROUP_CVE):
        since = r.get("published") or r.get("known")
        if not since or not r.get("first"):
            continue
        gap = (_d(r["first"]) - _d(since)).days
        if 0 <= gap <= GROUP_CVE_WINDOW_DAYS:
            infer(IRI(r["a"]), "exploits", IRI(r["vuln"]), "group-exploits-cve", [r["groupClaim"], r["vulnClaim"]])

    pairs = []
    for r in execute(LATER_REPORTED):
        gap = (_d(r["reported"]) - _d(r["listed"])).days
        if -REPORT_BEFORE_DAYS <= gap <= REPORT_AFTER_DAYS:
            pairs.append((abs(gap), r["leak"], r["report"], r))
    used: set[str] = set()
    for _, leak, report, r in sorted(pairs):
        if leak in used or report in used:
            continue
        used.update((leak, report))
        infer(IRI(leak), "laterReportedAs", IRI(report), "claim-later-reported", [r["leakClaim"], r["reportClaim"]])

    earliest: dict[str, tuple[str, str, str]] = {}
    latest: dict[str, tuple[str, str, str]] = {}
    for r in execute(GROUP_ACTIVE_PERIOD):
        grp = r["group"]
        day = r["date"][:10]
        if len(day) != 10:
            continue
        entry = (day, r["cg"], r["cd"])
        if grp not in earliest or day < earliest[grp][0]:
            earliest[grp] = entry
        if grp not in latest or day > latest[grp][0]:
            latest[grp] = entry
    for grp in sorted(earliest):
        first_day, cg1, cd1 = earliest[grp]
        last_day, cg2, cd2 = latest[grp]
        infer(IRI(grp), "firstSeen", date_lit(first_day), "group-active-period", [cg1, cd1])
        infer(IRI(grp), "lastSeen", date_lit(last_day), "group-active-period", [cg2, cd2])

    return b, dict(stats)
