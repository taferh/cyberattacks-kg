"""Ground-truth answers for eval/questions.json and reproducible extraction/merge audit samples.

    python -m cyberkg audit --work data --endpoint http://localhost:7001 --out eval-out/audit \
        --private-out private-out/audit --sample 30 --seed 42

Safety rules (ADR 0021, ADR 0023):
- Output written to `--out` contains NO full copyrighted news article texts: only fair-use leads
  (<= 350 chars), verified quotes (<= 300 chars), local quote windows (<= 250 chars), and aggregate
  recall signals (character length, CVE IDs mentioned, presence of AI terms).
- Victims flagged `cy:isIndividual` or matching `publish.looks_like_person` and any `.onion`/`.i2p`
  strings are excluded from the exported audit samples.
- Full stored article texts for manual verification are written ONLY to `--private-out` (for upload
  to the private Hugging Face dataset).
"""

from __future__ import annotations

import json
import random
import re
import statistics
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from . import fetch, ns, publish, quotes, tools
from .checks import PREFIXES, sparql_endpoint
from .rdf12 import TripleTerm, read_ntriples12
from .sources import HHS_OCR, MITRE_ATTACK, RANSOMWARE_LIVE_PROFILES

_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_AI_TERMS = re.compile(r"\b(artificial intelligence|ai agent|llm|large language model|machine learning|chatgpt|claude|gemini|openai|deepfake|mcp)\b", re.I)


def _short(iri: str | None) -> str | None:
    if not iri:
        return None
    for base in (ns.VOCAB, ns.ID):
        if iri.startswith(base):
            return iri.removeprefix(base)
    return iri


def _clean(text: str | None, limit: int | None = None) -> str | None:
    if not text or _LEAK.search(text):
        return None
    s = re.sub(r"\s+", " ", text).strip()
    if not s:
        return None
    return s[:limit] if limit else s


def _lead_excerpt(text: str, max_chars: int = 350) -> str:
    s = re.sub(r"\s+", " ", (text or "")).strip()
    if not s or _LEAK.search(s):
        return ""
    cap = min(max_chars, max(0, len(s) - 1)) if len(s) > 0 else 0
    if len(s) <= 400:
        cap = min(200, len(s) // 2)
    chunk = s[:cap]
    if len(s) > cap:
        m = re.search(r"[.!?]\s+[^.!?]*$", chunk)
        if m and m.start() >= cap // 2:
            chunk = chunk[:m.start() + 1]
        else:
            sp = chunk.rfind(" ")
            if sp >= cap // 2:
                chunk = chunk[:sp]
    return chunk.strip()


def _quote_context(quote: str, text: str, max_chars: int = 250) -> str | None:
    if not quote or not text or _LEAK.search(quote):
        return None
    if len(text) <= 400:
        return None
    piece = re.split(r"\.\.\.|…|\[\.\.\.\]", quote)[0].strip()
    if len(piece) < 12:
        return None
    idx = text.lower().find(piece.lower())
    if idx < 0:
        pat = re.escape(piece[:40]).replace(r"\ ", r"\s+")
        m = re.search(pat, text, re.I)
        if not m:
            return None
        idx = m.start()
        end = m.end()
    else:
        end = idx + len(piece)
    half = max(20, (max_chars - (end - idx)) // 2)
    lo = max(0, idx - half)
    hi = min(len(text), end + half)
    snippet = re.sub(r"\s+", " ", text[lo:hi]).strip()[:max_chars]
    return None if _LEAK.search(snippet) else snippet


def _parse_day(raw: str | None) -> date | None:
    if not raw or len(raw) < 10:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def _ad(var: str = "?a", dvar: str = "?date") -> str:
    return tools._attack_date(var, dvar)


# ---------------------------------------------------------------- ground truth (q01-q26)

def ground_truth(execute: tools.Execute) -> dict[str, dict[str, Any]]:
    """Run exact SPARQL queries for all 26 questions in eval/questions.json."""
    mitre = MITRE_ATTACK.iri.value
    hhs = HHS_OCR.iri.value
    rlive = RANSOMWARE_LIVE_PROFILES.iri.value

    def q_q01():
        groups = execute(PREFIXES + """SELECT DISTINCT ?g ?label WHERE {
          ?g a cy:AttackerGroup .
          { ?g rdfs:label ?n } UNION { ?g cy:alias ?n }
          FILTER (LCASE(STR(?n)) = "apt29")
          OPTIONAL { ?g rdfs:label ?label }
        }""")
        if not groups:
            return {"groups": [], "mitre_aliases": [], "all_aliases": []}
        vals = " ".join(f"<{r['g']}>" for r in groups)
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?g ?alias ?src WHERE {{
          VALUES ?g {{ {vals} }}
          GRAPH ?c {{ ?g cy:alias ?alias }} ?c cy:source ?src .
        }} ORDER BY ?alias""")
        mitre_a = sorted({r["alias"] for r in rows if r["src"] == mitre})
        all_a = sorted({r["alias"] for r in rows})
        return {"groups": sorted({_short(r["g"]) for r in groups}), "mitre_aliases": mitre_a, "all_aliases": all_a}

    def q_q02():
        groups = execute(PREFIXES + """SELECT DISTINCT ?g ?label WHERE {
          ?g a cy:AttackerGroup .
          { ?g rdfs:label ?n } UNION { ?g cy:alias ?n }
          FILTER (REGEX(STR(?n), "sandworm", "i"))
          OPTIONAL { ?g rdfs:label ?label }
        }""")
        if not groups:
            return {"groups": [], "techniques": []}
        vals = " ".join(f"<{r['g']}>" for r in groups)
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?t ?id ?name WHERE {{
          VALUES ?g {{ {vals} }}
          GRAPH ?c {{ ?g cy:usesTechnique ?t }} ?c cy:source <{mitre}> .
          OPTIONAL {{ ?t cy:mitreId ?id }} OPTIONAL {{ ?t rdfs:label ?name }}
        }} ORDER BY ?id""")
        return {"groups": sorted({r.get("label") or _short(r["g"]) for r in groups}),
                "count": len(rows),
                "techniques": [{"id": r.get("id"), "name": r.get("name")} for r in rows]}

    def q_q03():
        rows = execute(PREFIXES + """SELECT DISTINCT ?cve ?label ?product ?vendor ?kev ?rw WHERE {
          ?v a cy:Vulnerability ; cy:knownExploitedSince ?kev ; cy:affectsProduct ?p .
          ?p rdfs:label ?product ; cy:vendor ?vendor .
          FILTER (REGEX(STR(?vendor), "citrix", "i") || REGEX(STR(?product), "netscaler", "i"))
          OPTIONAL { ?v cy:cveId ?cve } OPTIONAL { ?v rdfs:label ?label }
          OPTIONAL { ?v cy:usedInRansomware ?rw }
        } ORDER BY ?cve""")
        return {"count": len(rows), "vulnerabilities": rows,
                "ransomware_known": sorted({r.get("cve") for r in rows if str(r.get("rw", "")).lower() == "true"})}

    def q_q04():
        rows = execute(PREFIXES + f"""SELECT ?a (MIN(?_date) AS ?date) (SAMPLE(?vname) AS ?victim)
               (SAMPLE(?cc) AS ?country) (SAMPLE(?g) AS ?grade_sample) WHERE {{
          {_ad("?a", "?_date")}
          FILTER (YEAR(?_date) = 2026)
          ?a cy:attackedBy ?grp .
          {{ ?grp rdfs:label ?gn }} UNION {{ ?grp cy:alias ?gn }}
          FILTER (LCASE(STR(?gn)) = "qilin")
          GRAPH ?vc {{ ?a cy:victim ?v }} ?vc cy:evidenceGrade ?g .
          ?v cy:sector <{ns.vocab('sector', 'healthcare')}> .
          OPTIONAL {{ {{ ?v rdfs:label ?vname }} UNION {{ ?v cy:nameMentioned ?vname }} }}
          OPTIONAL {{ ?v cy:country ?cc }}
        }} GROUP BY ?a ORDER BY ?date""")
        return {"count": len(rows),
                "attacks": [{"attack": _short(r["a"]), "date": r["date"][:10], "victim": r.get("victim"),
                             "country": r.get("country"), "grade": _short(r.get("grade_sample"))} for r in rows]}

    def q_q05():
        rows = execute(PREFIXES + f"""SELECT ?a (MIN(?_date) AS ?date) (SAMPLE(?lbl) AS ?label) (SAMPLE(?vn) AS ?vname) WHERE {{
          {_ad("?a", "?_date")}
          OPTIONAL {{ ?a rdfs:label ?lbl }}
          OPTIONAL {{ ?a cy:victim ?v . {{ ?v rdfs:label ?vn }} UNION {{ ?v cy:nameMentioned ?vn }} }}
          FILTER (
            REGEX(STR(COALESCE(?lbl, "")), "hugging\\\\s*face", "i") ||
            REGEX(STR(COALESCE(?vn, "")), "hugging\\\\s*face", "i")
          )
        }} GROUP BY ?a ORDER BY ?date""")
        details = []
        for r in rows:
            claims = execute(PREFIXES + f"""SELECT ?p ?o ?grade ?speaker ?src ?quote WHERE {{
              GRAPH ?c {{ <{r['a']}> ?p ?o }}
              ?c cy:evidenceGrade ?grade ; cy:source ?src .
              OPTIONAL {{ ?c cy:speaker ?speaker }} OPTIONAL {{ ?c cy:quote ?quote }}
              FILTER (?p IN (cy:directedBy, cy:aiAgentCount, cy:humanRole, cy:aiRole, cy:attackedBy, cy:attackDate, cy:victim, cy:swarmSign))
            }}""")
            details.append({
                "attack": _short(r["a"]), "date": (r.get("date") or "")[:10], "label": r.get("label"),
                "victim": r.get("vname"),
                "claims": [{"p": _short(c["p"]).split("#")[-1], "o": _short(c["o"]),
                            "grade": _short(c["grade"]), "speaker": _short(c.get("speaker")),
                            "source": _short(c["src"]), "quote": _clean(c.get("quote"), 300)} for c in claims],
            })
        return {"count": len(details), "attacks": details}

    def q_q06():
        clop_cves = execute(PREFIXES + """SELECT DISTINCT ?v ?cve WHERE {
          ?g a cy:AttackerGroup .
          { ?g rdfs:label ?gn } UNION { ?g cy:alias ?gn }
          FILTER (REGEX(STR(?gn), "^cl0?p$", "i"))
          {
            GRAPH ?c { ?g cy:exploits ?v } ?c cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
          } UNION {
            ?a cy:attackedBy ?g . GRAPH ?c { ?a cy:exploits ?v } ?c cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
          }
          OPTIONAL { ?v cy:cveId ?cve }
        }""")
        if not clop_cves:
            return {"clop_cves": [], "other_groups": []}
        vals = " ".join(f"<{r['v']}>" for r in clop_cves)
        others = execute(PREFIXES + f"""SELECT DISTINCT ?g (SAMPLE(?gl) AS ?name) ?cve WHERE {{
          VALUES ?v {{ {vals} }}
          {{
            GRAPH ?c {{ ?g cy:exploits ?v }} ?g a cy:AttackerGroup . ?c cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
          }} UNION {{
            ?a cy:attackedBy ?g . GRAPH ?c {{ ?a cy:exploits ?v }} ?c cy:evidenceGrade ?eg . FILTER (?eg != grade:inferred)
          }}
          OPTIONAL {{ ?g rdfs:label ?gl }}
          OPTIONAL {{ ?v cy:cveId ?cve }}
        }} GROUP BY ?g ?cve ORDER BY ?name ?cve""")
        by_group: dict[str, set[str]] = defaultdict(set)
        for r in others:
            nm = r.get("name") or _short(r["g"])
            if re.match(r"^cl0?p$", nm, re.I):
                continue
            by_group[nm].add(r.get("cve") or "unknown")
        return {"clop_cves": sorted({r.get("cve") for r in clop_cves if r.get("cve")}),
                "other_groups": [{"group": g, "shared_cves": sorted(cs)} for g, cs in sorted(by_group.items())]}

    def q_q07():
        top = tools.count(execute, "top_groups", sector="healthcare", from_year=2025, to_year=2025, limit=3)
        out = []
        for row in top:
            techs = execute(PREFIXES + f"""SELECT DISTINCT ?id ?name WHERE {{
              GRAPH ?c {{ <{row['group']}> cy:usesTechnique ?t }} ?c cy:source <{mitre}> .
              OPTIONAL {{ ?t cy:mitreId ?id }} OPTIONAL {{ ?t rdfs:label ?name }}
            }} ORDER BY ?id""")
            out.append({"group": row.get("name") or _short(row["group"]), "group_iri": _short(row["group"]),
                        "attacks_2025_healthcare": int(row["attacks"]),
                        "mitre_technique_count": len(techs),
                        "mitre_techniques": techs})
        return {"top_3": out}

    def q_q08():
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?a ?vname ?grpLabel ?grade WHERE {{
          ?vuln cy:cveId "CVE-2023-4966" .
          GRAPH ?ec {{ ?a cy:exploits ?vuln }} ?ec cy:evidenceGrade ?grade .
          ?a cy:victim ?v . ?v cy:sector <{ns.vocab('sector', 'finance')}> .
          OPTIONAL {{ {{ ?v rdfs:label ?vname }} UNION {{ ?v cy:nameMentioned ?vname }} }}
          OPTIONAL {{ ?a cy:attackedBy ?g . OPTIONAL {{ ?g rdfs:label ?grpLabel }} }}
        }} ORDER BY ?a""")
        stated, inferred = [], []
        for r in rows:
            item = {"attack": _short(r["a"]), "victim": r.get("vname"),
                    "group": r.get("grpLabel"), "grade": _short(r["grade"])}
            (inferred if r["grade"].endswith("/inferred") else stated).append(item)
        return {"stated_count": len({x["attack"] for x in stated}), "stated": stated,
                "inferred_count": len({x["attack"] for x in inferred}), "inferred": inferred[:50]}

    def q_q09():
        akira_groups = execute(PREFIXES + """SELECT DISTINCT ?g ?label WHERE {
          ?g a cy:AttackerGroup .
          { ?g rdfs:label ?n } UNION { ?g cy:alias ?n }
          FILTER (LCASE(STR(?n)) = "akira")
          OPTIONAL { ?g rdfs:label ?label }
        }""")
        if not akira_groups:
            return {"groups": [], "total": 0}
        vals = " ".join(f"<{r['g']}>" for r in akira_groups)
        rows = execute(PREFIXES + f"""SELECT ?a
               (COUNT(DISTINCT ?conf) AS ?c_conf)
               (COUNT(DISTINCT ?attr) AS ?c_attr)
               (COUNT(DISTINCT ?non_leak) AS ?c_non_leak) WHERE {{
          VALUES ?g {{ {vals} }}
          ?a cy:attackedBy ?g . {_ad("?a", "?date")}
          FILTER (YEAR(?date) = 2026)
          OPTIONAL {{ GRAPH ?vc {{ ?a cy:victim ?v }} ?vc cy:evidenceGrade grade:confirmed BIND (?vc AS ?conf) }}
          OPTIONAL {{ GRAPH ?va {{ ?a cy:victim ?v2 }} ?va cy:evidenceGrade grade:attributed BIND (?va AS ?attr) }}
          OPTIONAL {{
            GRAPH ?cl {{ ?a ?p ?o }} ?cl cy:source ?src . ?src cy:sourceKind ?sk .
            FILTER (?sk NOT IN (kind:leak-site-tracker, kind:pipeline-rule))
            BIND (?src AS ?non_leak)
          }}
        }} GROUP BY ?a""")
        total = len(rows)
        conf = sum(1 for r in rows if int(r["c_conf"]) > 0)
        attr = sum(1 for r in rows if int(r["c_conf"]) == 0 and int(r["c_attr"]) > 0)
        leak_only = sum(1 for r in rows if int(r["c_non_leak"]) == 0)
        return {"groups": sorted({_short(r["g"]) for r in akira_groups}),
                "total_2026": total, "victim_confirmed": conf, "victim_attributed_only": attr,
                "victim_confirmed_or_attributed": conf + attr, "leak_site_only": leak_only,
                "has_non_leak_source": total - leak_only}

    def q_q10():
        rows = execute(PREFIXES + f"""SELECT ?g (SAMPLE(?gl) AS ?name) (SAMPLE(?ss) AS ?state) ?sector
               (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
          ?a cy:victim ?v ; cy:attackedBy ?g .
          ?v cy:country "DE" .
          OPTIONAL {{ ?v cy:sector ?sector }}
          OPTIONAL {{ ?g rdfs:label ?gl }}
          OPTIONAL {{ ?g cy:suspectedState ?ss }}
          FILTER (
            EXISTS {{ ?g cy:suspectedState ?s0 }} ||
            EXISTS {{ ?a cy:directedBy <{ns.vocab('directing-party', 'state-linked')}> }}
          )
        }} GROUP BY ?g ?sector ORDER BY DESC(?attacks)""")
        return {"rows": [{"group": r.get("name") or _short(r["g"]), "suspected_state": r.get("state"),
                          "sector": _short(r.get("sector")), "attacks": int(r["attacks"])} for r in rows]}

    def q_q11():
        return {"rows": tools.count(execute, "attacks_per_year", from_year=2020)}

    def q_q12():
        return {"rows": tools.count(execute, "attacks_per_sector", from_year=2025, to_year=2025, min_grade="attributed")}

    def q_q13():
        return {"y2026": tools.count(execute, "group_sector_country", from_year=2026, to_year=2026, limit=25),
                "y2025": tools.count(execute, "group_sector_country", from_year=2025, to_year=2025, limit=25)}

    def q_q14():
        return {"rows": tools.count(execute, "techniques_by_attack_type", attack_type="encryption", limit=20)}

    def q_q15():
        rows = execute(PREFIXES + """SELECT ?a ?country (MIN(?ad) AS ?attack_date) (MIN(?dd) AS ?disclosed_date) WHERE {
          ?a cy:victim ?v ; cy:attackDate ?ad ; cy:disclosureDate ?dd .
          ?v cy:country ?country .
        } GROUP BY ?a ?country""")
        by_cc: dict[str, list[int]] = defaultdict(list)
        for r in rows:
            d1, d2 = _parse_day(r.get("attack_date")), _parse_day(r.get("disclosed_date"))
            if d1 and d2 and (d2 - d1).days >= 0:
                by_cc[r["country"]].append((d2 - d1).days)
        summary = [{"country": cc, "attacks": len(ds), "mean_days": round(statistics.mean(ds), 1),
                    "median_days": round(statistics.median(ds), 1), "max_days": max(ds)}
                   for cc, ds in sorted(by_cc.items(), key=lambda kv: (-len(kv[1]), kv[0]))]
        return {"countries": summary[:30], "total_pairs": sum(len(ds) for ds in by_cc.values())}

    def q_q16():
        return {"rows": tools.count(execute, "impact_by_sector")}

    def q_q17():
        rows = tools.count(execute, "time_to_exploit", limit=25)
        out = []
        for r in rows:
            pub, first = _parse_day(r.get("published")), _parse_day(r.get("first_attack"))
            gap = (first - pub).days if (pub and first) else None
            out.append({**r, "attacks": int(r["attacks"]), "days_to_first_exploit": gap})
        return {"rows": out}

    def q_q18():
        by_rule = execute(PREFIXES + """SELECT ?rule (COUNT(DISTINCT ?camp) AS ?campaigns) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {
          ?camp a cy:Campaign . GRAPH ?pc { ?a cy:partOf ?camp } ?pc cy:rule ?rule .
        } GROUP BY ?rule ORDER BY DESC(?campaigns)""")
        top = tools.count(execute, "proposed_campaigns", rule="campaign-cve-group", limit=50)
        return {"by_rule": by_rule, "campaign_cve_group_top50": top}

    def q_q19():
        rows = execute(PREFIXES + f"""SELECT ?a (MIN(?_date) AS ?date) (SAMPLE(?lbl) AS ?label)
               (SAMPLE(?ag) AS ?agent_count) (SAMPLE(?hr) AS ?human_role) (SAMPLE(?role) AS ?ai_role)
               (SAMPLE(?camp) AS ?campaign) (SAMPLE(?clbl) AS ?campaign_name) WHERE {{
          {_ad("?a", "?_date")}
          FILTER (YEAR(?_date) = 2026)
          {{ ?a cy:aiAgentCount ?ag }} UNION {{ ?a cy:aiRole ?role }}
          OPTIONAL {{ ?a cy:aiAgentCount ?ag }}
          OPTIONAL {{ ?a cy:humanRole ?hr }}
          OPTIONAL {{ ?a cy:aiRole ?role }}
          OPTIONAL {{ ?a rdfs:label ?lbl }}
          OPTIONAL {{ ?a cy:partOf ?camp . OPTIONAL {{ ?camp rdfs:label ?clbl }} }}
        }} GROUP BY ?a ORDER BY ?date""")
        mitre_ai = execute(PREFIXES + """SELECT ?c ?id ?label (SAMPLE(?r) AS ?ai_role) WHERE {
          ?c a cy:Campaign ; cy:mitreId ?id .
          OPTIONAL { ?c rdfs:label ?label }
          OPTIONAL { ?c cy:aiRole ?r }
          FILTER (?id IN ("C0062", "C0064", "C0068"))
        } GROUP BY ?c ?id ?label ORDER BY ?id""")
        agent_attacks = [{"attack": _short(r["a"]), "date": r["date"][:10], "label": r.get("label"),
                          "agent_count": _short(r.get("agent_count")), "human_role": _short(r.get("human_role")),
                          "ai_role": _short(r.get("ai_role")), "campaign": _short(r.get("campaign")),
                          "campaign_name": r.get("campaign_name")} for r in rows]
        return {"total_2026_ai": len(agent_attacks),
                "with_campaign": [x for x in agent_attacks if x["campaign"]],
                "agent_count_single_or_swarm": [x for x in agent_attacks if x["agent_count"] in ("agent-count/single", "agent-count/swarm")],
                "unsanctioned_agent": [x for x in agent_attacks if x["ai_role"] == "ai-role/unsanctioned-agent"],
                "attacks": agent_attacks[:80],
                "mitre_ai_campaigns": mitre_ai}

    def q_q20():
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?a ?lbl ?grade ?speaker ?skind WHERE {{
          ?a a cy:Attack .
          FILTER (
            EXISTS {{ ?a cy:directedBy <{ns.vocab('directing-party', 'state-linked')}> }} ||
            EXISTS {{ ?a cy:attackedBy ?g . ?g cy:suspectedState ?ss }}
          )
          GRAPH ?c {{ ?a ?p ?o }}
          FILTER (?p IN (cy:directedBy, cy:attackedBy, cy:victim))
          ?c cy:evidenceGrade ?grade ; cy:source ?src .
          ?src cy:sourceKind ?skind .
          OPTIONAL {{ ?c cy:speaker ?speaker }}
          OPTIONAL {{ ?a rdfs:label ?lbl }}
        }}""")
        by_a: dict[str, dict[str, Any]] = {}
        for r in rows:
            a = _short(r["a"])
            rec = by_a.setdefault(a, {"label": r.get("lbl"), "grades": set(), "speakers": set(), "kinds": set()})
            rec["grades"].add(_short(r["grade"]))
            if r.get("speaker"):
                rec["speakers"].add(_short(r["speaker"]))
            rec["kinds"].add(_short(r["skind"]))
        gov_confirmed, attributed, news_only, other = [], [], [], []
        for a, rec in sorted(by_a.items()):
            if "evidence-grade/confirmed" in rec["grades"] and ("speaker/government" in rec["speakers"] or "speaker/regulator" in rec["speakers"]):
                gov_confirmed.append(a)
            elif "evidence-grade/attributed" in rec["grades"]:
                attributed.append(a)
            elif rec["kinds"] <= {"source-kind/news"}:
                news_only.append(a)
            else:
                other.append(a)
        return {"total_state_linked": len(by_a),
                "government_confirmed_count": len(gov_confirmed),
                "attributed_count": len(attributed),
                "news_only_count": len(news_only),
                "other_count": len(other),
                "government_confirmed_sample": gov_confirmed[:15],
                "news_only_sample": news_only[:15]}

    def q_q21():
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?cat ?catLabel ?a ?grade WHERE {{
          {_ad("?a", "?date")}
          FILTER (YEAR(?date) >= 2024)
          GRAPH ?ec {{ ?a cy:exploits ?v }} ?ec cy:evidenceGrade ?grade .
          ?v cy:affectsProduct ?p . ?p cy:productCategory ?cat .
          OPTIONAL {{ ?cat skos:prefLabel ?catLabel FILTER (LANG(?catLabel) = "en") }}
        }}""")
        stated: dict[str, set[str]] = defaultdict(set)
        inferred: dict[str, set[str]] = defaultdict(set)
        labels: dict[str, str] = {}
        for r in rows:
            k = _short(r["cat"])
            if r.get("catLabel"):
                labels[k] = r["catLabel"]
            (inferred if r["grade"].endswith("/inferred") else stated)[k].add(r["a"])
        cats = sorted(set(stated) | set(inferred),
                      key=lambda k: (-len(stated.get(k, set())), -len(inferred.get(k, set()) - stated.get(k, set()))))
        return {"categories": [{"category": k, "name": labels.get(k),
                                "stated_attacks": len(stated.get(k, set())),
                                "inferred_only_attacks": len(inferred.get(k, set()) - stated.get(k, set()))} for k in cats]}

    def q_q22():
        grps = execute(PREFIXES + f"""SELECT ?g (SAMPLE(?gl) AS ?name) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {{
          {_ad("?a", "?date")}
          FILTER (YEAR(?date) = 2025)
          ?a cy:attackedBy ?g ; cy:victim ?v . ?v cy:sector <{ns.vocab('sector', 'healthcare')}> .
          OPTIONAL {{ ?g rdfs:label ?gl }}
        }} GROUP BY ?g ORDER BY DESC(?attacks)""")
        if not grps:
            return {"groups": 0, "top_techniques": [], "top_mitigations": []}
        atk_w = {r["g"]: int(r["attacks"]) for r in grps}
        vals = " ".join(f"<{r['g']}>" for r in grps)
        tech_rows = execute(PREFIXES + f"""SELECT DISTINCT ?g ?t ?tid ?tname WHERE {{
          VALUES ?g {{ {vals} }}
          ?g cy:usesTechnique ?t .
          OPTIONAL {{ ?t cy:mitreId ?tid }} OPTIONAL {{ ?t rdfs:label ?tname }}
        }}""")
        t_groups: dict[str, set[str]] = defaultdict(set)
        t_meta: dict[str, dict[str, str | None]] = {}
        for r in tech_rows:
            t_groups[r["t"]].add(r["g"])
            t_meta[r["t"]] = {"id": r.get("tid"), "name": r.get("tname")}
        top_t = sorted(t_groups, key=lambda t: (-len(t_groups[t]), -sum(atk_w.get(g, 0) for g in t_groups[t])))[:20]
        t_vals = " ".join(f"<{t}>" for t in top_t)
        mits = execute(PREFIXES + f"""SELECT ?m (SAMPLE(?mid) AS ?id) (SAMPLE(?mname) AS ?name)
               (COUNT(DISTINCT ?t) AS ?covers) WHERE {{
          VALUES ?t {{ {t_vals} }}
          ?m a cy:Mitigation ; cy:mitigates ?t .
          OPTIONAL {{ ?m cy:mitreId ?mid }} OPTIONAL {{ ?m rdfs:label ?mname }}
        }} GROUP BY ?m ORDER BY DESC(?covers) LIMIT 20""")
        return {"groups_2025_healthcare": len(grps),
                "top_techniques": [{**t_meta[t], "group_count": len(t_groups[t]),
                                    "attack_weighted": sum(atk_w.get(g, 0) for g in t_groups[t])} for t in top_t],
                "top_mitigations": [{"id": m.get("id"), "name": m.get("name"), "covers_top20": int(m["covers"])} for m in mits]}

    def q_q23():
        rows = execute(PREFIXES + """SELECT ?leak ?report (MIN(?ld) AS ?listed) (MIN(?rd) AS ?reported)
               (SAMPLE(?gl) AS ?group) WHERE {
          ?leak cy:laterReportedAs ?report ; cy:listedDate ?ld .
          ?report cy:disclosureDate ?rd .
          OPTIONAL { ?leak cy:attackedBy ?g . OPTIONAL { ?g rdfs:label ?gl } }
        } GROUP BY ?leak ?report""")
        lags: list[int] = []
        by_grp: dict[str, list[int]] = defaultdict(list)
        for r in rows:
            d1, d2 = _parse_day(r.get("listed")), _parse_day(r.get("reported"))
            if d1 and d2:
                lag = (d2 - d1).days
                lags.append(lag)
                by_grp[r.get("group") or "(unknown)"].append(lag)
        return {"total_pairs": len(rows),
                "median_lag_days": round(statistics.median(lags), 1) if lags else None,
                "mean_lag_days": round(statistics.mean(lags), 1) if lags else None,
                "by_group": [{"group": g, "count": len(ds), "median_lag_days": round(statistics.median(ds), 1)}
                             for g, ds in sorted(by_grp.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:30]]}

    def q_q24():
        rows = execute(PREFIXES + f"""SELECT DISTINCT ?v ?cve ?cvss ?g (SAMPLE(?gl) AS ?group) ?src WHERE {{
          GRAPH ?c {{ ?g cy:exploits ?v }} ?g a cy:AttackerGroup .
          ?c cy:evidenceGrade ?eg ; cy:source ?src .
          FILTER (?eg != grade:inferred && ?src IN (<{mitre}>, <{rlive}>))
          ?v cy:cveId ?cve ; cy:cvssSeverity "CRITICAL" ; cy:automatable true .
          OPTIONAL {{ ?v cy:cvssScore ?cvss }}
          OPTIONAL {{ ?g rdfs:label ?gl }}
        }} GROUP BY ?v ?cve ?cvss ?g ?src ORDER BY ?cve""")
        leak_groups = {r["g"] for r in execute(PREFIXES + """SELECT DISTINCT ?g WHERE {
          ?a cy:attackedBy ?g . GRAPH ?c { ?a ?p ?o } ?c cy:source ?s . ?s cy:sourceKind kind:leak-site-tracker .
        }""")}
        rw_cves = {r["v"] for r in execute(PREFIXES + """SELECT DISTINCT ?v WHERE { ?v cy:usedInRansomware true }""")}
        by_cve: dict[str, dict[str, Any]] = {}
        for r in rows:
            e = by_cve.setdefault(r["cve"], {"cve": r["cve"], "cvss": r.get("cvss"), "groups": set(),
                                            "leak_site_groups": set(), "kev_ransomware": r["v"] in rw_cves,
                                            "sources": set()})
            gn = r.get("group") or _short(r["g"])
            e["groups"].add(gn)
            if r["g"] in leak_groups:
                e["leak_site_groups"].add(gn)
            e["sources"].add(_short(r["src"]))
        all_list = [{"cve": e["cve"], "cvss": e["cvss"], "kev_ransomware": e["kev_ransomware"],
                     "groups": sorted(e["groups"]), "leak_site_groups": sorted(e["leak_site_groups"]),
                     "sources": sorted(e["sources"])} for e in by_cve.values()]
        rw_only = [x for x in all_list if x["leak_site_groups"] or x["kev_ransomware"]]
        return {"all_groups_count": len(all_list), "ransomware_filtered_count": len(rw_only),
                "ransomware_filtered": rw_only, "all_cves": all_list}

    def q_q25():
        rows = execute(PREFIXES + """SELECT DISTINCT ?camp ?mid (SAMPLE(?cl) AS ?label) ?cve
               (SAMPLE(?gl) AS ?group) ?ag WHERE {
          ?camp a cy:Campaign ; cy:mitreId ?mid ; cy:exploits ?v .
          OPTIONAL { ?camp rdfs:label ?cl }
          OPTIONAL { ?v cy:cveId ?cve }
          OPTIONAL { ?camp cy:attributedTo ?g . OPTIONAL { ?g rdfs:label ?gl } }
          ?a a cy:Attack . GRAPH ?ac { ?a cy:exploits ?v } ?ac cy:evidenceGrade ?ag .
        } GROUP BY ?camp ?mid ?cve ?ag ORDER BY ?mid ?cve""")
        camps: dict[str, dict[str, Any]] = {}
        for r in rows:
            c = camps.setdefault(r["mid"], {"id": r["mid"], "name": r.get("label"), "groups": set(),
                                            "stated_cves": set(), "inferred_cves": set()})
            if r.get("group"):
                c["groups"].add(r["group"])
            if r.get("cve"):
                (c["inferred_cves"] if r["ag"].endswith("/inferred") else c["stated_cves"]).add(r["cve"])
        out = [{"id": c["id"], "name": c["name"], "groups": sorted(c["groups"]),
                "stated_cves": sorted(c["stated_cves"]), "inferred_only_cves": sorted(c["inferred_cves"] - c["stated_cves"])}
               for c in camps.values()]
        return {"count": len(out), "campaigns": out}

    def q_q26():
        top5 = tools.count(execute, "top_groups", from_year=2026, to_year=2026, limit=5)
        if not top5:
            return {"top_5": [], "shared_all": [], "shared_ge2": []}
        vals = " ".join(f"<{r['group']}>" for r in top5)
        gname = {r["group"]: r.get("name") or _short(r["group"]) for r in top5}
        sw_rows = execute(PREFIXES + f"""SELECT DISTINCT ?g ?s (SAMPLE(?sl) AS ?name) (SAMPLE(?sk) AS ?kind) WHERE {{
          VALUES ?g {{ {vals} }}
          ?g cy:usesSoftware ?s .
          OPTIONAL {{ ?s rdfs:label ?sl }} OPTIONAL {{ ?s cy:softwareKind ?sk }}
        }} GROUP BY ?g ?s""")
        sw_groups: dict[str, set[str]] = defaultdict(set)
        sw_meta: dict[str, dict[str, str | None]] = {}
        for r in sw_rows:
            sw_groups[r["s"]].add(gname[r["g"]])
            sw_meta[r["s"]] = {"name": r.get("name") or _short(r["s"]), "kind": r.get("kind")}
        shared = [{"software": sw_meta[s]["name"], "kind": sw_meta[s]["kind"], "count": len(gs), "groups": sorted(gs)}
                  for s, gs in sw_groups.items() if len(gs) >= 2]
        shared.sort(key=lambda x: (-x["count"], x["software"] or ""))
        return {"top_5": [{"group": gname[r["group"]], "attacks_2026": int(r["attacks"])} for r in top5],
                "shared_all_5": [x for x in shared if x["count"] == len(top5)],
                "shared_ge2": shared[:60]}

    fns = {
        "q01": q_q01, "q02": q_q02, "q03": q_q03, "q04": q_q04, "q05": q_q05, "q06": q_q06,
        "q07": q_q07, "q08": q_q08, "q09": q_q09, "q10": q_q10, "q11": q_q11, "q12": q_q12,
        "q13": q_q13, "q14": q_q14, "q15": q_q15, "q16": q_q16, "q17": q_q17, "q18": q_q18,
        "q19": q_q19, "q20": q_q20, "q21": q_q21, "q22": q_q22, "q23": q_q23, "q24": q_q24,
        "q25": q_q25, "q26": q_q26,
    }
    results: dict[str, dict[str, Any]] = {}
    for qid, fn in fns.items():
        try:
            results[qid] = fn()
        except Exception as e:
            results[qid] = {"error": f"{type(e).__name__}: {e}"}
    return results


def _render_gt_md(gt: dict[str, dict[str, Any]]) -> str:
    lines = ["# Ground-truth query results (q01-q26)", ""]
    for qid, data in sorted(gt.items()):
        lines.append(f"## {qid}")
        lines.append("```json")
        lines.append(json.dumps(data, indent=1, ensure_ascii=False)[:4000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- corpus stats

def corpus_stats(work: Path, execute: tools.Execute) -> dict[str, Any]:
    art_dir = work / "raw" / "articles"
    art_files = sorted(art_dir.glob("*.jsonl.gz")) if art_dir.is_dir() else []
    arts = fetch.read_article_store(art_dir) if art_dir.is_dir() else []
    pub_dates = sorted(a.published[:10] for a in arts if a.published)
    langs = Counter((a.language or "unknown") for a in arts)

    def safe(fn):
        try:
            return fn()
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"}

    total_attacks = safe(lambda: int(execute(PREFIXES + "SELECT (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a a cy:Attack }")[0]["n"]))
    by_source_kind = safe(lambda: execute(PREFIXES + """SELECT ?kind (COUNT(DISTINCT ?a) AS ?attacks) WHERE {
      ?a a cy:Attack . GRAPH ?c { ?a ?p ?o } ?c cy:source ?s . ?s cy:sourceKind ?kind .
    } GROUP BY ?kind ORDER BY DESC(?attacks)"""))
    by_grade = safe(lambda: execute(PREFIXES + """SELECT ?grade (COUNT(DISTINCT ?c) AS ?claims) WHERE {
      ?c cy:evidenceGrade ?grade .
    } GROUP BY ?grade ORDER BY DESC(?claims)"""))
    by_rule = safe(lambda: execute(PREFIXES + """SELECT ?rule (COUNT(DISTINCT ?c) AS ?claims) WHERE {
      ?c a cy:InferredFact ; cy:rule ?rule .
    } GROUP BY ?rule ORDER BY DESC(?claims)"""))

    def _top_ransom():
        raw_rows = execute(PREFIXES + """SELECT ?a (MAX(?_r) AS ?ransom) (SAMPLE(?_vl) AS ?victim_label)
               (SAMPLE(?_sl) AS ?source_label) (SAMPLE(?_q) AS ?quote) WHERE {
          ?a a cy:Attack . GRAPH ?c { ?a cy:ransomDemandedUSD ?_r } ?c cy:source ?src .
          OPTIONAL { ?src rdfs:label ?_sl }
          OPTIONAL { ?c cy:quote ?_q }
          OPTIONAL { ?a cy:victim ?v . OPTIONAL { { ?v rdfs:label ?_vl } UNION { ?v cy:nameMentioned ?_vl } } }
        } GROUP BY ?a ORDER BY DESC(?ransom) LIMIT 20""")
        out = []
        for r in raw_rows:
            vl = r.get("victim_label")
            if vl and (publish.looks_like_person(vl) or _LEAK.search(vl)):
                continue
            q = _clean(r.get("quote"), 200)
            out.append({
                "attack": _short(r["a"]),
                "victim_label": _clean(vl, 120),
                "ransom": r.get("ransom"),
                "source_label": _clean(r.get("source_label"), 160),
                "quote": q,
            })
            if len(out) >= 5:
                break
        return out

    top_ransom_demands = safe(_top_ransom)

    review_path = work / "review" / "review.jsonl"
    review_counts: Counter[str] = Counter()
    if review_path.exists():
        with review_path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    review_counts[str(rec.get("kind") or rec.get("reason") or "other")] += 1

    rename_path = work / "build" / "rename.json"
    rename_counts: Counter[str] = Counter()
    if rename_path.exists():
        rename = json.loads(rename_path.read_text(encoding="utf-8"))
        for k in rename:
            if "/attack/" in k:
                rename_counts["attack"] += 1
            elif "/org/" in k:
                rename_counts["org"] += 1
            elif "/group/" in k:
                rename_counts["group"] += 1
            else:
                rename_counts["other"] += 1

    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "raw_articles": {
            "files": len(art_files),
            "unique_articles": len(arts),
            "min_published": pub_dates[0] if pub_dates else None,
            "max_published": pub_dates[-1] if pub_dates else None,
            "languages": dict(langs.most_common(15)),
        },
        "graph": {
            "total_attacks": total_attacks,
            "attacks_by_source_kind": by_source_kind,
            "claims_by_grade": by_grade,
            "inferred_claims_by_rule": by_rule,
            "top_ransom_demands": top_ransom_demands,
        },
        "merges": {"renamed_by_type": dict(rename_counts)},
        "review_queue": {"total": sum(review_counts.values()), "by_kind": dict(review_counts.most_common())},
    }


# ---------------------------------------------------------------- news extraction audit (30)

def _load_rename(work: Path) -> dict[str, str]:
    p = work / "build" / "rename.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def sample_news_audit(work: Path, *, sample: int = 30, seed: int = 42, out: Path,
                      private_out: Path | None = None) -> dict[str, Any]:
    """Export a stratified-by-nothing simple random sample of extracted news attacks.

    `out` receives fair-use excerpts only (never full article bodies). `private_out` receives full
    article texts for private HF upload.
    """
    out.mkdir(parents=True, exist_ok=True)
    if private_out is not None:
        private_out.mkdir(parents=True, exist_ok=True)

    rdf_dir = work / "rdf"
    news_files = sorted([*rdf_dir.glob("news-*.nt"), *rdf_dir.glob("gokgc-*.nt")]) if rdf_dir.is_dir() else []
    rename = _load_rename(work)
    art_dir = work / "raw" / "articles"
    arts = {a.url: a for a in fetch.read_article_store(art_dir)} if art_dir.is_dir() else {}

    src_url: dict[str, str] = {}
    src_title: dict[str, str] = {}
    is_individual: set[str] = set()
    org_names: dict[str, set[str]] = defaultdict(set)
    org_info: dict[str, dict[str, Any]] = defaultdict(lambda: {"names": set(), "domain": None, "country": set(), "sector": set()})
    attack_victims: dict[str, set[str]] = defaultdict(set)
    attack_types_seen: set[str] = set()
    reified_by_claim: dict[str, tuple[str, str, str]] = {}
    claim_meta: dict[str, dict[str, str]] = defaultdict(dict)

    for f in news_files:
        with f.open(encoding="utf-8") as fh:
            for s, p, o in read_ntriples12(fh):
                sv, pv = s.value, p.value
                if pv == ns.RDF_REIFIES and isinstance(o, TripleTerm):
                    ov = o.o.value if hasattr(o.o, "value") else str(o.o)
                    reified_by_claim[sv] = (o.s.value, o.p.value, ov)
                    continue
                ov = getattr(o, "value", None)
                if pv == ns.RDF_TYPE and ov == ns.cy("Attack"):
                    attack_types_seen.add(sv)
                elif pv == ns.cy("url") and ov:
                    src_url[sv] = ov
                elif pv == ns.RDFS_LABEL and "/source/" in sv and ov:
                    src_title[sv] = ov
                elif pv == ns.cy("isIndividual") and str(ov).lower() == "true":
                    is_individual.add(sv)
                elif pv == ns.cy("nameMentioned") and ov:
                    org_names[sv].add(ov)
                    org_info[sv]["names"].add(ov)
                elif pv == ns.cy("domain") and ov:
                    org_info[sv]["domain"] = ov
                elif pv == ns.cy("country") and ov:
                    org_info[sv]["country"].add(ov)
                elif pv == ns.cy("sector") and ov:
                    org_info[sv]["sector"].add(_short(ov))
                elif pv == ns.cy("victim") and ov:
                    attack_victims[sv].add(ov)
                elif "/claim/" in sv and ov is not None:
                    claim_meta[sv][pv.rsplit("#", 1)[-1]] = str(ov)

    claims_by_subject: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c_iri, (cs, cp, co) in reified_by_claim.items():
        cm = claim_meta.get(c_iri, {})
        s_iri = cm.get("source", "")
        claims_by_subject[cs].append({
            "claim": _short(c_iri),
            "subject_kind": "attack" if cs in attack_types_seen else "org" if "/org/" in cs else "other",
            "predicate": cp.rsplit("#", 1)[-1],
            "value": _short(co) if co.startswith("http") else co,
            "grade": _short(cm.get("evidenceGrade")),
            "speaker": _short(cm.get("speaker")),
            "quote": _clean(cm.get("quote"), 300),
            "extractor": cm.get("extractor"),
            "prompt_version": cm.get("promptVersion"),
            "source_iri": s_iri,
            "source_url": src_url.get(s_iri),
        })

    eligible: list[str] = []
    skipped_privacy = 0
    for a_iri in sorted(attack_types_seen):
        victims = attack_victims.get(a_iri, set())
        bad = False
        for v in victims:
            if v in is_individual or any(publish.looks_like_person(n) or _LEAK.search(n) for n in org_names.get(v, ())):
                bad = True
                break
        if bad:
            skipped_privacy += 1
            continue
        urls = [c["source_url"] for c in claims_by_subject.get(a_iri, []) if c.get("source_url")]
        if any(_LEAK.search(u) for u in urls):
            skipped_privacy += 1
            continue
        eligible.append(a_iri)

    chosen = random.Random(seed).sample(eligible, min(sample, len(eligible))) if eligible else []
    safe_rows: list[dict[str, Any]] = []
    priv_rows: list[dict[str, Any]] = []

    for a_iri in chosen:
        a_claims = list(claims_by_subject.get(a_iri, []))
        for v in sorted(attack_victims.get(a_iri, ())):
            for vc in claims_by_subject.get(v, []):
                if vc.get("source_url") in {c.get("source_url") for c in a_claims} or not a_claims:
                    a_claims.append(vc)
        url = next((c["source_url"] for c in a_claims if c.get("source_url")), None)
        s_iri = next((c["source_iri"] for c in a_claims if c.get("source_iri")), None)
        art = arts.get(url) if url else None
        norm_text = quotes.normalise(art.text) if art else ""

        safe_claims = []
        quote_ok = 0
        quote_total = 0
        for c in a_claims:
            q = c.get("quote")
            found = None
            ctx = None
            if q and art:
                quote_total += 1
                found = quotes.find_quote(q, art.text, normalised_source=norm_text)
                if found:
                    quote_ok += 1
                    ctx = _quote_context(q, art.text, 250)
            safe_claims.append({
                "subject_kind": c["subject_kind"],
                "predicate": c["predicate"],
                "value": _clean(str(c["value"]), 200),
                "grade": c["grade"],
                "speaker": c["speaker"],
                "quote": q,
                "quote_found": found,
                "quote_context": ctx,
                "extractor": c["extractor"],
                "prompt_version": c["prompt_version"],
            })

        victims_summary = [{
            "id": _short(v),
            "names": sorted(n for n in org_info[v]["names"] if not _LEAK.search(n)),
            "domain": org_info[v]["domain"],
            "country": sorted(org_info[v]["country"]),
            "sector": sorted(s for s in org_info[v]["sector"] if s),
        } for v in sorted(attack_victims.get(a_iri, ()))]

        base = {
            "attack": _short(a_iri),
            "merged_into": _short(rename.get(a_iri)),
            "source_url": _clean(url, 500),
            "source_title": _clean(art.title if art else src_title.get(s_iri or ""), 240),
            "published": art.published if art else None,
            "article_found": art is not None,
            "article_length_chars": len(art.text) if art else 0,
            "article_cves_mentioned": sorted({m.upper() for m in _CVE.findall(art.text)}) if art else [],
            "article_has_ai_terms": bool(_AI_TERMS.search(art.text)) if art else False,
            "victims": victims_summary,
            "quotes_verified": f"{quote_ok}/{quote_total}",
            "claims": safe_claims,
        }
        safe_rows.append({
            **base,
            "lead_excerpt": _lead_excerpt(art.text, 350) if art else "",
        })
        priv_rows.append({
            **base,
            "full_text": art.text if art else None,
        })

    payload = {
        "seed": seed,
        "sample_requested": sample,
        "eligible_news_attacks": len(eligible),
        "skipped_privacy": skipped_privacy,
        "sampled": len(safe_rows),
        "articles_matched": sum(1 for r in safe_rows if r["article_found"]),
        "note": "Fair-use excerpts only (lead <= 350 chars, local quote context <= 250 chars). Full text is stored only in the private dataset.",
        "rows": safe_rows,
    }
    (out / "audit-news-30.json").write_text(json.dumps(payload, indent=1, ensure_ascii=False), encoding="utf-8")

    md = ["# News extraction audit sample (fair-use excerpts)", "",
          f"Seed: {seed}. Eligible news attacks: {len(eligible)} (skipped for privacy/leak links: {skipped_privacy}). "
          f"Sampled: {len(safe_rows)}. Matched stored articles: {payload['articles_matched']}.", ""]
    for i, r in enumerate(safe_rows, 1):
        md.append(f"## {i}. {r['source_title'] or r['attack']}")
        md.append(f"- Attack: `{r['attack']}` (merged into: `{r['merged_into']}`)")
        md.append(f"- URL: {r['source_url']} | Published: {r['published']} | Chars: {r['article_length_chars']} | Quotes ok: {r['quotes_verified']}")
        md.append(f"- CVEs in full article: {r['article_cves_mentioned']} | AI terms in article: {r['article_has_ai_terms']}")
        if r["lead_excerpt"]:
            md.append(f"- Lead excerpt: {r['lead_excerpt']}")
        for c in r["claims"]:
            md.append(f"  - `{c['subject_kind']}.{c['predicate']}` = `{c['value']}` ({c['grade']}, {c['speaker']}, quote_found={c['quote_found']}): \"{c['quote']}\"")
        md.append("")
    (out / "audit-news-30.md").write_text("\n".join(md), encoding="utf-8")

    if private_out is not None:
        priv_payload = {**payload, "note": "PRIVATE: includes full stored article texts for manual verification. Never publish.",
                        "rows": priv_rows}
        (private_out / "audit-news-30-private.json").write_text(json.dumps(priv_payload, indent=1, ensure_ascii=False), encoding="utf-8")

    return {"eligible": len(eligible), "skipped_privacy": skipped_privacy, "sampled": len(safe_rows),
            "articles_matched": payload["articles_matched"]}


# ---------------------------------------------------------------- merge audit (30)

def sample_merge_audit(work: Path, *, sample: int = 30, seed: int = 42, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    rename = _load_rename(work)
    clusters: dict[str, dict[str, list[str]]] = {"attack": defaultdict(list), "org": defaultdict(list), "group": defaultdict(list)}
    wanted_iris: set[str] = set()
    for src, dst in rename.items():
        if "/attack/" in dst:
            kind = "attack"
        elif "/org/" in dst:
            kind = "org"
        elif "/group/" in dst:
            kind = "group"
        else:
            continue
        clusters[kind][dst].append(src)
        wanted_iris.add(src)
        wanted_iris.add(dst)

    info: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "names": set(), "domain": None, "country": set(), "sector": set(),
        "groups": set(), "victims": set(), "dates": set(), "sources": set(), "is_individual": False,
    })
    reified_subject: dict[str, str] = {}
    claim_source: dict[str, str] = {}
    src_labels: dict[str, str] = {}
    victim_iris: set[str] = set()

    rdf_files = sorted((work / "rdf").glob("*.nt")) if (work / "rdf").is_dir() else []
    date_preds = {ns.cy(k) for k in ("attackDate", "listedDate", "disclosureDate", "discoveryDate")}
    # Pass 1: collect direct properties for wanted IRIs and claim links
    for f in rdf_files:
        with f.open(encoding="utf-8") as fh:
            for s, p, o in read_ntriples12(fh):
                sv, pv = s.value, p.value
                if pv == ns.RDF_REIFIES and isinstance(o, TripleTerm):
                    if o.s.value in wanted_iris:
                        reified_subject[sv] = o.s.value
                    continue
                ov = getattr(o, "value", None)
                if pv == ns.RDFS_LABEL and "/source/" in sv and ov:
                    src_labels[sv] = ov
                elif pv == ns.cy("source") and ov:
                    claim_source[sv] = ov
                if sv not in wanted_iris or ov is None:
                    continue
                rec = info[sv]
                if pv in (ns.RDFS_LABEL, ns.cy("nameMentioned"), ns.cy("alias")):
                    rec["names"].add(ov)
                elif pv == ns.cy("domain"):
                    rec["domain"] = ov
                elif pv == ns.cy("country"):
                    rec["country"].add(ov)
                elif pv == ns.cy("sector"):
                    rec["sector"].add(_short(ov))
                elif pv == ns.cy("attackedBy"):
                    rec["groups"].add(_short(ov))
                elif pv == ns.cy("victim"):
                    rec["victims"].add(ov)
                    victim_iris.add(ov)
                elif pv in date_preds:
                    rec["dates"].add(str(ov)[:10])
                elif pv == ns.cy("isIndividual") and str(ov).lower() == "true":
                    rec["is_individual"] = True

    for c_iri, subj in reified_subject.items():
        if c_iri in claim_source:
            info[subj]["sources"].add(src_labels.get(claim_source[c_iri], _short(claim_source[c_iri])))

    # Pass 2: fetch names/domains/countries/individual flags for victims of merged attacks not in wanted_iris
    missing_v = victim_iris - wanted_iris
    if missing_v:
        for f in rdf_files:
            with f.open(encoding="utf-8") as fh:
                for s, p, o in read_ntriples12(fh):
                    sv, pv = s.value, p.value
                    if sv not in missing_v:
                        continue
                    ov = getattr(o, "value", None)
                    if ov is None:
                        continue
                    rec = info[sv]
                    if pv in (ns.RDFS_LABEL, ns.cy("nameMentioned")):
                        rec["names"].add(ov)
                    elif pv == ns.cy("domain"):
                        rec["domain"] = ov
                    elif pv == ns.cy("country"):
                        rec["country"].add(ov)
                    elif pv == ns.cy("sector"):
                        rec["sector"].add(_short(ov))
                    elif pv == ns.cy("isIndividual") and str(ov).lower() == "true":
                        rec["is_individual"] = True

    def is_private(iri: str) -> bool:
        rec = info.get(iri)
        if not rec:
            return False
        if rec["is_individual"]:
            return True
        if any(publish.looks_like_person(n) or _LEAK.search(n) for n in rec["names"]):
            return True
        return any(is_private(v) for v in rec["victims"])

    def describe_node(iri: str) -> dict[str, Any]:
        rec = info.get(iri)
        if not rec:
            return {"id": _short(iri)}
        d: dict[str, Any] = {
            "id": _short(iri),
            "names": sorted(n for n in rec["names"] if not _LEAK.search(n)),
            "domain": rec["domain"],
            "country": sorted(rec["country"]),
            "sector": sorted(s for s in rec["sector"] if s),
            "dates": sorted(rec["dates"]),
            "groups": sorted(g for g in rec["groups"] if g),
            "sources": sorted(s for s in rec["sources"] if s),
        }
        if rec["victims"]:
            d["victims"] = [{"id": _short(v), "names": sorted(info[v]["names"]),
                             "domain": info[v]["domain"], "country": sorted(info[v]["country"])}
                            for v in sorted(rec["victims"])]
        return d

    rng = random.Random(seed)
    limits = {"attack": sample, "org": min(15, sample), "group": min(10, sample)}
    sampled: dict[str, list[dict[str, Any]]] = {}
    totals: dict[str, dict[str, int]] = {}
    for kind in ("attack", "org", "group"):
        eligible = []
        skipped = 0
        for dst in sorted(clusters[kind]):
            members = [dst, *sorted(clusters[kind][dst])]
            if any(is_private(m) for m in members):
                skipped += 1
                continue
            eligible.append(dst)
        picked = rng.sample(eligible, min(limits[kind], len(eligible))) if eligible else []
        sampled[kind] = [{"canonical": describe_node(dst),
                          "merged_in": [describe_node(m) for m in sorted(clusters[kind][dst])]} for dst in picked]
        totals[kind] = {"total_clusters": len(clusters[kind]), "eligible": len(eligible),
                        "skipped_privacy": skipped, "sampled": len(picked)}

    review_summary: dict[str, Any] = {"total": 0, "by_kind": {}}
    review_path = work / "review" / "review.jsonl"
    if review_path.exists():
        rc: Counter[str] = Counter()
        with review_path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    rec = json.loads(line)
                    rc[str(rec.get("kind") or rec.get("reason") or "other")] += 1
        review_summary = {"total": sum(rc.values()), "by_kind": dict(rc.most_common())}

    payload = {"seed": seed, "totals": totals, "review_queue": review_summary, "samples": sampled}
    (out / "audit-merges-30.json").write_text(json.dumps(payload, indent=1, ensure_ascii=False), encoding="utf-8")

    md = ["# Merge audit sample", "", f"Seed: {seed}. Review queue: {review_summary['total']} items ({review_summary['by_kind']}).", ""]
    for kind in ("attack", "org", "group"):
        md.append(f"## {kind.title()} merges ({totals[kind]['sampled']} of {totals[kind]['eligible']} eligible; {totals[kind]['total_clusters']} total)")
        for i, cl in enumerate(sampled[kind], 1):
            md.append(f"### {i}. `{cl['canonical']['id']}`")
            md.append(f"- Canonical: {json.dumps(cl['canonical'], ensure_ascii=False)}")
            for m in cl["merged_in"]:
                md.append(f"- Merged in: {json.dumps(m, ensure_ascii=False)}")
        md.append("")
    (out / "audit-merges-30.md").write_text("\n".join(md), encoding="utf-8")
    return {"totals": totals, "review_total": review_summary["total"]}


# ---------------------------------------------------------------- inferred summary

def sample_inferred_summary(work: Path, execute: tools.Execute, *, seed: int = 42, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    by_rule = execute(PREFIXES + """SELECT ?rule (COUNT(DISTINCT ?c) AS ?claims) WHERE {
      ?c a cy:InferredFact ; cy:rule ?rule .
    } GROUP BY ?rule ORDER BY DESC(?claims)""")
    rows = execute(PREFIXES + f"""SELECT ?a (MIN(?date) AS ?attack_date) (SAMPLE(?gl) AS ?group) ?cve
           (SAMPLE(?pub) AS ?cve_published) (COUNT(DISTINCT ?sc) AS ?stated_cve_count) WHERE {{
      GRAPH ?ic {{ ?a cy:exploits ?v }} ?ic cy:rule "group-exploits-cve" .
      {_ad("?a", "?date")}
      OPTIONAL {{ ?a cy:attackedBy ?g . OPTIONAL {{ ?g rdfs:label ?gl }} }}
      OPTIONAL {{ ?v cy:cveId ?cve }}
      OPTIONAL {{ ?v cy:publishedDate ?pub }}
      OPTIONAL {{ GRAPH ?sc {{ ?a cy:exploits ?v2 }} ?sc cy:evidenceGrade ?sg . FILTER (?sg != grade:inferred) }}
    }} GROUP BY ?a ?cve LIMIT 500""")
    rng = random.Random(seed)
    picked = rng.sample(rows, min(15, len(rows))) if rows else []
    payload = {
        "seed": seed,
        "by_rule": by_rule,
        "group_exploits_cve_sample_pool": len(rows),
        "group_exploits_cve_sample": [{
            "attack": _short(r["a"]),
            "attack_date": (r.get("attack_date") or "")[:10],
            "group": r.get("group"),
            "cve": r.get("cve"),
            "cve_published": (r.get("cve_published") or "")[:10],
            "attack_has_stated_cve": int(r.get("stated_cve_count", 0)) > 0,
        } for r in picked],
    }
    (out / "audit-inferred-summary.json").write_text(json.dumps(payload, indent=1, ensure_ascii=False), encoding="utf-8")
    return {"rules": len(by_rule), "sample": len(picked)}


# ---------------------------------------------------------------- entry point

def run_audit(work: Path, endpoint: str, out: Path, *, sample: int = 30, seed: int = 42,
              private_out: Path | None = None) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    execute: tools.Execute = lambda q: sparql_endpoint(endpoint, q)
    gt = ground_truth(execute)
    (out / "ground-truth.json").write_text(json.dumps(gt, indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "ground-truth.md").write_text(_render_gt_md(gt), encoding="utf-8")
    cs = corpus_stats(work, execute)
    (out / "corpus-stats.json").write_text(json.dumps(cs, indent=1, ensure_ascii=False), encoding="utf-8")
    news_rep = sample_news_audit(work, sample=sample, seed=seed, out=out, private_out=private_out)
    merge_rep = sample_merge_audit(work, sample=sample, seed=seed, out=out)
    inf_rep = sample_inferred_summary(work, execute, seed=seed, out=out)
    return {
        "ground_truth_questions": len(gt),
        "ground_truth_errors": sorted(k for k, v in gt.items() if isinstance(v, dict) and "error" in v),
        "news_audit": news_rep,
        "merge_audit": merge_rep,
        "inferred_summary": inf_rep,
    }
