"""A second news extractor: GO-KGC, a model fine-tuned for grounded, ontology-based graph construction (ADR 0043).

FinaPolat/Qwen3-8B-GO-KGC (CC BY-NC-SA 4.0; Polat, Tiddi and Groth, 2026) reads a text and an ontology and
returns typed triples whose subject, relation and object are each grounded in an exact span of the text. It is
used only through its own prompts (copied from the model card), with thinking off and greedy decoding.

What this module adds around the model:
1. the ontology block for our domain: attack types and victim kinds as classes, so a class carries the attack type
   or the sector, and the relations our questions need;
2. the article cut into windows that fit the model's context;
3. each triple mapped onto our predicates, grouped into one incident per victim and article;
4. the same checks as the other extractor (extract.py): every claim quotes the sentence that holds its relation,
   the quote must be in the article, values must fit the ontology, and the grade is set by rule (grading.py)
   from who speaks in that sentence. The model says nothing about speakers or grades.

Its claims carry their own extractor and prompt version, so the merge step (ADR 0011) folds them with the other
extractor's claims about the same attack, and the two can be compared fact by fact.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from . import grading, ns
from .extract import _LEGAL, Article, Report, _value
from .model import IRI, Batch, Claim, Literal, date_lit, lit
from .quotes import find_quote, normalise

MODEL = "FinaPolat/Qwen3-8B-GO-KGC"
PROMPT_VERSION = "go-kgc-v1"

# ---------------------------------------------------------------- the model's own prompts (model card, verbatim)

SYSTEM = ("You are a knowledge graph construction assistant, expert in ontology-based information extraction, entity "
          "and relation recognition, coreference resolution, relation canonicalization, hierarchical type prediction, "
          "and entity linking. Use your expertise and follow the user instructions to complete the task and satisfy "
          "the output requirements.")

INSTRUCTIONS = """Extract a knowledge graph from the input text according to the provided ontology schema.

## ANCHORS
Identify textual anchors: "entity" (a mention of an entity), "relation" (a phrase explicitly expressing a relation), "literal" (a date, number, or other literal value). `anchor_text` must exactly reproduce the source surface text — never a canonical name, normalization, or synonym. Anchors may overlap and repeat. `anchor_type` can be "entity", "relation", or "literal". Before extracting triples, first sweep the entire text independently and list every entity, relation, and literal mention you can find — including ones that may end up in a final triple — then extract triples from that list.

## COREFERENCE
Resolve pronouns, aliases, and abbreviations to their antecedent when constructing a triplet, only when the antecedent is clearly supported by the text. Do not create a separate entity for a different referring expression to the same thing.

## RELATIONS
A relation anchor is the exact surface expression (verbal, nominal, adjectival, or prepositional) that explicitly encodes an ontology relation; it may be multi-word. Map it to a canonical relation from the ontology schema — the canonical relation need not appear verbatim in the text, and must not replace the surface text in `relation_grounding`. Canonical direction is fixed by the ontology: reverse subject and object if the grammatical construction expresses the relation in the opposite direction.

## COMPLETENESS
Produce a separate triplet for each explicitly stated relation, including coordinated or shared arguments, when supported by the schema.

## GROUNDING
Every subject and object must be grounded to an anchor. `anchor_text` is the exact surface expression; `subject`/`object` is the canonical value used in the graph, and may differ from the grounding (e.g. capitalization, literal normalization). Grounded subject and object must be valid ontology types, and the relation must be a canonical relation from the ontology. Anchor type and subject/object type are independent, do NOT conflate them.

## TYPES
Map every subject and object to a valid type from the ontology schema, using the hierarchy to select the most specific type the text supports. Do not assign a subtype merely because it is plausible. `subject_type` and `object_type` must always be a specific type from the ontology hierarchy — never the literal words "entity", "relation", or "literal", which apply only to `anchor_type`.

## VALIDITY
Every triplet needs a grounded subject, relation, and object; a canonical relation from the ontology; and valid ontology types for subject and object. Omit the triplet if any requirement is not met. Extract only what the text explicitly or unambiguously supports.

## OUTPUT
Return ONLY valid JSON, exactly this structure:

{
    "anchors": [
        {"anchor_text": str, "anchor_type": str}
    ],
    "triplets": [
        {
            "subject_grounding": {"anchor_text": str, "anchor_type": str},
            "subject": str,
            "subject_type": str,
            "relation_grounding": {"anchor_text": str, "anchor_type": str},
            "relation": str,
            "object_grounding": {"anchor_text": str, "anchor_type": str},
            "object": str,
            "object_type": str
        }
    ]
}

If no valid triplets exist, return: {"anchors": [], "triplets": []}"""

# ---------------------------------------------------------------- our ontology, as the model reads it

# Attack classes carry the attack type (extract.ATTACK_TYPES); "Cyberattack" is an attack of unknown type.
ATTACK_CLASSES = {
    "RansomwareAttack": "encryption", "DataTheft": "data-theft", "ExtortionAttack": "extortion",
    "DenialOfServiceAttack": "disruption", "DisruptiveAttack": "disruption", "EspionageIntrusion": "espionage-access",
    "FraudAttack": "fraud", "Defacement": "defacement", "DestructiveAttack": "destruction", "Cyberattack": None,
}
# Victim classes carry the sector (extract.SECTORS); "Organisation" is a victim of unknown sector.
VICTIM_CLASSES = {
    "Hospital": "healthcare", "HealthcareProvider": "healthcare", "School": "education",
    "University": "education", "EducationalInstitution": "education", "GovernmentBody": "government",
    "Municipality": "government", "Bank": "finance", "InsuranceCompany": "finance", "FinancialInstitution": "finance",
    "Manufacturer": "manufacturing", "Retailer": "retail", "TechnologyCompany": "technology",
    "TelecomCompany": "telecom", "EnergyCompany": "energy", "TransportCompany": "transport", "Airline": "transport",
    "Airport": "transport", "MediaCompany": "media", "LawFirm": "legal-professional", "NonProfit": "non-profit",
    "Company": None, "Organisation": None,
}
GROUP_CLASSES = {"RansomwareGroup": None, "StateSponsoredGroup": "state-linked", "HacktivistGroup": "hacktivist",
                 "AttackerGroup": None}

ONTOLOGY = """### Types (Parent: subtypes; a subtype satisfies its ancestors' domain/range)
Cyberattack: RansomwareAttack, DataTheft, ExtortionAttack, DisruptiveAttack, EspionageIntrusion, FraudAttack, Defacement, DestructiveAttack
DisruptiveAttack: DenialOfServiceAttack
Organisation: Company, GovernmentBody, EducationalInstitution, HealthcareProvider, FinancialInstitution, NonProfit
Company: Manufacturer, Retailer, TechnologyCompany, TelecomCompany, EnergyCompany, TransportCompany, MediaCompany, LawFirm, InsuranceCompany
TransportCompany: Airline
GovernmentBody: Municipality
EducationalInstitution: School, University
HealthcareProvider: Hospital
FinancialInstitution: Bank
AttackerGroup: RansomwareGroup, StateSponsoredGroup, HacktivistGroup
Other types: Airport, Country, Vulnerability
Literals: xsd:date, xsd:decimal, xsd:string

### Relations (domain -> range: relations)
- AttackerGroup -> Organisation: attacked
- Cyberattack -> AttackerGroup: carriedOutBy
- Cyberattack -> Organisation: victim
- Cyberattack -> Vulnerability: exploited
- Cyberattack -> xsd:date: attackDate, discoveryDate, disclosureDate
- Cyberattack -> xsd:decimal: recordsExposed, ransomDemandedUSD, ransomPaidUSD, downtimeDays
- Organisation -> Country: country
- Organisation -> Organisation: parentOrganisation
- Organisation -> xsd:string: website"""

# canonical relation → our field (extract.FIELDS), on the attack unless it is about the victim
ATTACK_FIELDS = {"carriedOutBy": "attacker_group", "exploited": "cve", "attackDate": "attack_date",
                 "discoveryDate": "discovery_date", "disclosureDate": "disclosure_date",
                 "recordsExposed": "records_leaked", "ransomDemandedUSD": "ransom_demanded_usd",
                 "ransomPaidUSD": "ransom_paid_usd", "downtimeDays": "downtime_days"}
VICTIM_FIELDS = {"country": "victim_country", "parentOrganisation": "victim_parent", "website": "victim_domain"}


def prompt_id() -> str:
    h = hashlib.sha256((SYSTEM + INSTRUCTIONS + ONTOLOGY).encode()).hexdigest()[:8]
    return f"{PROMPT_VERSION}+{h}"


def user_prompt(text: str) -> str:
    """The end of the user prompt as the model was trained on it: the text as a JSON string, the ontology, Output:."""
    return f"{INSTRUCTIONS}\n\nInput text:\n{json.dumps(text, ensure_ascii=False)}\n\nOntology schema:\n{ONTOLOGY}\n\nOutput:"


# ---------------------------------------------------------------- windows and sentences

_SENTENCE = re.compile(r"(?<=[.!?…])[\"'”’)]?\s+(?=[\"'“‘(]?[A-ZÀ-Ý0-9])|\n{2,}")


def sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE.split(text) if s and s.strip()]


def windows(article: Article, size: int = 3000, limit: int = 4) -> list[str]:
    """The title and text in windows of whole sentences, at most `limit` of them (the model's context is 10,240
    tokens, and its answer lists every anchor)."""
    out, cur = [], article.title.strip() + "\n\n" if article.title else ""
    for s in sentences(article.text):
        if cur and len(cur) + len(s) > size:
            out.append(cur.strip())
            cur = ""
            if len(out) == limit:
                return out
        cur += s + " "
    if cur.strip():
        out.append(cur.strip())
    return out[:limit]


def sentence_with(window: str, *spans: str) -> str | None:
    """The shortest sentence of the window that holds every span (case and spacing ignored)."""
    want = [normalise(s) for s in spans if s]
    hits = [s for s in sentences(window) if all(w in normalise(s) for w in want)]
    return min(hits, key=len)[:600] if hits else None


# ---------------------------------------------------------------- who speaks in a sentence

_CUES = [  # (speaker, cue); the first that matches wins, attribution verbs are required for all but the attackers
    ("attacker", r"\b(?:gang|group|hackers|attackers|threat actors?)\b[^.]{0,60}\b(?:claim\w*|post\w*|list\w*|"
                 r"leak site|said|says)\b|\bleak site\b|\bclaimed responsibility\b"),
    ("regulator", r"\b(?:regulator|data protection (?:authority|commission\w*)|information commissioner|hhs|ocr|"
                  r"ico|sec\b)\b[^.]{0,80}\b(?:said|says|confirm\w*|stated|announced|report\w*|filing)\b"),
    ("government", r"\b(?:police|fbi|cisa|ncsc|bsi|anssi|ministry|government|authorities|agency|prosecutors?|"
                   r"department of)\b[^.]{0,80}\b(?:said|says|confirm\w*|stated|announced|warned)\b"),
    ("investigator", r"\b(?:forensic\w*|investigators?|incident response)\b[^.]{0,80}\b(?:said|says|found|"
                     r"confirm\w*|determined)\b"),
    ("threat-intel", r"\b(?:researchers?|analysts?|security (?:firm|company|vendor)|threat intelligence)\b[^.]{0,80}"
                     r"\b(?:said|says|found|attribut\w*|linked|observed|reported)\b"),
    ("victim", r"\b(?:the (?:company|firm|hospital|school|university|council|city|organi[sz]ation|bank|airline|"
               r"retailer|group)|spokes(?:person|man|woman)|statement|press release|notif\w+|filing|"
               r"(?:chief|ceo|cio|ciso))\b[^.]{0,80}\b(?:said|says|confirm\w*|stated|announced|disclosed|"
               r"notified|told)\b|\b(?:confirmed|disclosed|announced) (?:that|a|an|the)\b|"
               r"\baccording to (?:the |a )?(?:company|firm|hospital|school|university|council|city|bank|"
               r"organi[sz]ation|statement|filing)\b"),
]
_CUE_RE = [(sp, re.compile(rx, re.I)) for sp, rx in _CUES]
SUGGESTED = {"victim": "confirmed", "government": "confirmed", "regulator": "confirmed", "investigator": "confirmed",
             "threat-intel": "attributed", "attacker": "claimed", "journalist": "claimed"}


def speaker(sentence: str, victim: str | None = None) -> str:
    """Who states the sentence, by rule; the journalist when nobody else is quoted."""
    for sp, rx in _CUE_RE:
        if rx.search(sentence):
            return sp
    if victim and re.search(re.escape(victim) + r"[^.]{0,40}\b(?:said|says|confirmed|disclosed|announced|stated)\b",
                            sentence, re.I):
        return "victim"
    return "journalist"


# ---------------------------------------------------------------- triples to claims

@dataclass
class _Incident:
    victim: str
    vclass: str
    quote: str
    window: str


def _anchor(t: dict, part: str) -> str:
    g = t.get(f"{part}_grounding") or {}
    return (g.get("anchor_text") if isinstance(g, dict) else "") or ""


def to_claims(article: Article, answers: list[tuple[str, dict]], extractor: str = MODEL,
              prompt: str | None = None) -> tuple[Batch, Report]:
    """answers: (window, the model's JSON) per window. One attack per victim named in the article."""
    prompt = prompt or prompt_id()
    src = article.source
    batch, rep = Batch(), Report(article.url)
    norm = normalise(article.text + "\n" + article.title)
    retrieved = article.retrieved or ""

    def quoted(window: str, *spans: str) -> str | None:
        q = sentence_with(window, *spans)
        if q and find_quote(q, "", norm):
            return q
        rep.failed_quotes += 1
        return None

    triples = [(w, t) for w, ans in answers for t in (ans.get("triplets") or []) if isinstance(t, dict)]
    # 1. victims, and which attack mention or group refers to which victim
    incidents: dict[str, _Incident] = {}
    attack_of: dict[str, str] = {}   # attack mention (canonical) → victim key
    group_of: dict[str, set] = {}    # victim key → groups said to have attacked it
    attack_class: dict[str, str] = {}
    for w, t in triples:
        rel, s, o = t.get("relation"), (t.get("subject") or "").strip(), (t.get("object") or "").strip()
        if rel in ("victim", "attacked") and o and t.get("object_type") in VICTIM_CLASSES:
            q = quoted(w, _anchor(t, "relation"), _anchor(t, "object"))
            if not q or normalise(_anchor(t, "object")) not in normalise(q):
                rep.rejected.append({"victim": o, "why": "victim not in a sentence found in the article"})
                continue
            key = normalise(o)
            inc = incidents.setdefault(key, _Incident(o, t["object_type"], q, w))
            if VICTIM_CLASSES.get(t["object_type"]) and not VICTIM_CLASSES.get(inc.vclass):
                inc.vclass = t["object_type"]
            if rel == "victim":
                attack_of[normalise(s)] = key
                if t.get("subject_type") in ATTACK_CLASSES:
                    attack_class.setdefault(key, t["subject_type"])
            elif t.get("subject_type") in GROUP_CLASSES:
                group_of.setdefault(key, set()).add((s, t["subject_type"], w, _anchor(t, "relation"), _anchor(t, "subject")))
    if not incidents:
        rep.skipped = "no victim found"
        return batch, rep
    rep.incidents = len(incidents)

    src.describe(batch)
    if article.published:
        batch.state(src.iri, ns.cy("publishedDate"), date_lit(article.published))

    def claim(s: IRI, p: str, o, quote: str, who: str, rule=grading.grade) -> None:
        g = rule(SUGGESTED[who], who, "news", quote)
        batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, g, extractor, speaker=who, quote=quote[:600],
                          prompt_version=prompt, retrieved=retrieved or None))
        rep.kept += 1

    nodes: dict[str, tuple[IRI, IRI]] = {}
    for i, (key, inc) in enumerate(sorted(incidents.items())):
        country = None
        for w, t in triples:
            if t.get("relation") == "country" and normalise(t.get("subject") or "") == key:
                country = _country(t.get("object") or "")
        org = IRI(ns.org_iri(name=_LEGAL.sub("", inc.victim).strip() or inc.victim, country=country))
        atk = IRI(ns.attack_iri("go-kgc", article.url, key))
        nodes[key] = (org, atk)
        batch.typed(org, "Organisation")
        batch.typed(atk, "Attack")
        who = speaker(inc.quote, inc.victim)
        claim(atk, "victim", org, inc.quote, who)
        claim(org, "nameMentioned", Literal(inc.victim), inc.quote, who)
        rep.verified.append({"victim": inc.victim, "victim_quote": inc.quote, "victim_speaker": who, "facts": []})
        sector = VICTIM_CLASSES.get(inc.vclass)
        if sector:
            claim(org, "sector", IRI(ns.vocab("sector", sector)), inc.quote, who)
        kind = ATTACK_CLASSES.get(attack_class.get(key, ""))
        if kind:
            claim(atk, "attackType", IRI(ns.vocab("attack-type", kind)), inc.quote, who)
        for name, gclass, w, rel_anchor, subj_anchor in sorted(group_of.get(key, ())):
            q = quoted(w, rel_anchor, subj_anchor)
            if q:
                _group(batch, claim, atk, name, gclass, q, speaker(q, inc.victim))

    # 2. the other facts, on the attack they are about
    for w, t in triples:
        rel, s, o = t.get("relation"), (t.get("subject") or "").strip(), (t.get("object") or "").strip()
        if rel in ATTACK_FIELDS:
            key = attack_of.get(normalise(s))
        elif rel in VICTIM_FIELDS:
            key = normalise(s) if normalise(s) in incidents else None
        else:
            continue
        if key is None:
            continue
        rep.facts += 1
        q = quoted(w, _anchor(t, "relation"), _anchor(t, "object"))
        if not q:
            rep.rejected.append({"field": rel, "value": o, "why": "quote not found"})
            continue
        org, atk = nodes[key]
        who = speaker(q, incidents[key].victim)
        field = ATTACK_FIELDS.get(rel) or VICTIM_FIELDS[rel]
        if field == "attacker_group":
            _group(batch, claim, atk, o, t.get("object_type") or "AttackerGroup", q, who)
            continue
        val = _country(o) if field == "victim_country" else _value(
            field, _plain_number(o) if field in (
                "records_leaked", "ransom_demanded_usd", "ransom_paid_usd", "downtime_days") else o,
            q, published=article.published, victim=incidents[key].victim)
        if val is None:
            rep.bad_values += 1
            rep.rejected.append({"field": rel, "value": o, "why": "value does not fit"})
            continue
        if field == "cve":
            v = IRI(ns.vulnerability_iri(val))
            batch.typed(v, "Vulnerability")
            batch.state(v, ns.cy("cveId"), Literal(val))
            claim(atk, "exploits", v, q, who)
        elif field in ("attack_date", "discovery_date", "disclosure_date"):
            claim(atk, {"attack_date": "attackDate", "discovery_date": "discoveryDate",
                        "disclosure_date": "disclosureDate"}[field], date_lit(val.isoformat()), q, who)
        elif field in ("records_leaked", "ransom_demanded_usd", "ransom_paid_usd", "downtime_days"):
            claim(atk, {"records_leaked": "recordsLeaked", "ransom_demanded_usd": "ransomDemandedUSD",
                        "ransom_paid_usd": "ransomPaidUSD", "downtime_days": "downtimeDays"}[field], lit(val), q, who)
        elif field == "victim_country":
            claim(org, "country", Literal(val), q, who)
        elif field == "victim_domain":
            claim(org, "domain", Literal(val), q, who)
        elif field == "victim_parent":
            parent = IRI(ns.org_iri(name=_LEGAL.sub("", val).strip() or val))
            batch.typed(parent, "Organisation")
            claim(parent, "nameMentioned", Literal(val), q, who)
            claim(org, "parentOrganisation", parent, q, who)
    return batch, rep


def _group(batch: Batch, claim: Callable, atk: IRI, name: str, gclass: str, quote: str, who: str) -> None:
    grp = IRI(ns.group_iri(name))
    batch.typed(grp, "AttackerGroup")
    batch.label(grp, name)
    claim(atk, "attackedBy", grp, quote, who)
    party = GROUP_CLASSES.get(gclass)
    if party:
        claim(atk, "directedBy", IRI(ns.vocab("directing-party", party)), quote, who, rule=_directing(party))


def _directing(party: str) -> Callable:
    def rule(suggested, who, kind, quote, gives_reasons=False):
        return grading.grade_directing_party(suggested, who, kind, quote, gives_reasons=gives_reasons, party=party)
    return rule


def _plain_number(v: str) -> str:
    """'1.2 million' → '1200000'; the integer check (extract._value) does the rest."""
    m = re.fullmatch(r"\s*([\d.,]+)\s*(thousand|million|billion|k|m|bn)?\s*", v or "", re.I)
    if not m:
        return v
    unit = {"thousand": 1e3, "k": 1e3, "million": 1e6, "m": 1e6, "billion": 1e9, "bn": 1e9}.get((m[2] or "").lower())
    if not unit:
        return m[1]
    try:
        return str(int(float(m[1].replace(",", "")) * unit))
    except ValueError:
        return v


def _country(name: str) -> str | None:
    name = (name or "").strip()
    if re.fullmatch(r"[A-Za-z]{2}", name):
        return name.upper()
    try:
        import pycountry
        return pycountry.countries.lookup(name).alpha_2
    except (ImportError, LookupError):
        return None


# ---------------------------------------------------------------- one article

def extract(article: Article, llm: Callable[[str, str, dict], dict], max_windows: int = 4,
            deadline: float | None = None) -> tuple[Batch, Report]:
    """Run GO-KGC on each window of the article, then check and map its triples."""
    import time

    from .extract import looks_relevant
    if not looks_relevant(article.title, article.text):
        return Batch(), Report(article.url, skipped="not about a cyberattack")
    answers = []
    for w in windows(article, limit=max_windows):
        if deadline and time.time() > deadline:
            break
        answers.append((w, llm(SYSTEM, user_prompt(w), {})))
    if not answers:
        return Batch(), Report(article.url, skipped="out of time")
    return to_claims(article, answers, getattr(llm, "model", MODEL), prompt_id())


def endpoint(base_url: str, model: str = MODEL) -> Any:
    """The client for a vLLM (or llama.cpp) server running GO-KGC: its own prompt only, no response format, thinking
    off, greedy decoding."""
    from .extract import LLM
    return LLM(model=model, base_url=base_url, api_key="local", reasoning_effort=None, formats=["plain"],
               extra={"chat_template_kwargs": {"enable_thinking": False}, "max_tokens": 6000}, timeout=180)


def run(articles, llm: Callable, out, report_path=None, workers: int = 16, deadline: float | None = None,
        log: Callable[[str], None] = print) -> dict:
    """GO-KGC over many articles, `workers` at a time (a vLLM server batches them), into one N-Triples 1.2 file.
    The verified incidents go to `report_path` (private, like the other extractor's, ADR 0041)."""
    import time
    from concurrent.futures import ThreadPoolExecutor

    from .rdf12 import write_ntriples12

    articles = list(articles)
    t0 = time.time()
    stats = {"articles": 0, "skipped": 0, "errors": 0, "incidents": 0, "facts": 0, "kept": 0, "failed_quotes": 0,
             "out_of_time": 0}
    verified = []

    def one(a: Article):
        if deadline and time.time() > deadline:
            return a, None, "out of time"
        try:
            return a, extract(a, llm, deadline=deadline), None
        except Exception as e:  # one bad answer must not stop the run
            return a, None, str(e)[:200]

    with ThreadPoolExecutor(workers) as pool:
        for a, res, err in pool.map(one, articles):
            stats["articles"] += 1
            if stats["articles"] % 50 == 0 or stats["articles"] == len(articles):
                rate = stats["articles"] / max(time.time() - t0, 1e-6)
                log(f"[gokgc] {stats['articles']}/{len(articles)} ({rate * 60:.1f}/min, kept={stats['kept']}, err={stats['errors']})")
            if err:
                stats["out_of_time" if err == "out of time" else "errors"] += 1
                continue
            batch, rep = res
            if rep.skipped == "out of time":
                stats["out_of_time"] += 1
                continue
            if rep.skipped:
                stats["skipped"] += 1
                continue
            for k in ("incidents", "facts", "kept", "failed_quotes"):
                stats[k] += getattr(rep, k)
            write_ntriples12(batch, out)
            if rep.verified:
                verified.append({"url": a.url, "incidents": rep.verified})
    if report_path:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump({"model": MODEL, "prompt": prompt_id(), "stats": stats, "usage": getattr(llm, "usage", {}),
                       "verified": verified}, f, ensure_ascii=False)
    return stats
