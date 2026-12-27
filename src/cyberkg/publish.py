"""The publication filter (ADR 0021, amended by ADR 0035): the public graph is made from the full graph, never
published as is.

1. A victim organisation is named when a source says it was attacked at the grade confirmed, attributed or
   claimed (ADR 0035). Claimed names, mostly from leak-site trackers, are published as claims: the pages mark
   them "claimed by the attackers, not confirmed". Speculative and inferred victims stay anonymous.
2. Individuals are never named: organisations marked cy:isIndividual (set by the model, ADR 0012), names with a
   personal title or professional suffix ("Dr. Weber", "Jane Doe DDS"), and bare personal-looking names
   ("Jane Doe") with no word that marks an organisation, which structured sources such as leak sites can hold.
3. Nothing points at a leak site: `.onion` addresses are dropped wherever they occur; leak-site records are cited
   through the tracker, never by the listing's own address.

Anonymous victims keep their sector, country and size band, and every attack on them is still counted.
Their records get salted IRIs (so a domain cannot be hashed and looked up); their names, domains, labels,
logos and parent links are dropped; quotes on claims about them are withheld; news sources that mention them
lose their URL and title; leak-site records lose the victim's name. A last scan fails the build if any
anonymous victim's name or any `.onion` address is left in the output.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from . import ns
from .model import IRI, Literal
from .quotes import normalise
from .rdf12 import TripleTerm, read_ntriples12, term

NAMEABLE_GRADES = {ns.vocab("evidence-grade", g) for g in ("confirmed", "attributed", "claimed")}  # ADR 0035
NOT_NAMING_KINDS = {ns.vocab("source-kind", "pipeline-rule")}  # inferred facts never name anyone
STRUCTURED_KINDS = {ns.vocab("source-kind", k) for k in (
    "reference-dataset", "government-catalogue", "leak-site-tracker", "incident-dataset", "pipeline-rule")}
WITHHELD = "quote withheld: the victim is not named publicly (ADR 0021)"

C = {k: ns.cy(k) for k in ("victim", "nameMentioned", "domain", "parentOrganisation", "isIndividual", "mergedInto",
                           "victimRollUp", "source", "evidenceGrade", "sourceKind", "quote", "sourceRecord", "url",
                           "Organisation", "Attack")}
LABEL, TYPE, REIFIES, LOGO = ns.RDFS_LABEL, ns.RDF_TYPE, ns.RDF_REIFIES, ns.SCHEMA + "logo"
DROP_ON_ANON_ORG = {C["nameMentioned"], C["domain"], LABEL, LOGO, C["parentOrganisation"], C["isIndividual"], C["mergedInto"]}

_PERSON_MARK = re.compile(r"(^|\s)(dr|mr|mrs|ms|miss|prof|sir|herr|frau|mme|m\.)\.?\s|"
                          r"\b(dds|dmd|md|cpa|esq|pllc|pc|do|od|dvm|phd)\.?$", re.I)
# professional credentials after a name ("Jane Doe, M.D., P.C.", "John Roe DPM"), read with dots removed; they
# count when they close the name or come before a comma or a practice suffix, so "MD Anderson" is not caught
_CREDENTIAL = re.compile(r"[\s,](md|do|dds|dmd|dpm|od|dc|dvm|phd|psyd|lcsw|lpc|lmft|np|fnp|aprn|crna|rn|pa-c|cpa|esq|"
                         r"facs|faap|facp|mph|mba)(?=\s*(,|$|(pc|pa|pllc|llc|inc|ltd)\s*$))", re.I)
_FIRST_INITIAL_LAST = re.compile(r"^[A-Z][a-z]+\s+[A-Z]\.?\s+[A-Z][a-z'-]+$")  # "Jane Q Doe": a person's name


# words that make a name an organisation's: with one of these (or "&", a digit, a domain), "First Last" is not judged
_ORG_WORDS = set("""inc llc llp ltd limited gmbh ag sa plc bv spa oy ab co corp corporation company srl sarl sas kg nv
pty pte lp pc pa pllc cic group holding holdings partners partnership associates association assn society
services service solutions systems system technologies technology tech software consulting consultants
international global national america american americas usa europe european industries industry industrial
manufacturing manufacturer products product logistics transport transportation shipping trucking freight
construction builders building contractors engineering energy power electric utilities utility water gas oil
bank banking capital financial finance insurance investments investment credit fund trust realty properties
property estate homes hotel hotels resort restaurant restaurants foods food farms farm dairy brewing winery
health healthcare medical medicine clinic clinics hospital hospitals care pharmacy pharma pharmaceuticals labs
laboratory laboratories dental dentistry vision imaging diagnostics therapy rehab rehabilitation surgery
surgical orthopedics orthopaedics pediatrics cardiology radiology oncology physicians practice center centre
school schools academy university college institute education district county city town village municipality
municipal state government department ministry council authority agency police court courts library museum
church ministries diocese parish foundation fund charity trustees union federation club league
law legal attorneys lawyers solicitors advocates firm accounting accountants cpas tax
media news press publishing printing design studio studios marketing communications network networks telecom
motors automotive auto cars parts equipment machinery tools steel metal metals plastics chemicals chemical
textiles apparel fashion retail store stores shop shops market supermarket wholesale distribution distributors
supply supplies trading import export airlines airways airport aviation marine port cargo mutual symphony
orchestra brothers bros brick textile textiles drilling shoes pipes drug drugs gear golf interiors displays tire
tires coffee racing electrics contracting merchants sales management informatique energia engenharia judicial
biotech components voyages cannabis distributing strategic architects architecture records publications
collections security fitness casino springs lines endodontics orthodontics periodontics dermatology ophthalmology
optometry urology neurology nephrology gastroenterology podiatry psychiatry psychology counseling counselling
chiropractic audiology anesthesia anesthesiology obstetrics gynecology obgyn ent eye ear vein spine pain sleep
allergy asthma kidney heart cancer women children kids family manor village villa smiles surgeons specialists
consultants partners physicians doctors nursing hospice homecare behavioral wellness recovery treatment""".split())
_GIVEN = frozenset(l for l in (Path(__file__).parent / "data" / "given_names.txt").read_text(encoding="utf-8").split("\n")
                   if l and not l.startswith("#"))
_WORD = re.compile(r"^(?:[A-Z][a-z'’-]+|[A-Z]{2,})$")  # Doe, O'Neil, DOE


def looks_like_person(name: str) -> bool:
    """Titles and professional credentials mark a person or a practice named after one ("Dr. Weber",
    "Jane Doe DDS", "John Roe, M.D., P.C.", "Jane Q. Doe"). So does a bare name of two or three capitalised words
    that starts with a given name and has no word that marks an organisation ("Jane Doe", "Mary Ann Jones"):
    structured sources (leak sites, breach portals) do not pass through the model, which flags individuals in
    news (cy:isIndividual). Some companies are caught too ("Victoria Benelux"): they stay anonymous but counted,
    since naming a person by mistake is the error to avoid."""
    n = name.strip()
    if not n or ns.normalise_domain(n):
        return False
    if _PERSON_MARK.search(n) or _CREDENTIAL.search(n.replace(".", "")) or _FIRST_INITIAL_LAST.match(n):
        return True
    words = n.replace(",", " ").split()
    return (2 <= len(words) <= 3 and all(_WORD.match(w) for w in words) and words[0].lower() in _GIVEN
            and not {w.lower() for w in words} & _ORG_WORDS)


def _salt() -> bytes:
    return os.environ.get("CYBERKG_PUBLIC_SALT", "change-me-in-production").encode()


def anon_iri(kind: str, iri: str) -> IRI:
    h = hmac.new(_salt(), iri.encode(), hashlib.sha256).hexdigest()[:20]
    return IRI(f"{ns.ID}{kind}/anon/{h}")


@dataclass
class Plan:
    named: set[str] = field(default_factory=set)
    anon_orgs: dict[str, IRI] = field(default_factory=dict)
    anon_attacks: dict[str, IRI] = field(default_factory=dict)
    anon_sources: set[str] = field(default_factory=set)
    anon_names: set[str] = field(default_factory=set)
    named_names: set[str] = field(default_factory=set)  # name forms of named organisations (see names_anon)
    drop_claims: set[str] = field(default_factory=set)
    withhold_quote: set[str] = field(default_factory=set)
    leak_claims: set[str] = field(default_factory=set)
    stats: dict[str, int] = field(default_factory=lambda: defaultdict(int))


def _renamed(open_lines: Callable[[], Iterable[str]], rename: dict[str, str] | None):
    r = (lambda t: IRI(rename[t.value]) if isinstance(t, IRI) and t.value in rename else t) if rename else (lambda t: t)
    for s, p, o in read_ntriples12(open_lines()):
        if rename and p.value == C["mergedInto"]:
            yield s, p, o
        elif isinstance(o, TripleTerm):
            yield r(s), p, TripleTerm(r(o.s), o.p, r(o.o))
        else:
            yield r(s), p, r(o)


def plan(open_lines: Callable[[], Iterable[str]], rename: dict[str, str] | None = None) -> Plan:
    kind: dict[str, str] = {}
    triple: dict[str, tuple] = {}
    source: dict[str, str] = {}
    grade: dict[str, str] = {}
    names: dict[str, set[str]] = defaultdict(set)
    orgs, attacks, individuals = set(), set(), set()
    victims: dict[str, set[str]] = defaultdict(set)
    parent_of: dict[str, set[str]] = defaultdict(set)
    for s, p, o in _renamed(open_lines, rename):
        pv = p.value
        if pv == REIFIES:
            triple[s.value] = (o.s.value, o.p.value, getattr(o.o, "value", None))
        elif pv == C["sourceKind"]:
            kind[s.value] = o.value
        elif pv == C["source"]:
            source[s.value] = o.value
        elif pv == C["evidenceGrade"]:
            grade[s.value] = o.value
        elif pv in (C["nameMentioned"], LABEL):
            names[s.value].add(o.value)
        elif pv == C["isIndividual"] and o.value == "true":
            individuals.add(s.value)
        elif pv == TYPE and o.value == C["Organisation"]:
            orgs.add(s.value)
        elif pv == TYPE and o.value == C["Attack"]:
            attacks.add(s.value)
        elif pv == C["victim"]:
            victims[s.value].add(o.value)
        elif pv == C["parentOrganisation"]:
            parent_of[o.value].add(s.value)

    pl = Plan()
    supported: set[str] = set()
    for c, (s, p, o) in triple.items():
        if p == C["victim"] and grade.get(c) in NAMEABLE_GRADES and kind.get(source.get(c, "")) not in NOT_NAMING_KINDS:
            supported.add(o)
    person = {o for o in orgs if any(looks_like_person(n) for n in names.get(o, ()))}
    victim_orgs = {v for vs in victims.values() for v in vs}
    pl.named = {o for o in supported if o not in individuals and o not in person}
    # a parent is named only through a named child; anything else that is not named is anonymous
    for parent, children in parent_of.items():
        if parent not in victim_orgs and children & pl.named and parent not in individuals and parent not in person:
            pl.named.add(parent)
    for o in sorted(orgs - pl.named):
        pl.anon_orgs[o] = anon_iri("org", o)
        for n in names.get(o, ()):
            pl.anon_names |= name_variants(n)
        d = ns.normalise_domain(o.rsplit("/", 1)[-1]) if o.startswith(ns.ID + "org/") else None
        if d:
            pl.anon_names |= name_variants(d)
    for a in attacks:
        if victims.get(a) and not (victims[a] & pl.named):
            pl.anon_attacks[a] = anon_iri("attack", a)
    pl.named_names = {v for o in pl.named for n in names.get(o, ()) for v in name_variants(n)}
    pl.anon_names -= pl.named_names
    anon_any = set(pl.anon_orgs) | set(pl.anon_attacks)
    for c, (s, p, o) in triple.items():
        src = source.get(c, "")
        if kind.get(src) == ns.vocab("source-kind", "leak-site-tracker"):
            pl.leak_claims.add(c)
        if s in pl.anon_orgs and p in DROP_ON_ANON_ORG or (o in pl.anon_orgs and p in (C["parentOrganisation"], C["victimRollUp"])):
            pl.drop_claims.add(c)
        elif s in anon_any or o in anon_any:
            pl.withhold_quote.add(c)
            if kind.get(src) not in STRUCTURED_KINDS:
                pl.anon_sources.add(src)
        if s in pl.anon_attacks and p == LABEL:
            pl.drop_claims.add(c)
    pl.stats.update({"organisations named": len(pl.named), "organisations anonymous": len(pl.anon_orgs),
                     "attacks on anonymous victims": len(pl.anon_attacks), "sources withheld": len(pl.anon_sources),
                     "people-like names": len(person & orgs), "individuals": len(individuals & orgs)})
    return pl


_TOKEN = re.compile(r"[\w.-]+")


_NOT_TEXT = {ns.XSD + t for t in ("integer", "decimal", "double", "float", "boolean", "date", "dateTime", "gYear")}


def names_anon(text: str, names: set[str], max_ngram: int = 6, allowed: set[str] | frozenset = frozenset(),
               max_allowed: int = 40, min_ngram: int = 1) -> str | None:
    """The first anonymous name found in the text, if any. Spans that are a named organisation's name
    (`allowed`) are skipped first: "Example Health d/b/a PayrHealth", named by a regulator, does not name an
    anonymous "PayrHealth" listing, nor a leak-site victim called "Health". Elsewhere the names still count."""
    toks = _TOKEN.findall(normalise(text))
    masked = [False] * len(toks)
    if allowed:
        i = 0
        while i < len(toks):
            for k in range(min(max_allowed, len(toks) - i), 0, -1):  # longest named span first
                if " ".join(toks[i:i + k]) in allowed:
                    masked[i:i + k] = [True] * k
                    i += k - 1
                    break
            i += 1
    for i in range(len(toks)):
        for k in range(1, max_ngram + 1):
            if i + k > len(toks) or masked[i + k - 1]:
                break
            if k >= min_ngram and " ".join(toks[i:i + k]) in names:
                return " ".join(toks[i:i + k])
    return None


_LEGAL_TAIL = re.compile(r"\s+(inc|llc|llp|ltd|limited|gmbh|ag|sa|plc|bv|spa|oy|ab|co|corp|corporation|company|srl|sarl|sas|kg|nv|pty|pte)$")


def name_variants(name: str) -> set[str]:
    """The forms of a name to look for: as given, without a legal suffix, and a domain's registrable name."""
    from .merge import domain_key

    base = " ".join(_TOKEN.findall(normalise(name)))
    out = {base, _LEGAL_TAIL.sub("", base)}
    d = ns.normalise_domain(name)
    if d:
        out.add(domain_key(d))
    return {v for v in out if len(v) >= 4 and not v.replace(" ", "").isdigit()}  # "2008" names no one


def _keep(s: str, p: str, o, pl: Plan) -> bool:
    if s in pl.anon_orgs and p in DROP_ON_ANON_ORG:
        return False
    if isinstance(o, IRI) and o.value in pl.anon_orgs and p in (C["parentOrganisation"], C["victimRollUp"]):
        return False
    if p == C["mergedInto"] and (s in pl.anon_orgs or s in pl.anon_attacks):
        return False
    if s in pl.anon_attacks and p == LABEL:
        return False
    if s in pl.anon_sources and p in (C["url"], LABEL):
        return False
    if isinstance(o, Literal) and ".onion" in o.value.lower():
        return False
    return True


_REFERENCE = tuple(ns.ID + k for k in ("group/", "technique/", "software/", "mitigation/", "weakness/",
                                       "vulnerability/", "product/", "campaign/mitre/", "source/"))


def _names_victim(text: str, pl: Plan, reference: bool) -> str | None:
    """An anonymous victim's name in `text`. In text about reference entities (groups, techniques, software,
    vulnerabilities, products…) only names of two words or more count: a one-word name variant ("alpha", from a
    domain) is a common word there ("ALPHA SPIDER", an alias), not a victim (ADR 0036)."""
    return names_anon(text, pl.anon_names, allowed=pl.named_names, min_ngram=2 if reference else 1)


def write_public(open_lines: Callable[[], Iterable[str]], out: TextIO, pl: Plan,
                 rename: dict[str, str] | None = None) -> dict[str, int]:
    m = {**{k: v for k, v in pl.anon_orgs.items()}, **pl.anon_attacks}

    def a(t):
        return m.get(t.value, t) if isinstance(t, IRI) else t

    n = defaultdict(int)
    done_withheld: set[str] = set()
    about_reference: set[str] = set()  # claims about reference entities (their lines follow the reifies line)
    for s, p, o in _renamed(open_lines, rename):
        sv, pv = s.value, p.value
        if sv in pl.drop_claims:
            n["claim lines dropped"] += 1
            continue
        if pv == REIFIES:
            inner = (o.s.value, o.p.value, o.o)
            if inner[0].startswith(_REFERENCE):
                about_reference.add(sv)
            if not _keep(*inner, pl):
                n["claim lines dropped"] += 1
                continue
            out.write(f"{term(s)} {term(p)} <<( {term(a(o.s))} {term(o.p)} {term(a(o.o))} )>> .\n")
            continue
        if pv == C["quote"] and sv not in pl.withhold_quote and _names_victim(o.value, pl, sv in about_reference):
            pl.withhold_quote.add(sv)
            n["quotes naming an anonymous victim"] += 1
        if sv in pl.withhold_quote and pv == C["quote"]:
            if sv not in done_withheld:
                out.write(f"{term(s)} <{C['sourceRecord']}> {term(Literal(WITHHELD))} .\n")
                done_withheld.add(sv)
            n["quotes withheld"] += 1
            continue
        if pv == C["sourceRecord"] and sv in pl.withhold_quote and sv not in pl.leak_claims:  # a record of an unnamed victim
            out.write(f"{term(s)} {term(p)} {term(Literal(WITHHELD))} .\n")
            n["records withheld"] += 1
            continue
        if sv in pl.leak_claims and pv == C["sourceRecord"]:
            out.write(f"{term(s)} {term(p)} {term(Literal('leak-site listing, cited through the tracker (ADR 0021)'))} .\n")
            continue
        if not _keep(sv, pv, o, pl) or (isinstance(o, Literal) and pv != C["sourceRecord"] and o.datatype not in _NOT_TEXT
                                         and _names_victim(o.value, pl, sv.startswith(_REFERENCE))):
            n["statements dropped"] += 1
            continue
        out.write(f"{term(a(s))} {term(p)} {term(a(o))} .\n")
        n["lines written"] += 1
    return dict(n)


# ---------------------------------------------------------------- the publication checks

def scan_public(lines: Iterable[str], pl: Plan) -> list[str]:
    """Every literal in the public graph is checked again for anonymous names and leak-site addresses (one-word
    names only outside reference data, see _names_victim)."""
    problems = []
    about_reference: set[str] = set()  # claims whose statement is about a reference entity
    for s, p, o in read_ntriples12(lines):
        reference = s.value.startswith(_REFERENCE) or s.value in about_reference
        if p.value == ns.RDF_REIFIES and isinstance(o, TripleTerm):
            reference = o.s.value.startswith(_REFERENCE)
            if reference:
                about_reference.add(s.value)
            o = o.o
        if not isinstance(o, Literal):
            continue
        if ".onion" in o.value.lower():
            problems.append(f"leak-site address in {s.value} {p.value}")
        hit = o.datatype not in _NOT_TEXT and _names_victim(o.value, pl, reference)
        if hit:
            problems.append(f"anonymous victim named in {s.value} {p.value}: {hit!r}")
        if len(problems) > 50:
            break
    return problems


def publish(open_lines: Callable[[], Iterable[str]], out_path: str, rename: dict[str, str] | None = None) -> dict:
    pl = plan(open_lines, rename)
    with open(out_path, "w", encoding="utf-8") as out:
        written = write_public(open_lines, out, pl, rename)
    with open(out_path, encoding="utf-8") as f:
        problems = scan_public(f, pl)
    return {"plan": dict(pl.stats), "written": written, "problems": problems}
