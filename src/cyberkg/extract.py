"""Claims from news articles with a language model, each backed by a verbatim quote (ADR 0012).

The model fills a fixed form: for each incident in the article, the victim and a list of facts, each with
the quote it rests on, who is speaking, and a suggested grade. The code then:
1. drops every fact whose quote is not in the article (the quote check);
2. sets the grade by rule (grading.py), the model's grade is only a suggestion;
3. maps values onto the ontology's lists and drops values that do not fit;
4. writes claims about a provisional attack per incident, which the merge step (ADR 0011) folds into
   attacks from other sources.

The model is configuration (ADR 0026): any OpenAI-compatible endpoint, by default Hugging Face Inference
Providers with gpt-oss-120b.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Callable

from . import grading, ns
from .model import IRI, Batch, Claim, Literal, date_lit, lit
from .quotes import (
    find_quote,
    normalise,
    resolve_date,
    supports_downtime_days,
    supports_named_entity,
    supports_ransom,
    supports_records_leaked,
)
from .sources import Source

# ---------------------------------------------------------------- the form

SECTORS = ["agriculture", "construction", "education", "energy", "finance", "government", "healthcare",
           "hospitality", "legal-professional", "manufacturing", "media", "non-profit", "real-estate", "retail",
           "technology", "telecom", "transport", "ai-research", "other"]
ATTACK_TYPES = ["encryption", "data-theft", "extortion", "disruption", "espionage-access", "fraud", "defacement",
                "destruction"]
ENTRY_POINTS = ["phishing", "exposed-service", "stolen-credentials", "compromised-supplier", "insider"]
SPEAKERS = ["victim", "ai-provider", "investigator", "government", "regulator", "threat-intel", "journalist",
            "attacker"]
GRADES = ["confirmed", "attributed", "claimed", "speculative"]
DIRECTING = ["criminal", "state-linked", "hacktivist", "insider", "unsanctioned-ai-agents"]
AI_ROLES = ["weapon", "unsanctioned-agent", "target", "surface"]
AGENT_COUNT = ["tool-only", "single", "swarm"]
HUMAN_ROLE = ["autonomous", "on-the-loop", "in-the-loop"]
SWARM_SIGNS = ["parallel-steps", "machine-speed", "many-sessions", "coordination-code"]
SIZE_BANDS = ["micro", "small", "medium", "large"]

# A short list of common ATT&CK techniques the model may map a described method onto; anything else is left out.
TECHNIQUES = {
    "T1566": "Phishing", "T1190": "Exploit Public-Facing Application", "T1133": "External Remote Services",
    "T1078": "Valid Accounts", "T1110": "Brute Force", "T1195": "Supply Chain Compromise",
    "T1199": "Trusted Relationship", "T1189": "Drive-by Compromise", "T1204": "User Execution",
    "T1059": "Command and Scripting Interpreter", "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery", "T1485": "Data Destruction", "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service", "T1491": "Defacement", "T1567": "Exfiltration Over Web Service",
    "T1041": "Exfiltration Over C2 Channel", "T1657": "Financial Theft", "T1219": "Remote Access Software",
    "T1021": "Remote Services", "T1003": "OS Credential Dumping", "T1621": "Multi-Factor Authentication Request Generation",
    "T1656": "Impersonation", "T1534": "Internal Spearphishing", "T1530": "Data from Cloud Storage",
    "T1213": "Data from Information Repositories", "T1562": "Impair Defenses", "T1588": "Obtain Capabilities",
}

FIELDS = {
    # field: (what it is, allowed values or a value type)
    "victim_domain": ("the victim's own web domain, only if the article gives it", "domain"),
    "victim_country": ("the victim's country, as an ISO 3166-1 alpha-2 code (include whenever stated by country, nationality, city, state or regulator)", "country"),
    "victim_sector": ("the victim's sector", SECTORS),
    "victim_size": ("the victim's size: micro <10 staff, small <50, medium <250, large", SIZE_BANDS),
    "victim_parent": ("the victim's parent organisation, by name", "text"),
    "attacker_group": ("the named attacker group, by the name the article uses (omit if unknown or unnamed)", "text"),
    "directing_party": ("who directed the attack", DIRECTING),
    "attack_date": ("when the attack happened, YYYY-MM-DD", "date"),
    "discovery_date": ("when the victim discovered it, YYYY-MM-DD", "date"),
    "disclosure_date": ("when it was first made public, YYYY-MM-DD", "date"),
    "attack_type": ("what the attack did; one fact per type", ATTACK_TYPES),
    "entry_point": ("how the attackers got in", ENTRY_POINTS),
    "cve": ("an exploited vulnerability, CVE-YYYY-NNNN", "cve"),
    "technique": ("an attacker technique, as an ATT&CK ID from the list", list(TECHNIQUES)),
    "records_leaked": ("number of records, customers, employees or people whose data was actually exposed or stolen (NOT total customer base, assets under management, or outage lockouts; plain integer, e.g. 85000)", "integer"),
    "downtime_days": ("days the victim's operations were disrupted", "integer"),
    "ransom_demanded_usd": ("explicit ransom or extortion payment demanded by attackers, in US dollars (NOT cryptocurrency thefts, regulatory fines, or total financial losses)", "integer"),
    "ransom_paid_usd": ("explicit ransom or extortion payment actually paid to attackers, in US dollars (NOT stolen funds, thefts, or financial losses)", "integer"),
    "ai_role": ("how AI, an LLM or an ML system was involved: weapon (used by attackers), unsanctioned-agent "
                "(rogue/escaped agent), target (AI model/platform/keys targeted), or surface (agent/LLM exploited "
                "via prompt injection, MCP or tools)", AI_ROLES),
    "ai_agent_count": ("whether AI agents carried out the attack: a tool used by humans, one agent, or a swarm",
                       AGENT_COUNT),
    "ai_human_role": ("for AI agents: autonomous, humans supervising (on the loop), or humans approving steps (in the loop)",
                      HUMAN_ROLE),
    "swarm_sign": ("a technical sign of an agent swarm, as described in a report", SWARM_SIGNS),
}

PROMPT_VERSION = "extract-v2"

SYSTEM = """You extract facts about cyberattacks from one news article, for a database that cites every fact.

Rules:
- Report only incidents the article itself describes: a specific attack on a specific victim organisation.
  Ignore general advice, statistics, other incidents mentioned in passing, and attacks on unnamed victims.
- Every fact needs a "quote": a short passage copied EXACTLY from the article, in the article's language,
  that states the fact (one sentence or part of one, at most 300 characters). Do not translate, fix or shorten
  words inside a quote; you may use "..." to skip words. A fact without such a passage must be left out.
- "speaker" is who states the fact in the quote: the victim itself, an AI provider, an investigator
  (forensics, police), a government agency, a regulator, a threat-intelligence firm, the journalist, or
  the attackers. "grade" is your suggestion: confirmed (stated by the victim, an investigator, a government
  or the AI provider), attributed (a threat-intelligence report that gives reasons), claimed (a journalist or
  the attackers, without detail), speculative (only suspected). Set "gives_reasons" when a
  threat-intelligence attribution explains its evidence.
- "victim_is_individual" is true when the victim is a person, a sole trader, or a business named after a person.
- Use only the values listed for each field. Leave a field out when the article does not state it.
- Always extract victim_country, victim_sector and records_leaked when the article states or clearly identifies them
  (such as "U.K. telecom company", "Indian banks", or "85,000 customers").
- Write dates as YYYY-MM-DD only when the quote states a specific day (resolve yearless dates such as "10 December" against the article's Published date, never an earlier year unless the quote says so).
- Never record stolen cryptocurrency, fines, or general financial losses as ransom_demanded_usd or ransom_paid_usd.
- Never record total customer count, staff size, or users locked out during an outage as records_leaked.

Fields:
""" + "\n".join(f"- {k}: {v[0]}" + (f" (one of: {', '.join(v[1])})" if isinstance(v[1], list) and k != "technique" else "")
                for k, v in FIELDS.items()) + "\n- technique IDs: " + "; ".join(f"{k} {v}" for k, v in TECHNIQUES.items())

SCHEMA = {
    "type": "object",
    "properties": {
        "incidents": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "victim": {"type": "string"},
                    "victim_quote": {"type": "string"},
                    "victim_speaker": {"type": "string", "enum": SPEAKERS},
                    "victim_grade": {"type": "string", "enum": GRADES},
                    "victim_is_individual": {"type": "boolean"},
                    "facts": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "field": {"type": "string", "enum": list(FIELDS)},
                                "value": {"type": "string"},
                                "quote": {"type": "string"},
                                "speaker": {"type": "string", "enum": SPEAKERS},
                                "grade": {"type": "string", "enum": GRADES},
                                "gives_reasons": {"type": "boolean"},
                            },
                            "required": ["field", "value", "quote", "speaker", "grade", "gives_reasons"],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": ["victim", "victim_quote", "victim_speaker", "victim_grade", "victim_is_individual", "facts"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["incidents"],
    "additionalProperties": False,
}


def prompt_id() -> str:
    """The prompt version plus a hash of the prompt and schema, so any change shows in the claims."""
    h = hashlib.sha256((SYSTEM + json.dumps(SCHEMA, sort_keys=True)).encode()).hexdigest()[:8]
    return f"{PROMPT_VERSION}+{h}"


# ---------------------------------------------------------------- the model

def _default_api_key(base_url: str) -> str | None:
    if os.environ.get("CYBERKG_LLM_API_KEY"):
        return os.environ["CYBERKG_LLM_API_KEY"]
    if "googleapis.com" in (base_url or "") and os.environ.get("GEMINI_API_KEY"):
        return os.environ["GEMINI_API_KEY"]
    return os.environ.get("HF_TOKEN")


def _default_reasoning_effort() -> str | None:
    raw = os.environ.get("CYBERKG_REASONING_EFFORT")
    if raw is None:
        return "low"
    raw = raw.strip()
    return raw or None


@dataclass
class LLM:
    """An OpenAI-compatible chat endpoint. Settings come from the environment unless given."""

    model: str = field(default_factory=lambda: os.environ.get("CYBERKG_EXTRACT_MODEL", "openai/gpt-oss-120b:cheapest"))
    base_url: str = field(default_factory=lambda: os.environ.get("CYBERKG_LLM_BASE_URL", "https://router.huggingface.co/v1"))
    api_key: str | None = None
    reasoning_effort: str | None = field(default_factory=_default_reasoning_effort)
    timeout: float = 180
    retries: int = 5
    usage: dict = field(default_factory=lambda: {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})

    def __post_init__(self) -> None:
        if self.api_key is None:
            self.api_key = _default_api_key(self.base_url)

    formats: list = field(default_factory=lambda: ["json_schema", "json_object", None])
    # "plain" in formats: the prompt is sent as it is, with no response format and no schema (GO-KGC, ADR 0043);
    # extra: more request fields, such as a server's chat template switches
    extra: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _body(self, system: str, user: str, schema: dict, fmt: str | None) -> dict:
        if fmt == "plain":
            return {"model": self.model, "temperature": 0, **self.extra,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if fmt is None:  # the provider takes no response format: ask for JSON in the prompt
            user = user + "\n\nAnswer with one JSON object that follows this JSON schema:\n" + json.dumps(schema)
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
        }
        if fmt == "json_schema":
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": "extraction", "schema": schema, "strict": True}}
        elif fmt == "json_object":
            body["response_format"] = {"type": "json_object"}
            body["messages"][1]["content"] = user + "\n\nAnswer with one JSON object that follows this JSON schema:\n" + json.dumps(schema)
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        return body

    def _post(self, body: dict) -> dict:
        req = urllib.request.Request(f"{self.base_url.rstrip('/')}/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.load(r)

    def __call__(self, system: str, user: str, schema: dict) -> dict:
        last: Exception | None = None
        attempt = 0
        while attempt < self.retries:
            fmt = self.formats[0]
            try:
                res = self._post(self._body(system, user, schema, fmt))
                with self._lock:
                    self.usage["calls"] += 1
                    for k in ("prompt_tokens", "completion_tokens"):
                        self.usage[k] += int((res.get("usage") or {}).get(k, 0) or 0)
                return parse_json(res["choices"][0]["message"].get("content") or "")
            except urllib.error.HTTPError as e:
                try:
                    err_body = e.read().decode("utf-8", "replace").strip()[:400]
                except Exception:
                    err_body = ""
                detail = f"HTTP {e.code} {e.reason}: {err_body}" if err_body else f"HTTP {e.code} {e.reason}"
                last = RuntimeError(detail)
                low = err_body.lower()
                if e.code in (401, 403) or (e.code == 400 and any(k in low for k in ("api_key_invalid", "api key not valid", "invalid api key"))):
                    raise RuntimeError(f"the model endpoint refused the token ({detail})") from e
                if e.code == 404:
                    raise RuntimeError(f"the model or endpoint was not found ({detail})") from e
                if e.code in (400, 422):
                    with self._lock:
                        if self.reasoning_effort and "reasoning_effort" in low:
                            self.reasoning_effort = None
                            continue
                        if self.formats[0] == fmt and len(self.formats) > 1:
                            self.formats.pop(0)
                            continue
                        if self.reasoning_effort:
                            self.reasoning_effort = None
                            continue
                if e.code == 429:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else min(60, 2 ** (attempt + 1))
                    time.sleep(delay)
                    attempt += 1
                    continue
            except Exception as e:  # network, rate limit, malformed output: retry with backoff
                last = e
            time.sleep(min(30, 2 ** attempt))
            attempt += 1
        raise RuntimeError(f"extraction failed after {self.retries} attempts: {last}")


def parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    start, end = text.find("{"), text.rfind("}")
    return json.loads(text[start:end + 1])


# ---------------------------------------------------------------- relevance gate

_CYBER = re.compile(r"(ransomware|cyber\s?-?attack|cyberangriff|hacker|hackers|hacked|data breach|datenleck|"
                    r"cyberattaque|piratage|ciberataque|attacco informatico|data leak|breach|malware|ddos|"
                    r"extortion|leak site|cybersecurity incident|security incident|sicherheitsvorfall|intrusion|"
                    r"prompt\s+injection|llmjacking|malicious\s+mcp|rogue\s+ai|unsanctioned\s+ai|"
                    r"(?:ai|llm|autonomous)\s+agents?\s+(?:escape\w*|hijack\w*|attack\w*|exploit\w*|compromis\w*|exfiltrat\w*)|"
                    r"(?:ai|llm)[- ](?:powered|driven|assisted)\s+(?:attack\w*|phishing|malware|scam\w*|fraud|extortion|espionage)|"
                    r"deepfake\s+(?:fraud|scam\w*|heist|extortion|impersonat\w*)|"
                    r"компьютерн|кибератак|網路攻擊|サイバー攻撃|사이버 공격)", re.I)


def looks_relevant(title: str, text: str) -> bool:
    """A cheap check before paying for a model call: cyber words in the title or repeated in the text."""
    return bool(_CYBER.search(title or "")) or len(_CYBER.findall(text[:20000])) >= 2


# ---------------------------------------------------------------- article → claims

@dataclass
class Article:
    url: str
    title: str
    text: str
    published: str | None = None  # YYYY-MM-DD
    language: str | None = None
    retrieved: str | None = None

    @property
    def source(self) -> Source:
        return Source(f"news-{hashlib.sha256(self.url.encode()).hexdigest()[:20]}", self.title[:200] or self.url, "news",
                      self.url, "quoted under fair use; text stored privately (ADR 0023)")


@dataclass
class Report:
    url: str
    incidents: int = 0
    facts: int = 0
    kept: int = 0
    failed_quotes: int = 0
    bad_values: int = 0
    skipped: str | None = None
    rejected: list = field(default_factory=list)
    # the incidents and facts that passed every check, values as stored: the training target for a model of our
    # own and the comparison format of the extraction benchmark (ADR 0041); kept in the private build files only
    verified: list = field(default_factory=list)


_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_LEGAL = re.compile(r"[,.]?\s+(inc|llc|ltd|limited|gmbh|ag|sa|s\.a\.|plc|bv|b\.v\.|spa|s\.p\.a\.|oy|ab|co|corp|corporation|"
                    r"company|srl|sarl|sas|kg|nv|pty|pte)\.?$", re.I)


_UNKNOWN_TEXT = {"unknown", "undetermined", "unidentified", "unnamed", "none", "n/a", "na", "not attributed", "not available"}


def _value(fieldname: str, raw: str, quote: str, *, published: str | None = None, victim: str | None = None) -> Any:
    """Map a model value onto the ontology; None if it does not fit."""
    kind = FIELDS[fieldname][1]
    v = (raw or "").strip()
    if isinstance(kind, list):
        lookup = {k.lower(): k for k in kind}
        return lookup.get(v.lower())
    if fieldname == "attacker_group" and v.lower() in _UNKNOWN_TEXT:
        return None
    if kind == "date":
        return resolve_date(v, quote, published)
    if kind == "integer":
        digits = re.sub(r"[,\s_'.]", "", v)
        if not digits.isdigit() or int(digits) <= 0:
            return None
        num = int(digits)
        if fieldname == "records_leaked" and not supports_records_leaked(num, quote):
            return None
        if fieldname in ("ransom_demanded_usd", "ransom_paid_usd") and not supports_ransom(num, quote, victim=victim):
            return None
        if fieldname == "downtime_days" and not supports_downtime_days(num, quote):
            return None
        return num
    if kind == "country":
        return v.upper() if re.fullmatch(r"[A-Za-z]{2}", v) else None
    if kind == "cve":  # the CVE must be in the quote itself
        return v.upper() if _CVE.match(v) and v.lower() in quote.lower() else None
    if kind == "domain":  # the domain must be in the quote itself, or it cannot key the organisation
        d = ns.normalise_domain(v)
        return d if d and d in quote.lower() else None
    return v or None


def to_claims(article: Article, extraction: dict, extractor: str, prompt: str) -> tuple[Batch, Report]:
    src = article.source
    batch, rep = Batch(), Report(article.url)
    norm = normalise(article.text + "\n" + article.title)
    retrieved = article.retrieved or date.today().isoformat()

    def checked(quote: str) -> bool:
        if find_quote(quote, "", norm):
            return True
        rep.failed_quotes += 1
        return False

    def claim(s: IRI, p: str, o, speaker: str, suggested: str, quote: str, reasons: bool = False, rule=grading.grade,
              **kw) -> None:
        g = rule(suggested, speaker, "news", quote, gives_reasons=reasons, **kw) if kw else rule(
            suggested, speaker, "news", quote, gives_reasons=reasons)
        batch.claim(Claim(s, IRI(p if p.startswith("http") else ns.cy(p)), o, src.iri, g, extractor,
                          speaker=speaker if speaker in SPEAKERS else None, quote=quote[:600],
                          prompt_version=prompt, retrieved=retrieved))
        rep.kept += 1

    described = False
    for i, inc in enumerate(extraction.get("incidents", []) or []):
        rep.incidents += 1
        name, vq = (inc.get("victim") or "").strip(), inc.get("victim_quote") or ""
        if not name or not checked(vq) or normalise(name) not in normalise(vq):
            rep.rejected.append({"victim": name, "why": "victim name not in a quote found in the article"})
            continue
        if not described:
            src.describe(batch)
            if article.published:
                batch.state(src.iri, ns.cy("publishedDate"), date_lit(article.published))
            described = True
        facts = [f for f in inc.get("facts", []) or [] if isinstance(f, dict)]
        rep.facts += len(facts)
        ver = {k: inc.get(k) for k in ("victim", "victim_quote", "victim_speaker", "victim_grade", "victim_is_individual")}
        ver["facts"] = []
        rep.verified.append(ver)
        country = next((_value("victim_country", f.get("value", ""), f.get("quote", "")) for f in facts
                        if f.get("field") == "victim_country" and find_quote(f.get("quote", ""), "", norm)), None)
        domain = next((_value("victim_domain", f.get("value", ""), f.get("quote", "")) for f in facts
                       if f.get("field") == "victim_domain" and find_quote(f.get("quote", ""), "", norm)), None)
        org = IRI(ns.org_iri(domain=domain, name=_LEGAL.sub("", name).strip() or name, country=country))
        atk = IRI(ns.attack_iri("news", article.url, str(i)))
        batch.typed(org, "Organisation")
        if domain:
            batch.state(org, ns.cy("domain"), Literal(domain))
        batch.typed(atk, "Attack")
        vs, vg = inc.get("victim_speaker", "journalist"), inc.get("victim_grade", "claimed")
        claim(atk, "victim", org, vs, vg, vq)
        claim(org, "nameMentioned", Literal(name), vs, "confirmed", vq)
        if inc.get("victim_is_individual"):
            claim(org, "isIndividual", lit(True), vs, "claimed", vq)

        for f in facts:
            fname, quote = f.get("field"), f.get("quote") or ""
            if fname not in FIELDS:
                rep.bad_values += 1
                continue
            if not checked(quote):
                rep.rejected.append({"field": fname, "value": f.get("value"), "why": "quote not found"})
                continue
            val = _value(fname, f.get("value", ""), quote, published=article.published, victim=name)
            if val is not None and fname in ("attacker_group", "victim_parent") and not supports_named_entity(val, quote):
                val = None
            if val is None:
                rep.bad_values += 1
                rep.rejected.append({"field": fname, "value": f.get("value"), "why": "value does not fit"})
                continue
            sp, sg, why = f.get("speaker", "journalist"), f.get("grade", "claimed"), bool(f.get("gives_reasons"))
            ver["facts"].append({**f, "value": val.isoformat() if hasattr(val, "isoformat") else str(val)})
            if fname == "victim_domain":
                claim(org, "domain", Literal(val), sp, "confirmed", quote)
            elif fname == "victim_country":
                claim(org, "country", Literal(val), sp, "confirmed", quote)
            elif fname == "victim_sector":
                claim(org, "sector", IRI(ns.vocab("sector", val)), sp, "confirmed", quote)
            elif fname == "victim_size":
                claim(org, "sizeBand", IRI(ns.vocab("size-band", val)), sp, "confirmed", quote)
            elif fname == "victim_parent":
                parent = IRI(ns.org_iri(name=_LEGAL.sub("", val).strip() or val, country=country))
                batch.typed(parent, "Organisation")
                claim(parent, "nameMentioned", Literal(val), sp, "confirmed", quote)
                claim(org, "parentOrganisation", parent, sp, sg, quote, why)
            elif fname == "attacker_group":
                grp = IRI(ns.group_iri(val))
                batch.typed(grp, "AttackerGroup")
                batch.label(grp, val)
                claim(atk, "attackedBy", grp, sp, sg, quote, why)
            elif fname == "directing_party":
                claim(atk, "directedBy", IRI(ns.vocab("directing-party", val)), sp, sg, quote, why,
                      rule=grading.grade_directing_party, party=val)
            elif fname in ("attack_date", "discovery_date", "disclosure_date"):
                p = {"attack_date": "attackDate", "discovery_date": "discoveryDate", "disclosure_date": "disclosureDate"}[fname]
                claim(atk, p, date_lit(val.isoformat()), sp, sg, quote, why)
            elif fname == "attack_type":
                claim(atk, "attackType", IRI(ns.vocab("attack-type", val)), sp, sg, quote, why)
            elif fname == "entry_point":
                claim(atk, "entryPoint", IRI(ns.vocab("entry-point", val)), sp, sg, quote, why)
            elif fname == "cve":
                v = IRI(ns.vulnerability_iri(val))
                batch.typed(v, "Vulnerability")
                batch.state(v, ns.cy("cveId"), Literal(val))
                claim(atk, "exploits", v, sp, sg, quote, why)
            elif fname == "technique":
                tid = val.upper()
                t = IRI(ns.technique_iri(tid))
                batch.typed(t, "Technique")
                batch.label(t, TECHNIQUES.get(tid, tid))
                batch.state(t, ns.cy("mitreId"), Literal(tid))
                claim(atk, "usedTechnique", t, sp, sg, quote, why)
            elif fname in ("records_leaked", "downtime_days", "ransom_demanded_usd", "ransom_paid_usd"):
                p = {"records_leaked": "recordsLeaked", "downtime_days": "downtimeDays",
                     "ransom_demanded_usd": "ransomDemandedUSD", "ransom_paid_usd": "ransomPaidUSD"}[fname]
                claim(atk, p, lit(val), sp, sg, quote, why)
            elif fname in ("ai_role", "ai_agent_count", "ai_human_role", "swarm_sign"):
                p, scheme = {"ai_role": ("aiRole", "ai-role"), "ai_agent_count": ("aiAgentCount", "agent-count"),
                             "ai_human_role": ("humanRole", "human-role"), "swarm_sign": ("swarmSign", "swarm-sign")}[fname]
                claim(atk, p, IRI(ns.vocab(scheme, val)), sp, sg, quote, why, rule=grading.grade_ai)
    return batch, rep


def extract(article: Article, llm: Callable[[str, str, dict], dict], max_chars: int = 14000) -> tuple[Batch, Report]:
    """Run the model on one article and turn its answer into checked, graded claims."""
    if not looks_relevant(article.title, article.text):
        return Batch(), Report(article.url, skipped="not about a cyberattack")
    user = (f"Title: {article.title}\nPublished: {article.published or 'unknown'}\nURL: {article.url}\n\n"
            f"Article:\n{article.text[:max_chars]}")
    answer = llm(SYSTEM, user, SCHEMA)
    model = getattr(llm, "model", "unknown-model")
    return to_claims(article, answer, f"llm:{model}", prompt_id())
