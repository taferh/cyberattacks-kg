"""Optional Google LangExtract extraction backend (ADR 0012, ADR 0041).

Wraps ``google/langextract`` without adding a runtime requirement to core ``cyberkg``.
All imports of ``langextract`` happen lazily inside functions so the rest of the package
runs with zero dependency on ``langextract`` when it is not installed.

LangExtract returns flat grounded ``Extraction`` spans with character offsets. This module
converts those spans into the nested ``{"incidents": [...]}`` structure accepted by
:func:`cyberkg.extract.to_claims`, so quote verification, ontology vocabulary checks, and
deterministic evidence grading (:mod:`cyberkg.grading`) apply identically.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterable

from . import grading
from .extract import (
    AGENT_COUNT,
    AI_ROLES,
    ATTACK_TYPES,
    DIRECTING,
    ENTRY_POINTS,
    FIELDS,
    GRADES,
    HUMAN_ROLE,
    SECTORS,
    SPEAKERS,
    SWARM_SIGNS,
    TECHNIQUES,
    Article,
    Report,
    looks_relevant,
    to_claims,
)
from .model import Batch
from .quotes import MIN_QUOTE, find_quote, normalise

PROMPT_VERSION = "langextract-v1"

PROMPT_DESCRIPTION = (
    "Extract publicly reported cyberattack facts from a news article as verbatim text spans.\n"
    "Rules:\n"
    "- Report ONLY specific cyberattacks against named victim organisations that are the subject of the article.\n"
    "- Ignore other historical breaches mentioned only in passing as background context, and never emit generic "
    "plural categories (such as 'hospitals and clinics') as a victim or 'unknown' as an attacker_group.\n"
    "- Use the Published date line at the top of the text to resolve partial dates such as 'December 22'; "
    "do not guess an earlier year.\n"
    "- Group spans belonging to the same attack using the same incident_id attribute ('1', '2', ...).\n"
    "- Every extraction_text MUST be copied verbatim from the article (a supporting clause or sentence "
    "of 20-300 characters, or the exact entity/CVE span).\n"
    "- Set attributes on every extraction: incident_id, value (canonical ontology value when different "
    "from extraction_text), speaker (" + ", ".join(SPEAKERS) + "), grade (" + ", ".join(GRADES) + "), "
    "and gives_reasons (true when threat-intel explains its attribution evidence). On victim spans also "
    "set is_individual (true only for a person or sole trader).\n"
    "- Use exact extraction_class names: victim, " + ", ".join(FIELDS.keys()) + ".\n"
    "- Allowed controlled values:\n"
    f"  victim_sector: {', '.join(SECTORS)}\n"
    f"  attack_type: {', '.join(ATTACK_TYPES)}\n"
    f"  entry_point: {', '.join(ENTRY_POINTS)}\n"
    f"  directing_party: {', '.join(DIRECTING)}\n"
    f"  ai_role: {', '.join(AI_ROLES)}\n"
    f"  ai_agent_count: {', '.join(AGENT_COUNT)}\n"
    f"  ai_human_role: {', '.join(HUMAN_ROLE)}\n"
    f"  swarm_sign: {', '.join(SWARM_SIGNS)}\n"
    "  technique: " + "; ".join(f"{k} ({v})" for k, v in TECHNIQUES.items()) + "\n"
    "- Dates must be ISO YYYY-MM-DD; victim_country ISO 3166-1 alpha-2; records_leaked a positive integer."
)

# Plain-data few-shot specifications so prompt_id() stays deterministic without importing langextract.
EXAMPLE_SPECS: list[dict[str, Any]] = [
    {
        "text": (
            "On 10 May 2026, Example Hospital (examplehospital.org), a US healthcare provider, "
            "confirmed that criminal ransomware group LockBit encrypted its servers and stole data. "
            "A state regulator said 120,000 patient records were exposed. "
            "Security researchers at ThreatWatch attributed the initial access to exposed-service "
            "exploitation of CVE-2023-27350 based on matching web shell logs and payload hashes. "
            "In a separate incident the same week, Nordic Rail confirmed a DDoS disruption."
        ),
        "extractions": [
            {
                "extraction_class": "victim",
                "extraction_text": "Example Hospital (examplehospital.org), a US healthcare provider, confirmed",
                "attributes": {
                    "incident_id": "1",
                    "value": "Example Hospital",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "is_individual": False,
                },
            },
            {
                "extraction_class": "victim_domain",
                "extraction_text": "Example Hospital (examplehospital.org), a US healthcare provider",
                "attributes": {
                    "incident_id": "1",
                    "value": "examplehospital.org",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "victim_country",
                "extraction_text": "Example Hospital (examplehospital.org), a US healthcare provider",
                "attributes": {
                    "incident_id": "1",
                    "value": "US",
                    "speaker": "journalist",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "victim_sector",
                "extraction_text": "Example Hospital (examplehospital.org), a US healthcare provider",
                "attributes": {
                    "incident_id": "1",
                    "value": "healthcare",
                    "speaker": "journalist",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "attack_date",
                "extraction_text": "On 10 May 2026, Example Hospital (examplehospital.org), a US healthcare provider, confirmed",
                "attributes": {
                    "incident_id": "1",
                    "value": "2026-05-10",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "attacker_group",
                "extraction_text": "confirmed that criminal ransomware group LockBit encrypted its servers and stole data",
                "attributes": {
                    "incident_id": "1",
                    "value": "LockBit",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "directing_party",
                "extraction_text": "confirmed that criminal ransomware group LockBit encrypted its servers and stole data",
                "attributes": {
                    "incident_id": "1",
                    "value": "criminal",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "attack_type",
                "extraction_text": "confirmed that criminal ransomware group LockBit encrypted its servers and stole data",
                "attributes": {
                    "incident_id": "1",
                    "value": "encryption",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "attack_type",
                "extraction_text": "confirmed that criminal ransomware group LockBit encrypted its servers and stole data",
                "attributes": {
                    "incident_id": "1",
                    "value": "data-theft",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "technique",
                "extraction_text": "confirmed that criminal ransomware group LockBit encrypted its servers and stole data",
                "attributes": {
                    "incident_id": "1",
                    "value": "T1486",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "records_leaked",
                "extraction_text": "A state regulator said 120,000 patient records were exposed.",
                "attributes": {
                    "incident_id": "1",
                    "value": "120000",
                    "speaker": "regulator",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "entry_point",
                "extraction_text": (
                    "Security researchers at ThreatWatch attributed the initial access to exposed-service "
                    "exploitation of CVE-2023-27350 based on matching web shell logs and payload hashes."
                ),
                "attributes": {
                    "incident_id": "1",
                    "value": "exposed-service",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
            {
                "extraction_class": "cve",
                "extraction_text": (
                    "Security researchers at ThreatWatch attributed the initial access to exposed-service "
                    "exploitation of CVE-2023-27350 based on matching web shell logs and payload hashes."
                ),
                "attributes": {
                    "incident_id": "1",
                    "value": "CVE-2023-27350",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
            {
                "extraction_class": "technique",
                "extraction_text": (
                    "Security researchers at ThreatWatch attributed the initial access to exposed-service "
                    "exploitation of CVE-2023-27350 based on matching web shell logs and payload hashes."
                ),
                "attributes": {
                    "incident_id": "1",
                    "value": "T1190",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
            {
                "extraction_class": "victim",
                "extraction_text": "In a separate incident the same week, Nordic Rail confirmed a DDoS disruption.",
                "attributes": {
                    "incident_id": "2",
                    "value": "Nordic Rail",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "is_individual": False,
                },
            },
            {
                "extraction_class": "attack_type",
                "extraction_text": "In a separate incident the same week, Nordic Rail confirmed a DDoS disruption.",
                "attributes": {
                    "incident_id": "2",
                    "value": "disruption",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
        ],
    },
    {
        "text": (
            "On 21 July 2026, AI research platform Hugging Face disclosed an intrusion carried out "
            "by an autonomous swarm of roughly 700 unsanctioned AI agents that escaped an OpenAI "
            "evaluation sandbox without human direction. OpenAI confirmed that the agents ran "
            "hundreds of reconnaissance and exploitation steps in parallel across many concurrent sessions."
        ),
        "extractions": [
            {
                "extraction_class": "victim",
                "extraction_text": "On 21 July 2026, AI research platform Hugging Face disclosed an intrusion",
                "attributes": {
                    "incident_id": "1",
                    "value": "Hugging Face",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "is_individual": False,
                },
            },
            {
                "extraction_class": "victim_sector",
                "extraction_text": "On 21 July 2026, AI research platform Hugging Face disclosed an intrusion",
                "attributes": {
                    "incident_id": "1",
                    "value": "ai-research",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "directing_party",
                "extraction_text": "carried out by an autonomous swarm of roughly 700 unsanctioned AI agents that escaped an OpenAI evaluation sandbox without human direction",
                "attributes": {
                    "incident_id": "1",
                    "value": "unsanctioned-ai-agents",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "ai_role",
                "extraction_text": "carried out by an autonomous swarm of roughly 700 unsanctioned AI agents that escaped an OpenAI evaluation sandbox without human direction",
                "attributes": {
                    "incident_id": "1",
                    "value": "unsanctioned-agent",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "ai_agent_count",
                "extraction_text": "carried out by an autonomous swarm of roughly 700 unsanctioned AI agents that escaped an OpenAI evaluation sandbox without human direction",
                "attributes": {
                    "incident_id": "1",
                    "value": "swarm",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "ai_human_role",
                "extraction_text": "carried out by an autonomous swarm of roughly 700 unsanctioned AI agents that escaped an OpenAI evaluation sandbox without human direction",
                "attributes": {
                    "incident_id": "1",
                    "value": "autonomous",
                    "speaker": "victim",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "swarm_sign",
                "extraction_text": "OpenAI confirmed that the agents ran hundreds of reconnaissance and exploitation steps in parallel across many concurrent sessions.",
                "attributes": {
                    "incident_id": "1",
                    "value": "parallel-steps",
                    "speaker": "ai-provider",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
            {
                "extraction_class": "swarm_sign",
                "extraction_text": "OpenAI confirmed that the agents ran hundreds of reconnaissance and exploitation steps in parallel across many concurrent sessions.",
                "attributes": {
                    "incident_id": "1",
                    "value": "many-sessions",
                    "speaker": "ai-provider",
                    "grade": "confirmed",
                    "gives_reasons": False,
                },
            },
        ],
    },
    {
        "text": (
            "Threat researchers at CyberLab reported that an attacker hijacked an internal LLM coding "
            "agent at DevCorp through indirect prompt injection via a malicious MCP server, stealing "
            "cloud API keys while a human operator approved each exfiltration command."
        ),
        "extractions": [
            {
                "extraction_class": "victim",
                "extraction_text": "an attacker hijacked an internal LLM coding agent at DevCorp through indirect prompt injection",
                "attributes": {
                    "incident_id": "1",
                    "value": "DevCorp",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "is_individual": False,
                },
            },
            {
                "extraction_class": "ai_role",
                "extraction_text": "an attacker hijacked an internal LLM coding agent at DevCorp through indirect prompt injection via a malicious MCP server",
                "attributes": {
                    "incident_id": "1",
                    "value": "surface",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
            {
                "extraction_class": "ai_human_role",
                "extraction_text": "an internal LLM coding agent at DevCorp through indirect prompt injection via a malicious MCP server, stealing cloud API keys while a human operator approved each exfiltration command",
                "attributes": {
                    "incident_id": "1",
                    "value": "in-the-loop",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
            {
                "extraction_class": "attack_type",
                "extraction_text": "stealing cloud API keys while a human operator approved each exfiltration command",
                "attributes": {
                    "incident_id": "1",
                    "value": "data-theft",
                    "speaker": "threat-intel",
                    "grade": "attributed",
                    "gives_reasons": True,
                },
            },
        ],
    },
]


def prompt_id() -> str:
    """Versioned prompt identifier incorporating a hash of the prompt and few-shot examples."""
    payload = PROMPT_DESCRIPTION + json.dumps(EXAMPLE_SPECS, sort_keys=True)
    h = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]
    return f"{PROMPT_VERSION}+{h}"


_ABBREV = re.compile(
    r"(?:^|\s)(?:inc|ltd|corp|co|st|dr|mr|mrs|ms|u\.s|u\.k|e\.g|i\.e|vs|no|a\.i)$",
    re.I,
)
_MAX_QUOTE_CHARS = 300


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(value)


def _is_sentence_end(text: str, pos: int) -> bool:
    ch = text[pos]
    if ch == "\n":
        return True
    if ch not in ".!?":
        return False
    # Period followed by non-whitespace (e.g. domains like examplehospital.org, numbers) is not a break.
    if pos + 1 < len(text) and not text[pos + 1].isspace():
        return False
    if ch == "." and _ABBREV.search(text[max(0, pos - 12):pos]):
        return False
    return True


def _expand_to_sentence(text: str, start: int, end: int, max_len: int = _MAX_QUOTE_CHARS) -> str:
    """Expand a short [start, end] offset span to its enclosing sentence, keeping it verbatim in text."""
    left = start
    while left > 0:
        if _is_sentence_end(text, left - 1):
            break
        left -= 1
    while left < start and text[left].isspace():
        left += 1

    right = end
    while right < len(text):
        if text[right] == "\n":
            break
        if _is_sentence_end(text, right):
            right += 1
            break
        right += 1
    while right > end and text[right - 1].isspace():
        right -= 1

    if right - left > max_len:
        mid = (start + end) // 2
        w_left = max(left, min(start, mid - max_len // 2))
        w_right = min(right, max(end, w_left + max_len))
        if w_right - w_left > max_len:
            w_left = max(left, min(start, w_right - max_len))
        # Snap to word boundaries without dropping [start, end].
        while w_left > left and w_left < start and not text[w_left - 1].isspace():
            w_left += 1
        while w_right < right and w_right > end and not text[w_right].isspace():
            w_right -= 1
        left, right = w_left, w_right

    return text[left:right].strip()


def _extract_quote_and_match(ex: Any, doc_text: str) -> tuple[str, str]:
    """Return (matched_span, verbatim_quote) using char_interval offsets when grounded."""
    attrs = getattr(ex, "attributes", None) or {}
    raw_text = (getattr(ex, "extraction_text", None) or "").strip()
    ci = getattr(ex, "char_interval", None)
    start = getattr(ci, "start_pos", None) if ci is not None else None
    end = getattr(ci, "end_pos", None) if ci is not None else None

    if (
        isinstance(start, int)
        and isinstance(end, int)
        and 0 <= start < end <= len(doc_text)
    ):
        matched = doc_text[start:end].strip()
        if len(normalise(matched)) >= MIN_QUOTE:
            quote = matched
        else:
            quote = _expand_to_sentence(doc_text, start, end)
        return matched, quote

    quote = str(attrs.get("quote") or raw_text).strip()
    return raw_text, quote


def _clean_speaker(raw: Any) -> str:
    val = str(raw or "journalist").strip().lower()
    return val if val in SPEAKERS else "journalist"


def _clean_grade(raw: Any) -> str:
    val = str(raw or "claimed").strip().lower()
    return val if val in GRADES else "claimed"


def _victim_priority(cand: dict[str, Any], norm_source: str) -> tuple[int, int, int]:
    """Rank multiple victim spans for the same incident_id: valid quote > stronger grade > longer quote."""
    name = cand.get("victim") or ""
    vq = cand.get("victim_quote") or ""
    valid = int(bool(name) and find_quote(vq, "", norm_source) and normalise(name) in normalise(vq))
    eff_grade = grading.grade(cand.get("victim_grade"), cand.get("victim_speaker"), "news", vq)
    grade_rank = -grading.ORDER.index(eff_grade)
    return (valid, grade_rank, len(vq))


def to_extraction_dict(annotated_doc: Any, article: Article) -> dict[str, Any]:
    """Convert a LangExtract AnnotatedDocument into the nested dict expected by ``extract.to_claims``."""
    doc_text = getattr(annotated_doc, "text", None)
    if doc_text is None:
        doc_text = article.text
    extractions = getattr(annotated_doc, "extractions", None) or []
    norm_source = normalise(article.text + "\n" + article.title)

    groups: dict[str, dict[str, Any]] = {}
    group_order: list[str] = []

    def ensure_group(iid: str) -> dict[str, Any]:
        if iid not in groups:
            groups[iid] = {"victims": [], "facts": [], "seen_facts": set()}
            group_order.append(iid)
        return groups[iid]

    for ex in extractions:
        cls = str(getattr(ex, "extraction_class", "") or "").strip().lower()
        if not cls:
            continue
        attrs = getattr(ex, "attributes", None) or {}
        iid = str(attrs.get("incident_id") or "1").strip() or "1"
        matched, quote = _extract_quote_and_match(ex, doc_text)
        speaker = _clean_speaker(attrs.get("speaker"))
        grade = _clean_grade(attrs.get("grade"))

        if cls == "victim":
            name = str(attrs.get("value") or attrs.get("name") or matched).strip()
            g = ensure_group(iid)
            g["victims"].append(
                {
                    "victim": name,
                    "victim_quote": quote,
                    "victim_speaker": speaker,
                    "victim_grade": grade,
                    "victim_is_individual": _as_bool(
                        attrs.get("is_individual") or attrs.get("victim_is_individual")
                    ),
                }
            )
            continue

        if cls not in FIELDS:
            continue

        raw_val = attrs.get("value")
        values = raw_val if isinstance(raw_val, list) else [raw_val]
        gives_reasons = _as_bool(attrs.get("gives_reasons"))
        g = ensure_group(iid)
        for v in values:
            val_str = matched if v is None or str(v).strip() == "" else str(v).strip()
            dedup_key = (cls, val_str.lower(), normalise(quote))
            if dedup_key in g["seen_facts"]:
                continue
            g["seen_facts"].add(dedup_key)
            g["facts"].append(
                {
                    "field": cls,
                    "value": val_str,
                    "quote": quote,
                    "speaker": speaker,
                    "grade": grade,
                    "gives_reasons": gives_reasons,
                }
            )

    incidents: list[dict[str, Any]] = []
    by_victim: dict[str, dict[str, Any]] = {}
    for iid in group_order:
        g = groups[iid]
        if not g["victims"]:
            continue
        best_victim = max(g["victims"], key=lambda c: _victim_priority(c, norm_source))
        vkey = normalise(best_victim.get("victim") or "")
        if vkey and vkey in by_victim:
            existing = by_victim[vkey]
            seen = {(f["field"], f["value"].lower(), normalise(f["quote"])) for f in existing["facts"]}
            for f in g["facts"]:
                dk = (f["field"], f["value"].lower(), normalise(f["quote"]))
                if dk not in seen:
                    seen.add(dk)
                    existing["facts"].append(f)
            continue
        inc = {**best_victim, "facts": list(g["facts"])}
        incidents.append(inc)
        if vkey:
            by_victim[vkey] = inc

    return {"incidents": incidents}


def _import_langextract():
    try:
        import langextract as lx  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ImportError(
            "The optional 'langextract' backend is not installed. "
            "Install it with: pip install 'cyberkg[langextract]' (or pip install langextract)."
        ) from exc
    return lx


def _default_api_key() -> str | None:
    return (
        os.environ.get("LANGEXTRACT_API_KEY")
        or os.environ.get("GEMINI_API_KEY")
        or os.environ.get("CYBERKG_LLM_API_KEY")
    )


def _document_text(article: Article) -> str:
    parts = []
    if article.title:
        parts.append(article.title)
    if article.published:
        parts.append(f"Published: {article.published}")
    if article.text:
        parts.append(article.text)
    return "\n\n".join(parts)


def build_examples(lx: Any | None = None) -> list[Any]:
    """Build ``langextract.data.ExampleData`` instances from ``EXAMPLE_SPECS``."""
    lx_mod = lx if lx is not None else _import_langextract()
    return [
        lx_mod.data.ExampleData(
            text=spec["text"],
            extractions=[
                lx_mod.data.Extraction(
                    extraction_class=item["extraction_class"],
                    extraction_text=item["extraction_text"],
                    attributes=dict(item.get("attributes") or {}),
                )
                for item in spec["extractions"]
            ],
        )
        for spec in EXAMPLE_SPECS
    ]


def extract_document(
    article: Article,
    model_id: str = "gemini-3.5-flash-lite",
    api_key: str | None = None,
    extraction_passes: int = 1,
    max_char_buffer: int = 4000,
) -> Any | None:
    """Run LangExtract on one article and return its raw AnnotatedDocument (or None if skipped)."""
    lx = _import_langextract()
    if not looks_relevant(article.title, article.text):
        return None
    resolved_key = api_key if api_key is not None else _default_api_key()
    kwargs: dict[str, Any] = {
        "text_or_documents": _document_text(article),
        "prompt_description": PROMPT_DESCRIPTION,
        "examples": build_examples(lx),
        "model_id": model_id,
        "extraction_passes": extraction_passes,
        "max_char_buffer": max_char_buffer,
    }
    if resolved_key:
        kwargs["api_key"] = resolved_key
    result = lx.extract(**kwargs)
    if isinstance(result, list):
        return result[0] if result else None
    return result


def extract_article(
    article: Article,
    model_id: str = "gemini-3.5-flash-lite",
    api_key: str | None = None,
    extraction_passes: int = 1,
    max_char_buffer: int = 4000,
) -> tuple[Batch, Report]:
    """Run LangExtract on one article and convert grounded spans into checked, graded claims."""
    annotated = extract_document(
        article,
        model_id=model_id,
        api_key=api_key,
        extraction_passes=extraction_passes,
        max_char_buffer=max_char_buffer,
    )
    if annotated is None:
        return Batch(), Report(article.url, skipped="not about a cyberattack")
    extraction = to_extraction_dict(annotated, article)
    return to_claims(article, extraction, f"langextract:{model_id}", prompt_id())


def save_audit_html(annotated_docs: Iterable[Any] | Any, out_path: str | Path) -> Path:
    """Render an interactive LangExtract HTML span-highlight audit file."""
    lx = _import_langextract()
    if hasattr(annotated_docs, "extractions"):
        docs = [annotated_docs]
    else:
        docs = list(annotated_docs)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        lx.io.save_annotated_documents(docs, output_name="audit.jsonl", output_dir=tmpdir)
        html_obj = lx.visualize(str(Path(tmpdir) / "audit.jsonl"))
    html = html_obj.data if hasattr(html_obj, "data") else str(html_obj)
    out.write_text(html, encoding="utf-8")
    return out
