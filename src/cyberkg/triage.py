"""Title triage before fetching: keep only stories that report a specific attack on a named victim.

GDELT's cyber themes catch about 1,250 stories a day, many of them explainers, market news or policy. The
model reads titles in batches (any language) and keeps the ones that look like a report of a specific
incident. It costs a fraction of a full extraction and cuts fetching and extraction to the stories that matter.
A title the model is unsure about is kept: triage may only remove obvious non-incidents.
"""

from __future__ import annotations

from collections.abc import Callable

PROMPT_VERSION = "triage-v1"

SYSTEM = """You sort news headlines, in any language, for a database of cyberattacks on organisations.
Answer "keep" for a headline that may report a specific cyberattack, data breach, ransomware or extortion
case, hack or IT outage caused by attackers, an AI-driven attack (attackers using AI, an unsanctioned AI
agent escaping a sandbox, prompt injection, or an AI model/platform targeted), affecting a specific
organisation (named or clearly identified), or new facts about such a case (arrests, attribution, fines,
lawsuits, recovery).
Answer "drop" for general explainers, statistics, market or product news, policy, opinion, cybersecurity
funding, and crypto prices. When unsure, answer "keep"."""

SCHEMA = {
    "type": "object",
    "properties": {"decisions": {"type": "array", "items": {
        "type": "object",
        "properties": {"id": {"type": "integer"}, "decision": {"type": "string", "enum": ["keep", "drop"]}},
        "required": ["id", "decision"], "additionalProperties": False}}},
    "required": ["decisions"], "additionalProperties": False,
}


def triage(titles: list[str], llm: Callable[[str, str, dict], dict], batch: int = 40, workers: int = 1,
           log: Callable[[str], None] | None = None) -> list[bool]:
    """One keep/drop per title, `workers` batches at a time. Titles the model does not answer for are kept."""
    from concurrent.futures import ThreadPoolExecutor

    keep = [True] * len(titles)
    starts = list(range(0, len(titles), batch))

    def one(start: int) -> tuple[int, dict | None]:
        chunk = titles[start:start + batch]
        try:
            return start, llm(SYSTEM, "\n".join(f"{i}: {t}" for i, t in enumerate(chunk)), SCHEMA)
        except Exception:
            return start, None  # on failure, keep everything in the batch

    with ThreadPoolExecutor(max(1, workers)) as ex:
        for n, (start, answer) in enumerate(ex.map(one, starts), 1):
            if log and n % 25 == 0:
                log(f"[triage] {n}/{len(starts)} batches")
            chunk_len = min(batch, len(titles) - start)
            for d in (answer or {}).get("decisions", []):
                i = d.get("id")
                if isinstance(i, int) and 0 <= i < chunk_len and d.get("decision") == "drop":
                    keep[start + i] = False
    return keep
