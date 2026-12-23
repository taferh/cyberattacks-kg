"""Evidence grades are set by rules; the model only suggests (ADR 0006, ADR 0012).

The grade of a claim is the lowest of:
- the model's suggestion;
- the ceiling for who is speaking (a victim's own statement can confirm; a journalist's cannot);
- the ceiling for the kind of source (a leak-site tracker never goes above claimed, ADR 0021);
- 'speculative', when the quote hedges ("suspected", "may have", "possibly", ...).

AI involvement and directing party get their own, stricter rules: a model cannot make them confirmed.
"""

from __future__ import annotations

import re

ORDER = ("confirmed", "attributed", "claimed", "speculative")

SPEAKER_CEILING = {
    "victim": "confirmed",
    "ai-provider": "confirmed",
    "investigator": "confirmed",
    "government": "confirmed",
    "regulator": "confirmed",
    "threat-intel": "attributed",
    "journalist": "claimed",
    "attacker": "claimed",
}

SOURCE_KIND_CEILING = {
    "leak-site-tracker": "claimed",
    "news": "confirmed",  # news can carry a victim's or a regulator's statement; the speaker decides
}

# Hedging in the languages GDELT covers most; checked on the normalised quote.
_HEDGES = re.compile(r"""\b(
    suspect(?:ed|s)?|alleged(?:ly)?|reportedly|possibl[ey]|probabl[ey]|likely|may\s+have|might\s+have|could\s+have|
    believed\s+to|appears?\s+to|unconfirmed|it\s+is\s+(?:not\s+)?(?:yet\s+)?(?:clear|known)|rumou?r(?:ed|s)?|
    mutma(?:ss|ß)lich|vermutlich|angeblich|möglicherweise|offenbar|
    présumé(?:e|s)?|probablement|soupçonn\w*|aurait|auraient|
    presunt[oa]s?|presuntamente|posiblemente|probablemente|supuestamente|
    presumibilmente|probabilmente|sospett\w*|
    vermoedelijk|mogelijk|
    suposta(?:mente)?|possivelmente
)\b""", re.X | re.I)


def lowest(*grades: str | None) -> str:
    present = [g for g in grades if g]
    return max(present, key=ORDER.index) if present else "speculative"


def hedged(quote: str | None) -> bool:
    return bool(quote and _HEDGES.search(quote))


def grade(suggested: str | None, speaker: str | None, source_kind: str, quote: str | None = None,
          gives_reasons: bool = False) -> str:
    """The grade a claim gets. `gives_reasons`: the threat-intelligence report explains its attribution."""
    if suggested not in ORDER:
        suggested = "claimed"
    ceiling = SPEAKER_CEILING.get(speaker or "", "claimed")
    if speaker == "threat-intel" and not gives_reasons:
        ceiling = "claimed"
    g = lowest(suggested, ceiling, SOURCE_KIND_CEILING.get(source_kind, "confirmed"))
    if hedged(quote):
        g = lowest(g, "speculative")
    return g


# ---------------------------------------------------------------- AI involvement and directing party

AI_CONFIRMING_SPEAKERS = {"ai-provider", "victim", "investigator", "government", "regulator"}
_AI_TERMS = re.compile(r"\b(ai|a\.i\.|artificial intelligence|llm|llms|llmjacking|language model|machine learning|"
                       r"generative ai|genai|agent(?:s|ic)?|autonomous|prompt injection|model context protocol|mcp|"
                       r"chatbot|deepfake|voice[- ]clon\w*|claude|gpt|chatgpt|gemini|copilot|openai|anthropic|"
                       r"deepseek|langchain|künstliche intelligenz|ki-agent\w*|intelligence artificielle|"
                       r"inteligencia artificial|intelligenza artificiale)\b", re.I)


def grade_ai(suggested: str | None, speaker: str | None, source_kind: str, quote: str | None,
             gives_reasons: bool = False) -> str:
    """AI involvement: confirmed only from those who would know, and only if the quote talks about AI."""
    g = grade(suggested, speaker, source_kind, quote, gives_reasons)
    if not (quote and _AI_TERMS.search(quote)):
        return lowest(g, "speculative")
    if speaker not in AI_CONFIRMING_SPEAKERS:
        g = lowest(g, "attributed" if speaker == "threat-intel" and gives_reasons else "claimed")
    return g


def grade_directing_party(suggested: str | None, speaker: str | None, source_kind: str, quote: str | None,
                          party: str, gives_reasons: bool = False) -> str:
    """State links are only confirmed by a government; everything else at most attributed."""
    g = grade(suggested, speaker, source_kind, quote, gives_reasons)
    if party == "state-linked" and speaker != "government":
        g = lowest(g, "attributed")
    return g


def is_swarm_attack(ai_grade: str, signs: list[str]) -> bool:
    """ADR 0006: a swarm attack is confirmed, or attributed with at least one swarm sign described."""
    return ai_grade == "confirmed" or (ai_grade == "attributed" and bool(signs))
