"""The quote check (ADR 0012): a model's claim stands only if its quote is found in the source text.

Matching forgives what a model changes without changing meaning (case, whitespace, typographic quotes
and dashes, Unicode forms) and lets a quote skip text with an ellipsis, but every piece must appear in the
source, in order. Nothing is fuzzy-matched: a paraphrase fails.
"""

from __future__ import annotations

import re
import unicodedata

_TRANS = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'", "\u2032": "'", "`": "'", "\u00b4": "'",
    "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"', "\u00ab": '"', "\u00bb": '"', "\u2033": '"',
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\u00a0": " ", "\u202f": " ", "\u2009": " ", "\u200b": "",
})
_ELLIPSIS = re.compile(r"\s*(?:\.\.\.|\u2026|\[\.\.\.\]|\[\u2026\])\s*")
_SPACE = re.compile(r"\s+")
MIN_QUOTE = 20  # characters in all: a shorter quote cannot support a fact
MIN_PIECE = 12  # characters per piece, when a quote skips text with an ellipsis


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_TRANS)
    return _SPACE.sub(" ", text).strip().casefold()


def find_quote(quote: str, source: str, normalised_source: str | None = None) -> bool:
    """True if the quote (with optional ellipses) occurs in the source text."""
    src = normalised_source if normalised_source is not None else normalise(source)
    pieces = [normalise(p).strip(" \"'") for p in _ELLIPSIS.split(quote)]
    pieces = [p for p in pieces if p]
    if not pieces or sum(len(p) for p in pieces) < MIN_QUOTE:
        return False
    if len(pieces) > 1 and any(len(p) < MIN_PIECE for p in pieces):
        return False
    pos = 0
    for p in pieces:
        i = src.find(p, pos)
        if i < 0:
            return False
        pos = i + len(p)
    return True
