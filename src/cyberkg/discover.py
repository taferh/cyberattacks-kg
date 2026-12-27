"""Finding news articles about cyberattacks in GDELT (ADR 0023).

GDELT's Global Knowledge Graph (GKG) lists every article it sees, every 15 minutes, with the themes it
detected. Its raw files are read here, English and the machine-translated set for other languages, from
GDELT's public bucket. Recall comes from GDELT's CYBER_ATTACK theme; precision from a stricter rule,
since the theme also fires on news round-ups:

    keep an article if its title uses cyberattack words, or GDELT tags it with at least four cyber themes

Syndicated copies of the same story (same title, same day) are collapsed into one candidate, with the other
URLs kept as fallbacks for fetching.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import urllib.request
import zipfile
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from .extract import _CYBER
from .quotes import normalise

BASE = "https://storage.googleapis.com/data.gdeltproject.org/gdeltv2/"
CYBER_THEMES = re.compile(r"^(CYBER_ATTACK|TAX_FNCACT_HACKERS?|WB_2457_CYBER_?\w*|CYBERSECURITY)$")
AI_THEMES = re.compile(r"^(WB_2670_ARTIFICIAL_INTELLIGENCE|ARTIFICIAL_INTELLIGENCE)$")
MIN_THEME_MENTIONS = 4
csv.field_size_limit(10**8)

# GKG 2.1 columns
_DATE, _SOURCE, _URL, _THEMES, _LOCS, _ORGS, _TONE, _TRANSLATION, _EXTRAS = 1, 3, 4, 8, 10, 14, 15, 25, 26
_TITLE = re.compile(r"<PAGE_TITLE>(.*?)</PAGE_TITLE>", re.S)


@dataclass
class Candidate:
    url: str
    seen: str  # GDELT timestamp, YYYYMMDDHHMMSS
    domain: str
    title: str
    theme_mentions: int
    title_match: bool
    countries: list[str] = field(default_factory=list)
    organisations: list[str] = field(default_factory=list)
    language: str | None = None
    alternates: list[str] = field(default_factory=list)


def file_urls(start: datetime, end: datetime, translation: bool = True) -> Iterator[str]:
    """GKG file URLs for every 15-minute slot from start (inclusive) to end (exclusive), in UTC."""
    t = start.replace(minute=start.minute - start.minute % 15, second=0, microsecond=0)
    while t < end:
        stamp = t.strftime("%Y%m%d%H%M%S")
        yield f"{BASE}{stamp}.gkg.csv.zip"
        if translation:
            yield f"{BASE}{stamp}.translation.gkg.csv.zip"
        t += timedelta(minutes=15)


def scan(rows: Iterable[list[str]]) -> Iterator[Candidate]:
    for r in rows:
        if len(r) < 27:
            continue
        themes = [x.split(",", 1)[0] for x in r[_THEMES].split(";") if x]
        mentions = sum(1 for t in themes if CYBER_THEMES.match(t))
        ai_mentions = sum(1 for t in themes if AI_THEMES.match(t))
        if not (mentions or ai_mentions):
            continue
        m = _TITLE.search(r[_EXTRAS] or "")
        title = html.unescape(m.group(1)).strip() if m else ""
        title_match = bool(_CYBER.search(title))
        # AI-themed stories require an explicit attack/exploit title match so generic AI product news is skipped.
        if not (title_match or mentions >= MIN_THEME_MENTIONS):
            continue
        countries = sorted({loc.split("#")[2] for loc in r[_LOCS].split(";") if loc.count("#") >= 3 and loc.split("#")[2]})
        orgs = list(dict.fromkeys(o.split(",", 1)[0] for o in r[_ORGS].split(";") if o))[:10]
        lang = None
        if r[_TRANSLATION]:
            lm = re.search(r"srclc:(\w+)", r[_TRANSLATION])
            lang = lm.group(1) if lm else None
        yield Candidate(r[_URL], r[_DATE], r[_SOURCE], title, mentions, title_match, countries, orgs, lang or "en")


def read_file(url: str, timeout: float = 60) -> list[list[str]]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = resp.read()
    except Exception:
        return []  # GDELT has gaps; a missing slot is not an error
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        with z.open(z.namelist()[0]) as f:
            return list(csv.reader(io.TextIOWrapper(f, encoding="utf-8", errors="replace"), delimiter="\t",
                                   quoting=csv.QUOTE_NONE))


def collapse(cands: Iterable[Candidate]) -> list[Candidate]:
    """One candidate per story: same normalised title on the same day; untitled ones by URL."""
    by_key: dict[tuple, Candidate] = {}
    for c in cands:
        key = (c.seen[:8], normalise(c.title)) if c.title else (c.url,)
        if key in by_key:
            keep = by_key[key]
            if c.url != keep.url and c.url not in keep.alternates:
                keep.alternates.append(c.url)
        else:
            by_key[key] = c
    return list(by_key.values())


def discover(start: datetime, end: datetime, workers: int = 8, translation: bool = True) -> list[Candidate]:
    urls = list(file_urls(start, end, translation))
    out: list[Candidate] = []
    with ThreadPoolExecutor(workers) as ex:
        for rows in ex.map(read_file, urls):
            out.extend(scan(rows))
    return collapse(out)


def write_jsonl(cands: Iterable[Candidate], f) -> int:
    n = 0
    for c in cands:
        f.write(json.dumps(asdict(c), ensure_ascii=False) + "\n")
        n += 1
    return n


def parse_when(text: str) -> datetime:
    """YYYY-MM-DD or YYYY-MM-DDTHH:MM, read as UTC."""
    fmt = "%Y-%m-%dT%H:%M" if "T" in text else "%Y-%m-%d"
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- one story, many outlets (ADR 0040)

_STOP = set("the and for with from that this into over after amid says said have has had are was were been will "
            "its their his her new news report reports latest update updates how why what who".split())


def _title_words(title: str) -> frozenset[str]:
    """The words that identify a story: lower case, without the outlet's name after a dash or bar."""
    t = re.split(r"\s+[-|–—]\s+(?=[^-|–—]{0,40}$)", title.lower())[0]
    return frozenset(w for w in re.findall(r"[^\W_]+", t) if (len(w) > 2 or w.isdigit()) and w not in _STOP)


def same_story(cands: list[dict], keep: int = 2, threshold: float = 0.5) -> tuple[list[dict], int]:
    """Group candidates whose titles share most of their words (Jaccard >= threshold), and keep the `keep`
    strongest of each group (title match first, then theme mentions): syndicated and rewritten copies of one
    story cost a model call each and add nothing a second source does not. Returns (kept, dropped count)."""
    order = sorted(range(len(cands)), key=lambda i: (not cands[i].get("title_match"), -(cands[i].get("theme_mentions") or 0)))
    words = [_title_words(c.get("title") or "") for c in cands]
    df: dict[str, int] = {}
    for ws in words:
        for w in ws:
            df[w] = df.get(w, 0) + 1
    groups: list[list[int]] = []
    by_word: dict[str, list[int]] = {}  # rare word -> groups whose first title has it
    for i in order:
        ws = words[i]
        if len(ws) < 3:  # too short to tell stories apart
            groups.append([i])
            continue
        rare = sorted(ws, key=lambda w: df[w])[:4]
        best = None
        for g in dict.fromkeys(g for w in rare for g in by_word.get(w, ())):
            head = words[groups[g][0]]
            if len(ws & head) / len(ws | head) >= threshold:
                best = g
                break
        if best is None:
            groups.append([i])
            for w in rare:
                by_word.setdefault(w, []).append(len(groups) - 1)
        else:
            groups[best].append(i)
    kept = sorted(i for g in groups for i in g[:keep])
    return [cands[i] for i in kept], len(cands) - len(kept)
