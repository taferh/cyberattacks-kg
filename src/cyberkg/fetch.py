"""Fetching article texts (ADR 0023). Texts are stored privately and never republished.

One request per URL, a polite delay per site, the main text taken out with trafilatura. When a URL fails,
the candidate's alternates (syndicated copies) are tried in turn.
"""

from __future__ import annotations

import gzip
import json
import threading
import time
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

from .extract import Article

USER_AGENT = "cyberattacks-kg research crawler (+https://github.com/taferh/cyberattacks-kg)"
PER_SITE_DELAY = 2.0
MAX_BYTES = 3_000_000

_last_hit: dict[str, float] = defaultdict(float)
_lock = threading.Lock()


def _wait_for(site: str) -> None:
    with _lock:
        now = time.monotonic()
        wait = _last_hit[site] + PER_SITE_DELAY - now
        _last_hit[site] = max(now, _last_hit[site] + PER_SITE_DELAY)
    if wait > 0:
        time.sleep(wait)


def get_html(url: str, timeout: float = 30) -> str | None:
    _wait_for(urlparse(url).netloc)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            if "html" not in (r.headers.get("Content-Type") or "html"):
                return None
            raw = r.read(MAX_BYTES)
            charset = r.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace")
    except Exception:
        return None


def parse_article(url: str, page: str, retrieved: str | None = None) -> Article | None:
    import trafilatura

    doc = trafilatura.bare_extraction(page, url=url, with_metadata=True, include_comments=False,
                                      include_tables=False, favor_precision=True)
    if doc is None:
        return None
    d = doc.as_dict() if hasattr(doc, "as_dict") else dict(doc)
    text = (d.get("text") or "").strip()
    if len(text) < 300:
        return None
    published = d.get("date")
    return Article(url=url, title=(d.get("title") or "").strip(), text=text,
                   published=published[:10] if published else None, language=d.get("language"),
                   retrieved=retrieved or date.today().isoformat())


def fetch_one(cand: dict, getter: Callable[[str], str | None] = get_html) -> Article | None:
    for url in [cand["url"], *cand.get("alternates", [])][:4]:
        page = getter(url)
        if page:
            art = parse_article(url, page)
            if art:
                if not art.title:
                    art.title = cand.get("title", "")
                if not art.published and cand.get("seen"):
                    s = cand["seen"]
                    art.published = f"{s[:4]}-{s[4:6]}-{s[6:8]}"
                return art
    return None


def fetch_all(cands: Iterable[dict], workers: int = 16, getter: Callable[[str], str | None] = get_html) -> Iterator[tuple[dict, Article | None]]:
    cands = list(cands)
    with ThreadPoolExecutor(workers) as ex:
        yield from zip(cands, ex.map(lambda c: fetch_one(c, getter), cands))


def write_articles(arts: Iterable[Article], path: str) -> int:
    """Gzipped JSON lines, one article per line: the private article store."""
    n = 0
    with gzip.open(path, "at", encoding="utf-8") as f:
        for a in arts:
            f.write(json.dumps(a.__dict__, ensure_ascii=False) + "\n")
            n += 1
    return n


def read_articles(path: str) -> Iterator[Article]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield Article(**json.loads(line))


def read_article_store(path: str | Path) -> list[Article]:
    """Read one `.jsonl.gz` file or every `.jsonl.gz` inside a directory, deduplicated by URL."""
    p = Path(path)
    files = sorted(p.glob("*.jsonl.gz")) if p.is_dir() else [p]
    by_url: dict[str, Article] = {}
    for f in files:
        for art in read_articles(str(f)):
            prev = by_url.get(art.url)
            if prev is None or (len(art.text or "") > len(prev.text or "")):
                by_url[art.url] = art
    return list(by_url.values())
