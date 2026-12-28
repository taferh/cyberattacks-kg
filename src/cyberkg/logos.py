"""Logos for named victims (ADR 0025): fetched from the organisation's own site, stored with the dashboard.

Only organisations the publication filter names get a logo; anonymous victims and attacker groups never do.
The logo is the site's declared icon (apple-touch-icon, then the largest declared icon, then /favicon.ico),
saved under the site's logo folder with its source URL and retrieval date. A missing logo falls back to the
sector icon in the views.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from collections.abc import Callable
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

from . import ns
from .model import IRI, Batch, Literal

USER_AGENT = "cyberattacks-kg logo fetcher (+https://github.com/taferh/cyberattacks-kg)"
MAX_BYTES = 500_000
TYPES = {"image/png": "png", "image/x-icon": "ico", "image/vnd.microsoft.icon": "ico", "image/svg+xml": "svg",
         "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif"}


class _Icons(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found: list[tuple[int, str]] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if "apple-touch-icon" in rel:
                self.found.append((1000, a["href"]))
            elif "icon" in rel:
                m = re.match(r"(\d+)x\d+", a.get("sizes", ""))
                self.found.append((int(m.group(1)) if m else 16, a["href"]))
        elif tag == "meta" and a.get("property", "").lower() == "og:logo" and a.get("content"):
            self.found.append((900, a["content"]))


def _get(url: str, timeout: float = 8) -> tuple[bytes, str] | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(MAX_BYTES + 1), (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    except Exception:
        return None


def find_logo(domain: str, get: Callable[[str], tuple[bytes, str] | None] = _get) -> tuple[bytes, str, str] | None:
    """(bytes, extension, source URL) of the best logo the site declares, or None."""
    home = f"https://{domain}/"
    page = get(home)
    candidates: list[str] = []
    if page and "html" in page[1]:
        p = _Icons()
        p.feed(page[0][:MAX_BYTES].decode("utf-8", errors="replace"))
        candidates += [urljoin(home, href) for _, href in sorted(p.found, key=lambda x: -x[0])]
    candidates += [urljoin(home, "/apple-touch-icon.png"), urljoin(home, "/favicon.ico")]
    for url in dict.fromkeys(candidates):
        got = get(url)
        if not got or len(got[0]) > MAX_BYTES or len(got[0]) < 100:
            continue
        ext = TYPES.get(got[1]) or ("ico" if url.endswith(".ico") else None)
        if ext:
            return got[0], ext, url
    return None


def shrink(data: bytes, ext: str, size: int = 64) -> tuple[bytes, str]:
    """A raster icon as a PNG of at most size×size (Pillow, when installed); SVG and anything unreadable as is.
    Keeps tens of thousands of logos small enough for the public dataset and the Space."""
    if ext == "svg":
        return data, ext
    try:
        import io

        from PIL import Image
        img = Image.open(io.BytesIO(data))
        if getattr(img, "n_frames", 1) > 1 or img.format == "ICO":  # the largest size an .ico holds
            sizes = sorted(getattr(img, "ico", None).sizes()) if img.format == "ICO" else []
            if sizes:
                img.size = sizes[-1]
                img.load()
        img = img.convert("RGBA")
        img.thumbnail((size, size))
        out = io.BytesIO()
        img.save(out, "PNG", optimize=True)
        return out.getvalue(), "png"
    except Exception:
        return data, ext


def fetch_logos(named: dict[str, str], folder: Path, get=_get, today: str | None = None,
                budget: int | None = None, workers: int = 32, retry_days: int = 180,
                stop: Callable[[], bool] | None = None) -> tuple[Batch, dict]:
    """named: organisation IRI → domain, most important first (the pipeline puts the newest attacks first).
    Writes files and an index (domain → file, or missing), kept between runs; returns schema:logo statements.
    At most `budget` new domains are looked up per run, `workers` at a time, so a first run over tens of
    thousands of victims spreads over several weekly runs. A missing logo is looked up again after `retry_days`.
    When `stop()` turns true (the run's time is up), the domains not yet looked up wait for the next run."""
    from concurrent.futures import ThreadPoolExecutor

    folder.mkdir(parents=True, exist_ok=True)
    index_path = folder / "index.json"
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    # Migrate flat logos (<hash>.<ext>) into 2-hex subdirectories (<hh>/<hash>.<ext>) so Hugging Face
    # repositories stay well below their 10,000 files-per-directory limit.
    for entry in index.values():
        rel = entry.get("file") if isinstance(entry, dict) else None
        if rel and "/" not in rel and len(rel) >= 2:
            sharded = f"{rel[:2]}/{rel}"
            src_f, dst_f = folder / rel, folder / sharded
            if src_f.exists():
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                src_f.replace(dst_f)
            entry["file"] = sharded
    for stray in list(folder.iterdir()):
        if stray.is_file() and stray.name != "index.json" and len(stray.name) >= 2:
            dst_f = folder / stray.name[:2] / stray.name
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            stray.replace(dst_f)
    day = today or date.today().isoformat()

    def stale(entry):
        return entry.get("missing") and (date.fromisoformat(day) - date.fromisoformat(entry["checked"])).days >= retry_days

    todo = list(dict.fromkeys(d for d in named.values() if d not in index or stale(index[d])))
    if budget is not None:
        todo = todo[:budget]

    def one(domain):
        if stop and stop():
            return domain, None
        try:
            found = find_logo(domain, get)
        except Exception:
            found = None
        if not found:
            return domain, {"missing": True, "checked": day}
        data, ext, src = found
        data, ext = shrink(data, ext)
        h = hashlib.sha256(domain.encode()).hexdigest()[:16]
        name = f"{h[:2]}/{h}.{ext}"
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return domain, {"file": name, "source": src, "retrieved": day}

    with ThreadPoolExecutor(max(1, workers)) as ex:
        for domain, entry in ex.map(one, todo):
            if entry is not None:
                index[domain] = entry
    b = Batch()
    for org, domain in named.items():
        entry = index.get(domain) or {}
        if entry.get("file"):
            b.state(IRI(org), ns.SCHEMA + "logo", Literal(f"logos/{entry['file']}"))
    index_path.write_text(json.dumps(index, indent=1, sort_keys=True))
    return b, index
