"""Training pairs for a small extraction model of our own (ADR 0041, option B).

Each pair is one fetched article (the same input the pipeline gives the model) and the incidents and facts that
passed the pipeline's checks (extract.Report.verified): facts with an exact quote and a valid value. Invented or
paraphrased facts are therefore not learned; facts the teacher model missed are still missing.

Articles in the extraction benchmark's sample are left out, so the model is never scored on what it learnt from.
The output holds article texts: it stays in the private dataset and never goes into this repository.

  python -m bench.distill_data --work WORK --exclude gold/sample.jsonl --out private/distill.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cyberkg import extract  # noqa: E402
from bench.extract_bench import load_articles, load_reports  # noqa: E402

FACT_KEYS = ("field", "value", "quote", "speaker", "grade", "gives_reasons")
INCIDENT_KEYS = ("victim", "victim_quote", "victim_speaker", "victim_grade", "victim_is_individual")


def target(verified: list[dict]) -> dict:
    """The answer the model should have given: the schema's shape, only what passed the checks."""
    return {"incidents": [{**{k: inc.get(k) for k in INCIDENT_KEYS},
                           "facts": [{k: f.get(k) for k in FACT_KEYS} for f in inc.get("facts", [])]}
                          for inc in verified]}


def pairs(articles: dict[str, dict], reports: dict[str, dict], exclude: set[str] = frozenset(),
          max_chars: int = 14000, empty_share: float = 0.15) -> list[dict]:
    """Chat-format pairs. Articles that yielded nothing are kept up to `empty_share` of the set, so the model
    also learns to answer with no incident."""
    full, empty = [], []
    for url, a in articles.items():
        rep = reports.get(url)
        if url in exclude or rep is None or rep.get("skipped") or "verified" not in rep:
            continue
        user = (f"Title: {a['title']}\nPublished: {a.get('published') or 'unknown'}\nURL: {url}\n\n"
                f"Article:\n{a['text'][:max_chars]}")
        row = {"url": url, "language": a.get("language"),
               "messages": [{"role": "system", "content": extract.SYSTEM}, {"role": "user", "content": user},
                            {"role": "assistant", "content": json.dumps(target(rep["verified"]), ensure_ascii=False)}]}
        (full if rep["verified"] else empty).append(row)
    keep_empty = int(empty_share / (1 - empty_share) * len(full)) if full else len(empty)
    return full + empty[:keep_empty]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--exclude", help="the benchmark sample (jsonl with url)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    exclude = set()
    if a.exclude:
        exclude = {json.loads(line)["url"] for line in open(a.exclude, encoding="utf-8") if line.strip()}
    rows = pairs(load_articles(a.work), load_reports(a.work), exclude)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(rows)} pairs, {sum(1 for r in rows if '\"incidents\": []' in r['messages'][2]['content'])} with no incident")


if __name__ == "__main__":
    main()
