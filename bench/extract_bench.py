"""The extraction benchmark (ADR 0027, ADR 0041): which model extracts well enough for the least money.

Steps, all on private data (article texts and gold labels never go into this repository):

  sample  pick about 200 articles from the private article store, stratified by attack type and language, with
          about 20 that yielded nothing (they should yield nothing); about 50 are marked hidden (the test set)
  draft   a model outside the candidate set drafts gold labels for each sampled article, in the verified format
          (extract.Report.verified); the operator then reviews and corrects every article in the file
  run     a candidate model extracts the same articles; its answers go through the same checks as in the pipeline
  score   precision, recall and F1 per field against the reviewed gold set, failed quotes, broken outputs, claims
          on articles that should yield nothing, seconds and cost per article; on the hidden set by default
  decide  the decision rule fixed before any run: the cheapest model with F1 >= 0.90 on victim, date, attack type
          and attacker, and at most 5% failed quotes

  python -m bench.extract_bench sample --work WORK --out gold/sample.jsonl
  python -m bench.extract_bench draft  --sample gold/sample.jsonl --model MODEL --out gold/draft.jsonl
  python -m bench.extract_bench run    --sample gold/sample.jsonl --model MODEL --price-in 0.03 --price-out 0.17 --out runs/MODEL.jsonl
  python -m bench.extract_bench run    --sample gold/sample.jsonl --model langextract:gemini-3.5-flash-lite --out runs/lx.jsonl
  python -m bench.extract_bench score  --gold gold/reviewed.jsonl runs/*.jsonl
"""

from __future__ import annotations

import argparse
import gzip
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cyberkg import extract, langextract_backend  # noqa: E402

LANGEXTRACT_PREFIX = "langextract:"

# the field groups the decision rule and the report use
GROUPS = {
    "victim": None,  # the incident itself, matched by victim name
    "date": ("attack_date", "discovery_date", "disclosure_date"),
    "attack type": ("attack_type",),
    "attacker": ("attacker_group",),
    "entry point": ("entry_point", "cve", "technique"),
    "AI involvement": ("ai_role", "ai_agent_count", "ai_human_role", "swarm_sign"),
    "victim details": ("victim_country", "victim_sector", "victim_size", "victim_domain", "victim_parent"),
    "impact": ("records_leaked", "downtime_days", "ransom_demanded_usd", "ransom_paid_usd"),
}
RULE = {"min_f1": 0.90, "groups": ("victim", "date", "attack type", "attacker"), "max_failed_quotes": 0.05}


def norm(s: str) -> str:
    return re.sub(r"[^\w]+", " ", extract._LEGAL.sub("", (s or "").strip()).lower()).strip()


# ---------------------------------------------------------------- sample

def load_reports(work: Path) -> dict[str, dict]:
    out = {}
    for f in sorted((work / "build").glob("extract-*.jsonl")):
        for line in f.open(encoding="utf-8"):
            if line.strip():
                r = json.loads(line)
                out[r["url"]] = r
    return out


def load_articles(work: Path) -> dict[str, dict]:
    out = {}
    for f in sorted((work / "raw/articles").glob("*.jsonl.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    a = json.loads(line)
                    out[a["url"]] = a
    return out


def sample(articles: dict[str, dict], reports: dict[str, dict], n: int = 200, empty: int = 20, hidden: int = 50,
           seed: int = 7) -> list[dict]:
    """Stratified by the first attack type found (else 'none') and by language; `empty` articles that yielded
    no incident; at least a quarter not in English where the store has them."""
    rnd = random.Random(seed)
    strata: dict[str, list[str]] = defaultdict(list)
    nothing = []
    for url, a in articles.items():
        rep = reports.get(url)
        if rep is None or rep.get("skipped"):
            continue
        types = [f["value"] for inc in rep.get("verified", []) for f in inc["facts"] if f["field"] == "attack_type"]
        if not rep.get("verified"):
            nothing.append(url)
            continue
        lang = "en" if (a.get("language") or "en").startswith("en") else "other"
        strata[f"{types[0] if types else 'none'}|{lang}"].append(url)
    for v in strata.values():
        rnd.shuffle(v)
    picked: list[str] = []
    keys = sorted(strata)
    while len(picked) < n - empty and any(strata[k] for k in keys):
        for k in keys:  # round robin over strata: small attack types and other languages are not crowded out
            if strata[k] and len(picked) < n - empty:
                picked.append(strata[k].pop())
    rnd.shuffle(nothing)
    picked += nothing[:empty]
    rnd.shuffle(picked)
    hidden_set = set(picked[:hidden])
    return [{"url": u, "title": articles[u]["title"], "text": articles[u]["text"], "published": articles[u].get("published"),
             "language": articles[u].get("language"), "hidden": u in hidden_set} for u in picked]


# ---------------------------------------------------------------- run a model (draft or candidate)

def parse_candidate_spec(model: str, use_langextract: bool = False) -> tuple[str, str]:
    """Resolve a candidate model spec into ('langextract' | 'llm', bare_model_id)."""
    if model.startswith(LANGEXTRACT_PREFIX):
        return "langextract", model[len(LANGEXTRACT_PREFIX):]
    if use_langextract:
        return "langextract", model
    return "llm", model


@dataclass
class LangExtractRunner:
    """Benchmark adapter for the optional Google LangExtract backend."""

    model_id: str
    api_key: str | None = None
    extraction_passes: int = 1
    max_char_buffer: int = 4000
    usage: dict = field(default_factory=lambda: {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})

    @property
    def model(self) -> str:
        return f"{LANGEXTRACT_PREFIX}{self.model_id}"

    def extract_article(self, article: extract.Article):
        self.usage["calls"] += 1
        return langextract_backend.extract_article(
            article,
            model_id=self.model_id,
            api_key=self.api_key,
            extraction_passes=self.extraction_passes,
            max_char_buffer=self.max_char_buffer,
        )


def make_candidate(
    model: str,
    base_url: str | None = None,
    use_langextract: bool = False,
    extraction_passes: int = 1,
    max_char_buffer: int = 4000,
    api_key: str | None = None,
):
    """Instantiate either a LangExtractRunner or an OpenAI-compatible extract.LLM."""
    backend, model_id = parse_candidate_spec(model, use_langextract=use_langextract)
    if backend == "langextract":
        return LangExtractRunner(
            model_id=model_id,
            api_key=api_key,
            extraction_passes=extraction_passes,
            max_char_buffer=max_char_buffer,
        )
    kw: dict = {"model": model_id}
    if base_url:
        kw["base_url"] = base_url
    if api_key is not None:
        kw["api_key"] = api_key
    return extract.LLM(**kw)


def run_model(items: list[dict], llm, price_in: float = 0.0, price_out: float = 0.0) -> list[dict]:
    """Each article through the model and the pipeline's own checks; per article: verified incidents, failed
    quotes, bad values, broken output, seconds and cost (USD per million tokens in and out)."""
    out = []
    for it in items:
        art = extract.Article(url=it["url"], title=it["title"], text=it["text"], published=it.get("published"),
                              language=it.get("language"))
        before = dict(getattr(llm, "usage", {}) or {})
        t0, broken = time.time(), None
        try:
            if hasattr(llm, "extract_article"):
                _, rep = llm.extract_article(art)
            else:
                _, rep = extract.extract(art, llm)
            rep = rep.__dict__
        except Exception as e:  # schema or parse failure after retries: counts against the model
            rep, broken = {"verified": [], "failed_quotes": 0, "bad_values": 0, "kept": 0}, f"{type(e).__name__}: {e}"[:300]
        after = getattr(llm, "usage", {}) or {}
        tin = after.get("prompt_tokens", 0) - before.get("prompt_tokens", 0)
        tout = after.get("completion_tokens", 0) - before.get("completion_tokens", 0)
        out.append({"url": it["url"], "model": getattr(llm, "model", "?"), "verified": rep.get("verified", []),
                    "failed_quotes": rep.get("failed_quotes", 0), "bad_values": rep.get("bad_values", 0),
                    "kept": rep.get("kept", 0), "broken": broken,
                    "skipped": rep.get("skipped"), "seconds": round(time.time() - t0, 2),
                    "cost": (tin * price_in + tout * price_out) / 1e6, "tokens": [tin, tout]})
    return out


# ---------------------------------------------------------------- score

def _facts(incidents: list[dict], fields) -> set[tuple]:
    return {(norm(inc.get("victim", "")), f["field"], norm(str(f["value"])))
            for inc in incidents for f in inc.get("facts", []) if f["field"] in fields}


def _prf(gold: set, pred: set) -> tuple[int, int, int]:
    return len(gold & pred), len(pred - gold), len(gold - pred)


def victims_match(g: str, p: str) -> bool:
    g, p = norm(g), norm(p)
    return bool(g and p) and (g == p or g in p or p in g)


def score(gold: list[dict], run: list[dict], hidden_only: bool = True) -> dict:
    """Micro-averaged precision, recall and F1 per field group, over the articles in both files."""
    gold_by = {g["url"]: g for g in gold if g.get("hidden") or not hidden_only}
    counts: dict[str, list[int]] = {k: [0, 0, 0] for k in GROUPS}
    n = failed = bad_values = kept = broken = irrelevant_claims = 0
    secs, cost = [], []
    for r in run:
        g = gold_by.get(r["url"])
        if g is None:
            continue
        n += 1
        failed += r["failed_quotes"]
        bad_values += r.get("bad_values", 0)
        kept += r["kept"]
        broken += bool(r["broken"])
        secs.append(r["seconds"])
        cost.append(r["cost"])
        gi, pi = g.get("incidents", []), r["verified"]
        if not gi and pi:
            irrelevant_claims += 1
        # align predicted victim names to gold ones, so a field counts when the victim is found under another spelling
        rename = {}
        for p in pi:
            m = next((x["victim"] for x in gi if victims_match(x.get("victim", ""), p.get("victim", ""))), None)
            rename[norm(p.get("victim", ""))] = norm(m) if m else norm(p.get("victim", ""))
        pi = [{**p, "victim": rename[norm(p.get("victim", ""))]} for p in pi]
        tp, fp, fn = _prf({norm(x.get("victim", "")) for x in gi}, {norm(x["victim"]) for x in pi})
        c = counts["victim"]
        c[0] += tp; c[1] += fp; c[2] += fn
        for group, fields in GROUPS.items():
            if fields:
                tp, fp, fn = _prf(_facts(gi, fields), _facts(pi, fields))
                c = counts[group]
                c[0] += tp; c[1] += fp; c[2] += fn
    fields = {}
    for group, (tp, fp, fn) in counts.items():
        p = tp / (tp + fp) if tp + fp else None
        rc = tp / (tp + fn) if tp + fn else None
        f1 = 2 * p * rc / (p + rc) if p and rc else (0.0 if (p is not None or rc is not None) else None)
        fields[group] = {"precision": p, "recall": rc, "f1": f1, "support": tp + fn}
    return {"model": run[0]["model"] if run else None, "articles": n, "fields": fields,
            "failed_quote_rate": failed / (failed + kept) if failed + kept else 0.0,
            "bad_values": bad_values,
            "broken_rate": broken / n if n else 0.0, "claims_on_irrelevant": irrelevant_claims,
            "seconds_per_article": sum(secs) / n if n else None, "cost_per_article": sum(cost) / n if n else None}


def decide(scores: list[dict], rule: dict = RULE) -> dict | None:
    """The cheapest model that passes the rule fixed before any run (ADR 0027), or None."""
    def passes(s):
        return (all((s["fields"][g]["f1"] or 0) >= rule["min_f1"] for g in rule["groups"])
                and s["failed_quote_rate"] <= rule["max_failed_quotes"])
    ok = [s for s in scores if passes(s)]
    return min(ok, key=lambda s: s["cost_per_article"] or 0) if ok else None


# ---------------------------------------------------------------- command line

def _jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _write(path, rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample"); s.add_argument("--work", type=Path, required=True); s.add_argument("--out", required=True)
    s.add_argument("--n", type=int, default=200); s.add_argument("--hidden", type=int, default=50)
    for name in ("draft", "run"):
        r = sub.add_parser(name); r.add_argument("--sample", required=True); r.add_argument("--model", required=True)
        r.add_argument("--base-url"); r.add_argument("--out", required=True)
        r.add_argument("--price-in", type=float, default=0.0); r.add_argument("--price-out", type=float, default=0.0)
        r.add_argument("--langextract", action="store_true", help="use the optional google/langextract backend")
        r.add_argument("--extraction-passes", type=int, default=1, help="LangExtract extraction passes")
        r.add_argument("--max-char-buffer", type=int, default=4000, help="LangExtract max character buffer")
        r.add_argument("--api-key", default=None, help="optional API key override")
    sc = sub.add_parser("score"); sc.add_argument("--gold", required=True); sc.add_argument("runs", nargs="+")
    sc.add_argument("--all", action="store_true", help="score every gold article, not only the hidden test set")
    a = ap.parse_args(argv)
    if a.cmd == "sample":
        rows = sample(load_articles(a.work), load_reports(a.work), n=a.n, hidden=a.hidden)
        _write(a.out, rows)
        print(f"{len(rows)} articles, {sum(r['hidden'] for r in rows)} hidden, "
              f"{sum(not (r.get('language') or 'en').startswith('en') for r in rows)} not in English")
    elif a.cmd in ("draft", "run"):
        llm = make_candidate(
            a.model,
            base_url=a.base_url,
            use_langextract=a.langextract,
            extraction_passes=a.extraction_passes,
            max_char_buffer=a.max_char_buffer,
            api_key=a.api_key,
        )
        items = _jsonl(a.sample)
        res = run_model(items, llm, a.price_in, a.price_out)
        if a.cmd == "draft":  # the reviewer's file: one article per line, the draft to correct in "incidents"
            res = [{"url": it["url"], "title": it["title"], "hidden": it["hidden"], "incidents": r["verified"],
                    "reviewed": False, "drafted_by": llm.model} for it, r in zip(items, res)]
        _write(a.out, res)
    else:
        gold = _jsonl(a.gold)
        if not all(g.get("reviewed") for g in gold):
            print(f"warning: {sum(not g.get('reviewed') for g in gold)} gold articles not reviewed yet", file=sys.stderr)
        scores = [score(gold, _jsonl(r), hidden_only=not a.all) for r in a.runs]
        print(json.dumps({"scores": scores, "decision": (decide(scores) or {}).get("model")}, indent=1, default=str))


if __name__ == "__main__":
    main()
