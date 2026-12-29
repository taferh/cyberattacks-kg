"""Command line.

  python -m cyberkg convert SOURCE INPUT.json --out data/x.nt [--tracker NAME] [--retrieved YYYY-MM-DD]
  python -m cyberkg validate FILE.nt [FILE.nt ...] [--sample N]   # SHACL; --sample for large graphs
  python -m cyberkg nquads FILE.nt [FILE.nt ...] --out graph.nq   # for QLever, ontology included
  python -m cyberkg check --endpoint http://localhost:7001        # whole-graph SPARQL checks
  python -m cyberkg discover --from 2026-12-18 --to 2026-12-19 --out candidates.jsonl   # GDELT
  python -m cyberkg run --work data --from 2026-12-12 --to 2026-12-19 [--config pipeline.json]
  python -m cyberkg ask "Which groups hit hospitals in 2026?" --endpoint http://localhost:7001   # setup 3
  python -m cyberkg compare --endpoint URL --articles data/articles.jsonl.gz --out eval/results/RUN
  python -m cyberkg compare --summary eval/results/RUN
  python -m cyberkg views --endpoint http://localhost:7002 --out site/data   # the dashboard's data, public graph only

SOURCE is one of: attack-stix, misp-threat-actor, kev, leaksite.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from .converters import CONVERTERS
from .rdf12 import to_nquads, write_ntriples12
from . import checks
from .validate import ontology_nquads, sample_lines, validate


def _lines(paths: list[str]):
    for p in paths:
        with open(p, encoding="utf-8") as f:
            yield from f


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cyberkg")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("convert", help="convert a structured source to RDF 1.2 (N-Triples 1.2)")
    c.add_argument("source", choices=sorted(CONVERTERS))
    c.add_argument("input")
    c.add_argument("--out", required=True)
    c.add_argument("--tracker", default="tracker", help="leak-site tracker name (leaksite only)")
    c.add_argument("--tracker-url", default=None)
    c.add_argument("--retrieved", default=date.today().isoformat())

    v = sub.add_parser("validate", help="check files against the SHACL shapes")
    v.add_argument("files", nargs="+")
    v.add_argument("--sample", type=int, default=0, help="validate N random claim subjects, not everything")

    k = sub.add_parser("check", help="run the whole-graph SPARQL checks on an endpoint (QLever)")
    k.add_argument("--endpoint", required=True)
    k.add_argument("--limit", type=int, default=20)

    q = sub.add_parser("nquads", help="convert files to N-Quads, one named graph per claim, for QLever")
    q.add_argument("files", nargs="+")
    q.add_argument("--out", required=True)
    q.add_argument("--no-ontology", action="store_true", help="leave the ontology graph out")

    d = sub.add_parser("discover", help="find candidate news articles in GDELT")
    d.add_argument("--from", dest="start", required=True)
    d.add_argument("--to", dest="end", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--no-translation", action="store_true")

    r = sub.add_parser("run", help="one pipeline run: collect, extract, merge, load, infer, check, publish")
    r.add_argument("--work", required=True)
    r.add_argument("--from", dest="start", required=True)
    r.add_argument("--to", dest="end", required=True)
    r.add_argument("--config", help="JSON file overriding the default sources and settings")

    s = sub.add_parser("ask", help="ask the graph agent (setup 3) or, with --articles, the article agent (setup 1)")
    s.add_argument("question")
    s.add_argument("--endpoint")
    s.add_argument("--articles", help="gz JSONL article store: answer from articles (setup 1)")
    s.add_argument("--graph-mode", choices=["ark", "hybrid", "tog2"], default="ark")
    s.add_argument("--max-steps", type=int, default=12)
    s.add_argument("--max-calls-per-step", type=int, default=3, help="max parallel tool calls executed per step (0 = unlimited)")
    s.add_argument("--trace", action="store_true")

    m = sub.add_parser("compare", help="run the three setups on the test questions, or summarise scored results")
    m.add_argument("--questions", default="eval/questions.json")
    m.add_argument("--endpoint")
    m.add_argument("--articles")
    m.add_argument("--rdf-dir", help="path to work/rdf for setup 1b (full structured + news text baseline)")
    m.add_argument("--out")
    m.add_argument("--setups", default="1,2,3")
    m.add_argument("--graph-mode", choices=["ark", "hybrid", "tog2"], default="ark")
    m.add_argument("--max-steps", type=int, default=12)
    m.add_argument("--max-calls-per-step", type=int, default=3, help="max parallel tool calls executed per step (0 = unlimited)")
    m.add_argument("--only", help="comma-separated question IDs")
    m.add_argument("--workers", type=int, default=4)
    m.add_argument("--summary", metavar="DIR", help="write results.md from a filled score sheet")

    au = sub.add_parser("audit", help="export ground truth for q01-q26 and reproducible extraction/merge audit samples")
    au.add_argument("--work", required=True)
    au.add_argument("--endpoint", required=True)
    au.add_argument("--out", required=True)
    au.add_argument("--sample", type=int, default=30)
    au.add_argument("--seed", type=int, default=42)
    au.add_argument("--private-out", help="optional folder for full-text private audit output (never public)")

    g = sub.add_parser("gokgc", help="extract claims from stored articles with GO-KGC (ADR 0043), via a vLLM server")
    g.add_argument("articles", nargs="+", help="gz JSONL article stores (raw/articles/*.jsonl.gz)")
    g.add_argument("--endpoint", default="http://localhost:8000/v1", help="OpenAI-compatible server running GO-KGC")
    g.add_argument("--model", default="FinaPolat/Qwen3-8B-GO-KGC")
    g.add_argument("--out", required=True, help="N-Triples 1.2 file, e.g. rdf/gokgc-2026-W51.nt")
    g.add_argument("--report", help="private JSON report with the verified incidents")
    g.add_argument("--workers", type=int, default=16)
    g.add_argument("--deadline", type=float, help="Unix time after which no new article is started")

    w = sub.add_parser("views", help="export the dashboard's prepared views from the PUBLIC graph")
    w.add_argument("--endpoint", required=True)
    w.add_argument("--out", required=True)

    a = ap.parse_args(argv)

    if a.cmd == "gokgc":
        from . import gokgc
        from .fetch import read_articles
        arts = [x for f in a.articles for x in read_articles(f)]
        tmp = Path(a.out + ".part")
        with open(tmp, "w", encoding="utf-8") as out:
            stats = gokgc.run(arts, gokgc.endpoint(a.endpoint, a.model), out, a.report, a.workers, a.deadline)
        tmp.replace(a.out)
        print(json.dumps(stats))
        return 0

    if a.cmd == "views":
        from . import views
        print(views.write(views.build(lambda q: checks.sparql_endpoint(a.endpoint, q)), Path(a.out)))
        return 0

    if a.cmd == "audit":
        from . import audit
        rep = audit.run_audit(Path(a.work), a.endpoint, Path(a.out), sample=a.sample, seed=a.seed,
                              private_out=Path(a.private_out) if a.private_out else None)
        print(json.dumps(rep, indent=1, ensure_ascii=False))
        return 0

    if a.cmd in ("ask", "compare"):
        import time
        from datetime import datetime, timezone
        from . import agent, compare, eval_corpus
        if getattr(a, "summary", None):
            qs = json.loads(Path(a.questions).read_text(encoding="utf-8"))["questions"]
            print(compare.summary(Path(a.summary), qs))
            return 0
        execute = (lambda q: checks.sparql_endpoint(a.endpoint, q)) if a.endpoint else None
        index = None
        arts = []
        if a.articles:
            from .fetch import read_article_store
            arts = read_article_store(a.articles)
            index = agent.ArticleIndex(arts)
        chat = agent.Chat()
        if a.cmd == "ask":
            if index and not a.endpoint:
                ag = agent.ArticleAgent(chat, index, max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step)
            else:
                ag = agent.GraphAgent(chat, execute, mode=a.graph_mode, index=index,
                                      max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step)
            r = ag.ask(a.question)
            print(json.dumps({k: v for k, v in r.__dict__.items() if a.trace or k != "trace"}, indent=1, ensure_ascii=False))
            return 0 if not r.error else 1
        qs = json.loads(Path(a.questions).read_text(encoding="utf-8"))["questions"]
        if a.only:
            qs = [q for q in qs if q["id"] in a.only.split(",")]
        wanted = [s.strip() for s in a.setups.split(",") if s.strip()]
        full_index = None
        structured_docs_count = 0
        if "1b" in wanted:
            if not a.rdf_dir:
                raise SystemExit("setup 1b requires --rdf-dir pointing to work/rdf")
            t_idx = time.time()
            sdocs = eval_corpus.build_structured_documents(Path(a.rdf_dir))
            structured_docs_count = len(sdocs)
            full_index = agent.ArticleIndex([*arts, *sdocs])
            print(f"setup 1b indexed {len(arts)} news + {structured_docs_count} structured docs in {time.time() - t_idx:.1f}s")
        setups = {}
        for tok in wanted:
            if tok in ("1", "1a") and index:
                setups["1-ai-alone"] = compare.agent_setup(
                    agent.ArticleAgent(chat, index, max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
            elif tok == "1b" and full_index:
                setups["1b-ai-alone-full"] = compare.agent_setup(
                    agent.ArticleAgent(chat, full_index, system=agent.FULL_CORPUS_ARTICLE_SYSTEM,
                                       max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
            elif tok == "2" and execute:
                setups["2-database-alone"] = lambda q: compare.setup2(execute, q)
            elif tok == "3" and execute:
                setups["3-graph-plus-ai"] = compare.agent_setup(
                    agent.GraphAgent(chat, execute, mode=a.graph_mode, index=index,
                                     max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
            elif tok == "3a" and execute:
                setups["3a-graph-ark"] = compare.agent_setup(
                    agent.GraphAgent(chat, execute, mode="ark",
                                     max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
            elif tok == "3b" and execute:
                setups["3b-graph-hybrid"] = compare.agent_setup(
                    agent.GraphAgent(chat, execute, mode="hybrid",
                                     max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
            elif tok == "3c" and execute and index:
                setups["3c-graph-tog2"] = compare.agent_setup(
                    agent.GraphAgent(chat, execute, mode="tog2", index=index,
                                     max_steps=a.max_steps, max_calls_per_step=a.max_calls_per_step))
        if not setups:
            raise SystemExit(f"no runnable setups for {wanted!r} (check --endpoint, --articles, --rdf-dir)")
        pub_dates = sorted(art.published[:10] for art in arts if art.published)
        meta = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "model": chat.model,
            "base_url": chat.base_url,
            "graph_mode": a.graph_mode,
            "max_steps": a.max_steps,
            "max_calls_per_step": a.max_calls_per_step,
            "reasoning_effort": chat.reasoning_effort,
            "setups": list(setups),
            "question_ids": [q["id"] for q in qs],
            "articles_count": len(arts),
            "structured_docs_count": structured_docs_count,
            "article_date_range": [pub_dates[0], pub_dates[-1]] if pub_dates else None,
            "usage": dict(chat.usage),
        }
        all_article_ids = (set(index.articles) if index else set()) | (set(full_index.articles) if full_index else set())
        all_article_urls = {art.url for art in arts} | ({art.url for art in full_index.articles.values()} if full_index else set())
        out_dir = Path(a.out)
        rows = compare.run(qs, out_dir, setups=setups, execute=execute,
                           article_ids=all_article_ids,
                           article_urls=all_article_urls,
                           workers=a.workers, meta=meta)
        saved_meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
        saved_meta["chat_usage"] = dict(chat.usage)
        (out_dir / "meta.json").write_text(json.dumps(saved_meta, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"{a.out}: {len(rows)} answers, {sum(bool(r['error']) for r in rows)} errors, model calls {chat.usage}")
        return 0


    if a.cmd == "discover":
        from . import discover
        cands = discover.discover(discover.parse_when(a.start), discover.parse_when(a.end),
                                  translation=not a.no_translation)
        with open(a.out, "w", encoding="utf-8") as f:
            n = discover.write_jsonl(cands, f)
        print(f"{a.out}: {n} candidates")
        return 0

    if a.cmd == "run":
        from .discover import parse_when
        from .pipeline import Run
        config = json.loads(Path(a.config).read_text()) if a.config else None
        report = Run(Path(a.work), parse_when(a.start), parse_when(a.end), config).run()
        print(json.dumps(report["steps"], indent=1, default=str)[:4000])
        return 0

    if a.cmd == "convert":
        with open(a.input, encoding="utf-8") as f:
            data = json.load(f)
        kwargs = {"retrieved": a.retrieved}
        if a.source == "leaksite":
            kwargs.update(tracker=a.tracker, tracker_url=a.tracker_url)
        batch = CONVERTERS[a.source](data, **kwargs)
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as out:
            n = write_ntriples12(batch, out)
        extra = f", {batch.stats}" if hasattr(batch, "stats") else ""
        print(f"{a.out}: {len(batch.statements)} statements, {len(batch.claims)} claims, {n} lines{extra}")
        return 0

    if a.cmd == "validate":
        lines = sample_lines(lambda: _lines(a.files), a.sample) if a.sample else _lines(a.files)
        ok, report = validate(lines)
        print(report)
        return 0 if ok else 1

    if a.cmd == "nquads":
        with open(a.out, "w", encoding="utf-8") as out:
            counts = to_nquads(lambda: _lines(a.files), out)
            if not a.no_ontology:
                counts["ontology_quads"] = ontology_nquads(out)
        print(f"{a.out}: {counts}")
        return 0
    if a.cmd == "check":
        failed = 0
        for c, rows in checks.run(lambda q: checks.sparql_endpoint(a.endpoint, q), a.limit):
            print(f"{'FAIL' if rows else 'ok  '} {c.name}: {c.rule}" + (f" ({len(rows)}+ violations)" if rows else ""))
            for r in rows[:5]:
                print(f"       {r.get('focus')}  {r.get('detail', '')}")
            failed += bool(rows)
        return 1 if failed else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
