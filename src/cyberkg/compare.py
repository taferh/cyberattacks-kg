"""Run the three setups on the test questions and collect the answers for scoring (ADR 0014).

    python -m cyberkg compare --questions eval/questions.json --endpoint http://localhost:7001 \
        --articles data/articles.jsonl.gz --out eval/results/2026-12-22

Writes one JSON line per question and setup to answers.jsonl, with the full trace, and a score sheet
(scores.json) where the hand scores are filled in. `python -m cyberkg compare --summary DIR` turns the filled
score sheet into results.md.

Setup 2 has no AI at question time: it runs the fixed queries the question's author chose, and names are turned
into nodes by the same search a dashboard reader would type into the search box (the top hit of the right class).
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import tools
from .agent import Agent, Result

SETUPS = ("1-ai-alone", "2-database-alone", "3-graph-plus-ai")
CRITERIA = ("correct", "complete", "backed")


# ---------------------------------------------------------------- setup 2

def resolve(execute: tools.Execute, key: str, value):
    """Turn a name typed by the reader into a node, as the dashboard's search box does. IRIs pass through."""
    if not isinstance(value, str) or value.startswith("http"):
        return value
    if key == "group":
        hits = tools.search(execute, value, "AttackerGroup", top=1)
        if not hits:
            raise LookupError(f"no group found for {value!r}")
        return hits[0]["node"]
    return value


def render(rows: list[dict]) -> str:
    if not rows:
        return "(no rows)"
    cols = list(dict.fromkeys(k for r in rows for k in r))
    lines = [" | ".join(cols)] + [" | ".join(str(r.get(c, "")) for c in cols) for r in rows]
    return "\n".join(lines)


def setup2(execute: tools.Execute, q: dict) -> Result:
    t0 = time.time()
    if not q.get("setup2"):
        return Result(q["question"], "", [], None, 0, [], 0.0, error=f"no fixed query: {q.get('setup2_reason', '')}")
    parts, cites, trace = [], [], []
    try:
        for step, fixed in enumerate(q["setup2"]):
            params = {k: resolve(execute, k, v) for k, v in fixed.get("params", {}).items()}
            rows = tools.count(execute, fixed["count"], **params)
            parts.append(f"{fixed['count']}({json.dumps(params)}):\n{render(rows)}")
            cites.append(f"count:{fixed['count']}")
            trace.append({"step": step, "tool": "count", "args": {"name": fixed["count"], "params": params}, "rows": len(rows)})
    except Exception as e:
        return Result(q["question"], "\n\n".join(parts), cites, None, len(trace), trace, round(time.time() - t0, 1), error=str(e))
    return Result(q["question"], "\n\n".join(parts), cites, None, len(trace), trace, round(time.time() - t0, 1))


# ---------------------------------------------------------------- citations

def check_citations(execute: tools.Execute | None, article_ids: set[str], setup: str, result: Result,
                    article_urls: set[str] = frozenset()) -> dict:
    """How many citations point at something that exists. It does not say whether they support the answer;
    that is the hand score 'backed'."""
    cites = result.citations
    if not cites:
        return {"citations": 0, "existing": 0}
    if setup.startswith("1"):
        ok = sum(1 for c in cites
                 if c in article_ids or (c in article_urls if article_urls else bool(re.match(r"https?://", c))))
    elif setup.startswith("2"):
        ok = len(cites)
    else:
        ok = 0
        for c in cites:
            if c == "sparql" or c.startswith("sparql:"):
                ok += 1
            elif c.startswith("count:"):
                cname = c.removeprefix("count:").split("(", 1)[0].strip()
                ok += (not cname) or (cname in tools.COUNTS)
            elif c.split("(", 1)[0].strip() in tools.COUNTS:
                ok += 1
            elif c in article_ids or (article_urls and c in article_urls):
                ok += 1
            elif c.startswith(("http://", "https://")) and execute is not None and not re.search(r'[\s<>"]', c):
                try:
                    rows = execute(f"SELECT ?p WHERE {{ <{c}> ?p ?o }} LIMIT 1")
                    ok += bool(rows)
                except Exception:
                    pass
    return {"citations": len(cites), "existing": ok}


# ---------------------------------------------------------------- run

def run(questions: list[dict], out: Path, *, setups: dict[str, Callable[[dict], Result]],
        execute: tools.Execute | None = None, article_ids: set[str] = frozenset(),
        article_urls: set[str] = frozenset(), workers: int = 4, meta: dict | None = None) -> list[dict]:
    out.mkdir(parents=True, exist_ok=True)
    jobs = [(q, s) for q in questions for s in setups]

    def one(job):
        q, s = job
        try:
            r = setups[s](q)
        except Exception as e:  # a crashed run is a result too, and is scored as wrong
            r = Result(q["question"], "", [], None, 0, [], 0.0, error=f"{type(e).__name__}: {e}")
        return {"id": q["id"], "type": q["type"], "setup": s, "question": q["question"], "answer": r.answer,
                "citations": r.citations, "grade": r.grade, "steps": r.steps, "seconds": r.seconds,
                "error": r.error, "check": check_citations(execute, article_ids, s, r, article_urls=article_urls),
                "usage": dict(r.usage or {}), "trace": r.trace}

    with ThreadPoolExecutor(workers) as pool:
        rows = list(pool.map(one, jobs))
    with (out / "answers.jsonl").open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    sheet = {"note": "Fill each score from the hand-checked answer in the questions file; leave null if not scored.",
             "scores": [{"id": r["id"], "setup": r["setup"], **{c: None for c in CRITERIA}, "grade_honest": None,
                         "comment": ""} for r in rows]}
    (out / "scores.json").write_text(json.dumps(sheet, indent=1, ensure_ascii=False), encoding="utf-8")
    if meta is not None:
        usage_keys = ("calls", "prompt_tokens", "cached_tokens", "completion_tokens", "reasoning_tokens")
        usage_by_setup: dict[str, dict[str, int]] = {}
        usage_total = {k: 0 for k in usage_keys}
        for r in rows:
            u = r.get("usage") or {}
            su = usage_by_setup.setdefault(r["setup"], {k: 0 for k in usage_keys})
            for k in usage_keys:
                v = int(u.get(k, 0) or 0)
                su[k] += v
                usage_total[k] += v
        out_meta = {**meta, "usage_by_setup": usage_by_setup, "usage": usage_total}
        (out / "meta.json").write_text(json.dumps(out_meta, indent=1, ensure_ascii=False), encoding="utf-8")
    return rows


def agent_setup(agent: Agent) -> Callable[[dict], Result]:
    return lambda q: agent.ask(q["question"])


# ---------------------------------------------------------------- summary

def summary(folder: Path, questions: list[dict]) -> str:
    answers = [json.loads(line) for line in (folder / "answers.jsonl").open(encoding="utf-8")]
    scores = json.loads((folder / "scores.json").read_text(encoding="utf-8"))["scores"]
    types = {q["id"]: q["type"] for q in questions}
    by = defaultdict(lambda: defaultdict(list))
    for s in scores:
        for c in (*CRITERIA, "grade_honest"):
            if s.get(c) is not None:
                by[(s["setup"], "all")][c].append(s[c])
                by[(s["setup"], types.get(s["id"], "?"))][c].append(s[c])
    meta = defaultdict(lambda: {"n": 0, "errors": 0, "seconds": 0.0, "steps": 0, "cites": 0, "existing": 0})
    for a in answers:
        m = meta[a["setup"]]
        m["n"] += 1
        m["errors"] += bool(a["error"])
        m["seconds"] += a["seconds"]
        m["steps"] += a["steps"]
        m["cites"] += a["check"]["citations"]
        m["existing"] += a["check"]["existing"]

    def avg(xs, top=2):
        return f"{100 * sum(xs) / (top * len(xs)):.0f}% (n={len(xs)})" if xs else "–"

    setups = sorted({a["setup"] for a in answers})
    lines = ["# Comparison results", "", f"Answers: `{folder}/answers.jsonl`. Scores out of the maximum, by hand.", "",
             "| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |",
             "|---|---|---|---|---|---|---|---|---|"]
    for s in setups:
        d, m = by[(s, "all")], meta[s]
        lines.append(f"| {s} | {avg(d['correct'])} | {avg(d['complete'])} | {avg(d['backed'])} | {avg(d['grade_honest'], 1)} | "
                     f"{m['errors']}/{m['n']} | {m['steps'] / max(m['n'], 1):.1f} | {m['seconds'] / max(m['n'], 1):.1f} | "
                     f"{m['existing']}/{m['cites']} |")
    lines += ["", "## Correct, by question type", "", "| Type | " + " | ".join(setups) + " |", "|---" * (len(setups) + 1) + "|"]
    for t in sorted(set(types.values())):
        lines.append(f"| {t} | " + " | ".join(avg(by[(s, t)]["correct"]) for s in setups) + " |")
    lines += ["", "## Where setup 3 did not win", ""]
    best = defaultdict(dict)
    for s in scores:
        if s.get("correct") is not None:
            best[s["id"]][s["setup"]] = (s["correct"], s.get("complete") or 0, s.get("comment", ""))
    s3_list = [s for s in setups if s.startswith("3")]
    s3_key = "3-graph-plus-ai" if "3-graph-plus-ai" in setups else (s3_list[-1] if s3_list else None)
    lost = [(i, v) for i, v in sorted(best.items()) if s3_key and s3_key in v and
            any(v[o][:2] > v[s3_key][:2] for o in v if o != s3_key)]
    lines += [f"- {i}: " + "; ".join(f"{s} {v[s][0]}/{v[s][1]}" for s in sorted(v)) +
              (f" ({v[s3_key][2]})" if v[s3_key][2] else "") for i, v in lost] or ["- none"]
    text = "\n".join(lines) + "\n"
    (folder / "results.md").write_text(text, encoding="utf-8")
    return text
