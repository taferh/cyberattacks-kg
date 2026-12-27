"""Can a small model take over triage (ADR 0041)? Compared on the LLM's own keep/drop labels.

The pipeline saves every triage decision (build/triage-*.jsonl). This script holds part of them back and
compares, on the same held-out headlines:

  embed     a multilingual sentence-embedding model and a logistic regression trained on the other labels
  decision  a decision model asked one yes/no question, with no training (Transformers' "decision" pipeline)

For each it picks the threshold that keeps at least 98% of the headlines the LLM kept (triage may only drop
obvious non-incidents), then reports the share dropped, recall, precision and seconds per 1,000 headlines.
A method takes over when it reaches the recall target at a useful drop rate; between two thresholds the
headlines can go to the LLM (a cascade).

  pip install sentence-transformers scikit-learn transformers
  python -m bench.triage_bench --labels 'WORK/build/triage-*.jsonl' --methods embed decision
"""

from __future__ import annotations

import argparse
import glob
import json
import random
import time

QUESTION = ("Does this news headline report a specific cyberattack, data breach, ransomware or extortion case, hack "
            "or attacker-caused IT outage affecting an identifiable organisation, or new facts about such a case "
            "(arrests, attribution, fines, lawsuits, recovery)?")
EMBED_MODEL = "intfloat/multilingual-e5-small"
DECISION_MODEL = "jaredpalmer/kev-0.8b"


def threshold_for_recall(scores: list[float], labels: list[bool], target: float = 0.98) -> float:
    """The highest threshold that still keeps `target` of the positive labels (score >= threshold keeps)."""
    pos = sorted((s for s, y in zip(scores, labels) if y), reverse=True)
    if not pos:
        return 0.0
    k = max(1, -(-int(target * len(pos) * 1000) // 1000))  # ceil without float drift
    return pos[min(k, len(pos)) - 1]


def metrics(scores: list[float], labels: list[bool], thr: float) -> dict:
    keep = [s >= thr for s in scores]
    tp = sum(k and y for k, y in zip(keep, labels))
    fp = sum(k and not y for k, y in zip(keep, labels))
    fn = sum((not k) and y for k, y in zip(keep, labels))
    n = len(labels)
    return {"threshold": thr, "recall": tp / (tp + fn) if tp + fn else None, "precision": tp / (tp + fp) if tp + fp else None,
            "dropped": sum(not k for k in keep) / n if n else None, "llm_dropped": sum(not y for y in labels) / n if n else None}


def split(rows: list[dict], test: float = 0.25, seed: int = 7) -> tuple[list[dict], list[dict]]:
    rows = rows[:]
    random.Random(seed).shuffle(rows)
    cut = int(len(rows) * (1 - test))
    return rows[:cut], rows[cut:]


def embed_scores(train: list[dict], test: list[dict], model: str = EMBED_MODEL) -> list[float]:
    from sentence_transformers import SentenceTransformer
    from sklearn.linear_model import LogisticRegression

    enc = SentenceTransformer(model)
    q = lambda rows: enc.encode([f"query: {r['title']}" for r in rows], batch_size=64, normalize_embeddings=True)  # noqa: E731
    clf = LogisticRegression(max_iter=2000, class_weight="balanced").fit(q(train), [r["keep"] for r in train])
    return clf.predict_proba(q(test))[:, 1].tolist()


def decision_scores(test: list[dict], model: str = DECISION_MODEL) -> list[float]:
    from transformers import pipeline

    decide = pipeline("decision", model=model)
    out = []
    for r in test:
        d = decide({"state": r["title"], "questions": {"incident": {"type": "noul", "instructions": QUESTION}}})
        out.append(float(d["incident"]["noul"]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--labels", required=True, help="glob of build/triage-*.jsonl files")
    ap.add_argument("--methods", nargs="+", default=["embed"], choices=["embed", "decision"])
    ap.add_argument("--target", type=float, default=0.98)
    ap.add_argument("--embed-model", default=EMBED_MODEL)
    ap.add_argument("--decision-model", default=DECISION_MODEL)
    a = ap.parse_args(argv)
    rows = [json.loads(line) for f in sorted(glob.glob(a.labels)) for line in open(f, encoding="utf-8") if line.strip()]
    rows = [r for r in rows if r.get("title")]
    train, test = split(rows)
    # the threshold is chosen on part of the training labels, then measured on the held-out test set
    fit, tune = split(train, test=0.3, seed=11)
    report = {"labels": len(rows), "test": len(test), "target_recall": a.target}
    for m in a.methods:
        t0 = time.time()
        if m == "embed":
            tune_s, test_s = embed_scores(fit, tune, a.embed_model), embed_scores(fit, test, a.embed_model)
        else:
            tune_s, test_s = decision_scores(tune, a.decision_model), decision_scores(test, a.decision_model)
        thr = threshold_for_recall(tune_s, [r["keep"] for r in tune], a.target)
        report[m] = {**metrics(test_s, [r["keep"] for r in test], thr),
                     "seconds_per_1000": round(1000 * (time.time() - t0) / (len(tune) + len(test)), 1)}
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
