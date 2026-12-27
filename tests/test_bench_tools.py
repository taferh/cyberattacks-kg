"""The January benchmark tools (ADR 0041) on toy data: scoring, the decision rule, triage thresholds, training pairs."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench import distill_data, extract_bench, triage_bench  # noqa: E402


def inc(victim, *facts):
    return {"victim": victim, "victim_quote": victim, "victim_speaker": "journalist", "victim_grade": "claimed",
            "victim_is_individual": False, "facts": [{"field": f, "value": v, "quote": "q", "speaker": "journalist",
                                                      "grade": "claimed", "gives_reasons": False} for f, v in facts]}


GOLD = [{"url": "a", "hidden": True, "incidents": [inc("Kettering Health", ("attack_type", "ransomware"), ("attacker_group", "Interlock"),
                                                       ("attack_date", "2025-05-20"))]},
        {"url": "b", "hidden": True, "incidents": []},
        {"url": "c", "hidden": False, "incidents": [inc("Asahi Group", ("attack_type", "ransomware"))]}]


def run(model, cost, verified_a, verified_b=(), failed=0):
    return [{"url": "a", "model": model, "verified": list(verified_a), "failed_quotes": failed, "kept": 4, "broken": None,
             "seconds": 2.0, "cost": cost},
            {"url": "b", "model": model, "verified": list(verified_b), "failed_quotes": 0, "kept": 0, "broken": None,
             "seconds": 1.0, "cost": cost}]


def test_score_matches_victims_by_name_and_counts_fields():
    good = run("big", 0.01, [inc("Kettering Health Inc.", ("attack_type", "Ransomware"), ("attacker_group", "interlock"),
                                 ("attack_date", "2025-05-20"))])
    s = extract_bench.score(GOLD, good)
    assert s["articles"] == 2 and s["fields"]["victim"]["f1"] == 1.0
    assert s["fields"]["attacker"]["f1"] == 1.0 and s["fields"]["date"]["recall"] == 1.0
    assert s["claims_on_irrelevant"] == 0 and s["cost_per_article"] == 0.01


def test_decision_rule_takes_the_cheapest_model_that_passes():
    good = run("big", 0.01, [inc("Kettering Health", ("attack_type", "ransomware"), ("attacker_group", "Interlock"),
                                 ("attack_date", "2025-05-20"))])
    cheap_but_wrong = run("small", 0.001, [inc("Kettering Health", ("attack_type", "ransomware"))], [inc("Someone")])
    cheap_but_lying = run("liar", 0.0005, good[0]["verified"], failed=1)  # 1 failed of 5: 20% failed quotes
    scores = [extract_bench.score(GOLD, r) for r in (good, cheap_but_wrong, cheap_but_lying)]
    assert scores[1]["claims_on_irrelevant"] == 1
    assert extract_bench.decide(scores)["model"] == "big"


def test_sample_is_stratified_and_hides_a_test_set():
    arts = {f"u{i}": {"url": f"u{i}", "title": "t", "text": "x", "language": "en" if i % 3 else "de"} for i in range(60)}
    reps = {f"u{i}": {"url": f"u{i}", "verified": [] if i < 10 else [inc("V", ("attack_type", ["ransomware", "data-theft"][i % 2]))]}
            for i in range(60)}
    rows = extract_bench.sample(arts, reps, n=30, empty=5, hidden=8)
    assert len(rows) == 30 and sum(r["hidden"] for r in rows) == 8
    assert sum(r["url"] in {f"u{i}" for i in range(10)} for r in rows) == 5
    assert sum(r["language"] == "de" for r in rows) >= 8


def test_triage_threshold_keeps_the_target_share():
    scores = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05]
    labels = [True, True, True, False, True, False, False, False, True, False]
    thr = triage_bench.threshold_for_recall(scores, labels, 0.8)
    m = triage_bench.metrics(scores, labels, thr)
    assert thr == 0.5 and m["recall"] == 0.8 and m["dropped"] == 0.5
    assert triage_bench.metrics(scores, labels, triage_bench.threshold_for_recall(scores, labels, 1.0))["recall"] == 1.0


def test_training_pairs_hold_only_verified_facts_and_leave_out_the_benchmark():
    arts = {u: {"url": u, "title": "T", "text": "body", "published": None, "language": "en"} for u in "abcde"}
    reps = {"a": {"verified": [inc("Kettering Health", ("attack_type", "ransomware"))]}, "b": {"verified": []},
            "c": {"verified": [inc("Asahi Group")]}, "d": {"skipped": "not about a cyberattack", "verified": []},
            "e": {"failed_quotes": 3}}  # an old report without verified facts: not usable
    rows = distill_data.pairs(arts, reps, exclude={"c"}, empty_share=0.5)
    assert [r["url"] for r in rows] == ["a", "b"]
    assert '"ransomware"' in rows[0]["messages"][2]["content"] and rows[1]["messages"][2]["content"] == '{"incidents": []}'
