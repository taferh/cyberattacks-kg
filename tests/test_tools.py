import io

import pytest

from cyberkg import ns, tools
from cyberkg.synth import generate

from test_checks import dataset


@pytest.fixture(scope="module")
def execute():
    buf = io.StringIO()
    generate(buf, claims=3000, seed=2)
    ds = dataset(buf.getvalue().splitlines(keepends=True))

    def run(q):
        return [{str(k): str(v) for k, v in row.asdict().items() if v is not None} for row in ds.query(q)]
    return run


def test_search_finds_group_by_name(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    hits = tools.search(execute, top["name"])
    assert hits[0]["node"] == top["group"] and "AttackerGroup" in hits[0]["types"]


def test_neighbours_carry_claims(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    res = tools.neighbours(execute, top["group"], "Attack")
    facts = res["facts"]
    assert facts and all(f["direction"] == "in" and f["predicate"] == "attackedBy" for f in facts)
    assert any(s["predicate"] == "attackedBy" and s["type"] == "Attack" and s["count"] == int(top["attacks"])
               for s in res["summary"])
    assert all(c["grade"] in ("confirmed", "attributed", "claimed", "speculative") for f in facts for c in f["claims"])
    assert any(c["quote"] for f in facts for c in f["claims"])


def test_neighbours_query_ranks_by_words(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    facts = tools.neighbours(execute, top["group"], "Attack")["facts"]
    word = facts[0]["names"][0].split()[0]
    ranked = tools.neighbours(execute, top["group"], "Attack", query=word)["facts"]
    assert ranked and all(word.lower() in " ".join(f["names"]).lower() for f in ranked)


def test_counts_deduplicate(execute):
    per_year = tools.count(execute, "attacks_per_year")
    total = sum(int(r["attacks"]) for r in per_year)
    distinct = execute(tools.PREFIXES + "SELECT (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a a cy:Attack }")[0]["n"]
    assert total == int(distinct)
    with pytest.raises(ValueError):
        tools.count_query("no_such_count")
    with pytest.raises(ValueError):
        tools.neighbours_query(ns.ID + "x", "NotAClass")


def test_neighbours_truncates_with_a_hint(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    res = tools.neighbours(execute, top["group"], top=3)
    assert res["shown"] == 3 and res["truncated"] and "type" in res["hint"]
    assert res["names"]
