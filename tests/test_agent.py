import json

import pytest

from cyberkg import agent, compare, tools
from conftest import articles
from test_tools import execute  # noqa: F401  (module fixture: synthetic graph in rdflib)


class ScriptedChat:
    """A stand-in for the model: follows a fixed plan, reading earlier tool results from the messages."""

    def __init__(self, plan):
        self.plan, self.seen = plan, []

    def __call__(self, messages, tool_specs):
        self.seen.append([t["function"]["name"] for t in tool_specs])
        results = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
        step = self.plan[len([m for m in messages if m["role"] == "assistant"])]
        return step(results)


def call(tool, **args):
    return {"role": "assistant", "content": None,
            "tool_calls": [{"id": f"c{tool}", "type": "function", "function": {"name": tool, "arguments": json.dumps(args)}}]}


def test_every_count_runs(execute):
    group = tools.count(execute, "top_groups", limit=1)[0]["group"]
    for name, f in tools.COUNTS.items():
        params = {"group": group} if "group" in agent._params(f) else {}
        assert isinstance(tools.count(execute, name, **params), list), name


def test_graph_agent_walks_and_cites(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    chat = ScriptedChat([
        lambda r: call("search", text=top["name"], type="AttackerGroup"),
        lambda r: call("neighbours", node=r[-1][0]["node"], type="Attack"),
        lambda r: {"role": "assistant", "content": json.dumps({
            "answer": f"{top['name']} attacked {r[-1]['facts'][0]['names'][0]}.",
            "citations": [r[-1]["facts"][0]["claims"][0]["claim"]], "grade": r[-1]["facts"][0]["best_grade"]})},
    ])
    res = agent.GraphAgent(chat, execute).ask(f"Who did {top['name']} attack?")
    assert res.error is None and res.steps == 3
    assert [t["tool"] for t in res.trace] == ["search", "neighbours"]
    assert chat.seen[0] == ["search", "neighbours", "count"]
    check = compare.check_citations(execute, set(), "3-graph-plus-ai", res)
    assert check == {"citations": 1, "existing": 1}


def test_bad_tool_call_is_reported_back_and_step_limit_holds(execute):
    chat = ScriptedChat([lambda r: call("count", name="no_such_count")] * 20)
    ag = agent.GraphAgent(chat, execute)
    ag.max_steps = 3
    res = ag.ask("anything")
    assert res.error == "no answer within the step limit" and len(res.trace) == 3
    assert all(t["tool"] == "count" for t in res.trace)
    assert "unknown count" in json.loads(agent.fit({"error": "unknown count"}, 100))["error"]


def test_fit_keeps_json_valid():
    big = {"facts": [{"x": "y" * 100}] * 500, "shown": 500}
    small = json.loads(agent.fit(big, 5000))
    assert small["truncated"] and 0 < small["shown"] < 500
    assert "items" in json.loads(agent.fit([{"x": "y" * 100}] * 500, 5000))


def test_non_json_answer_is_kept_with_an_error(execute):
    res = agent.GraphAgent(ScriptedChat([lambda r: {"role": "assistant", "content": "I think Acme."}]), execute).ask("q")
    assert res.answer == "I think Acme." and res.error == "answer was not JSON"


def test_article_agent_searches_passages():
    index = agent.ArticleIndex(articles())
    word = articles()[0].title.split()[0]
    chat = ScriptedChat([
        lambda r: call("search_articles", query=word, k=3),
        lambda r: call("read_article", article=r[-1][0]["article"]),
        lambda r: {"role": "assistant", "content": json.dumps({"answer": r[-1]["title"], "citations": [r[-1]["article"]], "grade": "claimed"})},
    ])
    res = agent.ArticleAgent(chat, index).ask("What happened?")
    assert res.error is None and res.citations == ["A0"] or res.citations[0] in index.articles
    assert compare.check_citations(None, set(index.articles), "1-ai-alone", res)["existing"] == 1


def test_setup2_resolves_names_and_runs_fixed_queries(execute):
    top = tools.count(execute, "top_groups", limit=1)[0]
    q = {"id": "t", "type": "lookup", "question": "?",
         "setup2": [{"count": "group_attacks", "params": {"group": top["name"]}}]}
    res = compare.setup2(execute, q)
    assert res.error is None and res.trace[0]["args"]["params"]["group"] == top["group"]
    assert res.answer.count("\n") >= 2
    none = compare.setup2(execute, {"question": "?", "setup2": None, "setup2_reason": "no view"})
    assert none.error.startswith("no fixed query")


def test_compare_run_and_summary(execute, tmp_path):
    qs = json.load(open("eval/questions.json"))["questions"][:3]
    setups = {"2-database-alone": lambda q: compare.setup2(execute, q),
              "3-graph-plus-ai": lambda q: agent.Result(q["question"], "x", [], None, 1, [], 0.1)}
    rows = compare.run(qs, tmp_path, setups=setups, execute=execute)
    assert len(rows) == 6
    sheet = json.loads((tmp_path / "scores.json").read_text())
    for s in sheet["scores"]:
        s.update(correct=2 if s["setup"].startswith("2") else 1, complete=1, backed=2)
    (tmp_path / "scores.json").write_text(json.dumps(sheet))
    text = compare.summary(tmp_path, qs)
    assert "| 2-database-alone | 100% (n=3)" in text and "q01: 2-database-alone 2/1; 3-graph-plus-ai 1/1" in text


def test_questions_file_is_well_formed():
    d = json.load(open("eval/questions.json"))
    qs = d["questions"]
    assert len(qs) == 26 and len({q["id"] for q in qs}) == 26
    assert {c for q in qs for c in q["covers"]} == set(range(1, 8))
    for q in qs:
        for fixed in q["setup2"] or []:
            assert fixed["count"] in tools.COUNTS
        assert q["setup2"] or q.get("setup2_reason")


def test_agent_preserves_extra_content_and_tool_name(execute):
    captured = []

    class RecordingChat:
        def __call__(self, messages, tool_specs):
            captured.append(json.loads(json.dumps(messages)))
            if len(captured) == 1:
                return {"role": "assistant", "content": None, "extra_content": {"thought_signature": "sig-123"},
                        "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "count", "arguments": json.dumps({"name": "attacks_per_year", "from_year": 2020})}}]}
            return {"role": "assistant", "content": json.dumps({"answer": "ok", "citations": ["count:attacks_per_year"], "grade": "confirmed"})}

    res = agent.GraphAgent(RecordingChat(), execute).ask("How many?")
    assert res.error is None
    assert captured[1][2]["extra_content"] == {"thought_signature": "sig-123"}
    assert captured[1][3]["role"] == "tool" and captured[1][3]["name"] == "count"


def test_graph_agent_rejects_non_iri_group(execute):
    chat = ScriptedChat([
        lambda r: call("count", name="group_attacks", params={"group": "not-an-iri"}),
        lambda r: {"role": "assistant", "content": json.dumps({"answer": json.dumps(r[-1]), "citations": [], "grade": "none"})},
    ])
    res = agent.GraphAgent(chat, execute).ask("test")
    assert "invalid group IRI" in res.answer


def test_read_article_store_deduplicates_dir(tmp_path):
    from cyberkg.extract import Article
    from cyberkg.fetch import read_article_store, write_articles

    d = tmp_path / "articles"
    d.mkdir()
    a1_short = Article(url="https://example.org/1", title="One", text="short text " * 40, published="2026-01-01")
    a1_long = Article(url="https://example.org/1", title="One", text="longer text " * 60, published="2026-01-01")
    a2 = Article(url="https://example.org/2", title="Two", text="second article " * 40, published="2026-01-02")
    write_articles([a1_short], str(d / "01.jsonl.gz"))
    write_articles([a1_long, a2], str(d / "02.jsonl.gz"))
    got = read_article_store(d)
    assert len(got) == 2
    by_url = {a.url: a for a in got}
    assert len(by_url["https://example.org/1"].text) == len(a1_long.text)


def test_check_citations_urls_and_malformed_iris(execute):
    r1 = agent.Result("q", "a", ["https://example.org/real", "https://example.org/fake"], "claimed", 1, [], 0.1)
    assert compare.check_citations(execute, set(), "1-ai-alone", r1, article_urls={"https://example.org/real"}) == {"citations": 2, "existing": 1}
    r3 = agent.Result("q", "a", ["sparql", "count:attacks_per_year", "count:not_real", "https://bad <iri>"], "confirmed", 1, [], 0.1)
    assert compare.check_citations(execute, set(), "3-graph-plus-ai", r3) == {"citations": 4, "existing": 2}


def test_hybrid_graph_agent_and_budget_notice(execute):
    seen_tools = []
    seen_messages = []

    class HybridChat:
        def __call__(self, messages, tool_specs):
            seen_tools.append([t["function"]["name"] for t in tool_specs])
            seen_messages.append(json.loads(json.dumps(messages)))
            step = len(seen_messages) - 1
            if step == 0:
                return call("schema", topic="sector")
            if step == 1:
                return call("sparql", query="SELECT (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a a cy:Attack }")
            return {"role": "assistant", "content": json.dumps({"answer": "done", "citations": ["sparql"], "grade": "confirmed"})}

    ag = agent.GraphAgent(HybridChat(), execute, mode="hybrid")
    ag.max_steps = 3
    res = ag.ask("How many attacks?")
    assert res.error is None and res.steps == 3
    assert seen_tools[0] == ["search", "neighbours", "count", "schema", "connect", "conflicts", "audit_claim", "sparql"]
    assert any("Budget notice: you have 1 step left." in str(m.get("content", "")) for m in seen_messages[2])


def test_usage_tracked_per_question_and_per_setup(execute, tmp_path):
    class MeteringChat:
        def __init__(self):
            self.n = 0

        def __call__(self, messages, tool_specs):
            self.n += 1
            if self.n % 2 == 1:
                return {**call("search", text="LockBit"),
                        "_usage": {"calls": 1, "prompt_tokens": 100, "cached_tokens": 40,
                                   "completion_tokens": 10, "reasoning_tokens": 4}}
            return {"role": "assistant",
                    "content": json.dumps({"answer": "ok", "citations": [], "grade": "none"}),
                    "_usage": {"calls": 1, "prompt_tokens": 150, "cached_tokens": 80,
                               "completion_tokens": 20, "reasoning_tokens": 6}}

    qs = json.load(open("eval/questions.json"))["questions"][:2]
    chat = MeteringChat()
    setups = {
        "3a-graph-ark": compare.agent_setup(agent.GraphAgent(chat, execute, mode="ark", max_steps=4)),
        "2-database-alone": lambda q: compare.setup2(execute, q),
    }
    rows = compare.run(qs, tmp_path, setups=setups, execute=execute, workers=1, meta={"model": "test"})
    by_setup_rows = [r for r in rows if r["setup"] == "3a-graph-ark"]
    expected_q = {"calls": 2, "prompt_tokens": 250, "cached_tokens": 120,
                  "completion_tokens": 30, "reasoning_tokens": 10}
    assert all(r["usage"] == expected_q for r in by_setup_rows)
    meta = json.loads((tmp_path / "meta.json").read_text())
    expected_tot = {"calls": 4, "prompt_tokens": 500, "cached_tokens": 240,
                    "completion_tokens": 60, "reasoning_tokens": 20}
    assert meta["usage_by_setup"]["3a-graph-ark"] == expected_tot
    assert meta["usage_by_setup"]["2-database-alone"] == {
        "calls": 0, "prompt_tokens": 0, "cached_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0}
    assert meta["usage"] == expected_tot


def test_max_calls_per_step_caps_parallel_fanout(execute):
    executed = []
    seen_tool_msgs = []

    class FanoutChat:
        def __call__(self, messages, tool_specs):
            step = len([m for m in messages if m["role"] == "assistant"])
            if step == 0:
                return {"role": "assistant", "content": None, "tool_calls": [
                    {"id": f"tc{i}", "type": "function",
                     "function": {"name": "search", "arguments": json.dumps({"text": f"term{i}"})}}
                    for i in range(5)
                ]}
            seen_tool_msgs.extend([m for m in messages if m["role"] == "tool"])
            return {"role": "assistant", "content": json.dumps({"answer": "done", "citations": [], "grade": "none"})}

    ag = agent.GraphAgent(FanoutChat(), execute, mode="ark", max_steps=4, max_calls_per_step=3)
    orig = ag.call_tool

    def spy(name, args):
        executed.append(args["text"])
        return orig(name, args)

    ag.call_tool = spy
    res = ag.ask("Fan out?")
    assert res.error is None and res.steps == 2
    assert executed == ["term0", "term1", "term2"]
    assert [m["tool_call_id"] for m in seen_tool_msgs] == ["tc0", "tc1", "tc2", "tc3", "tc4"]
    assert "skipped" in json.loads(seen_tool_msgs[3]["content"])
    assert "skipped" in json.loads(seen_tool_msgs[4]["content"])
    assert sum(1 for t in res.trace if t.get("skipped")) == 2


def test_tog2_graph_agent_uses_graph_and_articles(execute):
    index = agent.ArticleIndex(articles())
    word = articles()[0].title.split()[0]
    seen_tools = []

    class Tog2Chat:
        def __call__(self, messages, tool_specs):
            seen_tools.append([t["function"]["name"] for t in tool_specs])
            step = len(seen_tools) - 1
            if step == 0:
                return call("search", text="LockBit", type="AttackerGroup")
            if step == 1:
                return call("search_articles", query=word, k=2)
            if step == 2:
                return call("read_article", article="A0")
            return {"role": "assistant", "content": json.dumps({
                "answer": "combined", "citations": ["sparql", "A0"], "grade": "claimed"})}

    with pytest.raises(ValueError, match="requires an ArticleIndex"):
        agent.GraphAgent(Tog2Chat(), execute, mode="tog2")

    ag = agent.GraphAgent(Tog2Chat(), execute, mode="tog2", index=index, max_steps=6)
    res = ag.ask("Combined question?")
    assert res.error is None and res.steps == 4
    assert seen_tools[0] == ["search", "neighbours", "count", "schema", "connect", "conflicts", "audit_claim", "sparql", "search_articles", "read_article"]
    check = compare.check_citations(execute, set(index.articles), "3c-graph-tog2", res)
    assert check == {"citations": 2, "existing": 2}

