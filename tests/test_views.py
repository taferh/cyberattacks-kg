import io

import pytest

from cyberkg import views
from cyberkg.synth import generate
from test_checks import dataset


@pytest.fixture(scope="module")
def files():
    buf = io.StringIO()
    generate(buf, claims=400, seed=3)
    ds = dataset(buf.getvalue().splitlines(keepends=True))
    return views.build(lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)])


def test_one_row_per_attack_with_short_ids(files):
    a = files["attacks.json"]
    rows = views.decode(a)
    assert rows and len({r["id"] for r in rows}) == len(rows) == files["meta.json"]["attacks"]
    assert all(r["id"].startswith("attack/") for r in rows)
    assert all(g.startswith("group/") for r in rows for g in r["groups"])
    assert all(t.startswith("attack-type/") for r in rows for t in r["types"])
    assert [r["date"] for r in rows] == sorted((r["date"] for r in rows), reverse=True)
    assert all(r["victim_grade"] in views.GRADES for r in rows)


def test_names_only_for_labelled_victims_and_labels_for_used_keys(files):
    a = files["attacks.json"]
    rows = views.decode(a)
    assert all((r["victim"] is not None) == r["named"] for r in rows)
    assert all(r["logo"] is None for r in rows if not r["named"])
    used = {k for r in rows for c in ("types", "groups", "sector") for k in (r[c] if isinstance(r[c], list) else [r[c]]) if k}
    assert used <= set(a["dict"]) and all(a["dict"][k].get("name") for k in used)


def test_best_grade():
    assert views.best_grade({"claimed", "attributed"}) == "attributed"
    assert views.best_grade({"inferred"}) == "inferred"
    assert views.best_grade(set()) is None


def test_views_of_the_public_graph_name_only_published_victims(tmp_path):
    import json

    from cyberkg import publish
    from cyberkg.merge import merge
    from conftest import to_lines
    from test_merge_publish import _unconfirmed_victims, graph_lines

    lines = graph_lines() + _unconfirmed_victims()
    res = merge(lines)
    out = tmp_path / "public.nt"
    publish.publish(lambda: iter(lines + to_lines(res.statements())), str(out), res.rename)
    ds = dataset(out.read_text().splitlines(keepends=True))
    files = views.build(lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)])
    a = files["attacks.json"]
    rows = views.decode(a)
    named = {r["victim"]: r["victim_grade"] for r in rows if r["named"]}
    assert named["Example Hospital"] == "confirmed" and "Muster Bau GmbH" in named
    assert named["Acme Dental Care"] == "claimed" and named["Example Onions Ltd"] == "claimed"  # ADR 0035
    anon = [r for r in rows if not r["named"]]
    assert len(anon) == 2 and all(r["victim"] is None and "/anon/" in r["id"] for r in anon)
    assert {"sector/healthcare", "sector/technology"} == {r["sector"] for r in anon}
    text = json.dumps(files).lower()
    assert "onion." not in text and ".onion" not in text  # no leak-site address
    assert "initech" not in text and "jane doe" not in text


def test_entities_link_the_attacks_to_reference_data(batches):
    from cyberkg import ns
    from cyberkg.model import IRI, Batch, Claim
    from conftest import to_lines

    news = IRI(ns.source_iri("news-1"))
    extra = Batch()
    a, org = IRI(ns.attack_iri("test", "1")), IRI(ns.org_iri(name="Example Clinic", country="DE"))
    extra.typed(a, "Attack")
    extra.typed(org, "Organisation")
    extra.typed(news, "Source")
    extra.state(news, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "news")))
    for p, o in (("victim", org), ("attackedBy", IRI(ns.mitre_group_iri("G1015"))),
                 ("exploits", IRI(ns.vulnerability_iri("CVE-2023-4966")))):
        extra.claim(Claim(a, IRI(ns.cy(p)), o, news, "attributed", "test", speaker="investigator", quote="q"))
    lines = [l for b in (*batches.values(), extra) for l in to_lines(b)]
    ds = dataset(lines)
    files = views.build(lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)])
    rows = {r["id"]: r for r in views.decode(files["attacks.json"])}
    mine = rows[ns.attack_iri("test", "1").removeprefix(ns.ID)]
    assert mine["source_kinds"] == ["source-kind/news"]
    assert any("source-kind/leak-site-tracker" in r["source_kinds"] for r in rows.values())
    e = files["entities.json"]
    g = e["groups"]["group/mitre/G1015"]
    assert g["techniques"] == ["technique/T1566"] and g["aliases"]
    assert e["techniques"]["technique/T1566"]["id"] == "T1566"
    v = e["vulns"]["vulnerability/CVE-2023-4966"]
    assert v["cve"] == "CVE-2023-4966" and v["vendor"] and v["kev"]
    assert set(e["groups"]) <= {k for r in rows.values() for k in r["groups"]}  # only groups the attacks use


def test_attacks_before_2020_stay_out_of_the_views():
    """ADR 0002: a news article about an old breach puts its date in the graph, not on the dashboard."""
    def execute(q):
        if q != views.ATTACKS:
            return []
        return [{"a": views.ns.ID + "attack/old", "date": "2019-07-01"},
                {"a": views.ns.ID + "attack/new", "date": "2026-12-01"},
                {"a": views.ns.ID + "attack/undated"}]
    files = views.build(execute)
    assert sorted(r["id"] for r in views.decode(files["attacks.json"])) == ["attack/new", "attack/undated"]
    assert files["meta.json"]["first_date"] == "2026-12-01" and files["meta.json"]["before_2020_left_out"] == 1


def test_static_claim_shards_export_attack_and_entity_provenance(batches, tmp_path):
    from cyberkg import ns
    from cyberkg.model import IRI, Batch, Claim
    from conftest import to_lines

    news = IRI(ns.source_iri("news-static-1"))
    extra = Batch()
    a = IRI(ns.attack_iri("test", "static-1"))
    org = IRI(ns.org_iri(name="Static Clinic", country="DE"))
    extra.typed(a, "Attack")
    extra.typed(org, "Organisation")
    extra.typed(news, "Source")
    extra.label(news, "Security Daily")
    extra.state(news, ns.cy("url"), views.ns.CY and __import__("cyberkg.model", fromlist=["Literal"]).Literal("https://news.example/static-1"))
    extra.state(news, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "news")))
    extra.claim(Claim(a, IRI(ns.cy("victim")), org, news, "confirmed", "test", speaker="victim", quote="Static Clinic confirmed the breach."))
    extra.claim(Claim(a, IRI(ns.cy("exploits")), IRI(ns.vulnerability_iri("CVE-2023-4966")), news, "attributed", "test", speaker="investigator", quote="Exploited CVE-2023-4966."))
    lines = [l for b in (*batches.values(), extra) for l in to_lines(b)]
    ds = dataset(lines)
    files = views.build(lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)])

    assert files["meta.json"]["claim_shards"] == views.CLAIM_SHARDS
    short_a = a.value.removeprefix(ns.ID)
    shard_file = f"claims/{views.claim_shard(short_a)}.json"
    assert shard_file in files
    shard = files[shard_file]
    assert short_a in shard["attacks"]
    claims = shard["attacks"][short_a]
    assert any(c["p"] == "exploits" and c["g"] == "attributed" and "CVE-2023-4966" in (c.get("q") or "") for c in claims)
    assert any(s["name"] == "Security Daily" for s in shard["sources"].values())
    assert "claims/entities.json" in files
    sizes = views.write(files, tmp_path)
    assert (tmp_path / shard_file).exists() and sizes[shard_file] > 0


def test_views_merges_single_valued_fields_deterministically():
    from cyberkg import ns
    from cyberkg.model import IRI, Batch, Claim, date_lit
    from conftest import to_lines

    src1 = IRI(ns.source_iri("news-rank-1"))
    src2 = IRI(ns.source_iri("news-rank-2"))
    b = Batch()
    a = IRI(ns.attack_iri("test", "rank-1"))
    org = IRI(ns.org_iri(name="Rank Clinic", country="US"))
    b.typed(a, "Attack")
    b.typed(org, "Organisation")
    for s in (src1, src2):
        b.typed(s, "Source")
        b.state(s, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", "news")))
    b.claim(Claim(a, IRI(ns.cy("victim")), org, src1, "confirmed", "test", record="r1"))
    b.claim(Claim(a, IRI(ns.cy("attackDate")), date_lit("2026-07-15"), src1, "claimed", "test", record="d1"))
    b.claim(Claim(a, IRI(ns.cy("attackDate")), date_lit("2026-07-09"), src2, "confirmed", "test", record="d2"))
    b.claim(Claim(a, IRI(ns.cy("aiAgentCount")), IRI(ns.vocab("agent-count", "single")), src1, "claimed", "test", record="a1"))
    b.claim(Claim(a, IRI(ns.cy("aiAgentCount")), IRI(ns.vocab("agent-count", "swarm")), src2, "confirmed", "test", record="a2"))
    ds = dataset(to_lines(b))
    files = views.build(lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)])
    row = views.decode(files["attacks.json"])[0]
    assert row["date"] == "2026-07-09"
    assert row["ai_agents"] == "agent-count/swarm"
