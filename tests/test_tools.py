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


def _run_batch(batch):
    from cyberkg.rdf12 import write_ntriples12
    buf = io.StringIO()
    write_ntriples12(batch, buf)
    ds = dataset(buf.getvalue().splitlines(keepends=True))
    return lambda q: [{str(k): str(v) for k, v in row.asdict().items() if v is not None} for row in ds.query(q)]


def test_counts_include_listed_and_disclosed_dates_and_deduplicate_impacts():
    from cyberkg.model import IRI, Batch, Claim, Literal, date_lit, lit
    from cyberkg.sources import CISA_KEV, HHS_OCR, leak_site_tracker
    from cyberkg.infer import RULES

    b = Batch()
    ls = leak_site_tracker("test")
    ls.describe(b)
    HHS_OCR.describe(b)
    CISA_KEV.describe(b)
    RULES.describe(b)

    grp = IRI(ns.group_iri("Akira"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "Akira")

    # Attack 1: only listedDate (leak site)
    org1 = IRI(ns.org_iri(name="Acme Health", country="US"))
    a1 = IRI(ns.attack_iri(org1.value, "akira", "2025-05-01"))
    b.typed(org1, "Organisation")
    b.typed(a1, "Attack")
    b.claim(Claim(org1, IRI(ns.cy("nameMentioned")), Literal("Acme Health"), ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(org1, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "healthcare")), ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("victim")), org1, ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("attackedBy")), grp, ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("listedDate")), date_lit("2025-05-01"), ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))

    # Attack 2: only disclosureDate, with TWO recordsLeaked claims (must take MAX, not SUM) and multiple dates
    org2 = IRI(ns.org_iri(name="Beta Clinic", country="US"))
    a2 = IRI(ns.attack_iri(org2.value, "hhs", "2026-02-01"))
    b.typed(org2, "Organisation")
    b.typed(a2, "Attack")
    b.claim(Claim(org2, IRI(ns.cy("nameMentioned")), Literal("Beta Clinic"), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(org2, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "healthcare")), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("victim")), org2, HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("attackedBy")), grp, ls.iri, "claimed", "t@1", speaker="attacker", record="r2"))
    b.claim(Claim(a2, IRI(ns.cy("disclosureDate")), date_lit("2026-02-01"), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("disclosureDate")), date_lit("2026-02-05"), ls.iri, "claimed", "t@1", speaker="attacker", record="r2"))
    b.claim(Claim(a2, IRI(ns.cy("recordsLeaked")), lit(500), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("recordsLeaked")), lit(800), ls.iri, "claimed", "t@1", speaker="attacker", record="r2"))

    # Vulnerability with stated claim on a1 and inferred claim on a2
    v1 = IRI(ns.vulnerability_iri("CVE-2025-1111"))
    b.typed(v1, "Vulnerability")
    b.state(v1, ns.cy("cveId"), Literal("CVE-2025-1111"))
    c_pub = Claim(v1, IRI(ns.cy("publishedDate")), date_lit("2025-01-10"), CISA_KEV.iri, "confirmed", "t@1", speaker="government", record="CVE-2025-1111")
    b.claim(c_pub)
    c_st = Claim(a1, IRI(ns.cy("exploits")), v1, HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h0")
    b.claim(c_st)
    b.claim(Claim(a2, IRI(ns.cy("exploits")), v1, RULES.iri, "inferred", "rules@1", record="rule:group-exploits-cve",
                  rule="group-exploits-cve", rests_on=(c_pub.iri.value,)))

    ex = _run_batch(b)
    years = {r["year"]: int(r["attacks"]) for r in tools.count(ex, "attacks_per_year")}
    assert years == {"2025": 1, "2026": 1}
    top = tools.count(ex, "top_groups", sector="healthcare", from_year=2025, to_year=2026)
    assert top[0]["group"] == grp.value and int(top[0]["attacks"]) == 2
    g_atks = tools.count(ex, "group_attacks", group=grp.value, from_year=2026, to_year=2026, sector="healthcare")
    assert len(g_atks) == 1 and g_atks[0]["victim"] == "Beta Clinic"
    conf = tools.count(ex, "confirmation_by_group", from_year=2025, to_year=2026, group=grp.value)
    assert int(conf[0]["attacks"]) == 2 and int(conf[0]["victim_confirmed"]) == 1
    impact = tools.count(ex, "impact_by_sector", from_year=2025, to_year=2026)
    assert int(impact[0]["records_leaked"]) == 800
    vatks = tools.count(ex, "vulnerability_attacks")
    assert len(vatks) == 1 and int(vatks[0]["attacks"]) == 1
    tte = tools.count(ex, "time_to_exploit")
    assert len(tte) == 1 and int(tte[0]["attacks"]) == 1


def test_neighbours_prioritises_non_inferred_and_accepts_new_classes():
    from cyberkg.model import IRI, Batch, Claim, Literal
    from cyberkg.infer import RULES
    from cyberkg.sources import MITRE_ATTACK

    b = Batch()
    MITRE_ATTACK.describe(b)
    RULES.describe(b)
    grp = IRI(ns.group_iri("TestGroup"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "TestGroup")
    for i in range(4):
        v = IRI(ns.vulnerability_iri(f"CVE-2025-900{i}"))
        b.typed(v, "Vulnerability")
        b.state(v, ns.cy("cveId"), Literal(f"CVE-2025-900{i}"))
        base = Claim(grp, IRI(ns.cy("alias")), Literal(f"TG{i}"), MITRE_ATTACK.iri, "attributed", "t@1", speaker="threat-intel", record=f"r{i}")
        b.claim(base)
        b.claim(Claim(grp, IRI(ns.cy("exploits")), v, RULES.iri, "inferred", "rules@1", record="rule:x", rule="x", rests_on=(base.iri.value,)))
    sw = IRI(ns.software_iri("Mimikatz"))
    b.typed(sw, "Software")
    b.label(sw, "Mimikatz")
    b.claim(Claim(grp, IRI(ns.cy("usesSoftware")), sw, MITRE_ATTACK.iri, "attributed", "t@1", speaker="threat-intel", record="sw1"))
    ex = _run_batch(b)
    res = tools.neighbours(ex, grp.value, top=10, limit=5)
    assert len(res["facts"]) == 5
    assert all(f["best_grade"] != "inferred" for f in res["facts"])
    assert any(f["predicate"] == "usesSoftware" for f in res["facts"])
    assert not any(f["predicate"] == "exploits" for f in res["facts"])
    sw_res = tools.neighbours(ex, grp.value, type_="Software")
    assert len(sw_res["facts"]) == 1 and sw_res["facts"][0]["names"] == ["Mimikatz"]
    for cls in ("Software", "Mitigation", "Weakness"):
        assert cls in tools.CLASSES


def test_search_matches_cve_product_vendor_skos_and_word_boundaries():
    from cyberkg.model import IRI, Batch, Literal
    b = Batch()
    v = IRI(ns.vulnerability_iri("CVE-2023-4966"))
    b.typed(v, "Vulnerability")
    b.state(v, ns.cy("cveId"), Literal("CVE-2023-4966"))
    p = IRI(ns.product_iri("Citrix", "NetScaler ADC"))
    b.typed(p, "Product")
    b.label(p, "NetScaler ADC")
    b.state(p, ns.cy("vendor"), Literal("Citrix"))
    o = IRI(ns.org_iri(name="Email Corp", country="US"))
    b.typed(o, "Organisation")
    b.label(o, "Email Corp")
    sk = IRI(ns.vocab("sector", "healthcare"))
    b.state(sk, ns.SKOS + "prefLabel", Literal("Healthcare", lang="en"))
    ex = _run_batch(b)
    assert tools.search(ex, "CVE-2023-4966")[0]["node"] == v.value
    assert tools.search(ex, "Citrix NetScaler")[0]["node"] == p.value
    assert tools.search(ex, "Healthcare")[0]["node"] == sk.value
    assert not any(h["node"] == o.value for h in tools.search(ex, "AI"))


def test_impact_by_sector_handles_unbound_optionals_and_vocab_slug():
    from cyberkg.model import IRI, Batch, Claim, Literal, date_lit, lit
    from cyberkg.sources import HHS_OCR, leak_site_tracker

    b = Batch()
    HHS_OCR.describe(b)
    ls = leak_site_tracker("t")
    ls.describe(b)
    grp = IRI(ns.group_iri("Akira"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "Akira")

    # Attack 1: has NO recordsLeaked/downtimeDays/ransomDemandedUSD
    o1 = IRI(ns.org_iri(name="No Impact Org", country="US"))
    a1 = IRI(ns.attack_iri(o1.value, "a1", "2025-01-01"))
    b.typed(o1, "Organisation")
    b.typed(a1, "Attack")
    b.claim(Claim(o1, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "healthcare")), ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("victim")), o1, ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("attackedBy")), grp, ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))
    b.claim(Claim(a1, IRI(ns.cy("listedDate")), date_lit("2025-01-01"), ls.iri, "claimed", "t@1", speaker="attacker", record="r1"))

    # Attack 2: has recordsLeaked, downtimeDays, and ransomDemandedUSD
    o2 = IRI(ns.org_iri(name="Has Impact Org", country="US"))
    a2 = IRI(ns.attack_iri(o2.value, "a2", "2025-02-01"))
    b.typed(o2, "Organisation")
    b.typed(a2, "Attack")
    b.claim(Claim(o2, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "healthcare")), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("victim")), o2, HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("attackedBy")), grp, HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("disclosureDate")), date_lit("2025-02-01"), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("recordsLeaked")), lit(1200), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("downtimeDays")), lit(5), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))
    b.claim(Claim(a2, IRI(ns.cy("ransomDemandedUSD")), lit(500000), HHS_OCR.iri, "confirmed", "t@1", speaker="victim", record="h1"))

    ex = _run_batch(b)
    imp = tools.count(ex, "impact_by_sector")
    assert len(imp) == 1
    assert int(imp[0]["attacks"]) == 2
    assert int(float(imp[0]["records_leaked"])) == 1200
    assert float(imp[0]["average_downtime_days"]) == 5.0
    assert int(float(imp[0]["largest_ransom_demand_usd"])) == 500000

    # Full vocab IRI matches bare slug
    by_slug = tools.count(ex, "group_attacks", group=grp.value, sector="healthcare")
    by_iri = tools.count(ex, "group_attacks", group=grp.value, sector=ns.vocab("sector", "healthcare"))
    assert by_slug == by_iri and len(by_slug) == 2


def test_schema_connect_and_run_sparql():
    import pytest
    from cyberkg.model import IRI, Batch, Claim, Literal
    from cyberkg.sources import MITRE_ATTACK

    ov = tools.schema_summary()
    assert "prefixes" in ov and "Attack" in ov["classes"] and "sector" in ov["vocabulary_schemes"]
    sec = tools.schema_summary("sector")
    assert "healthcare" in sec["values"]

    b = Batch()
    MITRE_ATTACK.describe(b)
    grp = IRI(ns.group_iri("GrpA"))
    sw = IRI(ns.software_iri("ToolX"))
    t = IRI(ns.technique_iri("T1059"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "GrpA")
    b.typed(sw, "Software")
    b.label(sw, "ToolX")
    b.typed(t, "Technique")
    b.label(t, "Command")
    b.claim(Claim(grp, IRI(ns.cy("usesSoftware")), sw, MITRE_ATTACK.iri, "attributed", "t@1", speaker="threat-intel", record="r1"))
    b.claim(Claim(grp, IRI(ns.cy("usesTechnique")), t, MITRE_ATTACK.iri, "attributed", "t@1", speaker="threat-intel", record="r2"))
    ex = _run_batch(b)

    c1 = tools.connect(ex, grp.value, sw.value)
    assert c1["hops"] == 1 and c1["paths"][0]["steps"][0]["predicate"] == "usesSoftware"
    c2 = tools.connect(ex, sw.value, t.value)
    assert c2["hops"] == 2 and len(c2["paths"][0]["steps"]) == 2

    res = tools.run_sparql(ex, "SELECT ?g WHERE { ?g a cy:AttackerGroup }")
    assert res["row_count"] == 1 and res["rows"][0]["g"] == grp.value
    for bad in ("DELETE WHERE { ?s ?p ?o }", "INSERT DATA { <x> <y> <z> }", "SELECT * WHERE { SERVICE <http://x> { ?s ?p ?o } }"):
        with pytest.raises(ValueError):
            tools.run_sparql(ex, bad)


def test_no_qlever_select_alias_collisions():
    import pathlib, re
    rx = re.compile(r"\((?:MIN|MAX|SAMPLE|COUNT|SUM|AVG|GROUP_CONCAT)\(\s*(?:DISTINCT\s+)?(\?\w+)\s*\)\s+AS\s+(\?\w+)\s*\)", re.I)
    for p in ("src/cyberkg/tools.py", "src/cyberkg/audit.py"):
        for i, line in enumerate(pathlib.Path(p).read_text().splitlines(), 1):
            for m in rx.finditer(line):
                assert m.group(1) != m.group(2), f"{p}:{i}: {m.group(0)}"
