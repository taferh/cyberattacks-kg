import io
import json

from rdflib import Dataset

from cyberkg import infer, ns, publish
from cyberkg.converters import leaksite
from cyberkg.extract import extract
from cyberkg.logos import fetch_logos, find_logo
from cyberkg.merge import merge
from cyberkg.model import IRI, Batch, Claim, Literal, date_lit
from cyberkg.rdf12 import to_nquads
from cyberkg.sources import Source
from cyberkg.validate import ontology_nquads

from conftest import FakeLLM, articles, load, to_lines


def graph_lines():
    lines = to_lines(leaksite.convert(load("leaksite.json"), tracker="testtracker", retrieved="2026-12-19"))
    for a in articles():
        lines += to_lines(extract(a, FakeLLM())[0])
    return lines


def test_merge_folds_news_into_leak_site_attacks():
    lines = graph_lines()
    res = merge(lines)
    r = res.rename
    hospital = ns.org_iri(domain="examplehospital.org")
    # the German article's name-keyed record folds into the leak-site record of the same company
    assert r[ns.org_iri(name="Muster Bau GmbH", country="DE")] == ns.org_iri(name="Muster Bau", country="DE") or \
        r[ns.org_iri(name="Muster Bau", country="DE")] == ns.org_iri(name="Muster Bau GmbH", country="DE")
    # LockBit 3.0 (leak site) and LockBit (news) are one group
    assert r.get(ns.group_iri("LockBit 3.0")) == ns.group_iri("LockBit") or r.get(ns.group_iri("LockBit")) == ns.group_iri("LockBit 3.0")
    # each news attack folds into the leak-site attack on the same victim
    news_hospital = ns.attack_iri("news", articles()[0].url, "0")
    leak_hospital = ns.attack_iri(hospital, ns.group_iri("akira"), "2024-03-02")
    assert r[leak_hospital] == news_hospital or r.get(news_hospital) == leak_hospital
    assert res.stats["attacks folded"] == 2 and not res.review


def test_merge_review_queue_for_conflicting_groups():
    src = Source("t", "t", "news", "https://x.example/")
    b = Batch()
    src.describe(b)
    org = IRI(ns.org_iri(domain="acme.example"))
    b.typed(org, "Organisation")
    for i, (grp, day) in enumerate([("Akira", "2024-01-01"), ("Play", "2024-01-20"), ("Akira", "2024-06-01")]):
        a = IRI(ns.attack_iri("t", str(i)))
        b.typed(a, "Attack")
        g = IRI(ns.group_iri(grp))
        b.typed(g, "AttackerGroup")
        b.label(g, grp)
        for p, o in (("victim", org), ("attackedBy", g), ("attackDate", date_lit(day))):
            b.claim(Claim(a, IRI(ns.cy(p)), o, src.iri, "confirmed", "t", record=str(i)))
    res = merge(to_lines(b))
    assert res.stats["attacks folded"] == 0
    assert [x["why"] for x in res.review] == ["close in time but naming different attacker groups"]


def test_merge_folds_agent_group_names_and_undated_retrospective_attack():
    from cyberkg.merge import group_key

    assert group_key("OpenAI AI agents") == group_key("OpenAI") == "openai"
    assert group_key("Artificial Intelligence Agent")
    assert group_key("Artificial Intelligence Agent") != group_key("OpenAI")

    s_dated = Source("s1", "July report", "news", "https://dated.example/")
    s_recap = Source("s2", "Winter recap", "news", "https://recap.example/")
    b = Batch()
    s_dated.describe(b)
    s_recap.describe(b)
    b.state(s_dated.iri, ns.cy("publishedDate"), date_lit("2026-07-21"))
    b.state(s_recap.iri, ns.cy("publishedDate"), date_lit("2026-12-10"))
    org = IRI(ns.org_iri(name="Hugging Face", country="US"))
    b.typed(org, "Organisation")
    g1 = IRI(ns.group_iri("OpenAI"))
    g2 = IRI(ns.group_iri("OpenAI AI agents"))
    for g, lbl in ((g1, "OpenAI"), (g2, "OpenAI AI agents")):
        b.typed(g, "AttackerGroup")
        b.label(g, lbl)

    a_dated = IRI(ns.attack_iri("t", "dated"))
    a_recap = IRI(ns.attack_iri("t", "recap"))
    b.typed(a_dated, "Attack")
    b.typed(a_recap, "Attack")
    for p, o in (("victim", org), ("attackedBy", g1), ("attackDate", date_lit("2026-07-09"))):
        b.claim(Claim(a_dated, IRI(ns.cy(p)), o, s_dated.iri, "confirmed", "t", record="d"))
    for p, o in (("victim", org), ("attackedBy", g2)):
        b.claim(Claim(a_recap, IRI(ns.cy(p)), o, s_recap.iri, "claimed", "t", record="r"))

    res = merge(to_lines(b))
    assert res.rename[g2.value] == g1.value or res.rename[g1.value] == g2.value
    assert res.rename[a_recap.value] == a_dated.value
    assert res.stats["attacks folded"] == 1
    assert not res.review


def _dataset(lines, rename=None):
    buf = io.StringIO()
    to_nquads(lines, buf, rename)
    ontology_nquads(buf)
    ds = Dataset(default_union=True)
    ds.parse(data=buf.getvalue(), format="nquads")
    return lambda q: [{str(k): str(v) for k, v in row.asdict().items() if v is not None} for row in ds.query(q)]


def test_infer_campaign_and_rollup():
    src = Source("t", "t", "news", "https://x.example/")
    b = Batch()
    src.describe(b)
    g, v = IRI(ns.group_iri("Akira")), IRI(ns.vulnerability_iri("CVE-2024-0001"))
    b.typed(g, "AttackerGroup")
    b.label(g, "Akira")
    b.typed(v, "Vulnerability")
    b.state(v, ns.cy("cveId"), Literal("CVE-2024-0001"))
    parent = IRI(ns.org_iri(domain="parent.example"))
    b.typed(parent, "Organisation")
    for i, day in enumerate(["2024-01-01", "2024-01-25", "2024-02-20", "2024-06-01"]):
        org, a = IRI(ns.org_iri(domain=f"v{i}.example")), IRI(ns.attack_iri("t", str(i)))
        b.typed(org, "Organisation")
        b.typed(a, "Attack")
        for s, p, o in ((a, "victim", org), (a, "attackedBy", g), (a, "exploits", v), (a, "attackDate", date_lit(day))):
            b.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "attributed", "t", record=f"{i}{p}"))
    b.claim(Claim(IRI(ns.org_iri(domain="v0.example")), IRI(ns.cy("parentOrganisation")), parent, src.iri, "confirmed", "t", record="p"))
    out, stats = infer.run(_dataset(to_lines(b)))
    assert stats["campaigns proposed"] == 1 and stats["campaign-cve-group"] == 3  # the June attack is too late
    assert stats["rollup-parent"] == 1
    assert all(c.grade == "inferred" and c.rule and len(c.rests_on) == 2 for c in out.claims)
    from cyberkg.validate import validate
    ok, report = validate(to_lines(b) + to_lines(out))
    assert ok, report


def test_infer_proposes_cve_wave_and_group_sector_campaigns():
    src = Source("s", "Test", "news", "https://example.org/s")
    b = Batch()
    src.describe(b)
    v = IRI(ns.vulnerability_iri("CVE-2025-1111"))
    b.typed(v, "Vulnerability")
    b.state(v, ns.cy("cveId"), Literal("CVE-2025-1111"))
    # Two attacks exploiting the same CVE within 15 days, without attacker group attribution
    for i, day in enumerate(["2025-02-01", "2025-02-15"]):
        org, a = IRI(ns.org_iri(domain=f"cve{i}.example")), IRI(ns.attack_iri("cve", str(i)))
        b.typed(org, "Organisation")
        b.typed(a, "Attack")
        for s, p, o in ((a, "victim", org), (a, "exploits", v), (a, "attackDate", date_lit(day))):
            b.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "attributed", "t", record=f"cve-{i}-{p}"))

    # Three attacks by one group hitting US healthcare within 10 days, without a stated CVE
    g = IRI(ns.group_iri("BlackCat"))
    b.typed(g, "AttackerGroup")
    b.label(g, "BlackCat")
    for i, day in enumerate(["2025-03-01", "2025-03-04", "2025-03-09"]):
        org, a = IRI(ns.org_iri(domain=f"hosp{i}.example")), IRI(ns.attack_iri("grp", str(i)))
        b.typed(org, "Organisation")
        b.typed(a, "Attack")
        for s, p, o in (
            (a, "victim", org), (a, "attackedBy", g), (a, "listedDate", date_lit(day)),
            (org, "sector", IRI(ns.vocab("sector", "healthcare"))), (org, "country", Literal("US")),
        ):
            b.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "claimed", "t", record=f"grp-{i}-{p}"))

    out, stats = infer.run(_dataset(to_lines(b)))
    assert stats["campaign-cve-wave"] == 2
    assert stats["campaign-group-sector"] == 3
    assert stats["campaigns proposed"] == 2
    from cyberkg.validate import validate
    ok, report = validate(to_lines(b) + to_lines(out))
    assert ok, report


def _unconfirmed_victims():
    """A leak-site listing that names a person, and a news report that only suspects an organisation."""
    person = {"post_title": "Jane Doe", "group_name": "play", "country": "US", "activity": "Healthcare",
              "published": "2025-03-01T00:00:00+00:00"}
    lines = to_lines(leaksite.convert([person], tracker="testtracker", retrieved="2026-12-19"))
    src = Source("news-0001", "Initech may have been hit", "news", "https://news.example.org/initech")
    b = Batch()
    src.describe(b)
    org, a = IRI(ns.org_iri(name="Initech Labs", country="US")), IRI(ns.attack_iri("news", "initech"))
    b.typed(org, "Organisation")
    b.typed(a, "Attack")
    q = "Initech Labs may have been hit, according to unnamed sources"
    for s, p, o in ((a, "victim", org), (org, "nameMentioned", Literal("Initech Labs")),
                    (org, "sector", IRI(ns.vocab("sector", "technology")))):
        b.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "speculative", "t", speaker="journalist", quote=q))
    return lines + to_lines(b)


def test_publication_filter(tmp_path):
    lines = graph_lines() + _unconfirmed_victims()
    res = merge(lines)
    merged = to_lines(res.statements())
    out = tmp_path / "public.nt"
    report = publish.publish(lambda: iter(lines + merged), str(out), res.rename)
    assert report["problems"] == []
    text = out.read_text()
    hospital = ns.org_iri(domain="examplehospital.org")
    assert hospital in text and "Example Hospital" in text            # confirmed by the victim: named
    assert "Muster Bau" in text                                         # confirmed by the victim: named
    assert "Acme Dental Care" in text                                   # claimed by the attackers: named (ADR 0035)
    assert "exampleonions.com" in text                                  # claimed on a leak site only: named
    assert "Initech" not in text and "initech" not in text.lower()      # only suspected: anonymous
    assert "Jane Doe" not in text                                       # a person's name on a leak site: anonymous
    assert "/org/anon/" in text and ns.vocab("sector", "technology") in text
    assert "news.example.org" not in text                               # the source naming it loses its URL
    assert "testtracker|" not in text                                   # leak-site records are cited through the tracker
    assert ".onion" not in text
    assert report["plan"]["organisations anonymous"] >= 2


def test_individuals_and_people_are_never_named(tmp_path):
    src = Source("t", "t", "news", "https://x.example/")
    b = Batch()
    src.describe(b)
    for i, (name, individual) in enumerate([("Dr. Anna Weber", False), ("Smith Plumbing", True), ("Globex", False)]):
        org, a = IRI(ns.org_iri(name=name, country="GB")), IRI(ns.attack_iri("p", str(i)))
        b.typed(org, "Organisation")
        b.typed(a, "Attack")
        q = f"{name} confirmed it was attacked"
        b.claim(Claim(a, IRI(ns.cy("victim")), org, src.iri, "confirmed", "t", speaker="victim", quote=q))
        b.claim(Claim(org, IRI(ns.cy("nameMentioned")), Literal(name), src.iri, "confirmed", "t", speaker="victim", quote=q))
        if individual:
            b.claim(Claim(org, IRI(ns.cy("isIndividual")), Literal("true", ns.XSD + "boolean"), src.iri, "claimed", "t", quote=q))
    out = tmp_path / "p.nt"
    report = publish.publish(lambda: iter(to_lines(b)), str(out))
    text = out.read_text()
    assert report["problems"] == [] and "Globex" in text
    assert "Weber" not in text and "Smith" not in text


def test_logos_only_from_declared_icons(tmp_path):
    page = b'<html><head><link rel="icon" sizes="32x32" href="/i32.png"><link rel="apple-touch-icon" href="/touch.png"></head></html>'
    files = {"https://examplehospital.org/": (page, "text/html"),
             "https://examplehospital.org/touch.png": (b"\x89PNG" + b"0" * 200, "image/png")}
    got = find_logo("examplehospital.org", files.get)
    assert got and got[2].endswith("/touch.png") and got[1] == "png"
    b, index = fetch_logos({ns.org_iri(domain="examplehospital.org"): "examplehospital.org", "x": "nologo.example"},
                           tmp_path, files.get, today="2026-12-19")
    assert len(b.statements) == 1 and index["nologo.example"]["missing"]
    assert json.loads((tmp_path / "index.json").read_text())["examplehospital.org"]["source"].endswith("touch.png")


def test_replay_config_reads_recorded_answers(tmp_path):
    from cyberkg.pipeline import Replay
    from conftest import FIXTURES
    r = Replay(str(FIXTURES / "llm-answers.json"))
    assert r("s", "URL: https://zeitung.example.de/2023/07/20/cyberangriff-muster-bau", {"properties": {"incidents": {}}})["incidents"]
    assert r("s", "titles", {"properties": {"decisions": {}}}) == {"decisions": []}


def test_logos_budget_retry_and_shrink(tmp_path):
    import io

    from PIL import Image

    from cyberkg.logos import shrink
    big = io.BytesIO()
    Image.new("RGB", (180, 180), "red").save(big, "PNG")
    page = b'<html><head><link rel="apple-touch-icon" href="/t.png"></head></html>'
    calls = []

    def get(url):
        calls.append(url)
        if url.startswith("https://a.example/"):
            return (page, "text/html") if url.endswith("/") else (big.getvalue(), "image/png")
        return None
    named = {f"org{i}": d for i, d in enumerate(["a.example", "b.example", "c.example"])}
    b, index = fetch_logos(named, tmp_path, get, today="2026-12-21", budget=2, workers=4)
    assert set(index) == {"a.example", "b.example"}  # the budget: the first two, in the order given
    assert len(b.statements) == 1
    f = tmp_path / index["a.example"]["file"]
    assert "/" in index["a.example"]["file"]
    assert f.suffix == ".png" and Image.open(f).size == (64, 64)
    calls.clear()
    fetch_logos(named, tmp_path, get, today="2026-12-28", budget=2)
    assert not any("a.example" in c or "b.example" in c for c in calls)  # found and missing domains are kept
    fetch_logos(named, tmp_path, get, today="2027-07-01", budget=5)
    assert any("b.example" in c for c in calls)  # missing ones are tried again after half a year
    assert shrink(b"<svg/>", "svg") == (b"<svg/>", "svg")


def test_logos_migrates_flat_files_into_two_hex_subdirs(tmp_path):
    (tmp_path / "ab1234567890cdef.png").write_bytes(b"png")
    (tmp_path / "index.json").write_text(json.dumps({"old.example": {"file": "ab1234567890cdef.png", "retrieved": "2026-12-20"}}))
    b, index = fetch_logos({"org1": "old.example"}, tmp_path, get=lambda u: None, today="2026-12-28", budget=0)
    assert index["old.example"]["file"] == "ab/ab1234567890cdef.png"
    assert (tmp_path / "ab/ab1234567890cdef.png").exists() and not (tmp_path / "ab1234567890cdef.png").exists()
    assert b.statements[0].o.value == "logos/ab/ab1234567890cdef.png"


def test_records_of_unnamed_victims_are_withheld(tmp_path):
    """A regulator's record names the victim; when the name looks like a person's, the record is withheld."""
    src = Source("hhs-ocr-breach-portal", "HHS", "regulator-notice", "https://example.gov/")
    b = Batch()
    src.describe(b)
    for i, name in enumerate(["Jane Doe", "Santa Barbara Endodontics"]):
        org, a = IRI(ns.org_iri(name=name, country="US")), IRI(ns.attack_iri("hhs", str(i)))
        b.typed(org, "Organisation")
        b.typed(a, "Attack")
        rec = f"hhs-ocr|{name}|CA|2026-01-0{i + 1}"
        b.claim(Claim(a, IRI(ns.cy("victim")), org, src.iri, "confirmed", "t", speaker="victim", record=rec))
        b.claim(Claim(org, IRI(ns.cy("nameMentioned")), Literal(name), src.iri, "confirmed", "t", speaker="victim", record=rec))
    out = tmp_path / "p.nt"
    report = publish.publish(lambda: iter(to_lines(b)), str(out))
    text = out.read_text()
    assert report["problems"] == [] and "Jane Doe" not in text
    assert "Santa Barbara Endodontics" in text and publish.WITHHELD in text


def test_infer_group_cve_and_later_reported():
    """An attack by a group known to exploit a CVE, soon after the CVE came out, possibly went through it; a
    leak-site claim the victim later reports to a regulator is confirmed by that report (ADR 0036)."""
    ref = Source("ref", "ref", "reference-dataset", "https://ref.example/")
    leak = Source("leak", "leak", "leak-site-tracker", "https://leak.example/")
    reg = Source("reg", "reg", "regulator-notice", "https://reg.example/")
    b = Batch()
    for s in (ref, leak, reg):
        s.describe(b)
    g, v, old = IRI(ns.group_iri("Akira")), IRI(ns.vulnerability_iri("CVE-2024-0001")), IRI(ns.vulnerability_iri("CVE-2015-0001"))
    b.typed(g, "AttackerGroup")
    for x, cve, pub in ((v, "CVE-2024-0001", "2024-01-10"), (old, "CVE-2015-0001", "2015-01-10")):
        b.typed(x, "Vulnerability")
        b.state(x, ns.cy("cveId"), Literal(cve))
        b.claim(Claim(x, IRI(ns.cy("publishedDate")), date_lit(pub), ref.iri, "confirmed", "t", record=cve))
        b.claim(Claim(g, IRI(ns.cy("exploits")), x, ref.iri, "attributed", "t", record="g" + cve))
    org = IRI(ns.org_iri(domain="clinic.example"))
    b.typed(org, "Organisation")
    claim_, report = IRI(ns.attack_iri("leak", "1")), IRI(ns.attack_iri("reg", "1"))
    for a, src, p, day in ((claim_, leak, "listedDate", "2024-03-01"), (report, reg, "disclosureDate", "2024-05-15")):
        b.typed(a, "Attack")
        b.claim(Claim(a, IRI(ns.cy("victim")), org, src.iri, "claimed" if src is leak else "confirmed", "t", record=f"{a.value}v"))
        b.claim(Claim(a, IRI(ns.cy(p)), date_lit(day), src.iri, "confirmed", "t", record=f"{a.value}d"))
    b.claim(Claim(claim_, IRI(ns.cy("attackedBy")), g, leak.iri, "claimed", "t", record="by"))
    out, stats = infer.run(_dataset(to_lines(b)))
    ex = [c for c in out.claims if c.p.value == ns.cy("exploits")]
    assert [(c.s, c.o) for c in ex] == [(claim_, v)]  # the 2015 CVE is too old to be a lead
    later = [c for c in out.claims if c.p.value == ns.cy("laterReportedAs")]
    assert [(c.s, c.o) for c in later] == [(claim_, report)]
    assert stats["group-exploits-cve"] == 1 and stats["claim-later-reported"] == 1
    assert all(len(c.rests_on) == 2 for c in out.claims)


def test_one_word_names_in_reference_text_are_not_victims():
    pl = publish.Plan(anon_names={"alpha", "alpha medical group"})
    assert publish._names_victim("ALPHA SPIDER is an alias", pl, reference=True) is None
    assert publish._names_victim("Alpha was hit", pl, reference=False) == "alpha"
    assert publish._names_victim("exploited at Alpha Medical Group", pl, reference=True) == "alpha medical group"


def test_merge_guards_generic_and_short_acronym_org_folds():
    src = Source("t", "t", "news", "https://x.example/")
    b = Batch()
    src.describe(b)

    # eGOV (no country) vs egov.sc (SC) -> must go to review, not fold
    egov_dom = IRI(ns.org_iri(domain="egov.sc"))
    egov_name = IRI(ns.org_iri(name="eGOV"))
    b.typed(egov_dom, "Organisation")
    b.state(egov_dom, ns.cy("domain"), Literal("egov.sc"))
    b.claim(Claim(egov_dom, IRI(ns.cy("nameMentioned")), Literal("egov.sc"), src.iri, "claimed", "t", record="e1"))
    b.claim(Claim(egov_dom, IRI(ns.cy("country")), Literal("SC"), src.iri, "claimed", "t", record="e2"))
    b.typed(egov_name, "Organisation")
    b.claim(Claim(egov_name, IRI(ns.cy("nameMentioned")), Literal("eGOV"), src.iri, "claimed", "t", record="e3"))

    # KWS (US) vs kwsmfg.com (US, domain root "kwsmfg") -> must go to review, not fold
    kws_dom = IRI(ns.org_iri(domain="kwsmfg.com"))
    kws_name = IRI(ns.org_iri(name="KWS", country="US"))
    b.typed(kws_dom, "Organisation")
    b.state(kws_dom, ns.cy("domain"), Literal("kwsmfg.com"))
    b.claim(Claim(kws_dom, IRI(ns.cy("nameMentioned")), Literal("KWS"), src.iri, "claimed", "t", record="k1"))
    b.claim(Claim(kws_dom, IRI(ns.cy("country")), Literal("US"), src.iri, "claimed", "t", record="k2"))
    b.typed(kws_name, "Organisation")
    b.claim(Claim(kws_name, IRI(ns.cy("nameMentioned")), Literal("KWS"), src.iri, "claimed", "t", record="k3"))
    b.claim(Claim(kws_name, IRI(ns.cy("country")), Literal("US"), src.iri, "claimed", "t", record="k4"))

    # IBM (US) vs ibm.com (US, domain root "ibm") -> MUST still fold cleanly
    ibm_dom = IRI(ns.org_iri(domain="ibm.com"))
    ibm_name = IRI(ns.org_iri(name="IBM", country="US"))
    b.typed(ibm_dom, "Organisation")
    b.state(ibm_dom, ns.cy("domain"), Literal("ibm.com"))
    b.claim(Claim(ibm_dom, IRI(ns.cy("nameMentioned")), Literal("IBM"), src.iri, "claimed", "t", record="i1"))
    b.claim(Claim(ibm_dom, IRI(ns.cy("country")), Literal("US"), src.iri, "claimed", "t", record="i2"))
    b.typed(ibm_name, "Organisation")
    b.claim(Claim(ibm_name, IRI(ns.cy("nameMentioned")), Literal("IBM"), src.iri, "claimed", "t", record="i3"))
    b.claim(Claim(ibm_name, IRI(ns.cy("country")), Literal("US"), src.iri, "claimed", "t", record="i4"))

    # Generic countryless name-keyed org ("Hospital") vs single country-tagged "Hospital" (DE) -> review
    hosp_de = IRI(ns.org_iri(name="Hospital", country="DE"))
    hosp_nocc = IRI(ns.org_iri(name="Hospital"))
    b.typed(hosp_de, "Organisation")
    b.claim(Claim(hosp_de, IRI(ns.cy("nameMentioned")), Literal("Hospital"), src.iri, "claimed", "t", record="h1"))
    b.claim(Claim(hosp_de, IRI(ns.cy("country")), Literal("DE"), src.iri, "claimed", "t", record="h2"))
    b.typed(hosp_nocc, "Organisation")
    b.claim(Claim(hosp_nocc, IRI(ns.cy("nameMentioned")), Literal("Hospital"), src.iri, "claimed", "t", record="h3"))

    res = merge(to_lines(b))
    assert egov_name.value not in res.rename
    assert kws_name.value not in res.rename
    assert hosp_nocc.value not in res.rename
    assert res.rename[ibm_name.value] == ibm_dom.value
    review_records = {r.get("record") for r in res.review if r.get("kind") == "organisation"}
    assert {egov_name.value, kws_name.value, hosp_nocc.value} <= review_records
