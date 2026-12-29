import io
import json

from cyberkg import audit, ns
from cyberkg.extract import Article
from cyberkg.fetch import write_articles
from cyberkg.infer import RULES
from cyberkg.model import IRI, Batch, Claim, Literal, date_lit
from cyberkg.rdf12 import write_ntriples12
from cyberkg.sources import CISA_KEV, HHS_OCR, MITRE_ATTACK, Source, leak_site_tracker

from test_checks import dataset


def _make_work(tmp_path):
    work = tmp_path / "work"
    for d in ("rdf", "raw/articles", "build", "review"):
        (work / d).mkdir(parents=True)

    sentinel = "UNIQUE_PRIVATE_FULL_TEXT_TAIL_SENTINEL_XYZ123"
    long_text = (
        "Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers using CVE-2025-1234. "
        + ("Filler paragraph explaining incident response steps and forensic analysis details. " * 25)
        + sentinel
    )
    art = Article(url="https://news.example.org/acme-2026", title="Acme Health hit by Akira",
                  text=long_text, published="2026-05-02", language="en")
    write_articles([art], str(work / "raw/articles/w1.jsonl.gz"))

    b = Batch()
    MITRE_ATTACK.describe(b)
    CISA_KEV.describe(b)
    HHS_OCR.describe(b)
    RULES.describe(b)
    ls = leak_site_tracker("test")
    ls.describe(b)
    news_src = Source("news-abc", "Acme Health hit by Akira", "news", art.url, "fair use")
    news_src.describe(b)

    grp = IRI(ns.mitre_group_iri("G0016"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "APT29")
    b.claim(Claim(grp, IRI(ns.cy("alias")), Literal("Cozy Bear"), MITRE_ATTACK.iri, "attributed", "t@1", speaker="threat-intel", record="G0016"))

    akira = IRI(ns.group_iri("Akira"))
    b.typed(akira, "AttackerGroup")
    b.label(akira, "Akira")

    org = IRI(ns.org_iri(name="Acme Health", country="US"))
    a1 = IRI(ns.attack_iri(org.value, "news", "2026-05-01"))
    b.typed(org, "Organisation")
    b.typed(a1, "Attack")
    b.claim(Claim(org, IRI(ns.cy("nameMentioned")), Literal("Acme Health"), news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers",
                  record=art.url))
    b.claim(Claim(org, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "healthcare")), news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers",
                  record=art.url))
    b.claim(Claim(org, IRI(ns.cy("country")), Literal("US"), news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers",
                  record=art.url))
    b.claim(Claim(a1, IRI(ns.cy("victim")), org, news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers",
                  record=art.url))
    b.claim(Claim(a1, IRI(ns.cy("attackedBy")), akira, news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="ransomware group Akira encrypted servers using CVE-2025-1234",
                  record=art.url))
    b.claim(Claim(a1, IRI(ns.cy("attackDate")), date_lit("2026-05-01"), news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01 that ransomware group Akira encrypted servers",
                  record=art.url))

    # Individual victim (must be excluded from audit sample)
    ind = IRI(ns.org_iri(name="Jane Doe", country="US"))
    a_ind = IRI(ns.attack_iri(ind.value, "news", "2026-05-03"))
    b.typed(ind, "Organisation")
    b.state(ind, ns.cy("isIndividual"), Literal("true", ns.XSD + "boolean"))
    b.typed(a_ind, "Attack")
    b.claim(Claim(ind, IRI(ns.cy("nameMentioned")), Literal("Jane Doe"), news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01", record=art.url))
    b.claim(Claim(a_ind, IRI(ns.cy("victim")), ind, news_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="Acme Health confirmed on 2026-05-01", record=art.url))

    # Onion attack (must be excluded)
    org_on = IRI(ns.org_iri(name="Onion Co", country="US"))
    a_on = IRI(ns.attack_iri(org_on.value, "news", "2026-05-04"))
    on_src = Source("news-on", "bad", "news", "http://exampleabc.onion/leak", "x")
    on_src.describe(b)
    b.typed(org_on, "Organisation")
    b.typed(a_on, "Attack")
    b.claim(Claim(a_on, IRI(ns.cy("victim")), org_on, on_src.iri, "claimed", "extract@1",
                  speaker="journalist", quote="http://exampleabc.onion/leak", record="http://exampleabc.onion/leak"))

    with (work / "rdf/news-w1.nt").open("w", encoding="utf-8") as f:
        write_ntriples12(b, f)

    # Second attack merged into a1
    b2 = Batch()
    a2 = IRI(ns.attack_iri(org.value, "akira-dup", "2026-05-02"))
    b2.typed(a2, "Attack")
    b2.claim(Claim(a2, IRI(ns.cy("victim")), org, ls.iri, "claimed", "ls@1", speaker="attacker", record="r1"))
    b2.claim(Claim(a2, IRI(ns.cy("listedDate")), date_lit("2026-05-02"), ls.iri, "claimed", "ls@1", speaker="attacker", record="r1"))
    with (work / "rdf/leaksite.nt").open("w", encoding="utf-8") as f:
        write_ntriples12(b2, f)

    (work / "build/rename.json").write_text(json.dumps({a2.value: a1.value}), encoding="utf-8")
    (work / "review/review.jsonl").write_text(json.dumps({"kind": "attack-conflict", "detail": "x"}) + "\n", encoding="utf-8")

    buf = io.StringIO()
    write_ntriples12(b, buf)
    write_ntriples12(b2, buf)
    ds = dataset(buf.getvalue().splitlines(keepends=True))
    execute = lambda q: [{str(k): str(v) for k, v in row.asdict().items() if v is not None} for row in ds.query(q)]
    return work, execute, sentinel


def test_audit_ground_truth_and_privacy_safe_samples(tmp_path):
    work, execute, sentinel = _make_work(tmp_path)
    out = tmp_path / "out"
    priv = tmp_path / "private"

    gt = audit.ground_truth(execute)
    assert len(gt) == 26
    assert gt["q01"]["mitre_aliases"] == ["Cozy Bear"]
    assert gt["q09"]["total_2026"] == 1
    assert not any("error" in v for v in gt.values()), {k: v for k, v in gt.items() if "error" in v}

    cs = audit.corpus_stats(work, execute)
    assert cs["raw_articles"]["unique_articles"] == 1
    assert cs["merges"]["renamed_by_type"]["attack"] == 1
    assert cs["review_queue"]["total"] == 1

    news_rep = audit.sample_news_audit(work, sample=30, seed=42, out=out, private_out=priv)
    assert news_rep["eligible"] == 1 and news_rep["skipped_privacy"] == 2 and news_rep["articles_matched"] == 1
    safe_text = (out / "audit-news-30.json").read_text(encoding="utf-8")
    priv_text = (priv / "audit-news-30-private.json").read_text(encoding="utf-8")
    assert sentinel not in safe_text
    assert ".onion" not in safe_text.lower()
    assert "Jane Doe" not in safe_text
    assert sentinel in priv_text
    safe_data = json.loads(safe_text)
    assert safe_data["rows"][0]["article_cves_mentioned"] == ["CVE-2025-1234"]
    assert len(safe_data["rows"][0]["lead_excerpt"]) <= 350

    merge_rep = audit.sample_merge_audit(work, sample=30, seed=42, out=out)
    assert merge_rep["totals"]["attack"]["sampled"] == 1
    assert merge_rep["review_total"] == 1
    merge_text = (out / "audit-merges-30.json").read_text(encoding="utf-8")
    assert "Acme Health" in merge_text
