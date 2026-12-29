import io
from pathlib import Path

from cyberkg import agent, eval_corpus, ns
from cyberkg.model import Batch, Claim, IRI, Literal, date_lit, lit
from cyberkg.rdf12 import read_ntriples12, to_nquads, write_ntriples12
from cyberkg.sources import Source


def _write_batch(path: Path, batch: Batch) -> None:
    with path.open("w", encoding="utf-8") as f:
        write_ntriples12(batch, f)


def test_full_corpus_article_agent_and_structured_docs(tmp_path):
    rdf_dir = tmp_path / "rdf"
    rdf_dir.mkdir()

    # attack-stix.nt: group, technique, alias
    stix = Batch()
    src_stix = Source("mitre-attack", "MITRE ATT&CK", "threat-intel", "https://attack.mitre.org/")
    stix.typed(src_stix.iri, "Source")
    g = IRI(ns.mitre_group_iri("G0016"))
    t = IRI(ns.technique_iri("T1059"))
    stix.typed(g, "AttackerGroup")
    stix.label(g, "APT29")
    stix.state(g, ns.cy("mitreId"), lit("G0016"))
    stix.claim(Claim(g, IRI(ns.cy("alias")), lit("Cozy Bear"), source=src_stix.iri, grade="attributed",
                     extractor="test", record="G0016"))
    stix.typed(t, "Technique")
    stix.state(t, ns.cy("mitreId"), lit("T1059"))
    stix.label(t, "Command and Scripting Interpreter")
    stix.claim(Claim(g, IRI(ns.cy("usesTechnique")), t, source=src_stix.iri, grade="attributed",
                     extractor="test", record="G0016:T1059"))
    _write_batch(rdf_dir / "attack-stix.nt", stix)

    # kev.nt: vulnerability + product
    kev = Batch()
    src_kev = Source("cisa-kev", "CISA KEV", "regulator-notice", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    kev.typed(src_kev.iri, "Source")
    v = IRI(ns.vulnerability_iri("CVE-2023-4966"))
    p = IRI(ns.product_iri("Citrix", "NetScaler ADC"))
    kev.typed(p, "Product")
    kev.label(p, "NetScaler ADC")
    kev.state(p, ns.cy("vendor"), lit("Citrix"))
    kev.typed(v, "Vulnerability")
    kev.state(v, ns.cy("cveId"), lit("CVE-2023-4966"))
    kev.state(v, ns.cy("cvssSeverity"), lit("CRITICAL"))
    kev.state(v, ns.cy("automatable"), Literal("true", ns.XSD + "boolean"))
    kev.state(v, ns.cy("usedInRansomware"), Literal("true", ns.XSD + "boolean"))
    kev.claim(Claim(v, IRI(ns.cy("affectsProduct")), p, source=src_kev.iri, grade="confirmed",
                    extractor="test", record="CVE-2023-4966"))
    _write_batch(rdf_dir / "kev.nt", kev)

    # ransomware.live.nt: normal attack, individual victim (skip), .onion value (skip)
    rw = Batch()
    src_rw = Source("rlive", "ransomware.live", "leak-site-tracker", "https://www.ransomware.live/")
    rw.typed(src_rw.iri, "Source")
    org = IRI(ns.org_iri(domain="acmehealth.org"))
    rw.typed(org, "Organisation")
    rw.label(org, "Acme Health")
    rw.state(org, ns.cy("domain"), lit("acmehealth.org"))
    rw.state(org, ns.cy("country"), lit("US"))
    rw.state(org, ns.cy("sector"), IRI(ns.vocab("sector", "healthcare")))
    atk = IRI(ns.attack_iri("rlive", "acme"))
    rw.typed(atk, "Attack")
    rw.label(atk, "Acme Health intrusion")
    rw.claim(Claim(atk, IRI(ns.cy("victim")), org, source=src_rw.iri, grade="claimed",
                   extractor="test", quote="Acme Health listed on leak site"))
    rw.claim(Claim(atk, IRI(ns.cy("attackedBy")), g, source=src_rw.iri, grade="claimed",
                   extractor="test", record="rlive:1"))
    rw.claim(Claim(atk, IRI(ns.cy("exploits")), v, source=src_rw.iri, grade="attributed",
                   extractor="test", record="rlive:1:cve"))
    rw.claim(Claim(atk, IRI(ns.cy("listedDate")), date_lit("2026-03-10"), source=src_rw.iri, grade="claimed",
                   extractor="test", record="rlive:1:date"))
    rw.claim(Claim(atk, IRI(ns.cy("note")), lit("mirror at evil123456.onion"), source=src_rw.iri, grade="claimed",
                   extractor="test", record="rlive:1:note"))

    ind = IRI(ns.attack_iri("rlive", "individual"))
    rw.typed(ind, "Attack")
    rw.state(ind, ns.cy("isIndividual"), Literal("true", ns.XSD + "boolean"))
    rw.label(ind, "Private Person Case")
    _write_batch(rdf_dir / "ransomware.live.nt", rw)

    # news-2026.nt and gokgc-2026.nt MUST be ignored
    news = Batch()
    na = IRI(ns.attack_iri("news", "ignore"))
    news.typed(na, "Attack")
    news.label(na, "Should Be Ignored News")
    _write_batch(rdf_dir / "news-2026.nt", news)
    _write_batch(rdf_dir / "gokgc-2026.nt", news)

    docs = eval_corpus.build_structured_documents(rdf_dir)
    titles = [d.title for d in docs]
    assert not any("Should Be Ignored" in t for t in titles)
    assert not any("Private Person Case" in t for t in titles)
    assert all(".onion" not in d.text.lower() for d in docs)

    by_title = {d.title: d for d in docs}
    grp_doc = next(d for t, d in by_title.items() if "APT29" in t)
    assert "Cozy Bear" in grp_doc.text and "T1059 Command and Scripting Interpreter" in grp_doc.text

    atk_doc = next(d for t, d in by_title.items() if "Acme Health intrusion" in t)
    assert atk_doc.published == "2026-03-10"
    assert "Acme Health (sector: healthcare, country: US, domain: acmehealth.org) [grade: claimed]" in atk_doc.text
    assert "CVE-2023-4966 (severity: CRITICAL, automatable: true, ransomware: true) [grade: attributed]" in atk_doc.text
    assert "Acme Health listed on leak site" in atk_doc.text

    cve_doc = next(d for t, d in by_title.items() if "CVE-2023-4966" in t)
    assert "NetScaler ADC (vendor: Citrix)" in cve_doc.text

    idx = agent.ArticleIndex(docs)
    hits = idx.search("Citrix NetScaler CVE-2023-4966", k=3)
    assert hits and any("CVE-2023-4966" in h["title"] for h in hits)


def test_strip_alias_triples_and_nquads_valid(tmp_path):
    rdf_dir = tmp_path / "rdf"
    out_dir = tmp_path / "rdf_noalias"
    rdf_dir.mkdir()

    b = Batch()
    src = Source("mitre-attack", "MITRE ATT&CK", "threat-intel", "https://attack.mitre.org/")
    b.typed(src.iri, "Source")
    g1 = IRI(ns.mitre_group_iri("G0016"))
    g2 = IRI(ns.group_iri("OldName"))
    b.typed(g1, "AttackerGroup")
    b.label(g1, "APT29")
    b.claim(Claim(g1, IRI(ns.cy("alias")), lit("Cozy Bear"), source=src.iri, grade="attributed",
                  extractor="test", record="G0016:a"))
    b.claim(Claim(g1, IRI(ns.cy("rebrandOf")), g2, source=src.iri, grade="attributed",
                  extractor="test", record="G0016:r"))
    b.claim(Claim(g1, IRI(ns.cy("suspectedState")), lit("RU"), source=src.iri, grade="attributed",
                  extractor="test", record="G0016:s"))
    _write_batch(rdf_dir / "groups.nt", b)

    stats = eval_corpus.strip_alias_triples(rdf_dir, out_dir)
    assert stats["files"] == 1
    assert stats["dropped_claims"] == 2
    assert stats["dropped_lines"] > 2

    kept_lines = (out_dir / "groups.nt").read_text(encoding="utf-8").splitlines()
    triples = list(read_ntriples12(kept_lines))
    assert not any(p.value in (ns.cy("alias"), ns.cy("rebrandOf")) for _, p, _ in triples)
    assert not any(p.value == ns.RDF_REIFIES and o.p.value in (ns.cy("alias"), ns.cy("rebrandOf")) for _, p, o in triples)
    assert sum(1 for _, p, _ in triples if p.value == ns.RDF_REIFIES) == 1
    assert any(p.value == ns.cy("suspectedState") for _, p, _ in triples)

    # Confirm N-Quads conversion succeeds cleanly (no dangling reified statements or claim metadata).
    nq_buf = io.StringIO()
    counts = to_nquads(kept_lines, nq_buf)
    assert counts["claims"] == 1
    assert counts["claim_quads"] == 1
