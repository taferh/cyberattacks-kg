"""Tests for ADR 0047 graph-native use-cases: OSV packages, rebrands, active periods, conflicts, audit, 5-hop connect, Loze."""

from __future__ import annotations

from pathlib import Path

from rdflib import Dataset, URIRef

from cyberkg import checks, eval_corpus, infer, merge, ns, tools, validate
from cyberkg.converters import attack_stix, misp_galaxy, osv
from cyberkg.model import IRI, Batch, Claim, Literal, date_lit
from cyberkg.rdf12 import to_nquads, write_ntriples12
from cyberkg.sources import Source


def _batch_nt_lines(batch: Batch) -> list[str]:
    buf: list[str] = []

    class _W:
        def write(self, s: str) -> None:
            buf.append(s)

    write_ntriples12(batch, _W())
    return "".join(buf).splitlines(keepends=True)


def _sparql_exec(lines: list[str], *, include_ontology: bool = False):
    nq_buf: list[str] = []

    class _W:
        def write(self, s: str) -> None:
            nq_buf.append(s)

    to_nquads(lines, _W())
    if include_ontology:
        validate.ontology_nquads(_W())
    ds = Dataset(default_union=True)
    ds.parse(data="".join(nq_buf), format="nquads")

    def execute(query: str) -> list[dict[str, str]]:
        res = ds.query(query)
        vars_ = [str(v) for v in res.vars]
        return [{v: str(row[i]) for i, v in enumerate(vars_) if row[i] is not None} for row in res]

    return execute


def test_osv_converter_cve_and_mal_pass_shacl():
    recs = [
        {
            "id": "GHSA-mrrh-fwg8-r2c3",
            "aliases": ["CVE-2025-30066"],
            "summary": "tj-actions/changed-files compromised",
            "affected": [{"package": {"ecosystem": "GitHub Actions", "name": "tj-actions/changed-files"}}],
        },
        {
            "id": "MAL-2025-0001",
            "summary": "Malicious crate exfiltrating secrets",
            "affected": [{"package": {"ecosystem": "crates.io", "name": "evil-crate", "purl": "pkg:cargo/evil-crate"}}],
        },
        {
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["PYSEC-2025-999"],
            "summary": "Non-CVE advisory must not mint Vulnerability",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "sample-pkg"}}],
        },
    ]
    batch = osv.convert(recs, retrieved="2026-12-29")
    lines = _batch_nt_lines(batch)
    ok, report = validate.validate(lines)
    assert ok, report

    nt = "".join(lines)
    assert "pkg:githubactions/tj-actions/changed-files" in nt
    assert "pkg:cargo/evil-crate" in nt
    assert ns.cy("isMaliciousPackage") in nt
    assert ns.vulnerability_iri("CVE-2025-30066") in nt
    assert ns.vulnerability_iri("GHSA-xxxx-yyyy-zzzz") not in nt
    assert ns.vulnerability_iri("MAL-2025-0001") not in nt

    execute = _sparql_exec(lines, include_ontology=True)
    for chk, viols in checks.run(execute):
        assert not viols, f"{chk.name}: {viols}"

    sampled = validate.sample_lines(lambda: iter(lines), subjects=5, seed=1)
    ok_s, rep_s = validate.validate(sampled)
    assert ok_s, rep_s


def test_misp_and_attack_stix_rebrands_pass_shacl_and_do_not_merge():
    galaxy = {
        "values": [
            {"uuid": "u-conti", "value": "Conti", "meta": {"synonyms": ["Wizard Spider"]}},
            {
                "uuid": "u-basta",
                "value": "BlackBasta",
                "meta": {"synonyms": ["Black Basta", "x"]},
                "related": [{"dest-uuid": "u-conti", "type": "successor-of"}],
            },
            {
                "uuid": "u-thor",
                "value": "Thor",
                "meta": {},
            },
            {
                "uuid": "u-vanta",
                "value": "VantaCore",
                "description": "VantaCore is a ransomware group believed to be a rebrand of Thor, targeting firms.",
                "meta": {},
            },
        ]
    }
    b_misp = misp_galaxy.convert_ransomware(galaxy, retrieved="2026-12-29")
    misp_lines = _batch_nt_lines(b_misp)
    ok, report = validate.validate(misp_lines)
    assert ok, report
    assert ns.cy("rebrandOf") in "".join(misp_lines)
    assert '"x"' not in "".join(misp_lines)

    res = merge.merge(misp_lines)
    basta = ns.group_iri("BlackBasta")
    conti = ns.group_iri("Conti")
    assert res.rename.get(basta) != conti
    assert res.rename.get(conti) != basta

    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "intrusion-set",
                "id": "intrusion-set--1",
                "name": "AlphaGroup",
                "external_references": [{"source_name": "mitre-attack", "external_id": "G9001"}],
                "description": "AlphaGroup is the successor to BetaGroup targeting banks.",
            },
            {
                "type": "intrusion-set",
                "id": "intrusion-set--2",
                "name": "BetaGroup",
                "external_references": [{"source_name": "mitre-attack", "external_id": "G9002"}],
                "description": "Older group.",
            },
            {
                "type": "malware",
                "id": "malware--1",
                "name": "LockBit 2.0",
                "external_references": [{"source_name": "mitre-attack", "external_id": "S9001"}],
                "description": "LockBit 2.0 is the successor to LockBit Ransomware.",
            },
            {
                "type": "malware",
                "id": "malware--2",
                "name": "LockBit",
                "external_references": [{"source_name": "mitre-attack", "external_id": "S9002"}],
                "description": "Earlier family.",
            },
        ],
    }
    b_mitre = attack_stix.convert(bundle, retrieved="2026-12-29")
    mitre_lines = _batch_nt_lines(b_mitre)
    ok, report = validate.validate(mitre_lines)
    assert ok, report
    mitre_nt = "".join(mitre_lines)
    assert f"<{ns.mitre_group_iri('G9001')}> <{ns.cy('rebrandOf')}> <{ns.mitre_group_iri('G9002')}>" in mitre_nt
    assert "LockBit 2.0" not in mitre_nt or f"<{ns.cy('rebrandOf')}> <{ns.group_iri('LockBit')}>" not in mitre_nt


def test_eval_corpus_renders_and_strips_rebrand_and_package(tmp_path: Path):
    rdf_dir = tmp_path / "rdf"
    out_dir = tmp_path / "out"
    rdf_dir.mkdir()
    b = osv.convert([
        {
            "id": "GHSA-mrrh-fwg8-r2c3",
            "aliases": ["CVE-2025-30066"],
            "summary": "Compromised action",
            "affected": [{"package": {"ecosystem": "GitHub Actions", "name": "tj-actions/changed-files"}}],
        }
    ], retrieved="2026-12-29")
    b.extend(misp_galaxy.convert_ransomware({
        "values": [
            {"uuid": "u1", "value": "Conti"},
            {"uuid": "u2", "value": "BlackBasta", "related": [{"dest-uuid": "u1", "type": "successor-of"}]},
        ]
    }, retrieved="2026-12-29"))
    with (rdf_dir / "test.nt").open("w", encoding="utf-8") as fh:
        write_ntriples12(b, fh)

    docs = eval_corpus.build_structured_documents(rdf_dir)
    joined = "\n".join(d.text for d in docs)
    assert "Record type: Package" in joined
    assert "pkg:githubactions/tj-actions/changed-files" in joined
    assert "rebrandOf: Conti" in joined

    stats = eval_corpus.strip_alias_triples(rdf_dir, out_dir)
    assert stats["dropped_claims"] >= 1
    assert ns.cy("rebrandOf") not in (out_dir / "test.nt").read_text(encoding="utf-8")


def test_infer_group_active_period_and_tools_conflicts_audit_connect_loze():
    s1 = Source("src-news-1", "News Outlet One", "news", "https://example.org/1", "public")
    s2 = Source("src-news-2", "News Outlet Two", "news", "https://example.org/2", "public")
    s3 = Source("src-gov", "Gov Agency", "regulator-notice", "https://example.gov/3", "public")

    b = Batch()
    for s in (s1, s2, s3):
        s.describe(b)

    org = IRI(ns.org_iri(domain="hospital.example"))
    b.typed(org, "Organisation")
    b.label(org, "Example Hospital")
    b.state(org, ns.cy("sector"), IRI(ns.vocab("sector", "healthcare")))

    atk = IRI(ns.attack_iri("hospital.example", "2025-04-01"))
    b.typed(atk, "Attack")
    b.claim(Claim(atk, IRI(ns.cy("victim")), org, s3.iri, "confirmed", "t", speaker="regulator", record="r1"))
    b.claim(Claim(atk, IRI(ns.cy("recordsLeaked")), Literal("10000", ns.XSD + "integer"), s1.iri, "claimed", "t",
                  speaker="journalist", record="r2", quote="10,000 records"))
    b.claim(Claim(atk, IRI(ns.cy("recordsLeaked")), Literal("25000", ns.XSD + "integer"), s2.iri, "speculative", "t",
                  speaker="journalist", record="r3", quote="possibly 25,000 records"))
    b.claim(Claim(atk, IRI(ns.cy("attackDate")), date_lit("2025-04-01"), s3.iri, "confirmed", "t",
                  speaker="regulator", record="r4"))

    grp = IRI(ns.mitre_group_iri("G1001"))
    b.typed(grp, "AttackerGroup")
    b.label(grp, "TestGroup")
    b.claim(Claim(atk, IRI(ns.cy("attackedBy")), grp, s1.iri, "speculative", "t",
                  speaker="journalist", record="r5", quote="suspected TestGroup"))

    cve = IRI(ns.vulnerability_iri("CVE-2025-30066"))
    b.typed(cve, "Vulnerability")
    b.state(cve, ns.cy("cveId"), Literal("CVE-2025-30066"))
    b.claim(Claim(grp, IRI(ns.cy("exploits")), cve, s3.iri, "attributed", "t", speaker="threat-intel", record="r6"))

    pkg = IRI(ns.package_iri("GitHub Actions", "tj-actions/changed-files"))
    b.typed(pkg, "Package")
    b.label(pkg, "GitHub Actions:tj-actions/changed-files")
    b.state(pkg, ns.cy("purl"), Literal("pkg:githubactions/tj-actions/changed-files"))
    b.state(pkg, ns.cy("ecosystem"), Literal("GitHub Actions"))
    b.claim(Claim(cve, IRI(ns.cy("affectsPackage")), pkg, s3.iri, "confirmed", "t", speaker="vendor", record="r7"))

    tech = IRI(ns.technique_iri("T1059"))
    b.typed(tech, "Technique")
    b.label(tech, "Command and Scripting Interpreter")
    b.state(tech, ns.cy("mitreId"), Literal("T1059"))
    b.claim(Claim(grp, IRI(ns.cy("usesTechnique")), tech, s3.iri, "attributed", "t", speaker="threat-intel", record="r8"))

    mit = IRI(ns.mitigation_iri("M1047"))
    b.typed(mit, "Mitigation")
    b.label(mit, "Audit")
    b.state(mit, ns.cy("mitreId"), Literal("M1047"))
    b.claim(Claim(mit, IRI(ns.cy("mitigates")), tech, s3.iri, "attributed", "t", speaker="threat-intel", record="r9"))

    base_lines = _batch_nt_lines(b)
    exec_base = _sparql_exec(base_lines, include_ontology=True)
    inf_batch, inf_stats = infer.run(exec_base, retrieved="2026-12-29")
    assert inf_stats["group-active-period"] == 2

    all_lines = base_lines + _batch_nt_lines(inf_batch)
    ok, report = validate.validate(all_lines)
    assert ok, report

    execute = _sparql_exec(all_lines, include_ontology=True)

    # 1. Conflicts (node + summary)
    nc = tools.conflicts(execute, node=atk.value)
    assert len(nc["conflicts"]) == 1
    assert nc["conflicts"][0]["predicate"] == "recordsLeaked"
    assert nc["conflicts"][0]["distinct_values"] == 2
    sc = tools.conflicts(execute)
    assert any(x["predicate"] == "recordsLeaked" and x["entities_with_disagreement"] == 1 for x in sc["summary"])

    # 2. Audit claim (speculative premise surfaced)
    aud = tools.audit_claim(execute, rule="group-active-period")
    assert aud["summary_by_rule"][0]["by_premise_grade"].get("speculative", 0) >= 1
    assert aud["weak_premise_examples"][0]["weakest_premise_grade"] == "speculative"

    # 3. 4-hop connect: Package <- Vulnerability <- Group -> Technique <- Mitigation (4 hops)
    path4 = tools.connect(execute, pkg.value, mit.value, max_hops=5)
    assert path4["hops"] == 4
    assert path4["paths"][0]["weakest_grade"] == "attributed"

    # 4. 5-hop connect: Package <- Vulnerability <- Group <- Attack -> Organisation (4 hops) or Sector (5 hops)
    sec_iri = ns.vocab("sector", "healthcare")
    path5 = tools.connect(execute, pkg.value, sec_iri, max_hops=5)
    assert path5["hops"] == 5
    assert path5["paths"][0]["weakest_grade"] == "speculative"

    # 5. Loze upper-level ontology SPARQL query
    loze_res = tools.run_sparql(execute, """
    SELECT DISTINCT ?cls WHERE {
      ?cls rdfs:subClassOf loze:SchematicParticular .
    } ORDER BY ?cls""")
    cls_set = {r["cls"] for r in loze_res["rows"]}
    assert ns.cy("Package") in cls_set
    assert ns.cy("Vulnerability") in cls_set
    assert "loze_alignment" in tools.schema_summary("all")
    assert "loze_alignment" in tools.schema_summary("loze")

    # 6. New COUNTS entries work cleanly
    assert tools.count(execute, "conflicting_claims")
    assert tools.count(execute, "vulnerable_packages")
