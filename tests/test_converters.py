from cyberkg import ns
from cyberkg.model import IRI, Literal

from conftest import load, to_lines
from cyberkg.converters import leaksite


def claims_about(batch, s, p):
    return [c for c in batch.claims if c.s.value == s and c.p.value == ns.cy(p)]


def test_kev(batches):
    b = batches["kev"]
    vi = ns.vulnerability_iri("CVE-2023-4966")
    assert claims_about(b, vi, "usedInRansomware")[0].o == Literal("true", ns.XSD + "boolean")
    assert claims_about(b, vi, "knownExploitedSince")[0].o.value == "2023-10-18"
    stated = [c for c in b.claims if c.grade != "inferred"]
    assert all(c.grade == "confirmed" and c.speaker == "government" for c in stated)
    cat = [c for c in b.claims if c.grade == "inferred"]  # the product category, by rule (ADR 0036)
    assert cat and all(c.p.value == ns.cy("productCategory") and c.rule == "product-category" and c.rests_on for c in cat)
    citrix = ns.product_iri("Citrix", "NetScaler ADC and NetScaler Gateway")
    assert [c.o.value for c in cat if c.s.value == citrix] == [ns.vocab("product-category", "vpn-remote-access")]
    log4j = ns.vulnerability_iri("CVE-2021-44228")
    assert not claims_about(b, log4j, "usedInRansomware")  # "Unknown" is not a claim
    assert not any("not-a-cve" in st.s.value.lower() for st in b.statements)
    assert claims_about(b, vi, "affectsProduct")[0].o == IRI(ns.product_iri("Citrix", "NetScaler ADC and NetScaler Gateway"))


def test_attack_stix(batches):
    b = batches["attack-stix"]
    g = ns.mitre_group_iri("G1015")
    aliases = {c.o.value for c in claims_about(b, g, "alias")}
    assert aliases == {"Roasted 0ktapus", "Octo Tempest"}  # the group's own name is not an alias
    uses = claims_about(b, g, "usesTechnique")
    assert [c.o.value for c in uses] == [ns.technique_iri("T1566")]  # revoked T9999 skipped
    assert uses[0].record.startswith("relationship--")
    assert all(c.grade == "attributed" for c in b.claims)
    assert not any("T9999" in st.s.value for st in b.statements)


def test_misp(batches):
    b = batches["misp-threat-actor"]
    g = ns.group_iri("APT28")
    assert {c.o.value for c in claims_about(b, g, "alias")} == {"Fancy Bear", "Sofacy"}
    assert claims_about(b, g, "suspectedState")[0].o.value == "RU"
    close = [c for c in b.claims if c.s.value == g and c.p.value == ns.SKOS_CLOSE_MATCH]
    assert [c.o.value for c in close] == [ns.mitre_group_iri("G0007")]
    other = ns.group_iri("Some Unknown Crew")
    assert not [c for c in b.claims if c.s.value == other]


def test_leaksite_grades_and_filters(batches):
    b = batches["leaksite"]
    assert b.stats == {"kept": 3, "too_old": 1, "incomplete": 2, "name redacted": 0}  # a listing named only by an .onion address is incomplete
    assert b.claims and all(c.grade == "claimed" and c.speaker == "attacker" for c in b.claims)
    text = "".join(to_lines(b))
    assert ".onion" not in text and "post/1" not in text  # leak-site links are never stored (ADR 0021)
    assert "leaked description" not in text


def test_leaksite_victim_keys(batches):
    b = batches["leaksite"]
    hospital = ns.org_iri(domain="examplehospital.org")
    bau = ns.org_iri(name="Muster Bau GmbH", country="DE")
    assert bau.endswith("/org/name/muster-bau-gmbh--de")
    sectors = {c.s.value: c.o.value for c in b.claims if c.p.value == ns.cy("sector")}
    assert sectors == {hospital: ns.vocab("sector", "healthcare"), bau: ns.vocab("sector", "construction")}
    victims = {c.o.value for c in b.claims if c.p.value == ns.cy("victim")}
    onions = ns.org_iri(domain="exampleonions.com")  # a victim's own web address is kept
    assert victims == {hospital, bau, onions}
    listed = {c.s.value: c.o.value for c in b.claims if c.p.value == ns.cy("listedDate")}
    assert "2025-02-01" in listed.values()  # the post date, not the date the tracker found it
    types = {c.o.value for c in b.claims if c.p.value == ns.cy("attackType")}
    assert types == {ns.vocab("attack-type", "extortion"), ns.vocab("attack-type", "data-theft")}


def test_leaksite_attack_iri_is_stable():
    a = leaksite.convert(load("leaksite.json"), tracker="one")
    b = leaksite.convert(load("leaksite.json"), tracker="two")
    attacks = lambda batch: {st.s.value for st in batch.statements if st.o == IRI(ns.cy("Attack"))}
    assert attacks(a) == attacks(b)  # same listing seen by two trackers → same attack


def test_sector_mapping():
    assert leaksite.map_sector("Not Found") is None
    assert leaksite.map_sector("Hospitals & Physicians Clinics") == "healthcare"
    assert leaksite.map_sector("Mining") == "other"


def test_leaksite_redacted_names_are_no_names():
    recs = [{"post_title": t, "group_name": "play", "country": "US", "published": "2025-01-0%dT00:00:00+00:00" % (i + 1)}
            for i, t in enumerate(["C*****", "C*****", "A", "Real Company"])]
    b = leaksite.convert(recs, tracker="t", retrieved="2026-12-21")
    from cyberkg.model import IRI
    victims = {c.o.value for c in b.claims if c.p == IRI(ns.cy("victim"))}
    names = [c.o.value for c in b.claims if c.p == IRI(ns.cy("nameMentioned"))]
    assert len(victims) == 4  # the two "C*****" listings are not one organisation
    assert names == ["Real Company"] and b.stats["name redacted"] == 3
