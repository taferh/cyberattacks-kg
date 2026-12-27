"""The sources and rules added for the competency questions (ADR 0036): CVE records, EPSS, ransomware.live's free
API, ATT&CK's CVE mentions and the product-category rule. Small hand-made inputs, no network."""

import gzip

from cyberkg import feeds, ns
from cyberkg.categories import category
from cyberkg.converters import attack_stix, cvelist, epss, rlive
from cyberkg.model import IRI


def claims(batch, s, p):
    return [c for c in batch.claims if c.s.value == s and c.p.value == ns.cy(p)]


CVE_RECORD = {
    "cveMetadata": {"cveId": "CVE-2023-4966", "state": "PUBLISHED", "datePublished": "2023-10-10T13:38:00Z"},
    "containers": {
        "cna": {"title": "Sensitive information disclosure in NetScaler", "metrics": [
            {"cvssV4_0": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}, {"cvssV3_1": {"baseScore": 9.4, "baseSeverity": "CRITICAL"}}],
            "problemTypes": [{"descriptions": [{"cweId": "CWE-119", "description": "CWE-119 Improper Restriction of Operations"}]}],
            "affected": [{"vendor": "Citrix", "product": "NetScaler ADC", "versions": [{"status": "affected"}]},
                         {"vendor": "Citrix", "product": "NetScaler Gateway", "versions": [{"status": "affected"}]},
                         {"vendor": "n/a", "product": "n/a"}]},
        "adp": [{"title": "CISA ADP Vulnrichment", "providerMetadata": {"shortName": "CISA-ADP"},
                 "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}]}}}]}],
    },
}


def test_cvss_prefers_v31_and_fills_severity():
    assert cvelist.cvss(CVE_RECORD["containers"]["cna"]["metrics"]) == (9.4, "CRITICAL")
    assert cvelist.cvss([{"cvssV2_0": {"baseScore": 5.0}}]) == (5.0, "MEDIUM")
    assert cvelist.cvss([]) is None


def test_cvelist_converter():
    b = cvelist.convert([cvelist.trim(CVE_RECORD), {"cveMetadata": {"cveId": "CVE-2020-0001", "state": "REJECTED"}}])
    vi = ns.vulnerability_iri("CVE-2023-4966")
    assert claims(b, vi, "publishedDate")[0].o.value == "2023-10-10"
    assert claims(b, vi, "cvssScore")[0].o.value == "9.4"
    assert claims(b, vi, "cvssSeverity")[0].speaker == "vendor"
    assert claims(b, vi, "automatable")[0].o.value == "true" and claims(b, vi, "automatable")[0].speaker == "government"
    assert [c.o.value for c in claims(b, vi, "weakness")] == [ns.weakness_iri("CWE-119")]
    products = {c.o.value for c in claims(b, vi, "affectsProduct")}
    assert products == {ns.product_iri("Citrix", "NetScaler ADC"), ns.product_iri("Citrix", "NetScaler Gateway")}
    cat = [c for c in b.claims if c.p.value == ns.cy("productCategory")]
    assert len(cat) == 2 and all(c.grade == "inferred" and c.rule == "product-category" and c.rests_on for c in cat)
    assert b.stats["skipped"] == 1 and b.stats["records"] == 1


def test_epss_converter_keeps_unit_values_only():
    b = epss.convert([{"cve": "cve-2023-4966", "epss": "0.94", "percentile": "0.999", "date": "2026-12-20"},
                      {"cve": "CVE-2023-0001", "epss": "1.5", "percentile": "0.2"}, {"cve": "nope", "epss": "0.1", "percentile": "0.1"}])
    vi = ns.vulnerability_iri("CVE-2023-4966")
    assert claims(b, vi, "epssScore")[0].o.value == "0.94000"
    assert claims(b, vi, "epssPercentile")[0].grade == "attributed"
    assert b.stats == {"scores": 1, "skipped": 2}


def test_parse_epss_reads_the_gzipped_file():
    text = "#model_version:v2025.03.14,score_date:2026-12-20T00:00:00+0000\ncve,epss,percentile\nCVE-2023-4966,0.94,0.999\nCVE-2020-1,0.01,0.1\n"
    rows = feeds.parse_epss(gzip.compress(text.encode()), keep={"CVE-2023-4966"})
    assert rows == [{"cve": "CVE-2023-4966", "epss": "0.94", "percentile": "0.999", "date": "2026-12-20"}]


def test_cve_url_and_cves_in(tmp_path):
    assert feeds.cve_url("CVE-2023-4966", "https://x/{year}/{bucket}xxx/{cve}.json") == "https://x/2023/4xxx/CVE-2023-4966.json"
    f = tmp_path / "a.nt"
    f.write_text(f"<{ns.vulnerability_iri('CVE-2021-44228')}> <p> <o> .\n<x> <p> \"CVE-1999-0001 in text\" .\n")
    assert feeds.cves_in([f]) == {"CVE-2021-44228"}


GROUP = {
    "name": "examplegang", "altname": "Example Gang, ExampleTeam, abcdefg.onion",
    "ttps": str([{"tactic_name": "Initial Access", "techniques": [
        {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application",
         "technique_details": "Exploits CVE-2023-4966 in NetScaler, according to a CISA advisory."},
        {"technique_id": "T1566", "technique_name": "Phishing", "technique_details": "Possibly phishing, unconfirmed."},
        {"technique_id": "T1078", "technique_name": "Valid Accounts", "technique_details": "Uses bought credentials."},
        {"technique_id": "bad", "technique_name": "x"}]}]),
    "tools": [{"RemoteAccess": ["AnyDesk", "http://leak.onion/x"]}],
    "locations": [{"fqdn": "abcdefg.onion"}], "description": "leaked description",
}


def test_rlive_groups():
    b = rlive.convert_groups([GROUP])
    g = ns.group_iri("examplegang")
    assert {c.o.value for c in claims(b, g, "alias")} == {"Example Gang", "ExampleTeam"}
    grades = {c.o.value.rsplit("/", 1)[-1]: c.grade for c in claims(b, g, "usesTechnique")}
    assert grades == {"T1190": "attributed", "T1566": "speculative", "T1078": "claimed"}
    ex = claims(b, g, "exploits")
    assert [c.o.value for c in ex] == [ns.vulnerability_iri("CVE-2023-4966")] and "CVE-2023-4966" in ex[0].quote
    assert [c.o.value for c in claims(b, g, "usesSoftware")] == [ns.software_iri("AnyDesk")]
    text = repr(b.statements) + repr(b.claims)
    assert ".onion" not in text and "leaked description" not in text  # leak-site addresses are never stored


def test_rlive_press():
    b = rlive.convert_press([
        {"victim": "Example Hospital", "url": "https://news.example/a", "date": "2026-12-01", "domain": "www.examplehospital.org",
         "country": "us", "claim_gang": "examplegang"},
        {"victim": "No Date", "url": "https://news.example/b"},
        {"victim": "Leak", "url": "http://x.onion/a", "date": "2026-12-01"}])
    assert b.stats == {"kept": 1, "incomplete": 2, "with group": 1}
    assert all(c.grade == "claimed" and c.speaker == "journalist" for c in b.claims)
    assert any(c.p.value == ns.cy("attackedBy") and c.o == IRI(ns.group_iri("examplegang")) for c in b.claims)


def test_attack_stix_cve_passages():
    text = "The group exploited [CVE-2019-19781](https://x) in Citrix. Later it used CVE-2021-26855 and CVE-2021-27065 (Citation: Y)."
    p = attack_stix.cve_passages(text)
    assert set(p) == {"CVE-2019-19781", "CVE-2021-26855", "CVE-2021-27065"}
    assert p["CVE-2019-19781"] == "The group exploited CVE-2019-19781 in Citrix."
    assert "Citation" not in p["CVE-2021-26855"] and len(max(p.values(), key=len)) <= 400


def test_product_categories():
    assert category("Citrix", "NetScaler ADC and NetScaler Gateway") == "vpn-remote-access"
    assert category("Cisco", "Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)") == "firewall-network"
    assert category("Microsoft", "Exchange Server") == "email-server"
    assert category("Progress", "MOVEit Transfer") == "file-transfer"
    assert category("Unknown", "Something Else") == "other"


def test_epss_scores_from_the_api_in_batches():
    import json
    asked = []

    def get(url):
        asked.append(url)
        cves = url.split("cve=")[1].split(",")
        return json.dumps({"data": [{"cve": c, "epss": "0.5", "percentile": "0.9", "date": "2026-12-20", "extra": 1} for c in cves]}).encode()

    rows, stats = feeds.epss_scores({f"CVE-2024-{i:04d}" for i in range(250)}, get=get)
    assert len(asked) == 3 and len(rows) == 250 and stats["date"] == "2026-12-20"
    assert set(rows[0]) == {"cve", "epss", "percentile", "date"}
