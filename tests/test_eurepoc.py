"""Tests for the EuRepoC Global Dataset converter and Zenodo fetcher."""

from __future__ import annotations

import json

from cyberkg import feeds, ns
from cyberkg.converters import CONVERTERS
from cyberkg.validate import validate
from conftest import to_lines


SAMPLE_ROWS = [
    {
        "incident_id": "4163",
        "name": "Russian State-Sponsored Actors Linked to GRU Disrupted Ukrainian State Registries",
        "description": "On 19 December 2024, a cyber attack attributed to Russian state-sponsored actors disrupted Ukrainian state registries via CVE-2024-12345.",
        "start_date": "19.12.2024",
        "source_disclosure": "Incident disclosed by authorities of victim state",
        "incident_type": "Disruption;Hijacking with Misuse",
        "receiver_name": "Ministry of Justice (Ukraine)",
        "receiver_country_alpha_2_code": "UA",
        "receiver_category": "State institutions / political system",
        "receiver_subcategory": "Government / ministries",
        "initiator_name": "Sandworm",
        "initiator_category": "State",
        "attribution_basis": "Attribution by receiver government / state entity",
        "settled_initiator": "True",
        "mitre_initial_access": "Exploit Public-Facing Application",
        "mitre_impact": "Data Destruction",
        "has_disruption": "True",
        "data_theft": "Not available",
        "source_url": "https://example.org/ua-justice-attack",
    },
    {
        "incident_id": "4161",
        "name": "Unknown threat actors stole Microsoft Azure credentials from European manufacturers",
        "description": "Unit 42 researchers uncovered a phishing campaign targeting German and UK manufacturing companies.",
        "start_date": "01.06.2024",
        "source_disclosure": "Incident disclosed by IT-security company",
        "incident_type": "Data theft;Hijacking with Misuse",
        "receiver_name": "Not available;Not available",
        "receiver_country_alpha_2_code": "DE;UK;EUROPE",
        "receiver_category": "Critical infrastructure",
        "receiver_subcategory": "Critical Manufacturing;Chemicals",
        "initiator_name": "Not attributed",
        "initiator_category": "Not attributed",
        "attribution_basis": "Not available",
        "mitre_initial_access": "Phishing",
        "mitre_impact": "Account Access Removal",
        "has_disruption": "False",
        "data_theft": "For private / commercial targets: non-sensitive information",
        "source_url": "https://example.org/unit42-phishing",
    },
    {
        "incident_id": "999",
        "name": "Old 2018 incident",
        "description": "Happened before 2020 scope.",
        "start_date": "15.05.2018",
        "receiver_name": "Old Corp",
        "receiver_country_alpha_2_code": "DE",
        "source_url": "https://example.org/old",
    },
]


def _vals(batch, pred):
    return [c.o.value for c in batch.claims if c.p.value == ns.cy(pred)]


def test_eurepoc_converter_maps_fields_and_passes_shacl():
    batch = CONVERTERS["eurepoc"](SAMPLE_ROWS, retrieved="2026-12-27")
    assert batch.stats["kept"] == 2
    assert batch.stats["too_old"] == 1
    assert ns.vocab("directing-party", "state-linked") in _vals(batch, "directedBy")
    assert ns.vocab("sector", "government") in _vals(batch, "sector")
    assert ns.vocab("sector", "manufacturing") in _vals(batch, "sector")
    assert "UA" in _vals(batch, "country")
    assert "DE" in _vals(batch, "country")
    assert "GB" in _vals(batch, "country")
    assert "EUROPE" not in _vals(batch, "country")
    assert ns.vocab("entry-point", "phishing") in _vals(batch, "entryPoint")
    assert ns.vocab("entry-point", "exposed-service") in _vals(batch, "entryPoint")
    assert ns.vocab("attack-type", "disruption") in _vals(batch, "attackType")
    assert ns.vocab("attack-type", "destruction") in _vals(batch, "attackType")
    assert ns.vocab("attack-type", "data-theft") in _vals(batch, "attackType")
    assert ns.vulnerability_iri("CVE-2024-12345") in _vals(batch, "exploits")
    assert ns.group_iri("Sandworm") in _vals(batch, "attackedBy")
    # Never grades above attributed (secondary dataset)
    assert all(c.grade != "confirmed" for c in batch.claims)
    ok, report = validate(to_lines(batch))
    assert ok, report


def test_eurepoc_fetcher_resolves_zenodo_csv():
    meta = {
        "id": 14965395,
        "metadata": {"version": "1.3.2"},
        "files": [
            {"key": "eurepoc_global_dataset_1_3.csv", "links": {"self": "https://zenodo.example/global.csv"}},
        ],
    }
    csv_bytes = (
        "incident_id,name,start_date,receiver_country_alpha_2_code\n"
        "4163,Test attack,19.12.2024,UA\n"
    ).encode("utf-8")

    def fake_get(url: str) -> bytes:
        if "records" in url:
            return json.dumps(meta).encode("utf-8")
        assert url == "https://zenodo.example/global.csv"
        return csv_bytes

    records, stats = feeds.eurepoc_global(get=fake_get)
    assert len(records) == 1 and records[0]["incident_id"] == "4163"
    assert stats["version"] == "1.3.2" and stats["records"] == 1
