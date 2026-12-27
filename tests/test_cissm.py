"""Tests for the CISSM / GoTech Cyber Events Database converter and XLSX/CSV fetcher."""

from __future__ import annotations

import io
import zipfile

from cyberkg import feeds, ns
from cyberkg.converters import CONVERTERS
from cyberkg.validate import validate
from conftest import to_lines


SAMPLE_ROWS = [
    {
        "slug": "abc12345",
        "event_date": "2024-03-14",
        "actor": "LockBit",
        "actor_type": "Criminal",
        "organization": "Example Municipal Water",
        "industry_code": "22",
        "industry": "Utilities",
        "motive": "Financial",
        "event_type": "Mixed",
        "event_subtype": "External Denial of Service",
        "description": "LockBit ransomware encrypted billing systems and stole customer data via CVE-2024-9999.",
        "source_url": "https://example.org/water-ransomware",
        "country": "United States of America",
    },
    {
        "slug": "def67890",
        "evtDate": "2023 Jan",
        "actor": "Undetermined",
        "actor_type": "Hacktivist",
        "organization": "ODIN Intelligence",
        "industry_code": "54",
        "industry": "Professional, Scientific, and Technical Services",
        "motive": "Protest",
        "event_type": "Disruptive",
        "event_subtype": "Message Manipulation",
        "description": "Website defaced in protest.",
        "source_url": "https://example.org/odin-defaced",
        "country": "France",
    },
    {
        "slug": "old11111",
        "event_date": "2019-06-01",
        "actor": "Undetermined",
        "actor_type": "Criminal",
        "organization": "Old Clinic",
        "industry_code": "62",
        "industry": "Health Care and Social Assistance",
        "event_type": "Exploitive",
        "event_subtype": "Exploitation of End Hosts",
        "description": "Pre-2020 event.",
        "source_url": "https://example.org/old-clinic",
        "country": "Germany",
    },
]


def _vals(batch, pred):
    return [c.o.value for c in batch.claims if c.p.value == ns.cy(pred)]


def test_cissm_converter_maps_both_schemas_and_passes_shacl():
    batch = CONVERTERS["cissm"](SAMPLE_ROWS, retrieved="2026-12-27")
    assert batch.stats["kept"] == 2
    assert batch.stats["too_old"] == 1
    assert "US" in _vals(batch, "country")
    assert "FR" in _vals(batch, "country")
    assert ns.vocab("sector", "energy") in _vals(batch, "sector")
    assert ns.vocab("sector", "legal-professional") in _vals(batch, "sector")
    assert ns.vocab("directing-party", "criminal") in _vals(batch, "directedBy")
    assert ns.vocab("directing-party", "hacktivist") in _vals(batch, "directedBy")
    assert ns.group_iri("LockBit") in _vals(batch, "attackedBy")
    assert ns.vulnerability_iri("CVE-2024-9999") in _vals(batch, "exploits")
    assert ns.vocab("attack-type", "encryption") in _vals(batch, "attackType")
    assert ns.vocab("attack-type", "defacement") in _vals(batch, "attackType")
    assert all(c.grade != "confirmed" for c in batch.claims)
    ok, report = validate(to_lines(batch))
    assert ok, report


def _mini_xlsx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<si><t>slug</t></si><si><t>event_date</t></si><si><t>organization</t></si>"
            "<si><t>s1</t></si><si><t>2024-02-01</t></si><si><t>Acme Bank</t></si>"
            "</sst>",
        )
        # Note sparse cell C2 (skipping B2 -> empty event_date? No, test C2 after B2 and an empty column)
        z.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>'
            '<row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2" t="s"><v>4</v></c><c r="C2" t="s"><v>5</v></c></row>'
            "</sheetData></worksheet>",
        )
    return buf.getvalue()


def test_cissm_fetcher_reads_xlsx_with_stdlib():
    xlsx = _mini_xlsx()
    rows, stats = feeds.cissm_events(get=lambda u: xlsx, url="https://example.org/cissm.xlsx")
    assert len(rows) == 1
    assert rows[0] == {"slug": "s1", "event_date": "2024-02-01", "organization": "Acme Bank"}
    assert stats["records"] == 1
