"""The multi-file feeds (ransomware.live month by month, the HHS OCR breach portal) and the HHS converter.
All records here are fictional; nothing is downloaded."""

import json
from datetime import date, datetime
from pathlib import Path

from conftest import FIXTURES, to_lines
from cyberkg import feeds, ns, pipeline
from cyberkg.converters import hhs_breach
from cyberkg.publish import plan
from cyberkg.validate import validate


def hhs_rows():
    return feeds.parse_hhs_csv((FIXTURES / "hhs-breach.csv").read_bytes())


def test_ransomware_live_years_cache_and_refresh(tmp_path):
    calls = []

    def get(url):
        calls.append(url)
        y = url.rsplit("/", 1)[-1][:4]
        return json.dumps([{"post_title": f"victim-{y}.example", "group_name": "examplegroup",
                            "published": f"{y}-03-05T10:00:00+00:00", "post_url": "http://abc.onion/leak",
                            "description": "leaked description"}]).encode()

    recs, stats = feeds.ransomware_live_years(tmp_path, since=2023, today=date(2026, 12, 20), get=get, pause=0)
    assert stats["fetched"] == 4 and stats["records"] == 4 and len(calls) == 4
    cached = (tmp_path / "2023.json").read_text()
    assert "onion" not in cached and "leaked description" not in cached  # only listing metadata is kept
    calls.clear()
    recs, stats = feeds.ransomware_live_years(tmp_path, since=2023, today=date(2026, 12, 20), get=get, pause=0)
    assert [u.rsplit("/", 1)[-1] for u in calls] == ["2025-victims.json", "2026-victims.json"]  # last two again
    assert stats["cached"] == 2 and len(recs) == 4


def test_ransomware_live_year_failure_is_reported(tmp_path):
    def get(url):
        if "2026" in url:
            raise OSError("boom")
        return b"[]"

    recs, stats = feeds.ransomware_live_years(tmp_path, since=2025, today=date(2026, 1, 2), get=get, pause=0)
    assert recs == [] and stats["failed"] and stats["failed"][0].startswith("2026")


def test_ocr_form_and_links():
    front = (FIXTURES / "hhs-front.html").read_text()
    action, fields = feeds.ocr_form(front)
    assert action == "/ocr/breach/breach_frontpage.jsf" and fields["javax.faces.ViewState"] == "111:222"
    assert "headerNavigation" not in fields  # the main form only
    assert feeds.command_link(front, "View HIPAA Breach Reports") == "ocrForm:j_idt39"
    report = (FIXTURES / "hhs-report.html").read_text()
    assert feeds.command_link(report, "Export as CSV") == "ocrForm:j_idt384"  # not the Excel link


def test_parse_hhs_csv_reads_columns_by_position():
    rows = hhs_rows()
    assert rows[0]["Name of Covered Entity"] == "Lakeside Example Health System"
    assert rows[0]["Business Associate Present"] == "No"
    assert all("Web Description" not in r for r in rows)  # free text is not kept


class FakePortal:
    """The portal's flow: front page → report page → CSV export, tab change → archive export."""

    def __init__(self):
        self.tab, self.posts = "current", []

    def get(self, url):
        return (FIXTURES / "hhs-front.html").read_text()

    def post(self, url, data):
        self.posts.append((url, data))
        if "ocrForm:j_idt39" in data:
            return (FIXTURES / "hhs-report.html").read_bytes()
        if data.get("javax.faces.behavior.event") == "tabChange":
            assert data["ocrForm:j_idt31_newTab"] == "ocrForm:j_idt31:archiveTab"
            assert data["ocrForm:j_idt31_tabindex"] == "1"
            assert data["javax.faces.partial.render"] == "ocrForm:breachReports ocrForm:results"
            self.tab = "archive"
            return (b'<?xml version="1.0"?><partial-response><changes><update id="j_id1:javax.faces.ViewState:0">'
                    b'<![CDATA[555:666]]></update></changes></partial-response>')
        if "ocrForm:j_idt384" in data:
            if self.tab == "archive":
                assert data["javax.faces.ViewState"] == "555:666"
            rows = (FIXTURES / "hhs-breach.csv").read_text().splitlines()
            return "\n".join(rows[:4] if self.tab == "current" else [rows[0], *rows[4:]]).encode()
        raise AssertionError(f"unexpected post {data}")


def test_hhs_breaches_follows_the_portal():
    portal = FakePortal()
    recs, stats = feeds.hhs_breaches(session_factory=lambda: portal)
    assert stats == {"under investigation": 3, "archive": 6, "records": 9}
    assert portal.posts[0][0] == "https://ocrportal.hhs.gov/ocr/breach/breach_frontpage.jsf"
    assert portal.posts[-1][0] == "https://ocrportal.hhs.gov/ocr/breach/breach_report_hip.jsf"


def test_hhs_breaches_reports_a_changed_page():
    class Broken(FakePortal):
        def get(self, url):
            return "<html>maintenance</html>"

    recs, stats = feeds.hhs_breaches(session_factory=Broken)
    assert recs == [] and "failed" in stats


def test_hhs_converter():
    b = hhs_breach.convert(hhs_rows() + hhs_rows(), retrieved="2026-12-20")
    assert b.stats == {"kept": 4, "not_hacking": 2, "too_old": 2, "incomplete": 0, "person_like": 6, "duplicate": 4}
    assert all(c.grade == "confirmed" and c.speaker == "victim" for c in b.claims)
    text = "".join(to_lines(b))
    for person in ("Jane Example", "Jon Example", "Jan Q Example", "Dr Someone"):
        assert person not in text  # people are never named
    assert "MD Example Cancer Center" in text
    lakeside = ns.org_iri(name="Lakeside Example Health System", country="US")
    by_p = {}
    for c in b.claims:
        by_p.setdefault(c.p.value.rsplit("#", 1)[-1].rsplit("/", 1)[-1], []).append(c)
    assert {c.o.value for c in by_p["recordsLeaked"]} == {"120500", "2300", "900", "9000"}
    assert sorted(c.o.value for c in by_p["disclosureDate"]) == ["2021-11-02", "2023-07-30", "2024-03-14", "2025-04-04"]
    sectors = {c.s.value for c in by_p["sector"]}
    assert lakeside in sectors and ns.org_iri(name="Example Billing Services LLC", country="US") not in sectors
    ok, report = validate(to_lines(b))
    assert ok, report


def test_hhs_victims_are_named():
    pl = plan(lambda: iter(to_lines(hhs_breach.convert(hhs_rows()))))
    assert len(pl.named) == 4 and not pl.anon_orgs


def test_pipeline_uses_fetchers(tmp_path, monkeypatch):
    rows = hhs_rows()
    monkeypatch.setitem(pipeline.FETCHERS, "hhs-ocr", lambda run, spec, name: (rows, {"records": len(rows)}))
    monkeypatch.setitem(pipeline.FETCHERS, "ransomware-live-years", lambda run, spec, name: ([], {"failed": ["x"]}))
    run = pipeline.Run(tmp_path, datetime(2026, 12, 13), datetime(2026, 12, 20), llm=object())
    run.structured([{"converter": "hhs-breach", "fetch": "hhs-ocr"},
                    {"converter": "leaksite", "tracker": "ransomware.live", "fetch": "ransomware-live-years"}])
    step = run.report["steps"]["structured"]
    assert step["hhs-breach"]["kept"] == 4 and step["hhs-breach"]["download"] == {"records": 9}
    assert (tmp_path / "rdf/hhs-breach.nt").exists()
    assert "download failed" in step["ransomware.live"]


def test_person_names():
    from cyberkg.publish import looks_like_person as person
    for name in ("Jane Example, M.D.", "Jon Example, MD, P.C.", "Jan Example, DPM", "Jan Q. Example", "Jane Example DO PLLC"):
        assert person(name), name
    for name in ("MD Example Cancer Center", "MDExample Corporation", "Washington DC Example Clinic", "Example Pratt"):
        assert not person(name), name


def test_named_spans_do_not_name_anonymous_victims():
    from cyberkg.publish import names_anon
    anon = {"payrexample", "health"}
    named = {"example holdings llc d b a payrexample"}
    assert names_anon("hhs-ocr|Example Holdings, LLC d/b/a PayrExample|TX|2026-10-01", anon, allowed=named) is None
    assert names_anon("PayrExample was also hit", anon, allowed=named) == "payrexample"  # elsewhere it still counts
