"""Downloads for structured sources that are more than one file (ADR 0023).

- `ransomware_live_years`: leak-site listings since 2020 from ransomware.live's yearly archives, so the graph has
  the history and not only the latest listings. Past years are cached under the work folder and fetched once; the
  current and previous year are fetched again on every run, since listings arrive late.
- `hhs_breaches`: the US HHS Office for Civil Rights breach portal (breaches of health information affecting 500 or
  more people, reported by the organisation itself). The portal is a JSF (PrimeFaces) page whose table is exported
  as CSV through form posts; both the cases under investigation and the archive are read.

Each returns plain records (dicts) for a converter. Network access goes through `get`/`post`, so tests can replace them.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import date
from http.cookiejar import CookieJar
from pathlib import Path

from .fetch import USER_AGENT

RANSOMWARE_LIVE = "https://data.ransomware.live/{year}-victims.json"  # one archive per year of the leak-site post
# Only listing metadata is cached; descriptions, screenshots and leak-site links are dropped at download (ADR 0021).
LISTING_FIELDS = ("post_title", "victim", "name", "group_name", "group", "published", "discovered", "date",
                  "attackdate", "country", "activity", "sector", "website", "domain")


def _get(url: str, timeout: float = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def ransomware_live_years(cache: Path, since: int = 2020, today: date | None = None,
                          get: Callable[[str], bytes] = _get, pause: float = 1.0,
                          url: str = RANSOMWARE_LIVE) -> tuple[list[dict], dict]:
    """All listings posted since `since`. Past years are cached and fetched once; the current and the previous
    year are fetched again on every run, since listings arrive late. Returns (records, stats); a failed year is
    reported, not fatal, and its cached copy is used if there is one."""
    today = today or date.today()
    cache.mkdir(parents=True, exist_ok=True)
    years = list(range(since, today.year + 1))
    fresh = set(years[-2:])
    records: list[dict] = []
    stats: dict = {"years": len(years), "fetched": 0, "cached": 0, "failed": [], "per_year": {}}
    for y in years:
        path = cache / f"{y}.json"
        if path.exists() and y not in fresh:
            data = json.loads(path.read_text(encoding="utf-8"))
            stats["cached"] += 1
        else:
            try:
                data = json.loads(get(url.format(year=y)))
            except Exception as e:
                stats["failed"].append(f"{y}: {type(e).__name__}: {str(e)[:120]}")
                if not path.exists():
                    continue
                data = json.loads(path.read_text(encoding="utf-8"))
            else:
                if isinstance(data, dict):  # some endpoints wrap the list
                    data = data.get("victims") or data.get("data") or []
                data = [{k: r[k] for k in LISTING_FIELDS if k in r} for r in data if isinstance(r, dict)]
                path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                stats["fetched"] += 1
                time.sleep(pause)
        stats["per_year"][y] = len(data)
        records.extend({k: r[k] for k in LISTING_FIELDS if k in r} for r in data if isinstance(r, dict))
    stats["records"] = len(records)
    return records, stats


# ---------------------------------------------------------------- HHS OCR breach portal

class _Session:
    """Cookies kept between the page and its form post, as JSF needs."""

    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def get(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with self.opener.open(req, timeout=120) as r:
            return r.read().decode("utf-8", "replace")

    def post(self, url: str, data: dict[str, str]) -> bytes:
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(),
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/x-www-form-urlencoded"})
        with self.opener.open(req, timeout=300) as r:
            return r.read()


HHS_FRONT = "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf"  # redirects to the portal's front page
HHS_FIELDS = ("Name of Covered Entity", "State", "Covered Entity Type", "Individuals Affected",
              "Breach Submission Date", "Type of Breach", "Location of Breached Information",
              "Business Associate Present")  # the export's columns in order; "Web Description" is not kept


def ocr_form(page: str) -> tuple[str, dict[str, str]]:
    """The action and hidden fields (view state included) of the page's main JSF form, `ocrForm`."""
    form = re.search(r'<form[^>]*\bid="ocrForm"[^>]*>(.*?)</form>', page, re.S | re.I)
    if not form:
        raise ValueError("no ocrForm on the page (the portal may have changed)")
    action = re.search(r'\baction="([^"]+)"', form.group(0)[:500])
    fields = {}
    for m in re.finditer(r"<input[^>]*type=\"hidden\"[^>]*>", form.group(1), re.I):
        name = re.search(r'name="([^"]+)"', m.group(0))
        value = re.search(r'value="([^"]*)"', m.group(0))
        if name:
            fields[html.unescape(name.group(1))] = html.unescape(value.group(1)) if value else ""
    if not any("ViewState" in k for k in fields):
        raise ValueError("no JSF view state on the page")
    return html.unescape(action.group(1)) if action else "", fields


def command_link(page: str, label: str) -> str:
    """The id of the JSF command link whose text, or whose image's title or alt, matches `label`."""
    for m in re.finditer(r"<a\b[^>]*onclick=\"[^\"]*\{'([^']+)':'[^']*'\}[^\"]*\"[^>]*>(.*?)</a>", page, re.S | re.I):
        if re.search(label, m.group(2), re.I):
            return html.unescape(m.group(1))
    raise ValueError(f"no link {label!r} on the page (the portal may have changed)")


def tab_change(fields: dict[str, str], tabview: str, tab: str, index: int, render: str) -> dict[str, str]:
    """A PrimeFaces ajax request that switches a tab view, so the next export reads that tab's table. `render`
    lists the components the page's own tabChange behaviour updates; the table is only reloaded when they are."""
    return {**fields, "javax.faces.partial.ajax": "true", "javax.faces.source": tabview,
            "javax.faces.partial.execute": tabview, "javax.faces.partial.render": render,
            "javax.faces.behavior.event": "tabChange",
            "javax.faces.partial.event": "tabChange", f"{tabview}_newTab": f"{tabview}:{tab}",
            f"{tabview}_tabindex": str(index)}


def parse_hhs_csv(data: bytes) -> list[dict]:
    """Rows of the export, keyed by HHS_FIELDS. The export labels two columns with internal component names
    ("javax.faces.component.UIPanel@..."), so columns are read by position once the header is recognised."""
    text = data.decode("utf-8-sig", "replace")
    rows = list(csv.reader(io.StringIO(text)))
    if not rows or "Breach Submission Date" not in rows[0] or "Individuals Affected" not in rows[0]:
        raise ValueError("the export is not the breach CSV (the portal may have changed)")
    header = rows[0]
    for i, name in enumerate(HHS_FIELDS):
        if i < len(header) and "UIPanel" not in header[i] and header[i].strip() != name:
            raise ValueError(f"unexpected column {i}: {header[i]!r}, expected {name!r}")
    return [{k: (row[i] if i < len(row) else "").strip() for i, k in enumerate(HHS_FIELDS)} for row in rows[1:] if row]


def hhs_breaches(front: str = HHS_FRONT, session_factory=_Session) -> tuple[list[dict], dict]:
    """Both lists of the portal: cases under investigation and the archive. The front page's "View HIPAA Breach
    Reports" link opens the report page; its CSV export gives the open tab's table; a tab change switches to the
    archive. Returns (records, stats); a list that fails is reported, not fatal."""
    s = session_factory()
    root = re.match(r"https?://[^/]+", front).group(0)
    stats: dict = {}
    records: list[dict] = []
    try:
        page = s.get(front)
        action, fields = ocr_form(page)
        link = command_link(page, r"View HIPAA Breach Reports")
        page = s.post(root + action, {**fields, link: link}).decode("utf-8", "replace")
        action, fields = ocr_form(page)
        export = command_link(page, r"Export as CSV")
        tabview = re.search(r'PrimeFaces\.cw\("TabView","[^"]*",\{id:"([^"]+)"', page).group(1)
        tabs = re.findall(r'href="#' + re.escape(tabview) + r':([^"]+)"', page)
        render = re.search(r'e:"tabChange"[^}]*?\bu:"([^"]+)"', page)
        render = render.group(1) if render else tabview
    except Exception as e:
        return [], {"failed": f"report page: {type(e).__name__}: {str(e)[:160]}"}

    for name, tab in (("under investigation", None), ("archive", "archiveTab")):
        try:
            if tab:
                if tab not in tabs:
                    raise ValueError(f"no tab {tab} (tabs: {tabs})")
                reply = s.post(root + action, tab_change(fields, tabview, tab, tabs.index(tab), render)).decode("utf-8", "replace")
                vs = re.search(r'ViewState[^>]*><!\[CDATA\[([^\]]*)\]', reply)
                if vs:
                    fields = {**fields, **{k: vs.group(1) for k in fields if "ViewState" in k}}
            rows = parse_hhs_csv(s.post(root + action, {**fields, export: export}))
        except Exception as e:
            stats[name] = f"failed: {type(e).__name__}: {str(e)[:160]}"
            continue
        stats[name] = len(rows)
        records.extend(rows)
    stats["records"] = len(records)
    return records, stats


# ---------------------------------------------------------------- ransomware.live free API (ADR 0036)

RANSOMWARE_LIVE_GROUPS = "https://api.ransomware.live/v2/groups"
RANSOMWARE_LIVE_PRESS = "https://api.ransomware.live/v2/recentcyberattacks"
GROUP_FIELDS = ("name", "altname", "ttps", "tools", "added_date")  # never "locations" (leak-site addresses) nor "description"
PRESS_FIELDS = ("victim", "domain", "country", "date", "added", "claim_gang", "url", "title")


def ransomware_live_groups(get: Callable[[str], bytes] = _get, url: str = RANSOMWARE_LIVE_GROUPS) -> tuple[list[dict], dict]:
    data = json.loads(get(url))
    groups = [{k: g[k] for k in GROUP_FIELDS if k in g} for g in data if isinstance(g, dict) and g.get("name")]
    return groups, {"groups": len(groups)}


def ransomware_live_press(cache: Path, get: Callable[[str], bytes] = _get, url: str = RANSOMWARE_LIVE_PRESS) -> tuple[list[dict], dict]:
    """The latest press-reported attacks, added to those kept from earlier runs (the API gives only the latest 100)."""
    cache.parent.mkdir(parents=True, exist_ok=True)
    kept = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else []
    stats: dict = {"kept before": len(kept)}
    try:
        fresh = [{k: r[k] for k in PRESS_FIELDS if k in r} for r in json.loads(get(url)) if isinstance(r, dict)]
    except Exception as e:
        stats["failed"] = f"{type(e).__name__}: {str(e)[:120]}"
        fresh = []
    seen = {(r.get("url"), r.get("victim")) for r in kept}
    new = [r for r in fresh if (r.get("url"), r.get("victim")) not in seen]
    kept.extend(new)
    cache.write_text(json.dumps(kept, ensure_ascii=False), encoding="utf-8")
    stats.update({"new": len(new), "records": len(kept)})
    return kept, stats


# ---------------------------------------------------------------- CVE List and EPSS, for the CVEs the graph mentions

CVE_LIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
EPSS_API = "https://api.first.org/data/v1/epss?cve={cves}"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"  # the whole file; formerly epss.cyentia.com
_CVE_IN_IRI = re.compile(r"/id/vulnerability/(CVE-\d{4}-\d{4,})>")


def cves_in(files: list[Path]) -> set[str]:
    """CVE IDs of the vulnerabilities named in N-Triples files."""
    out: set[str] = set()
    for f in files:
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if "/id/vulnerability/CVE-" in line:
                    out.update(_CVE_IN_IRI.findall(line))
    return out


def cve_url(cve: str, url: str = CVE_LIST) -> str:
    _, year, num = cve.split("-")
    return url.format(year=year, bucket=int(num) // 1000, cve=cve)


def cve_records(cves: set[str], cache: Path, get: Callable[[str], bytes] = _get, today: date | None = None,
                max_age_days: int = 30, workers: int = 16, url: str = CVE_LIST) -> tuple[list[dict], dict]:
    """The CVE records of `cves`, trimmed (converters.cvelist.trim) and cached; a record older than `max_age_days`
    is fetched again, since severity and CISA's enrichment are added after publication."""
    from concurrent.futures import ThreadPoolExecutor
    from .converters.cvelist import trim
    today = today or date.today()
    cache.mkdir(parents=True, exist_ok=True)
    stats: dict = {"cves": len(cves), "cached": 0, "fetched": 0, "failed": 0}
    out: list[dict] = []

    def one(cve: str):
        path = cache / f"{cve}.json"
        if path.exists() and (today - date.fromtimestamp(path.stat().st_mtime)).days < max_age_days:
            return "cached", json.loads(path.read_text(encoding="utf-8"))
        try:
            rec = trim(json.loads(get(cve_url(cve, url))))
        except Exception:
            return "failed", json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        path.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        return "fetched", rec

    with ThreadPoolExecutor(workers) as ex:
        for status, rec in ex.map(one, sorted(cves)):
            stats[status] += 1
            if rec:
                out.append(rec)
    stats["records"] = len(out)
    return out, stats


def parse_epss(data: bytes, keep: set[str] | None = None) -> list[dict]:
    """Rows of FIRST's daily EPSS file (gzipped CSV, a '#model_version:…,score_date:…' line first)."""
    import gzip
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    text = data.decode("utf-8", "replace")
    day = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", text[:300])
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    rows = csv.DictReader(io.StringIO("\n".join(lines)))
    if not rows.fieldnames or not {"cve", "epss", "percentile"} <= set(rows.fieldnames):
        raise ValueError("not the EPSS file (expected columns cve, epss, percentile)")
    return [{**r, "date": day.group(1) if day else None} for r in rows if keep is None or r["cve"].upper() in keep]


def epss_scores(cves: set[str], get: Callable[[str], bytes] = _get, url: str = EPSS_API,
                batch: int = 100) -> tuple[list[dict], dict]:
    """EPSS scores of `cves`: from FIRST's API, `batch` CVEs a request (its page size), or, when `url` is not the
    API's, from the whole daily file (parse_epss)."""
    want = sorted({c.upper() for c in cves})
    if "{cves}" not in url:
        rows = parse_epss(get(url), set(want))
    else:
        rows = []
        for i in range(0, len(want), batch):
            data = json.loads(get(url.format(cves=",".join(want[i:i + batch]))))
            rows += [{k: r.get(k) for k in ("cve", "epss", "percentile", "date")} for r in data.get("data") or []]
    return rows, {"cves": len(want), "scores": len(rows), "date": rows[0]["date"] if rows else None}


# ---------------------------------------------------------------- EuRepoC Global Dataset (Zenodo, CC BY-NC 4.0)

EUREPOC_ZENODO = "https://zenodo.org/api/records/14965395/versions/latest"
EUREPOC_CSV_FALLBACK = "https://zenodo.org/api/records/14965395/files/eurepoc_global_dataset_1_3.csv/content"
EUREPOC_FIELDS = (
    "incident_id", "name", "description", "start_date", "source_disclosure", "incident_type",
    "receiver_name", "receiver_country_alpha_2_code", "receiver_category", "receiver_subcategory",
    "initiator_name", "initiator_category", "attribution_basis", "settled_initiator",
    "mitre_initial_access", "mitre_impact", "has_disruption", "data_theft",
    "source_url", "attribution_source_url",
)


def eurepoc_global(get: Callable[[str], bytes] = _get, url: str = EUREPOC_ZENODO,
                   fallback_csv: str = EUREPOC_CSV_FALLBACK) -> tuple[list[dict], dict]:
    """Download the latest EuRepoC global CSV from Zenodo and trim to the columns the converter uses."""
    version, csv_url = None, fallback_csv
    try:
        meta = json.loads(get(url))
        version = (meta.get("metadata") or {}).get("version")
        match = next((f["links"]["self"] for f in meta.get("files") or []
                      if "global_dataset" in (f.get("key") or "") and (f.get("key") or "").endswith(".csv")), None)
        if match:
            csv_url = match
    except Exception:
        pass
    text = get(csv_url).decode("utf-8-sig", "replace")
    csv.field_size_limit(10**8)
    reader = csv.DictReader(io.StringIO(text))
    rows = [{k: (r.get(k) or "").strip() for k in EUREPOC_FIELDS if k in r} for r in reader if r.get("incident_id")]
    return rows, {"version": version, "url": csv_url, "records": len(rows)}


# ---------------------------------------------------------------- CISSM / GoTech Cyber Events Database

CISSM_XLSX = "https://raw.githubusercontent.com/avekassy1/cyber-events-viz/main/Cyber-Events-Database.xlsx"
CISSM_CSV_FALLBACK = "https://raw.githubusercontent.com/holisticinfosec/CISSM-EDA/main/CISSM-export.csv"
CISSM_FIELDS = (
    "slug", "event_date", "evtDate", "actor", "actor_type", "organization", "industry_code",
    "industry", "motive", "event_type", "event_subtype", "description", "source_url", "country",
)


def _col_index(ref: str) -> int:
    col = 0
    for ch in ref:
        if ch.isalpha():
            col = col * 26 + (ord(ch.upper()) - ord("A") + 1)
        else:
            break
    return max(0, col - 1)


def parse_xlsx_rows(data: bytes) -> list[dict[str, str]]:
    """Read the first worksheet of an .xlsx file into dicts using only the Python standard library."""
    import xml.etree.ElementTree as ET
    import zipfile

    ns_xl = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        shared: list[str] = []
        if "xl/sharedStrings.xml" in z.namelist():
            root = ET.fromstring(z.read("xl/sharedStrings.xml"))
            for si in root.findall("m:si", ns_xl):
                shared.append("".join(t.text or "" for t in si.findall(".//m:t", ns_xl)))
        sheet_name = next((n for n in sorted(z.namelist()) if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")), None)
        if not sheet_name:
            raise ValueError("no worksheet found in xlsx")
        sheet = ET.fromstring(z.read(sheet_name))

    headers: list[str] = []
    out: list[dict[str, str]] = []
    for row in sheet.findall(".//m:sheetData/m:row", ns_xl):
        cells: dict[int, str] = {}
        for idx, c in enumerate(row.findall("m:c", ns_xl)):
            col = _col_index(c.get("r") or "") if c.get("r") else idx
            t = c.get("t")
            if t == "inlineStr":
                val = "".join(x.text or "" for x in c.findall(".//m:t", ns_xl))
            else:
                v = c.find("m:v", ns_xl)
                if v is None or v.text is None:
                    val = ""
                elif t == "s":
                    val = shared[int(v.text)]
                else:
                    val = v.text
            cells[col] = val.strip()
        if not headers:
            if cells:
                headers = [cells.get(i, "") for i in range(max(cells) + 1)]
            continue
        if not any(cells.values()):
            continue
        out.append({headers[i]: cells.get(i, "") for i in range(len(headers)) if headers[i]})
    return out


def cissm_events(get: Callable[[str], bytes] = _get, url: str = CISSM_XLSX,
                 fallback_csv: str = CISSM_CSV_FALLBACK) -> tuple[list[dict], dict]:
    """Download the CISSM / GoTech Cyber Events Database (XLSX primary, CSV fallback) and trim columns."""
    used = url
    try:
        raw = get(url)
    except Exception:
        used = fallback_csv
        raw = get(fallback_csv)
    if raw[:2] == b"PK":
        parsed = parse_xlsx_rows(raw)
    else:
        csv.field_size_limit(10**8)
        parsed = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig", "replace"))))
    rows = [{k: (r.get(k) or "").strip() for k in CISSM_FIELDS if k in r} for r in parsed]
    return rows, {"url": used, "records": len(rows)}


# ---------------------------------------------------------------- OSV & GitHub Advisory Database (ADR 0047, CQ10)

OSV_API_VULN = "https://api.osv.dev/v1/vulns/{id}"
OSV_GITHUB_ACTIONS_ZIP = "https://storage.googleapis.com/osv-vulnerabilities/GitHub%20Actions/all.zip"
OSV_CRATES_ZIP = "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip"
_OSV_ALIAS_PREFIXES = ("GHSA-", "PYSEC-", "GO-", "RUSTSEC-", "MAL-", "OSV-")


def _trim_osv(rec: dict) -> dict:
    affected = []
    for aff in rec.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if not isinstance(pkg, dict) or not (pkg.get("ecosystem") and pkg.get("name")):
            continue
        trimmed_pkg = {k: pkg[k] for k in ("ecosystem", "name", "purl") if pkg.get(k)}
        affected.append({"package": trimmed_pkg})
    out: dict = {k: rec[k] for k in ("id", "published", "modified", "aliases", "summary", "references") if rec.get(k)}
    out["affected"] = affected
    return out


def _read_osv_zip(raw: bytes, *, only_mal: bool = False) -> list[dict]:
    import zipfile

    out: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for name in sorted(z.namelist()):
            if not name.endswith(".json"):
                continue
            if only_mal and not name.rsplit("/", 1)[-1].startswith("MAL-"):
                continue
            try:
                rec = json.loads(z.read(name))
            except Exception:
                continue
            if isinstance(rec, dict) and rec.get("id"):
                trimmed = _trim_osv(rec)
                if trimmed["affected"]:
                    out.append(trimmed)
    return out


def osv_advisories(
    cves: set[str],
    cache: Path,
    get: Callable[[str], bytes] = _get,
    today: date | None = None,
    max_age_days: int = 14,
    workers: int = 16,
    api_url: str = OSV_API_VULN,
    gh_actions_url: str = OSV_GITHUB_ACTIONS_ZIP,
    crates_url: str = OSV_CRATES_ZIP,
) -> tuple[list[dict], dict]:
    """Fetch OSV advisories: GitHub Actions CI/CD zip, crates.io MAL-* records, and CVE→alias lookups."""
    import urllib.error
    from concurrent.futures import ThreadPoolExecutor

    today = today or date.today()
    cache.mkdir(parents=True, exist_ok=True)
    stats: dict = {
        "cves": len(cves),
        "github_actions": 0,
        "crates_mal": 0,
        "cve_cached": 0,
        "cve_fetched": 0,
        "cve_missing": 0,
        "cve_failed": 0,
        "alias_cached": 0,
        "alias_fetched": 0,
        "alias_failed": 0,
    }
    by_id: dict[str, dict] = {}

    def _fresh(path: Path, age_days: int) -> bool:
        return path.exists() and (today - date.fromtimestamp(path.stat().st_mtime)).days < age_days

    # 1. GitHub Actions CI/CD advisories (cached 1 day)
    ga_path = cache / "github-actions.zip"
    try:
        raw_ga = ga_path.read_bytes() if _fresh(ga_path, 1) else get(gh_actions_url)
        if not _fresh(ga_path, 1):
            ga_path.write_bytes(raw_ga)
        ga_recs = _read_osv_zip(raw_ga)
        stats["github_actions"] = len(ga_recs)
        for rec in ga_recs:
            by_id[rec["id"]] = rec
    except Exception as e:
        stats["github_actions_error"] = f"{type(e).__name__}: {str(e)[:120]}"
        if ga_path.exists():
            for rec in _read_osv_zip(ga_path.read_bytes()):
                by_id[rec["id"]] = rec

    # 2. crates.io MAL-* malicious-package advisories (cached 7 days as trimmed JSON)
    cm_path = cache / "crates-mal.json"
    try:
        if _fresh(cm_path, 7):
            cm_recs = json.loads(cm_path.read_text(encoding="utf-8"))
        else:
            cm_recs = _read_osv_zip(get(crates_url), only_mal=True)
            cm_path.write_text(json.dumps(cm_recs, ensure_ascii=False), encoding="utf-8")
        stats["crates_mal"] = len(cm_recs)
        for rec in cm_recs:
            if isinstance(rec, dict) and rec.get("id"):
                by_id[rec["id"]] = rec
    except Exception as e:
        stats["crates_mal_error"] = f"{type(e).__name__}: {str(e)[:120]}"
        if cm_path.exists():
            for rec in json.loads(cm_path.read_text(encoding="utf-8")):
                if isinstance(rec, dict) and rec.get("id"):
                    by_id[rec["id"]] = rec

    # 3. Single-CVE lookups via OSV API (cached, 404 memoised as {"_missing": True})
    def _fetch_id(prefix: str, vid: str):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", vid)
        path = cache / f"{prefix}-{safe}.json"
        if _fresh(path, max_age_days):
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("_missing"):
                return "missing", None
            return "cached", data
        try:
            rec = _trim_osv(json.loads(get(api_url.format(id=urllib.parse.quote(vid, safe="")))))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                path.write_text('{"_missing":true}', encoding="utf-8")
                return "missing", None
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8"))
                return ("missing", None) if data.get("_missing") else ("cached", data)
            return "failed", None
        except Exception:
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8"))
                return ("missing", None) if data.get("_missing") else ("cached", data)
            return "failed", None
        path.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        return "fetched", rec

    aliases_to_fetch: set[str] = set()
    with ThreadPoolExecutor(workers) as ex:
        for status, rec in ex.map(lambda c: _fetch_id("cve", c), sorted(cves)):
            stats[f"cve_{status}"] = stats.get(f"cve_{status}", 0) + 1
            if not rec:
                continue
            if rec.get("affected"):
                by_id[rec["id"]] = rec
            for al in rec.get("aliases") or []:
                if isinstance(al, str) and al.upper().startswith(_OSV_ALIAS_PREFIXES) and al not in by_id:
                    aliases_to_fetch.add(al)

    if aliases_to_fetch:
        with ThreadPoolExecutor(workers) as ex:
            for status, rec in ex.map(lambda a: _fetch_id("adv", a), sorted(aliases_to_fetch)):
                stats[f"alias_{status}"] = stats.get(f"alias_{status}", 0) + 1
                if rec and rec.get("affected"):
                    by_id[rec["id"]] = rec

    records = [by_id[k] for k in sorted(by_id)]
    stats["records"] = len(records)
    return records, stats
