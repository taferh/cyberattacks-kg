"""The static pages: every script and style they load exists, and the scripts parse (when Node.js is installed)."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SITE = Path(__file__).parent.parent / "site"
PAGES = sorted(SITE.glob("*.html"))


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_local_assets_exist(page):
    html = page.read_text(encoding="utf-8")
    refs = re.findall(r'<(?:script src|link rel="stylesheet" href)="([^"]+)"', html)
    assert refs, "a page without scripts or styles"
    for ref in refs:
        assert (SITE / ref).exists(), f"{page.name} loads {ref}, which is missing"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_scripts_parse_and_share_one_scope(tmp_path):
    """The pages load common.js and graph.js first, then their own script, as classic scripts sharing one global
    scope: a name declared twice would break the page, so they are checked together."""
    common = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js", "graphview.js"))
    for own in ("app.js", "explore.js"):
        both = tmp_path / f"common+graph+{own}"
        both.write_text(common + "\n" + (SITE / own).read_text(encoding="utf-8"), encoding="utf-8")
        r = subprocess.run(["node", "--check", str(both)], capture_output=True, text=True)
        assert r.returncode == 0, f"{own}: {r.stderr[:500]}"


def test_explorer_patterns_cover_every_dimension():
    """Each kind of thing the explorer can make a row of has a SPARQL pattern for the query it shows."""
    js = (SITE / "explore.js").read_text(encoding="utf-8")
    dims = re.search(r"const DIMS = \{(.*?)\n\};", js, re.S).group(1)
    names = set(re.findall(r"^  (\w+): \{", dims, re.M))
    patterns = re.search(r"const PATTERN = \{(.*?)\n\};", js, re.S).group(1)
    covered = set(re.findall(r"(?:^  |, )(\w+): \(X", patterns, re.M))
    assert names and names == covered, names ^ covered


def test_explorer_map_boxes_are_dimensions():
    """Every box of the data-model map offers kinds of thing the explorer knows."""
    js = (SITE / "explore.js").read_text(encoding="utf-8")
    dims = set(re.findall(r"^  (\w+): \{", re.search(r"const DIMS = \{(.*?)\n\};", js, re.S).group(1), re.M))
    nodes = re.search(r"const NODES = \[(.*?)\n\];", js, re.S).group(1)
    used = {d for group in re.findall(r"dims: \[([^\]]*)\]", nodes) for d in re.findall(r'"(\w+)"', group)}
    assert used <= dims, used - dims
    assert {"possible", "category"} <= used


def test_pages_that_link_to_the_graph_load_it():
    """The dashboard and the explorer use the knowledge-graph module, and load it before their own script."""
    for page, own in (("index.html", "app.js"), ("explore.html", "explore.js")):
        html = (SITE / page).read_text(encoding="utf-8")
        assert html.index('src="graph.js"') < html.index(f'src="{own}"'), page


def test_graph_view_loads_d3_force_in_order():
    """The explorer's graph view uses the vendored d3-force (ISC, licence kept beside it), loaded after its
    dependencies and before the view."""
    html = (SITE / "explore.html").read_text(encoding="utf-8")
    order = ["vendor/d3-dispatch.min.js", "vendor/d3-timer.min.js", "vendor/d3-quadtree.min.js", "vendor/d3-force.min.js", "graphview.js", "explore.js"]
    at = [html.index(f'src="{f}"') for f in order]
    assert at == sorted(at)
    assert "ISC" in (SITE / "vendor" / "d3-LICENSE.txt").read_text(encoding="utf-8")


def test_every_dashboard_card_has_its_place():
    """Each figure the dashboard script fills is on the page, and the page has no empty figure left over."""
    js, html = (SITE / "app.js").read_text(encoding="utf-8"), (SITE / "index.html").read_text(encoding="utf-8")
    filled = set(re.findall(r'card\("(c-[\w-]+)"', js))
    placed = set(re.findall(r'<figure[^>]* id="(c-[\w-]+)"', html))
    assert filled - placed == set(), "cards with no figure"
    assert placed - filled - {"c-explorer"} <= set(re.findall(r'\$\("(c-[\w-]+)"\)', js)), "figures nobody fills"


def test_both_pages_start_at_the_same_evidence_grade():
    """ADR 0038: one default for the evidence filter, set in common.js and used by both pages."""
    assert 'const DEFAULT_GRADE = "claimed";' in (SITE / "common.js").read_text(encoding="utf-8")
    for own in ("app.js", "explore.js"):
        js = (SITE / own).read_text(encoding="utf-8")
        assert "DEFAULT_GRADE" in js and 'grade: "confirmed"' not in js and '.value = "confirmed"' not in js, own


def test_explorer_popover_and_graph_filter_sync():
    """Clicking a data-model box (.mm-node) keeps its popover open, and top filters rebuild the knowledge graph."""
    js = (SITE / "explore.js").read_text(encoding="utf-8")
    assert '.closest(".mm-node")' in js and '.closest(".node")' not in js
    assert "syncGraph();" in js
    assert 'dims: ["ai_role", "ai"]' in js


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
@pytest.mark.parametrize("script", sorted(SITE.glob("*.js")), ids=lambda p: p.name)
def test_every_js_file_parses(script):
    """Every JavaScript file under site/ parses cleanly with Node.js."""
    r = subprocess.run(["node", "--check", str(script)], capture_output=True, text=True)
    assert r.returncode == 0, f"{script.name}: {r.stderr[:500]}"


def test_no_unsafe_innerhtml_in_site_scripts():
    """All data strings are inserted via textContent / DOM nodes, never innerHTML."""
    for script in sorted(SITE.glob("*.js")):
        js = script.read_text(encoding="utf-8")
        assert ".innerHTML" not in js, f"{script.name} uses innerHTML"


def test_dashboard_aria_tabs_and_panels():
    """The dashboard organises its views into accessible ARIA tabs with matching panels."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    assert 'role="tablist"' in html
    tabs = re.findall(r'role="tab"[^>]*id="(tab-[\w-]+)"[^>]*aria-controls="(panel-[\w-]+)"', html)
    panels = set(re.findall(r'role="tabpanel"[^>]*id="(panel-[\w-]+)"', html))
    expected = {"panel-graph", "panel-threats", "panel-ai", "panel-attacks", "panel-ask"}
    assert len(tabs) == 5, tabs
    assert {ctrl for _, ctrl in tabs} == panels == expected
    assert 'id="c-highlights"' in html


def test_common_has_shared_claim_loaders_and_space_wakeup():
    """Static claim shard helpers and Hugging Face Space wake-up controls live in common.js."""
    common = (SITE / "common.js").read_text(encoding="utf-8")
    app = (SITE / "app.js").read_text(encoding="utf-8")
    explore = (SITE / "explore.js").read_text(encoding="utf-8")
    for symbol in ("function claimShard(", "async function loadStaticAttackClaims(", "async function loadStaticEntityClaims(", "const SpaceWake =", "huggingface.co/api/spaces/"):
        assert symbol in common, f"missing {symbol} in common.js"
    assert "function claimShard(" not in app, "claimShard should not be duplicated in app.js"
    assert "renderAttackClaims(" in app and "renderAttackClaims(" in explore
    assert "loadStaticEntityClaims(" in explore
    assert "SpaceWake." in app and "SpaceWake." in explore


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_js_claim_shard_matches_python():
    """The FNV-1a 32-bit claimShard helper in common.js matches cyberkg.views.claim_shard."""
    from cyberkg.views import CLAIM_SHARDS, claim_shard

    common = (SITE / "common.js").read_text(encoding="utf-8")
    fn = re.search(r"function claimShard\([^)]*\)\s*\{[^}]+\}", common).group(0)
    samples = ["attack/a-1", "attack/2026-07-huggingface-swarm", "attack/lockbit-hospital-de", "attack/0000"]
    node_code = fn + "\n" + "\n".join(f"console.log(claimShard({s!r}, {CLAIM_SHARDS}));" for s in samples)
    r = subprocess.run(["node", "-e", node_code], capture_output=True, text=True, check=True)
    got = r.stdout.strip().splitlines()
    assert got == [claim_shard(s) for s in samples]


def test_graphview_clickable_edge_provenance():
    """Edges in graphview.js are clickable and wired to edge provenance in explore.js."""
    gv = (SITE / "graphview.js").read_text(encoding="utf-8")
    explore = (SITE / "explore.js").read_text(encoding="utf-8")
    for marker in ("onSelectEdge", "selectEdge(", "_edgeEvents(", "gv-edge-hit"):
        assert marker in gv, f"missing {marker} in graphview.js"
    assert "onSelectEdge:" in explore and "async function edgePanel(" in explore


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_space_wakeup_derives_hf_api_url():
    """SpaceWake.info() derives the Hugging Face Spaces runtime API URL from CFG.sparql / CFG.askPage."""
    common = (SITE / "common.js").read_text(encoding="utf-8")
    harness = (
        "globalThis.window = { CYBERKG: { sparql: 'https://htafer-cyberattack-graph.hf.space/sparql', askPage: 'https://htafer-cyberattack-graph.hf.space/#ask' } };\n"
        "globalThis.document = { getElementById: () => null };\n"
        "globalThis.location = { origin: 'https://taferh.github.io' };\n"
        + common
        + "\nconsole.log(JSON.stringify(SpaceWake.info()));\n"
    )
    r = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=True)
    import json
    info = json.loads(r.stdout.strip())
    assert info["api"] == "https://huggingface.co/api/spaces/htafer/cyberattack-graph"
    assert info["origin"] == "https://htafer-cyberattack-graph.hf.space"
    assert info["repo"] == "htafer/cyberattack-graph"


def test_dashboard_cq4_and_cq11_cards():
    """CQ4 (high-EPSS non-KEV watch) and CQ11 (entry points) cards are placed in index.html and rendered in app.js."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    js = (SITE / "app.js").read_text(encoding="utf-8")
    for cid in ("c-epss-watch", "c-entry"):
        assert f'id="{cid}"' in html, f"{cid} missing in index.html"
        assert f'card("{cid}"' in js, f"{cid} not rendered via card() in app.js"
    assert "epssBars(" in js


def test_dashboard_progressive_disclosure_and_more_filters():
    """Secondary charts are tucked inside <details class='more-views'> and secondary filters behind #f-more-btn."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    js = (SITE / "app.js").read_text(encoding="utf-8")
    assert len(re.findall(r'<details class="more-views">', html)) >= 3
    assert 'class="caveat-inline"' in html
    assert 'id="f-more-btn"' in html
    assert 'aria-expanded="false"' in html
    assert 'id="f-more-badge"' in html
    assert 'id="f-more-panel"' in html
    assert "hl-cards" not in js and "hl-cards" not in html
    for fid in ("f-region", "f-from", "f-to", "f-sector", "f-country", "f-type", "f-group", "f-grade", "f-named", "f-reset"):
        assert f'id="{fid}"' in html, f"filter {fid} missing"
    for pid in ("p-who", "p-patch", "p-speed", "p-groups", "p-ai", "p-campaigns", "p-confirm"):
        assert f'id="{pid}"' in html, f"graph path {pid} missing"


def test_dashboard_line_chart_and_daily_footer():
    """Monthly trend uses an SVG line chart (lineSeries) and the footer reflects daily refresh."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    js = (SITE / "app.js").read_text(encoding="utf-8")
    assert "function lineSeries(" in js
    assert "lineSeries(b, series)" in js
    assert 'el("svg:path", { class: "line"' in js
    assert "refreshed daily" in html
    assert "refreshed weekly" not in html

