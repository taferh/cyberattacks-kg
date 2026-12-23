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
