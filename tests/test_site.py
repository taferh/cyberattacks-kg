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
    common = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js"))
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
    """Monthly trend uses an SVG line chart (lineSeries) from charts.js and the footer reflects daily refresh."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    charts_js = (SITE / "charts.js").read_text(encoding="utf-8")
    app_js = (SITE / "app.js").read_text(encoding="utf-8")
    combined = charts_js + "\n" + app_js
    assert "function lineSeries(" in combined
    assert "lineSeries(b, series)" in app_js
    assert 'el("svg:path", { class: "line"' in combined
    assert "refreshed daily" in html
    assert "refreshed weekly" not in html


def test_explore_loads_actiongraph_and_keeps_ids():
    """explore.html loads actiongraph.js before explore.js and preserves all existing DOM IDs plus #gv-action-strip."""
    html = (SITE / "explore.html").read_text(encoding="utf-8")
    assert html.index('src="graphview.js"') < html.index('src="actiongraph.js"') < html.index('src="explore.js"')
    for eid in ("gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-list", "model", "builder", "view", "query", "claims", "detail"):
        assert f'id="{eid}"' in html, f"missing id={eid} in explore.html"


def test_dashboard_highlight_stories_link_to_playbooks():
    """Dashboard Tab 1 highlight stories deep-link directly into the guided DevSecOps playbooks."""
    js = (SITE / "app.js").read_text(encoding="utf-8")
    assert 'explore.html#playbook=vuln&cve=' in js
    assert 'explore.html#playbook=exposure&sector=' in js
    assert '"explore.html#playbook=ai"' in js


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_actiongraph_end_to_end_playbooks_dom_smoke(tmp_path):
    """End-to-end Node.js DOM smoke test exercising ActionGraph across all 4 playbooks, multi-hop highlighting,
    mitigation ranking, clickable edge provenance, and switching to Free Graph."""
    harness = r"""
"use strict";

// Minimal DOM & SVG shim for headless Node.js smoke testing
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}

class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag;
    this.ns = ns;
    this._attrs = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this.style = {};
    this.dataset = {};
    this.classList = new ClassList(this);
    this._text = "";
    this.hidden = false;
    this.value = "";
    this.clientWidth = 1000;
  }
  get textContent() {
    if (this.children.length) return this.children.map((c) => c.textContent).join("");
    return this._text;
  }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  append(...nodes) {
    for (const n of nodes) {
      if (n === undefined) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) return n.classList.contains(sel.slice(1));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest(sel) {
    let cur = this;
    const parts = sel.split(",").map((s) => s.trim());
    while (cur) {
      for (const p of parts) if (p.startsWith(".") && cur.classList.contains(p.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  focus() {}
  scrollIntoView() {}
}

globalThis.Node = FakeNode;
const ELEMENTS = new Map();
for (const id of ["gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-list", "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims"]) {
  const n = new FakeNode("div");
  n.setAttribute("id", id);
  if (id === "gv-list") { const d = new FakeNode("div"); n.append(d); }
  ELEMENTS.set(id, n);
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: () => {} };
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });

// Minimal d3-force stub for Free Graph mode switch check
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    let alpha = 0;
    const forces = new Map();
    const sim = {
      force: (name, fn) => {
        if (fn !== undefined) { forces.set(name, fn); return sim; }
        return forces.get(name) || fakeForce();
      },
      alphaDecay: () => sim,
      on: () => sim,
      stop: () => sim,
      restart: () => sim,
      nodes: () => sim,
      alpha: (v) => (v === undefined ? alpha : (alpha = v, sim)),
      alphaMin: () => 0.01,
      tick: () => { alpha = 0; },
    };
    return sim;
  },
  forceLink: fakeForce,
  forceManyBody: fakeForce,
  forceCollide: fakeForce,
  forceX: fakeForce,
  forceY: fakeForce,
};
"""
    scripts = []
    for name in ("common.js", "graph.js", "graphview.js", "actiongraph.js"):
        scripts.append((SITE / name).read_text(encoding="utf-8"))
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    assert explore_src.rstrip().endswith("main();")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    test_driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };

  // Seed synthetic graph data covering all 4 playbooks
  D = {
    lo: 2020,
    hi: 2026,
    meta: { attacks: 5, first_date: "2024-01-10", last_date: "2026-12-20", generated: "2026-12-29T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "sector/finance": { name: "Finance" },
      "group/alpha": { name: "AlphaLock" },
      "group/beta": { name: "BetaSpider" },
      "group/gamma": { name: "GammaCrew" },
      "group/openai": { name: "OpenAI" },
      "entry-point/stolen-credentials": { name: "Stolen credentials" },
      "attack-type/encryption": { name: "Encryption" },
      "ai-role/weapon": { name: "Weapon" },
      "ai-role/unsanctioned-agent": { name: "Unsanctioned AI agent" },
      "ai-role/surface": { name: "Surface" },
      "technique/aml-t0051": { name: "Prompt Injection", extra: "AML.T0051" },
    },
    ent: {
      groups: {
        "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-2024-1111": "attributed" }, techniques: ["technique/t1190", "technique/t1078"], software: [] },
        "group/beta": { name: "BetaSpider", cves: { "vuln/cve-2024-1111": "claimed", "vuln/cve-2024-2222": "attributed" }, techniques: ["technique/t1078"], software: [] },
        "group/gamma": { name: "GammaCrew", cves: {}, techniques: ["technique/t1059"], software: [] },
        "group/openai": { name: "OpenAI", cves: {}, techniques: [], software: [] },
      },
      vulns: {
        "vuln/cve-2024-1111": { cve: "CVE-2024-1111", name: "Edge VPN RCE", vendor: "AcmeNet", product: "EdgeVPN", category: "product-category/vpn", cvss: 9.8, severity: "CRITICAL", epss: 0.94, epss_pct: 0.99, published: "2024-02-01", kev: "2024-02-10", ransomware: true, automatable: true, cwe: ["weakness/cwe-78"] },
        "vuln/cve-2024-2222": { cve: "CVE-2024-2222", name: "Mail Auth Bypass", vendor: "MailCorp", product: "MailGate", category: "product-category/email", cvss: 8.1, severity: "HIGH", epss: 0.55, epss_pct: 0.92, published: "2024-03-01", kev: null, ransomware: false, cwe: [] },
      },
      techniques: {
        "technique/t1190": { id: "T1190", name: "Exploit Public-Facing Application", tactics: ["initial-access"], mitigations: ["mitigation/m1048", "mitigation/m1032"] },
        "technique/t1078": { id: "T1078", name: "Valid Accounts", tactics: ["initial-access"], mitigations: ["mitigation/m1032"] },
        "technique/t1059": { id: "T1059", name: "Command and Scripting Interpreter", tactics: ["execution"], mitigations: ["mitigation/m1048"] },
        "technique/aml-t0051": { id: "AML.T0051", name: "Prompt Injection", tactics: ["initial-access"], mitigations: [] },
      },
      mitigations: {
        "mitigation/m1032": { id: "M1032", name: "Multi-Factor Authentication" },
        "mitigation/m1048": { id: "M1048", name: "Application Isolation and Sandboxing" },
      },
      campaigns: {
        "campaign/c0001": { id: "C0001", name: "EdgeVPN Wave", first: "2024-02", last: "2024-05", groups: ["group/alpha"], cves: { "vuln/cve-2024-1111": "attributed" } },
        "campaign/c0068": { id: "C0068", name: "Hugging Face Agent Intrusion Campaign", first: "2026-06-01", last: "2026-07-01" },
      },
      weaknesses: { "weakness/cwe-78": "OS Command Injection" },
      categories: { "product-category/vpn": "VPN and remote access", "product-category/email": "Email server" },
      software: {},
    },
    entClaims: {
      entities: {
        "campaign/c0068": [{ p: "usesTechnique", o: "technique/t1190", g: "attributed", oname: "Exploit Public-Facing Application" }],
      },
    },
    rows: [
      { id: "attack/1", date: "2026-11-10", victim: "St Mary Hospital", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "GB", groups: ["group/alpha"], vulns: ["vuln/cve-2024-1111"], vulns_inferred: [], techniques: ["technique/t1190"], entry: ["entry-point/stolen-credentials"], types: ["attack-type/encryption"], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2026-11-22", victim: "North Clinic", named: true, victim_grade: "claimed", sector: "sector/healthcare", country: "DE", groups: ["group/beta"], vulns: [], vulns_inferred: ["vuln/cve-2024-1111"], techniques: ["technique/t1078"], entry: ["entry-point/stolen-credentials"], types: ["attack-type/encryption"], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/3", date: "2026-12-01", victim: "FinBank AI Desk", named: true, victim_grade: "attributed", ai_grade: "attributed", sector: "sector/finance", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: ["technique/aml-t0051"], entry: [], types: ["attack-type/encryption"], campaigns: [], ai_roles: ["ai-role/surface"], swarm: [], source_kinds: [] },
      { id: "attack/4", date: "2026-12-05", victim: "MedAI Labs", named: true, victim_grade: "confirmed", ai_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/gamma"], vulns: [], vulns_inferred: [], techniques: ["technique/t1059"], entry: [], types: ["attack-type/encryption"], campaigns: [], ai_roles: ["ai-role/weapon"], swarm: [], source_kinds: [] },
      { id: "attack/5", date: "2026-07-09", victim: "Hugging Face", named: true, victim_grade: "confirmed", ai_grade: "confirmed", sector: "sector/technology", country: "US", groups: ["group/openai"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: ["ai-role/unsanctioned-agent"], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2020; S.to = 2026; S.grade = "claimed"; S.region = "";
  KG.build(D.ent, topSelection(), D.entClaims);

  // 1. Default Exposure Brief playbook
  drawGraph();
  assert(KG_UI.mode === "action" && KG_UI.playbook === "exposure", "starts in Actionable Flow -> Exposure Brief");
  assert(AGVIEW.columns.length === 5, "Exposure Brief has 5 columns, got " + AGVIEW.columns.length);
  const mitCol = AGVIEW.columns[4].nodes;
  assert(mitCol[0].key === "mitigation/m1032", "M1032 ranked #1 mitigation (blocks more groups)");
  assert(mitCol[0].sub === "blocks 2/3 groups", "M1032 sub-label says blocks 2/3 groups, got " + mitCol[0].sub);
  assert($("gv-action-strip").children.length === 3, "Action summary strip shows 3 takeaway chips");

  // 2. Node-click multi-hop path highlighting & Action Brief
  const mitNode = AGVIEW.nodes.get("mitigation|mitigation/m1032");
  mitNode.g.dispatch("click");
  assert(mitNode.g.classList.contains("sel"), "Clicked mitigation is selected");
  assert(AGVIEW.nodes.get("group|group/alpha").g.classList.contains("on"), "Upstream AlphaLock highlighted");
  assert(AGVIEW.nodes.get("group|group/beta").g.classList.contains("on"), "Upstream BetaSpider highlighted");
  assert(AGVIEW.nodes.get("group|group/gamma").g.classList.contains("dim"), "Unrelated GammaCrew dimmed");
  const panelText = $("gv-panel").textContent;
  assert(panelText.includes("Action: deploy M1032"), "Action Brief shows concrete mitigation takeaway");
  assert(panelText.includes("Inspect in Free Graph"), "Action Brief offers Inspect in Free Graph button");

  // 3. Edge-click provenance callback
  const firstEdge = [...AGVIEW.edges.values()].find((e) => e.rel === "exploits");
  assert(firstEdge && firstEdge.hit.getAttribute("stroke-width") === "14", "Edge has 14px clickable hit path");
  firstEdge.g.dispatch("click");
  await new Promise((r) => setTimeout(r, 10));
  assert(firstEdge.g.classList.contains("sel"), "Clicked edge is marked selected");
  assert($("gv-panel").textContent.includes("Link provenance"), "Edge click opens link provenance panel");

  // 4. Playbook 2: Vulnerability Blast Radius
  KG_UI.playbook = "vuln";
  renderActionFlow();
  assert(AGVIEW.columns.length === 4, "Vuln Blast Radius has 4 columns");
  assert(AGVIEW.columns[1].nodes[0].key === "vuln/cve-2024-1111", "Pre-seeded with highest-impact CVE");
  assert(AGVIEW.columns[1].nodes[0].sub.includes("KEV (9d)"), "CVE card shows days-to-KEV patch window");

  // 5. Playbook 3: AI Attack Surface
  KG_UI.playbook = "ai";
  renderActionFlow();
  assert(AGVIEW.columns.length === 4, "AI Attack Surface has 4 columns");
  assert(AGVIEW.columns[1].nodes.some((n) => n.label.includes("AML.T0051")), "ATLAS technique surfaced in Col 2");
  const incNode = AGVIEW.columns[3].nodes[0];
  assert(incNode.kind === "attack", "Col 4 holds clickable real AI incident nodes");
  incNode.g.dispatch("click");
  await new Promise((r) => setTimeout(r, 10));
  assert($("gv-panel").textContent.includes("Open full provenance drawer"), "Clicking AI incident renders provenance panel");

  // 6. Playbook 4: Find Connection (with auto-seeded presets, no duplicate "AI AI ", and Hugging Face / OpenAI paths)
  KG_UI.playbook = "connect";
  KG_UI.connectFrom = null; KG_UI.connectTo = null;
  renderActionFlow();
  assert(CURRENT_PB.presets.length >= 2, "Dynamic connection presets computed from live data");
  assert(CURRENT_PB.presets.every((p) => !p.label.includes("AI AI ")), "No duplicate AI AI prefix in presets");
  assert(AGVIEW.columns.length >= 2 && AGVIEW.edges.size >= 1, "Find Connection renders left-to-right path columns immediately");

  // 6b. Unsanctioned AI agent -> Hugging Face Agent Intrusion Campaign
  KG_UI.connectFrom = { kind: "ai_role", key: "ai-role/unsanctioned-agent" };
  KG_UI.connectTo = { kind: "mcampaign", key: "campaign/c0068" };
  renderActionFlow();
  assert(AGVIEW.columns.length >= 2 && AGVIEW.edges.size >= 1, "Unsanctioned AI agent connects to Hugging Face Agent Intrusion Campaign");
  assert(attacksForEntity("mcampaign", "campaign/c0068").some((r) => r.victim === "Hugging Face"), "Campaign links to Hugging Face attack row");

  // 6c. OpenAI -> Hugging Face (group -> victim)
  KG_UI.connectFrom = { kind: "group", key: "group/openai" };
  KG_UI.connectTo = { kind: "victim", key: "Hugging Face" };
  renderActionFlow();
  assert(AGVIEW.columns.length === 2 && AGVIEW.edges.size >= 1, "OpenAI connects directly to Hugging Face victim");
  const oaiEdge = [...AGVIEW.edges.values()][0];
  oaiEdge.g.dispatch("click");
  await new Promise((r) => setTimeout(r, 10));
  assert($("gv-panel").textContent.includes("Hugging Face"), "Edge provenance panel surfaces Hugging Face attack");

  // 6d. Empty path result never renders literal "null"
  KG_UI.connectFrom = { kind: "group", key: "group/openai" };
  KG_UI.connectTo = { kind: "vuln", key: "vuln/cve-2024-2222" };
  renderActionFlow();
  assert(!$("gv-panel").textContent.includes("null"), "Empty Find Connection brief must not render literal null, got: " + $("gv-panel").textContent);

  // 7. Mode toggle to Free Graph (d3-force)
  setGraphMode("free", { focus: { kind: "group", key: "group/alpha" } });
  assert(KG_UI.mode === "free", "Switched to Free Graph mode");
  assert(GV_ACTION_HOST.hidden === true && GV_FREE_HOST.hidden === false, "Canvas hosts swapped cleanly");
  assert($("gv-action-strip").hidden === true, "Action strip hidden in Free Graph mode");
  assert(GVIEW.nodes.has("group|group/alpha"), "Free Graph focused on requested node");

  console.log("ALL_PLAYBOOKS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "actiongraph_smoke.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + test_driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Smoke test failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "ALL_PLAYBOOKS_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_current_month_shown_in_dashboard_and_explorer(tmp_path):
    """Dashboard #c-month extends its solid line and shaded area through the current calendar month (even with
    0 attacks so far), and Explorer shows every month through the current month without truncating at 50."""
    shim = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.checked = false; this.clientWidth = 560;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  append(...nodes) {
    for (const n of nodes) {
      if (n === undefined) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) {
        const classes = sel.slice(1).split(".").filter(Boolean);
        return classes.every((c) => n.classList.contains(c));
      }
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  focus() {}
  scrollIntoView() {}
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
for (const id of [
  "c-highlights", "c-month", "c-map", "filters", "f-from", "f-to", "f-sector", "f-country",
  "f-type", "f-group", "f-grade", "f-named", "f-region", "tip", "detail", "detail-body",
  "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
]) {
  const n = new FakeNode("div");
  n.setAttribute("id", id);
  if (id === "query") n.append(new FakeNode("div"));
  ELEMENTS.set(id, n);
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/index.html", href: "https://example.test/index.html", origin: "https://example.test" };
globalThis.history = { replaceState: () => {} };
globalThis.innerWidth = 1280;
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
"""
    common_js = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js"))
    app_src = (SITE / "app.js").read_text(encoding="utf-8")
    assert app_src.rstrip().endswith("main();")
    app_driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const sampleRows = [
    { id: "attack/1", date: "2020-01-15", date_kind: "attack", victim: "A", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/2", date: "2026-11-10", date_kind: "attack", victim: "B", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/3", date: "2026-12-20", date_kind: "attack", victim: "C", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
  ];
  // 1. Mid-December 2026 with attacks in 2026-12
  globalThis.CYBERKG_NOW = "2026-12-30T12:00:00Z";
  DATA = {
    meta: { attacks: 3, first_date: "2020-01-15", last_date: "2026-12-20", generated: "2026-12-30T10:00:00Z" },
    dict: { "sector/healthcare": { name: "Healthcare" } },
    campaigns: [],
    rows: sampleRows,
  };
  VIEW = sampleRows; VIEW_ALL = sampleRows;
  $("f-from").value = "2020"; $("f-to").value = "2026"; $("f-grade").value = "claimed";
  renderGraphTab();

  const cm = $("c-month");
  const marks = cm.querySelectorAll(".mark");
  assert(marks.length === 84, "Expected 84 marks, got " + marks.length);
  assert(cm.querySelectorAll(".line.partial").length === 0, "No .line.partial segment expected");
  const lastCircle = marks[83].querySelector(".pt.partial");
  assert(lastCircle, "84th mark should have .pt.partial");
  const lastCx = Number(lastCircle.getAttribute("cx")).toFixed(1);
  const lineD = cm.querySelector(".line").getAttribute("d");
  const areaD = cm.querySelector(".area").getAttribute("d");
  assert(lineD.includes(`L${lastCx},`), `Solid line ${lineD.slice(-40)} should reach x=${lastCx}`);
  assert(areaD.includes(`L${lastCx},`), `Shaded area ${areaD.slice(-40)} should reach x=${lastCx}`);
  assert(marks[83].getAttribute("aria-label").startsWith("December 2026, so far:"), "84th aria-label: " + marks[83].getAttribute("aria-label"));

  const toggleBtn = cm.querySelector("button");
  assert(toggleBtn && toggleBtn.textContent === "Table", "Table toggle button missing");
  toggleBtn.dispatch("click");
  const trs = cm.querySelector("tbody").querySelectorAll("tr");
  assert(trs.length === 84, "Expected 84 table rows, got " + trs.length);
  assert(trs[0].querySelector("td").textContent === "2026-12 (so far)", "First table row should be 2026-12 (so far), got " + trs[0].querySelector("td").textContent);

  // 2. Turn of month: January 2027 with 0 attacks so far (last_date still 2026-12-30)
  globalThis.CYBERKG_NOW = "2027-01-02T08:00:00Z";
  DATA.meta.last_date = "2026-12-30";
  DATA.meta.generated = "2027-01-02T08:00:00Z";
  $("f-to").value = "2027";
  renderGraphTab();

  const marks2 = $("c-month").querySelectorAll(".mark");
  assert(marks2.length === 85, "Expected 85 marks at turn of month, got " + marks2.length);
  assert(marks2[83].getAttribute("aria-label").startsWith("December 2026:"), "Dec 2026 should now be finished: " + marks2[83].getAttribute("aria-label"));
  assert(!marks2[83].querySelector(".pt.partial"), "Dec 2026 should not be .pt.partial");
  assert(marks2[84].getAttribute("aria-label") === "January 2027, so far: 0 attacks", "85th mark wrong: " + marks2[84].getAttribute("aria-label"));
  assert(marks2[84].querySelector(".pt.partial"), "Jan 2027 should be .pt.partial");
  console.log("DASHBOARD_MONTH_OK");
})();
"""
    app_bundle = tmp_path / "dashboard_month_smoke.js"
    app_bundle.write_text(shim + "\n" + common_js + "\n" + app_src.rstrip()[:-len("main();")] + "\n" + app_driver, encoding="utf-8")
    r_app = subprocess.run(["node", str(app_bundle)], capture_output=True, text=True)
    assert r_app.returncode == 0, f"Dashboard month smoke failed:\nSTDOUT: {r_app.stdout}\nSTDERR: {r_app.stderr}"
    assert "DASHBOARD_MONTH_OK" in r_app.stdout

    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    assert explore_src.rstrip().endswith("main();")
    explore_driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  globalThis.CYBERKG_NOW = "2027-01-02T08:00:00Z";
  D = {
    lo: 2020,
    hi: 2027,
    meta: { attacks: 2, first_date: "2020-01-15", last_date: "2026-12-30", generated: "2027-01-02T08:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: { "group/alpha": { name: "AlphaLock" }, "sector/healthcare": { name: "Healthcare" } },
    ent: { groups: {}, techniques: {}, vulns: {}, mitigations: {}, campaigns: {}, weaknesses: {}, categories: {}, software: {} },
    rows: [
      { id: "attack/1", date: "2020-01-15", victim: "A", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2026-12-30", victim: "B", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2020; S.to = 2027; S.grade = "claimed"; S.region = ""; S.narrow = [];

  // 1. Month Table view: all 85 rows shown, ending with 2027-01 (so far) with 0 attacks, no Show pagination button
  setRow("month");
  const tbody = $("view").querySelector("tbody");
  const trs = tbody.querySelectorAll("tr");
  assert(trs.length === 85, "Expected 85 month rows in Explorer table, got " + trs.length);
  const lastRowTds = trs[84].querySelectorAll("td");
  assert(lastRowTds[0].textContent === "2027-01 (so far)", "Last table row label: " + lastRowTds[0].textContent);
  assert(lastRowTds[1].textContent === "0", "Last table row attacks should be 0, got " + lastRowTds[1].textContent);
  assert(!$("view").querySelectorAll("button").some((b) => b.textContent.startsWith("Show ")), "No Show pagination button expected for month table");

  // 2. Month Chart view: all 85 bars, last labeled 2027-01 (so far)
  S.layout = "chart";
  update();
  const marks = $("view").querySelectorAll(".mark");
  assert(marks.length === 85, "Expected 85 bars in Explorer chart, got " + marks.length);
  assert(marks[84].getAttribute("aria-label") === "2027-01 (so far): 0 attacks", "Last bar aria-label: " + marks[84].getAttribute("aria-label"));

  // 3. Cross-table group x month: 12 trailing month columns ending with 2027-01 (so far)
  S.row = "group"; S.cols = ["month"]; S.layout = "cross";
  update();
  const ths = $("view").querySelector("thead").querySelectorAll("th");
  assert(ths.length === 13, "Expected 1 rowhead + 12 month columns, got " + ths.length);
  assert(ths[12].textContent === "2027-01 (so far)", "Last cross-table col should be 2027-01 (so far), got " + ths[12].textContent);
  assert(ths[1].textContent === "2026-02", "First cross-table col should be 2026-02, got " + ths[1].textContent);
  console.log("EXPLORER_MONTH_OK");
})();
"""
    explore_bundle = tmp_path / "explorer_month_smoke.js"
    explore_bundle.write_text(shim + "\n" + common_js + "\n" + explore_src.rstrip()[:-len("main();")] + "\n" + explore_driver, encoding="utf-8")
    r_exp = subprocess.run(["node", str(explore_bundle)], capture_output=True, text=True)
    assert r_exp.returncode == 0, f"Explorer month smoke failed:\nSTDOUT: {r_exp.stdout}\nSTDERR: {r_exp.stderr}"
    assert "EXPLORER_MONTH_OK" in r_exp.stdout


def test_dashboard_inline_why_proof_chains():
    """Dashboard tables c-patch and c-groups-in expose expandable 3-hop Why? proofs and deep links to Graph Workspace."""
    js = (SITE / "app.js").read_text(encoding="utf-8")
    for token in (
        "function renderInlineProofChain(",
        "function expandableProofTable(",
        "Why? (3 hops)",
        "explore.html#ws=dossiers&e=",
        "explore.html#ws=paths&from=",
        "explore.html#ws=builder",
    ):
        assert token in js, f"Missing {token!r} in site/app.js"
    html = (SITE / "explore.html").read_text(encoding="utf-8")
    for token in ("tab-ws-dossiers", "tab-ws-paths", "tab-ws-builder", "tab-ws-canvas", "panel-ws-dossiers", "panel-ws-paths", "panel-ws-builder", "panel-ws-canvas"):
        assert f'id="{token}"' in html, f"Missing #{token} in site/explore.html"
    assert html.index('src="workspace.js"') < html.index('src="explore.js"')


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_workspace_dossiers_pathfinder_and_visual_sparql_dom_smoke(tmp_path):
    """End-to-end Node.js DOM smoke test for workspace.js: 360° dossiers (rebrandOf, CVE timeline, conflict ledger),
    multi-hop BFS path finder (multi-route, claimed vs attributed, swap verb reversal, honest no-path frontier skipping
    taxonomy hubs), and SHACL-guided visual SPARQL builder (ADR 0020 GRAPH ?claim vs naive union leak detection,
    angle-bracket IRIs with no slashes in prefixed names, and Trace path handoff)."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.checked = false; this.clientWidth = 900;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "aria-selected") this._attrs["aria-selected"] = String(v);
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) {
        const classes = sel.slice(1).split(".").filter(Boolean);
        return classes.every((c) => n.classList.contains(c));
      }
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  focus() {}
  scrollIntoView() {}
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1"], ["paths", "2"], ["builder", "3"], ["canvas", "4"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "section");
}
makeEl("tip");
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
Object.defineProperty(globalThis, "navigator", { value: { clipboard: { writeText: async () => {} } }, configurable: true });
globalThis.CYBERKG_CONFIG = { sparql: "https://space.example/sparql" };
globalThis.SpaceWake = { wake: (opts) => opts && opts.onReady && opts.onReady() };
globalThis.fetch = async (url) => {
  if (String(url).includes("claims/attacks/")) {
    return { ok: true, json: async () => ({
      sources: { "src/a": { name: "Source A" }, "src/b": { name: "Source B" } },
      attacks: {
        "attack/conf1": {
          claims: [
            { p: "attackedBy", o: "Conti", g: "claimed", s: "src/a", q: "Conti leak post listed victim." },
            { p: "attackedBy", o: "BlackBasta", g: "attributed", s: "src/b", q: "Researcher attributed incident to Black Basta." },
          ],
        },
      },
    }) };
  }
  return { ok: false, status: 404, json: async () => ({}) };
};
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js", "workspace.js"))
    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const D = {
    meta: {
      attacks: 3, first_date: "2023-01-01", last_date: "2026-12-30",
      id_base: "https://taferh.github.io/cyberattack-dashboard/id/",
      vocab_base: "https://taferh.github.io/cyberattack-dashboard/vocab/",
    },
    dict: {
      "group/conti": { name: "Conti" },
      "group/blackbasta": { name: "BlackBasta" },
      "group/lockbit": { name: "LockBit" },
      "vuln/cve-2023-48022": { name: "CVE-2023-48022" },
      "vuln/cve-2023-34362": { name: "CVE-2023-34362" },
      "vuln/cve-2025-99999": { name: "CVE-2025-99999" },
      "package/pypi/ray": { name: "pypi/ray" },
      "package/gh/tj-actions": { name: "tj-actions/changed-files" },
      "technique/t1190": { name: "Exploit Public-Facing Application" },
      "technique/t1078": { name: "Valid Accounts" },
      "mitigation/m1051": { name: "Update Software" },
      "mitigation/m1026": { name: "Privileged Account Management" },
      "sector/healthcare": { name: "Healthcare" },
      "category/ci-cd": { name: "CI/CD" },
      "weakness/cwe-284": { name: "CWE-284" },
      "ai-role/unsanctioned-agent": { name: "Unsanctioned agent" },
    },
    ent: {
      groups: {
        "group/conti": { name: "Conti", first: "2020-01", last: "2022-05", cves: { "vuln/cve-2023-48022": "attributed" }, techniques: ["technique/t1190", "technique/t1078"], software: [], rebrand_of: [] },
        "group/blackbasta": { name: "BlackBasta", first: "2022-04", last: "2026-12", cves: { "vuln/cve-2023-48022": "claimed" }, techniques: ["technique/t1190", "technique/t1078"], software: [], rebrand_of: ["group/conti"] },
        "group/lockbit": { name: "LockBit", first: "2019-09", last: "2026-12", cves: { "vuln/cve-2023-34362": "confirmed" }, techniques: ["technique/t1190"], software: [], rebrand_of: [] },
      },
      vulns: {
        "vuln/cve-2023-48022": { cve: "CVE-2023-48022", cvss: 9.8, kev: "2023-12-01", published: "2023-11-15", vendor: "Anyscale", product: "Ray", category: "category/ci-cd", cwe: ["weakness/cwe-284"], packages: ["package/pypi/ray"] },
        "vuln/cve-2023-34362": { cve: "CVE-2023-34362", cvss: 9.8, kev: "2023-06-02", published: "2023-05-31", vendor: "Progress", product: "MOVEit", category: "category/ci-cd", cwe: [], packages: [] },
        "vuln/cve-2025-99999": { cve: "CVE-2025-99999", cvss: 8.5, kev: null, published: "2025-03-14", vendor: "tj-actions", product: "changed-files", category: "category/ci-cd", cwe: [], packages: ["package/gh/tj-actions"] },
      },
      packages: {
        "package/pypi/ray": { name: "ray", purl: "pkg:pypi/ray", ecosystem: "PyPI", vulns: ["vuln/cve-2023-48022"] },
        "package/gh/tj-actions": { name: "tj-actions/changed-files", purl: "pkg:github/tj-actions/changed-files", ecosystem: "GitHub Actions", vulns: ["vuln/cve-2025-99999"] },
      },
      techniques: {
        "technique/t1190": { name: "Exploit Public-Facing Application", tactics: ["initial-access"], mitigations: ["mitigation/m1051"] },
        "technique/t1078": { name: "Valid Accounts", tactics: ["initial-access"], mitigations: ["mitigation/m1026"] },
      },
      mitigations: {
        "mitigation/m1051": { id: "M1051", name: "Update Software" },
        "mitigation/m1026": { id: "M1026", name: "Privileged Account Management" },
      },
      campaigns: {},
      weaknesses: { "weakness/cwe-284": { name: "CWE-284" } },
      categories: { "category/ci-cd": { name: "CI/CD" } },
      software: {},
    },
    entClaims: {
      sources: { "src/misp": { name: "MISP Galaxy" } },
      entities: {
        "group/blackbasta": [{ p: "rebrandOf", o: "group/conti", g: "attributed", s: "src/misp", q: "Black Basta emerged as a Conti successor." }],
      },
    },
    rows: [
      { id: "attack/conf1", date: "2024-02-01", victim: "Mercy Health", named: true, victim_grade: "claimed", group_grade: "claimed", sector: "sector/healthcare", country: "US", groups: ["group/conti"], vulns: ["vuln/cve-2023-48022"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [], disputed: ["attackedBy"] },
      { id: "attack/ai1", date: "2025-05-01", victim: "AgentCo", named: true, victim_grade: "confirmed", group_grade: "attributed", sector: "sector/healthcare", country: "US", groups: ["group/blackbasta"], vulns: [], vulns_inferred: [], techniques: ["technique/t1078"], entry: [], types: [], campaigns: [], ai_roles: ["ai-role/unsanctioned-agent"], swarm: [], source_kinds: [], disputed: [] },
    ],
  };

  D.ent = KG.build(D.ent, D.rows, D.entClaims).ent;
  WS.init(D, () => D.rows);

  // 1. Tab 1: 360° Dossiers (rebrandOf lineage + Attack Claim Conflict Ledger)
  WS.openDossier("group", "group/conti");
  await new Promise((r) => setTimeout(r, 15));
  const dText = $("panel-ws-dossiers").textContent;
  assert(dText.includes("BlackBasta"), "Conti dossier shows rebrand successor BlackBasta");
  assert(dText.includes("Conflict"), "Dossier surfaces Attack Claim Conflict Ledger for disputed attack");

  WS.openDossier("vuln", "vuln/cve-2023-48022");
  const vText = $("panel-ws-dossiers").textContent;
  assert(vText.includes("2023-11-15") && vText.includes("2023-12-01"), "Vuln dossier shows published and KEV exploitation timeline");

  // 2. Tab 2: Multi-Hop Path Finder
  const rayToMit = WS.findPaths("package|package/pypi/ray", "mitigation|mitigation/m1051", 5, "speculative");
  assert(rayToMit.routes.length >= 1, "pypi/ray reaches M1051");
  assert(rayToMit.routes[0].length === 4, "Expected 4-hop ray->CVE->group->T1190->M1051, got " + rayToMit.routes[0].length);

  // Swap direction keeps plain-English verbs and never emits "← ... →"
  const rev = WS.findPaths("mitigation|mitigation/m1051", "package|package/pypi/ray", 5, "speculative");
  assert(rev.routes.length >= 1 && rev.routes[0].length === 4, "Reversed path still 4 hops");
  for (const st of rev.routes[0].steps) {
    const v = WS.verbFor(st.p, st.dir);
    assert(!v.includes("←") && !v.includes("→"), "Verb must be plain English without arrows: " + v);
  }

  // Conti -> Healthcare (2 hops via Mercy Health) respects claimed vs attributed floor
  const chClaimed = WS.findPaths("group|group/conti", "sector|sector/healthcare", 2, "claimed");
  const chAttr = WS.findPaths("group|group/conti", "sector|sector/healthcare", 2, "attributed");
  assert(chClaimed.routes.length >= 1, "Conti connects to Healthcare at claimed+");
  assert(chClaimed.routes[0].weakestGrade === "claimed", "Weakest hop is claimed");
  assert(chAttr.routes.length === 0 && chAttr.filteredOutCount > 0, "Attributed filter hides claimed path and reports filteredOutCount");

  // Honest graph boundary: isolated package tj-actions MUST NOT bridge to LockBit via shared category/ci-cd
  const iso = WS.findPaths("package|package/gh/tj-actions", "group|group/lockbit", 5, "speculative");
  assert(iso.routes.length === 0, "tj-actions must NOT bridge to LockBit through category/ci-cd taxonomy hub");
  assert(iso.frontier && iso.frontier.totalReachable >= 1, "Frontier reports reachable CVE neighbor");

  // 3. Tab 3: Visual Query Builder (SPARQL compiler & live evaluator)
  const qbp = WS._qbPresets();
  const notPreset = qbp.find((p) => p.id === "unexploited-osv-cves").spec;
  const notSql = WS.compileSparql(notPreset).sparql;
  assert(notSql.includes("FILTER NOT EXISTS"), "OSV unexploited preset emits FILTER NOT EXISTS");
  const notRes = WS.evaluateQuery(notPreset);
  assert(notRes.rows.some((r) => r.root && r.root.key === "package/gh/tj-actions"), "tj-actions matches unexploited OSV query");
  assert(!notRes.rows.some((r) => r.root && r.root.key === "package/pypi/ray"), "pypi/ray excluded because CVE-2023-48022 is exploited");

  // ADR 0020 GRAPH ?claim vs Naive Union leak detection
  const cveSpec = qbp.find((p) => p.id === "groups-exploiting-cves").spec;
  const namedSql = WS.compileSparql(cveSpec).sparql;
  const unionSql = WS.compileSparql({ ...cveSpec, sparqlMode: "union" }).sparql;
  const namedNoComments = namedSql.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
  const unionNoComments = unionSql.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
  assert(/GRAPH \?c\d+/.test(namedNoComments) && namedNoComments.includes("FILTER (?g"), "Named-graph SPARQL wraps hops in GRAPH ?cN + FILTER");
  assert(!/GRAPH \?c/.test(unionNoComments), "Naive union SPARQL omits GRAPH ?c");
  assert(!/cy:\w*\/|vocab:\w*\//.test(namedNoComments), "Prefixed local names must not contain slashes");

  const leakNamed = WS.evaluateQuery({ ...cveSpec, sparqlMode: "named-graphs", minGrade: "attributed" });
  const leakUnion = WS.evaluateQuery({ ...cveSpec, sparqlMode: "union", minGrade: "attributed" });
  assert(leakUnion.rows.length > leakNamed.rows.length, "Naive union leaks BlackBasta claimed CVE edge");
  assert(leakUnion.rows.some((r) => r.root && r.root.key === "group/blackbasta") && !leakNamed.rows.some((r) => r.root && r.root.key === "group/blackbasta"), "BlackBasta claimed CVE edge appears only in naive union mode");

  // OPTIONAL + sector cy:victim indirection
  const optSpec = qbp.find((p) => p.id === "conti-rebrand-attacks").spec;
  const optSql = WS.compileSparql(optSpec).sparql;
  assert(optSql.includes("OPTIONAL {") && optSql.includes("cy:victim") && optSql.includes("cy:sector"), "Emits OPTIONAL + cy:victim/cy:sector indirection");
  assert(optSql.includes("<https://taferh.github.io/cyberattack-dashboard/id/group/conti>"), "Uses angle-bracket IRI for group/conti");

  // Trace path -> handoff switches to Path Finder tab
  WS.openPaths({ kind: "group", key: "group/conti" }, { kind: "mitigation", key: "mitigation/m1051" });
  assert(WS._state.tab === "paths" && WS._state.pathFrom === "group|group/conti" && WS._state.pathTo === "mitigation|mitigation/m1051", "openPaths handoff sets tab and endpoints");

  console.log("WORKSPACE_SMOKE_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "workspace_smoke.js"
    bundle.write_text(harness + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Workspace smoke test failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "WORKSPACE_SMOKE_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_graphview_navigation_semantic_zoom_minimap_and_focus_node(tmp_path):
    """Verify Free Graph (GraphView) cursor-anchored zoom, semantic zoom 3-tier LOD (Clusters / Titles / Details),
    inline zoomed-in + Expand action pill, minimap dots + viewport rect sync, and Search-to-Focus without canvas reset."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.clientWidth = 1000;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  removeEventListener(ev, fn) { if (this.listeners[ev]) this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn); }
  setPointerCapture() {}
  getScreenCTM() { return { a: 1, d: 1, e: 0, f: 0 }; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 160, height: 100 }; }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, clientX: 0, clientY: 0, pointerId: 1, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest() { return null; }
}
globalThis.Node = FakeNode;
const TIP = new FakeNode("div");
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => (id === "tip" ? TIP : null),
  querySelector: () => null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.matchMedia = () => ({ matches: true });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = { _alpha: 0 };
    sim.force = (k, fn) => (fn === undefined ? forces.get(k) || fakeForce() : (forces.set(k, fn), sim));
    for (const m of ["alphaDecay", "on", "stop", "nodes", "tick", "restart"]) sim[m] = () => sim;
    sim.alpha = (v) => (v === undefined ? sim._alpha : sim);
    sim.alphaMin = () => 0.001;
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js", "graphview.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const ent = {
    groups: {
      "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-2024-1": "attributed" }, techniques: ["technique/t1190"] },
      "group/beta": { name: "BetaCrypt", cves: { "vuln/cve-2024-1": "claimed" }, techniques: [] },
    },
    vulns: { "vuln/cve-2024-1": { cve: "CVE-2024-1", cvss: 9.8, vendor: "Acme", product: "Edge" } },
    techniques: { "technique/t1190": { name: "Exploit Public-Facing Application", tactics: ["initial-access"], mitigations: ["mitigation/m1051"] } },
    mitigations: { "mitigation/m1051": { id: "M1051", name: "Update Software" } },
    campaigns: {}, weaknesses: {}, categories: {}, software: {},
  };
  const rows = [
    { id: "attack/1", date: "2026-01-10", victim: "HealthOne", named: true, victim_grade: "confirmed", group_grade: "attributed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-2024-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
  ];
  KG.build(ent, rows, null);

  const host = new FakeNode("div");
  const gv = new GraphView(host, { height: 600 });
  gv.focus("group", "group/alpha");
  assert(gv.nodes.size >= 3, "Expected focus graph with >= 3 nodes, got " + gv.nodes.size);

  // 1. Cursor-anchored zoom keeps world point beneath (300, 200) invariant
  const ax = 300, ay = 200;
  gv.view = { x: 40, y: -25, k: 1.0 };
  gv._transform();
  const wxBefore = (ax - gv.view.x) / gv.view.k;
  const wyBefore = (ay - gv.view.y) / gv.view.k;
  gv.zoom(1.5, { sx: ax, sy: ay }, { animate: false });
  const wxAfter = (ax - gv.view.x) / gv.view.k;
  const wyAfter = (ay - gv.view.y) / gv.view.k;
  assert(Math.abs(wxAfter - wxBefore) < 1e-6 && Math.abs(wyAfter - wyBefore) < 1e-6, "Cursor-anchored zoom shifted world point");

  // 2. Semantic Zoom 3-tier LOD: overview (<0.65), medium (1.0), detail (>=1.35)
  gv.view.k = 0.5;
  gv._transform();
  assert(gv.svg.getAttribute("data-lod") === "overview", "Expected overview LOD at k=0.5");
  assert(gv.svg.classList.contains("lod-overview"), "Expected lod-overview class");
  assert(gv.hudEl.textContent.includes("Clusters"), "HUD should read Clusters in overview: " + gv.hudEl.textContent);
  assert(gv.gClusters.querySelectorAll(".gv-cluster").length >= 2, "Expected family cluster pills in overview mode");

  gv.view.k = 1.0;
  gv._transform();
  assert(gv.svg.getAttribute("data-lod") === "medium", "Expected medium LOD at k=1.0");
  assert(gv.hudEl.textContent.includes("Titles"), "HUD should read Titles in medium: " + gv.hudEl.textContent);
  assert(gv.gClusters.children.length === 0, "Cluster pills cleared in medium mode");

  gv.view.k = 1.6;
  gv._transform();
  assert(gv.svg.getAttribute("data-lod") === "detail", "Expected detail LOD at k=1.6");
  assert(gv.hudEl.textContent.includes("Details"), "HUD should read Details in detail: " + gv.hudEl.textContent);

  // Clicking zoomed-in inline "+ Expand" pill expands an unexpanded node
  const cveId = gvId("vuln", "vuln/cve-2024-1");
  const cveNode = gv.nodes.get(cveId);
  assert(cveNode && !cveNode.expanded, "CVE node starts unexpanded");
  const actPill = cveNode.g.querySelector(".node-act");
  assert(actPill, "Node has zoomed-in action pill");
  const beforeCount = gv.nodes.size;
  actPill.dispatch("click");
  assert(cveNode.expanded === true && gv.nodes.size > beforeCount, "Clicking + Expand pill expanded CVE neighbors");

  // 3. Minimap sync & resetView
  assert(!gv.miniWrap.classList.contains("empty"), "Minimap visible when graph has nodes");
  const miniDots = gv.miniNodes.querySelectorAll(".gv-mini-dot");
  assert(miniDots.length === gv.nodes.size, "Minimap dots match visible nodes");
  const vpBefore = gv.miniVp.getAttribute("x") + "," + gv.miniVp.getAttribute("width");
  gv.view.x += 220; gv.view.k = 1.9; gv._transform();
  const vpAfter = gv.miniVp.getAttribute("x") + "," + gv.miniVp.getAttribute("width");
  assert(vpBefore !== vpAfter, "Minimap viewport rect updates on pan/zoom");
  gv.resetView();
  assert(gv._inView(), "resetView frames all nodes inside viewport");

  // 4. Search-to-Focus centers an existing node without wiping canvas
  const keptCount = gv.nodes.size;
  const ok = gv.focusNode(cveId, { animate: false });
  assert(ok === true, "focusNode returned true for existing node");
  assert(gv.nodes.size === keptCount, "focusNode preserved existing nodes on canvas");
  assert(gv.selected === cveId, "focusNode selected target node");
  const sx = cveNode.x * gv.view.k + gv.view.x;
  const sy = cveNode.y * gv.view.k + gv.view.y;
  assert(Math.abs(sx - gv.W / 2) < 1e-4 && Math.abs(sy - gv.H / 2) < 1e-4, "focusNode centered node at viewport center");

  console.log("GRAPHVIEW_NAV_OK");
})();
"""
    bundle = tmp_path / "graphview_nav_smoke.js"
    bundle.write_text(harness + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"GraphView nav smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "GRAPHVIEW_NAV_OK" in r.stdout


def test_free_mode_hash_and_pipeline_402_fallback():
    """#ws=canvas&mode=free routes directly into Free Graph, and pipeline.yml degrades gracefully on HTTP 402/quota."""
    js = (SITE / "explore.js").read_text(encoding="utf-8")
    assert 'if (preferFree && !params.get("path") && !params.get("e"))' in js
    assert 'setGraphMode("free");' in js

    wf = (SITE.parent / ".github" / "workflows" / "pipeline.yml").read_text(encoding="utf-8")
    assert "id: preflight" in wf
    assert "skip_news_fallback=true" in wf
    assert "PREFLIGHT_SKIP_NEWS" in wf
    assert "HTTP 402" in wf and "credits are depleted" in wf


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_graphview_disclosure_facets_layouts_redo_and_marquee(tmp_path):
    """Verify hover 1-hop preview, clickable +/- expand/collapse badges, inline family/grade facets,
    Force/Tree/Circular layout switching, Undo+Redo stack, and Shift-drag marquee multi-select + hideSelected()."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.clientWidth = 1000;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
  }
  removeAttribute(k) { delete this._attrs[k]; }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  removeEventListener(ev, fn) { if (this.listeners[ev]) this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn); }
  setPointerCapture() {}
  getScreenCTM() { return { a: 1, d: 1, e: 0, f: 0 }; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 160, height: 100 }; }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, clientX: 0, clientY: 0, pointerId: 1, shiftKey: false, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest() { return null; }
}
globalThis.Node = FakeNode;
const TIP = new FakeNode("div");
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => (id === "tip" ? TIP : null),
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.matchMedia = () => ({ matches: true });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = { _alpha: 0 };
    sim.force = (k, fn) => (fn === undefined ? forces.get(k) || fakeForce() : (forces.set(k, fn), sim));
    for (const m of ["alphaDecay", "on", "stop", "nodes", "tick", "restart"]) sim[m] = () => sim;
    sim.alpha = (v) => (v === undefined ? sim._alpha : sim);
    sim.alphaMin = () => 0.001;
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js", "graphview.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const ent = {
    groups: {
      "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-2024-1": "attributed" }, techniques: ["technique/t1190"] },
      "group/beta": { name: "BetaCrypt", cves: { "vuln/cve-2024-1": "claimed" }, techniques: [] },
    },
    vulns: { "vuln/cve-2024-1": { cve: "CVE-2024-1", cvss: 9.8, vendor: "Acme", product: "Edge" } },
    techniques: { "technique/t1190": { name: "Exploit Public-Facing Application", tactics: ["initial-access"], mitigations: ["mitigation/m1051"] } },
    mitigations: { "mitigation/m1051": { id: "M1051", name: "Update Software" } },
    campaigns: {}, weaknesses: {}, categories: {}, software: {},
  };
  const rows = [
    { id: "attack/1", date: "2026-01-10", victim: "HealthOne", named: true, victim_grade: "confirmed", group_grade: "attributed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-2024-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
  ];
  KG.build(ent, rows, null);

  let stateChanges = 0;
  const host = new FakeNode("div");
  const gv = new GraphView(host, { height: 600, onStateChange: () => { stateChanges++; } });
  gv.focus("group", "group/alpha");

  const alphaId = gvId("group", "group/alpha");
  const cveId = gvId("vuln", "vuln/cve-2024-1");
  const techId = gvId("technique", "technique/t1190");
  const betaId = gvId("group", "group/beta");
  const mitId = gvId("mitigation", "mitigation/m1051");

  // 1. Expand via clickable "+" badge on CVE node
  const cveNode = gv.nodes.get(cveId);
  const badge = cveNode.g.querySelector(".gv-badge");
  assert(badge && cveNode.badgeTxt.textContent === "+", "Unexpanded CVE node shows + badge");
  const nBeforeExpand = gv.nodes.size;
  badge.dispatch("click");
  assert(cveNode.expanded === true && gv.nodes.size > nBeforeExpand, "+ badge expanded CVE neighbors");
  assert(gv.nodes.has(betaId), "BetaCrypt added by expanding CVE");
  assert(cveNode.badgeTxt.textContent === "−", "Expanded CVE badge flips to −");

  // 2. Hover 1-hop preview dims unrelated nodes without changing selected node
  gv.select(alphaId);
  const betaNode = gv.nodes.get(betaId);
  assert(betaNode.g.classList.contains("dim"), "BetaCrypt is dimmed when AlphaLock is selected");
  betaNode.g.dispatch("pointerenter");
  assert(gv.selected === alphaId, "Hover preview does not overwrite selection");
  assert(!betaNode.g.classList.contains("dim"), "Hovered node is undimmed");
  assert(!cveNode.g.classList.contains("dim"), "1-hop neighbor CVE is undimmed during BetaCrypt hover");
  assert(gv.nodes.get(techId).g.classList.contains("dim"), "2-hop technique stays dimmed during BetaCrypt hover");
  betaNode.g.dispatch("pointerleave");
  assert(betaNode.g.classList.contains("dim"), "Leaving hover restores selection highlight");

  // 3. Collapse via clickable "−" badge prunes exclusive leaf neighbors
  const nBeforeCollapse = gv.nodes.size;
  badge.dispatch("click");
  assert(cveNode.expanded === false && gv.nodes.size < nBeforeCollapse, "− badge collapsed exclusive leaf neighbors");
  assert(!gv.nodes.has(betaId), "Exclusive leaf BetaCrypt removed on collapse");
  assert(gv.nodes.has(alphaId), "Shared parent AlphaLock kept on collapse");

  // 4. Undo + Redo stack restores expand/collapse cleanly
  assert(gv.undo() === true, "Undo reverses collapse");
  assert(gv.nodes.has(betaId) && gv.redoStack.length === 1, "Undo restored BetaCrypt and populated redoStack");
  assert(gv.redo() === true, "Redo re-applies collapse");
  assert(!gv.nodes.has(betaId), "Redo removed BetaCrypt again");
  gv.undo(); // bring BetaCrypt back for facet/layout/marquee tests

  // 5. Inline facet filtering (family + grade) without deleting nodes
  const totalBeforeFacets = gv.nodes.size;
  gv.toggleFamily("threat");
  assert(gv.nodes.get(alphaId).g.classList.contains("facet-hidden"), "Threat node hidden by family facet");
  assert(gv.nodes.size === totalBeforeFacets, "Facet does not delete nodes from graph");
  gv.toggleFamily("threat");
  assert(!gv.nodes.get(alphaId).g.classList.contains("facet-hidden"), "Toggling threat back shows node");

  gv.toggleGrade("claimed");
  const claimedLink = [...gv.links.values()].find((l) => l.grade === "claimed");
  assert(claimedLink && claimedLink.g.classList.contains("facet-hidden"), "Claimed link hidden by grade facet");
  gv.resetFacets();
  assert(!claimedLink.g.classList.contains("facet-hidden"), "resetFacets restores claimed link");

  // 6. Layout switching: Tree, Circular, Force
  gv.setLayout("tree", { animate: false });
  assert(gv.layout === "tree", "Layout switched to tree");
  for (const n of gv.nodes.values()) assert(Number.isFinite(n.x) && Number.isFinite(n.y) && n.pinned, "Tree layout assigns finite pinned coords");
  const treeAlphaX = gv.nodes.get(alphaId).x;
  gv.setLayout("circular", { animate: false });
  assert(gv.layout === "circular", "Layout switched to circular");
  for (const n of gv.nodes.values()) assert(Number.isFinite(n.x) && Number.isFinite(n.y) && n.pinned, "Circular layout assigns finite pinned coords");
  gv.undo();
  assert(gv.layout === "tree" && gv.nodes.get(alphaId).x === treeAlphaX, "Undo restores previous tree layout");
  gv.setLayout("force");
  assert(gv.layout === "force", "Layout switched back to force");
  assert([...gv.nodes.values()].every((n) => n.fx === null && !n.pinned), "Force layout clears node pins");

  // 7. Shift-drag marquee multi-select + hideSelected() + Undo
  gv.view = { x: 0, y: 0, k: 1 }; gv._transform();
  const n1 = gv.nodes.get(alphaId), n2 = gv.nodes.get(cveId);
  n1.x = 120; n1.y = 120; n2.x = 180; n2.y = 160;
  gv.nodes.get(techId).x = 700; gv.nodes.get(techId).y = 500;
  gv.nodes.get(betaId).x = 760; gv.nodes.get(betaId).y = 520;
  gv._draw();
  gv.svg.dispatch("pointerdown", { shiftKey: true, clientX: 80, clientY: 80 });
  gv.svg.dispatch("pointermove", { shiftKey: true, clientX: 220, clientY: 220 });
  gv.svg.dispatch("pointerup", { shiftKey: true, clientX: 220, clientY: 220 });
  assert(gv.selectedSet.has(alphaId) && gv.selectedSet.has(cveId) && !gv.selectedSet.has(techId), "Marquee selected nodes inside rectangle only");
  const countBeforeMultiHide = gv.nodes.size;
  const dropped = gv.hideSelected();
  assert(dropped === 2 && gv.nodes.size < countBeforeMultiHide, "hideSelected removed multi-selected nodes");
  gv.undo();
  assert(gv.nodes.has(alphaId) && gv.nodes.has(cveId), "Undo restored multi-deleted nodes");
  assert(stateChanges > 0, "onStateChange fired to sync toolbar");

  console.log("GRAPHVIEW_FULL_PATTERNS_OK");
})();
"""
    bundle = tmp_path / "graphview_full_patterns.js"
    bundle.write_text(harness + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"GraphView full patterns smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "GRAPHVIEW_FULL_PATTERNS_OK" in r.stdout


def test_charts_js_extracted_and_loaded_in_order():
    """Shared chart primitives (monthName, lineSeries, worldMap) live once in site/charts.js and both
    index.html and explore.html load charts.js after common.js and before their page scripts."""
    charts_js = (SITE / "charts.js").read_text(encoding="utf-8")
    app_js = (SITE / "app.js").read_text(encoding="utf-8")
    for fn in ("function monthName(", "function lineSeries(", "function worldMap("):
        assert fn in charts_js, f"{fn} missing from site/charts.js"
        assert fn not in app_js, f"{fn} still duplicated in site/app.js"
    assert "const Charts =" in charts_js
    assert "Charts.setWorld(WORLD)" in app_js

    idx_html = (SITE / "index.html").read_text(encoding="utf-8")
    assert idx_html.index('src="common.js"') < idx_html.index('src="charts.js"') < idx_html.index('src="app.js"')

    exp_html = (SITE / "explore.html").read_text(encoding="utf-8")
    assert exp_html.index('src="common.js"') < exp_html.index('src="charts.js"') < exp_html.index('src="explore.js"')


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_charts_project_scope_algebra_and_indirect_bridges(tmp_path):
    """Charts.projectScope implements conjunct-of-disjuncts (OR within same kind, AND across distinct kinds),
    bridges indirect reference entities (package, weakness, category, vendor, software, technique, mitigation,
    mcampaign) onto Attacks with indirect: true and a descriptive via string, and projects Visual Query Builder
    specs via WS.evaluateQuery."""
    shim = r"""
"use strict";
globalThis.window = globalThis;
globalThis.document = {
  createElement: () => ({ setAttribute() {}, append() {}, replaceChildren() {}, addEventListener() {}, style: {} }),
  createElementNS: () => ({ setAttribute() {}, append() {}, addEventListener() {}, style: {} }),
  createTextNode: (t) => ({ _text: String(t) }),
  getElementById: () => null,
};
globalThis.innerWidth = 1280;
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const ent = {
    groups: {
      "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-1": "attributed" }, techniques: ["technique/t1190"], software: ["software/s01"] },
      "group/beta":  { name: "BetaSpider", cves: { "vuln/cve-2": "claimed" }, techniques: ["technique/t1078"], software: [] },
      "group/gamma": { name: "GammaCrew", cves: {}, techniques: ["technique/t1059"], software: [] },
    },
    vulns: {
      "vuln/cve-1": { cve: "CVE-2025-1111", vendor: "AcmeNet", category: "product-category/vpn", cwe: ["weakness/cwe-78"], packages: ["pkg/libvpn"] },
      "vuln/cve-2": { cve: "CVE-2025-2222", vendor: "MailCorp", category: "product-category/email", cwe: ["weakness/cwe-89"], packages: [] },
    },
    packages: {
      "pkg/libvpn": { purl: "pkg:npm/libvpn", name: "libvpn", vulns: ["vuln/cve-1"] },
    },
    weaknesses: { "weakness/cwe-78": "OS Command Injection", "weakness/cwe-89": "SQL Injection" },
    categories: { "product-category/vpn": "VPN", "product-category/email": "Email" },
    software: { "software/s01": { name: "CobaltFake" } },
    techniques: {
      "technique/t1190": { id: "T1190", name: "Exploit Public-Facing App", mitigations: ["mitigation/m1048"] },
      "technique/t1078": { id: "T1078", name: "Valid Accounts", mitigations: ["mitigation/m1032"] },
      "technique/t1059": { id: "T1059", name: "Command Interpreter", mitigations: [] },
    },
    mitigations: {
      "mitigation/m1048": { id: "M1048", name: "App Isolation" },
      "mitigation/m1032": { id: "M1032", name: "MFA" },
    },
    campaigns: {
      "campaign/c0001": { id: "C0001", name: "VPN Storm", first: "2026-01", last: "2026-03", groups: ["group/alpha"], cves: { "vuln/cve-1": "attributed" } },
    },
  };
  const rows = [
    { id: "attack/1", date: "2026-01-10", victim: "HealthOne", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: ["entry-point/phish"], types: ["attack-type/ransomware"], campaigns: ["camp/1"], ai_roles: ["ai-role/weapon"] },
    { id: "attack/2", date: "2026-02-10", victim: "FinOne",    named: true, victim_grade: "claimed",   sector: "sector/finance",    country: "GB", groups: ["group/alpha"], vulns: [], vulns_inferred: ["vuln/cve-1"], techniques: [], entry: [], types: ["attack-type/ransomware"], campaigns: [], ai_roles: [] },
    { id: "attack/3", date: "2026-03-10", victim: "SECRET PERSON", named: false, victim_grade: "confirmed", sector: "sector/healthcare", country: "DE", groups: ["group/beta"], vulns: ["vuln/cve-2"], vulns_inferred: [], techniques: ["technique/t1078"], entry: [], types: ["attack-type/theft"], campaigns: [], ai_roles: [] },
    { id: "attack/4", date: "2026-04-10", victim: "TechOne",   named: true, victim_grade: "attributed", sector: "sector/tech",       country: "FR", groups: ["group/gamma"], vulns: [], vulns_inferred: [], techniques: ["technique/t1059"], entry: [], types: ["attack-type/theft"], campaigns: [], ai_roles: [] },
  ];
  const meta = { last_date: "2026-04-10", generated: "2026-04-12T00:00:00Z" };
  globalThis.D = { dict: { "sector/healthcare": { name: "Healthcare" }, "sector/finance": { name: "Finance" }, "sector/tech": { name: "Tech" }, "ai-role/weapon": { name: "Weapon" } }, ent };
  KG.build(ent, rows, null);

  // 1. OR within same kind
  const orGroups = Charts.projectScope({ mode: "entities", entities: [{ kind: "group", key: "group/alpha" }, { kind: "group", key: "group/beta" }] }, rows, meta);
  assert(orGroups.rows.map((r) => r.id).join(",") === "attack/1,attack/2,attack/3", "OR within group failed: " + orGroups.rows.map((r) => r.id));
  assert(orGroups.indirect === false, "Direct group projection must have indirect=false");

  // 2. AND across distinct kinds (conjunct-of-disjuncts)
  const andScope = Charts.projectScope({
    mode: "entities",
    entities: [
      { kind: "group", key: "group/alpha" },
      { kind: "group", key: "group/beta" },
      { kind: "sector", key: "sector/healthcare" },
    ],
  }, rows, meta);
  assert(andScope.rows.map((r) => r.id).join(",") === "attack/1,attack/3", "Conjunct-of-disjuncts failed: " + andScope.rows.map((r) => r.id));
  assert(andScope.indirect === false, "Direct group+sector must have indirect=false");

  // 3. Direct kinds: region, entry, type, campaign, attack, ai_role
  assert(Charts.projectScope({ mode: "entities", entities: [{ kind: "region", key: "europe" }] }, rows, meta).rows.map((r) => r.id).join(",") === "attack/2,attack/3,attack/4", "region filter");
  assert(Charts.projectScope({ mode: "entities", entities: [{ kind: "entry", key: "entry-point/phish" }] }, rows, meta).rows.map((r) => r.id).join(",") === "attack/1", "entry filter");
  assert(Charts.projectScope({ mode: "entities", entities: [{ kind: "type", key: "attack-type/theft" }] }, rows, meta).rows.map((r) => r.id).join(",") === "attack/3,attack/4", "type filter");
  assert(Charts.projectScope({ mode: "entities", entities: [{ kind: "campaign", key: "camp/1" }] }, rows, meta).rows.map((r) => r.id).join(",") === "attack/1", "campaign filter");
  assert(Charts.projectScope({ mode: "entities", entities: [{ kind: "attack", key: "attack/4" }] }, rows, meta).rows.map((r) => r.id).join(",") === "attack/4", "attack filter");

  // 4. Indirect reference kinds via KG
  const checkIndirect = (kind, key, expectedIds) => {
    const p = Charts.projectScope({ mode: "entities", entities: [{ kind, key }] }, rows, meta);
    assert(p.indirect === true, `${kind} must set indirect=true`);
    assert(typeof p.via === "string" && p.via.length > 0, `${kind} must provide via bridge path`);
    assert(p.rows.map((r) => r.id).join(",") === expectedIds, `${kind}:${key} expected ${expectedIds}, got ${p.rows.map((r) => r.id)}`);
  };
  checkIndirect("package", "pkg/libvpn", "attack/1,attack/2");
  checkIndirect("weakness", "weakness/cwe-78", "attack/1,attack/2");
  checkIndirect("category", "product-category/email", "attack/3");
  checkIndirect("vendor", "AcmeNet", "attack/1,attack/2");
  checkIndirect("software", "software/s01", "attack/1,attack/2");
  checkIndirect("technique", "technique/t1059", "attack/4");
  checkIndirect("mitigation", "mitigation/m1032", "attack/3");
  checkIndirect("mcampaign", "campaign/c0001", "attack/1,attack/2");

  // 5. QB mode (attack root & group root)
  globalThis.WS = {
    evaluateQuery: (qb) => {
      if (qb.rootKind === "attack") return { rows: [{ root: { kind: "attack", key: "attack/1" } }, { root: { kind: "attack", key: "attack/3" } }] };
      return { rows: [{ root: { kind: "group", key: "group/beta" } }] };
    },
  };
  const qbAtk = Charts.projectScope({ mode: "qb", qb: { rootKind: "attack" } }, rows, meta);
  assert(qbAtk.rows.map((r) => r.id).join(",") === "attack/1,attack/3", "qb attack root projection");
  const qbGrp = Charts.projectScope({ mode: "qb", qb: { rootKind: "group" } }, rows, meta);
  assert(qbGrp.rows.map((r) => r.id).join(",") === "attack/3", "qb group root projection");

  // Empty entities => all rows
  const all = Charts.projectScope({ mode: "entities", entities: [] }, rows, meta);
  assert(all.rows.length === 4 && all.indirect === false, "empty scope returns all rows");

  console.log("PROJECT_SCOPE_OK");
})();
"""
    bundle = tmp_path / "charts_scope.js"
    bundle.write_text(shim + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"projectScope test failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "PROJECT_SCOPE_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_charts_lenses_and_render_lens_card_dom_smoke(tmp_path):
    """Charts.availableLenses and Charts.renderLensCard render World Map, Monthly Trend (.partial marker),
    Top Breakdown (skipping pinned single-value dimension), Coverage Matrix heatmap, Attack Table
    (anonymous victim masking + claimedMark), Chart/Table toggle, indirect notice, and Pin button."""
    shim = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.clientWidth = 640;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) return sel.slice(1).split(".").every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => (id === "tip" ? new FakeNode("div") : null),
};
globalThis.window = globalThis;
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  const fakeWorld = {
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z", FR: "M50,10L60,10L60,20Z" },
    other: ["M0,0L5,0L5,5Z"],
  };
  Charts.setWorld(fakeWorld);
  const ent = {
    groups: {
      "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-1": "attributed" }, techniques: ["technique/t1190"] },
      "group/beta": { name: "BetaSpider", cves: {}, techniques: ["technique/t1078"] },
    },
    vulns: { "vuln/cve-1": { cve: "CVE-2025-1111", category: "product-category/vpn" } },
    techniques: {
      "technique/t1190": { id: "T1190", name: "Exploit App", mitigations: ["mitigation/m1048"] },
      "technique/t1078": { id: "T1078", name: "Valid Accounts", mitigations: [] },
    },
    mitigations: { "mitigation/m1048": { id: "M1048", name: "App Isolation" } },
    categories: { "product-category/vpn": "VPN" },
    weaknesses: {}, software: {}, campaigns: {}, packages: {},
  };
  const rows = [
    { id: "attack/1", date: "2026-02-10", victim: "ClaimedCo", named: true, victim_grade: "claimed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: ["entry-point/phish"], types: ["attack-type/ransomware"], campaigns: [], ai_roles: [] },
    { id: "attack/2", date: "2026-03-10", victim: "PRIVATE INDIVIDUAL", named: false, victim_grade: "confirmed", sector: "sector/healthcare", country: "DE", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: ["attack-type/theft"], campaigns: [], ai_roles: [] },
    { id: "attack/3", date: "2026-04-02", victim: "VerifiedOrg", named: true, victim_grade: "confirmed", sector: "sector/finance", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: [], entry: [], types: ["attack-type/ransomware"], campaigns: [], ai_roles: [] },
  ];
  const meta = { last_date: "2026-04-02", generated: "2026-04-15T00:00:00Z" };
  globalThis.D = { dict: { "sector/healthcare": { name: "Healthcare" }, "sector/finance": { name: "Finance" }, "attack-type/ransomware": { name: "Ransomware" }, "attack-type/theft": { name: "Theft" } }, ent };
  KG.build(ent, rows, null);

  const scopeGrp = { mode: "entities", entities: [{ kind: "group", key: "group/alpha" }] };
  const projGrp = Charts.projectScope(scopeGrp, rows, meta);
  const avail = Charts.availableLenses(projGrp, { scope: scopeGrp });
  assert(["map", "trend", "bars", "matrix", "table"].every((l) => avail.includes(l)), "Expected all 5 lenses, got " + avail);

  // Without world data, map is omitted
  Charts.setWorld(null);
  assert(!Charts.availableLenses(projGrp, { scope: scopeGrp }).includes("map"), "map omitted when world missing");
  Charts.setWorld(fakeWorld);

  // 1. World Map lens + Pin + LensChange
  const host = new FakeNode("div");
  let pinned = null, lastLens = null, openedAttack = null;
  Charts.renderLensCard(host, {
    scope: scopeGrp, lens: "map", rows, meta, fromYear: 2026, toYear: 2026,
    onPin: (spec) => { pinned = spec; },
    onLensChange: (l) => { lastLens = l; },
    onOpenAttack: (r) => { openedAttack = r; },
  });
  const paths = host.querySelectorAll("path[data-code]");
  assert(paths.length === 3, "World Map rendered 3 country paths");
  const usPath = paths.find((p) => p.dataset.code === "US");
  assert(usPath && String(usPath.getAttribute("style") || "").includes("var(--seq-"), "US path is shaded");
  const pinBtn = host.querySelectorAll("button").find((b) => b.textContent.includes("Pin to My Dashboard"));
  assert(pinBtn, "Pin button rendered when onPin supplied");
  pinBtn.dispatch("click");
  assert(pinned && pinned.lens === "map", "onPin called with lens spec");

  // Chart/Table toggle on Map
  const tblToggle = host.querySelectorAll("button").find((b) => b.textContent === "Table");
  assert(tblToggle, "Chart/Table toggle button present");
  tblToggle.dispatch("click");
  assert(host.querySelector("table") && host.querySelector("tbody").querySelectorAll("tr").length === 2, "Map table view shows US and DE");

  // 2. Monthly Trend lens with .partial current-month marker
  Charts.renderLensCard(host, { scope: scopeGrp, lens: "trend", rows, meta, fromYear: 2026, toYear: 2026 });
  assert(host.querySelector("svg") && host.querySelector(".line"), "Trend SVG line rendered");
  assert(host.querySelector(".pt.partial"), "Current month in progress has .partial open circle marker");

  // 3. Top Breakdown skips pinned single-value dimension (group is pinned to 1 value => default != group)
  Charts.renderLensCard(host, { scope: scopeGrp, lens: "bars", rows, meta });
  const dimSel = host.querySelector("select");
  assert(dimSel && dimSel.value !== "group", "Breakdown default skips pinned single-value group dim, got " + (dimSel && dimSel.value));
  assert(host.querySelector("svg") && host.querySelector(".bar"), "Top Breakdown bars SVG rendered");

  // 4. Coverage Matrix heatmap
  Charts.renderLensCard(host, { scope: scopeGrp, lens: "matrix", rows, meta });
  assert(host.querySelector("svg") && host.querySelectorAll(".cell").length >= 4, "Coverage Matrix heatmap rendered");

  // 5. Attack Table masks anonymous victims & shows claimedMark
  Charts.renderLensCard(host, { scope: scopeGrp, lens: "table", rows, meta, onOpenAttack: (r) => { openedAttack = r; } });
  const tableText = host.textContent;
  assert(!tableText.includes("PRIVATE INDIVIDUAL"), "Anonymous victim name leaked in Attack Table!");
  assert(tableText.includes("ClaimedCo") && host.querySelector(".claimed"), "Claimed victim displays claimedMark");
  const trClick = host.querySelector("tbody").querySelectorAll("tr")[0];
  trClick.dispatch("click");
  assert(openedAttack && openedAttack.id, "Clicking Attack Table row fires onOpenAttack");

  // 6. Indirect entity scope shows explicit bridge notice badge
  const scopeMit = { mode: "entities", entities: [{ kind: "mitigation", key: "mitigation/m1048" }] };
  Charts.renderLensCard(host, { scope: scopeMit, lens: "bars", rows, meta });
  const note = host.querySelector(".lens-indirect-note");
  assert(note && note.textContent.includes("Mitigation"), "Indirect projection notice rendered: " + (note && note.textContent));

  console.log("LENSES_CARD_OK");
})();
"""
    bundle = tmp_path / "charts_lenses.js"
    bundle.write_text(shim + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"renderLensCard test failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "LENSES_CARD_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_explore_lens_dock_and_qb_lens_switcher_dom_smoke(tmp_path):
    """#gv-lens-dock sits beneath #gv-legend inside #panel-ws-canvas, updates from ActionGraph selection,
    GraphView single and multi-select (with multi-select summary + Visualize below button in #gv-panel),
    and top #filters changes. Visual Query Builder Section 3 exposes a Lens switcher bar rendering
    World Map / Monthly Trend / Top Breakdown / Coverage Matrix alongside its Query Table."""
    html = (SITE / "explore.html").read_text(encoding="utf-8")
    assert html.index('id="gv-legend"') < html.index('id="gv-lens-dock"') < html.index('id="gv-list"')

    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.clientWidth = 800;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null) continue;
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith(".")) return sel.slice(1).split(".").every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel.startsWith(".") && cur.classList.contains(sel.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  focus() {}
  scrollIntoView() {}
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
for (const id of [
  "gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-lens-dock", "gv-list",
  "panel-ws-dossiers", "panel-ws-paths", "panel-ws-builder", "panel-ws-canvas", "ws-tabs",
  "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
]) {
  const n = new FakeNode("div");
  n.setAttribute("id", id);
  if (id === "gv-list" || id === "query") n.append(new FakeNode("div"));
  ELEMENTS.set(id, n);
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: () => {} };
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = {
      force: (k, fn) => (fn !== undefined ? (forces.set(k, fn), sim) : (forces.get(k) || fakeForce())),
      alphaDecay: () => sim, on: () => sim, stop: () => sim, restart: () => sim,
      nodes: () => sim, alpha: () => 0, alphaMin: () => 0.01, tick: () => {},
    };
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = [(SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js")]
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    assert explore_src.rstrip().endswith("main();")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  Charts.setWorld({
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z", FR: "M50,10L60,10L60,20Z" },
    other: [],
  });
  D = {
    lo: 2020, hi: 2026,
    meta: { attacks: 3, first_date: "2026-01-10", last_date: "2026-04-05", generated: "2026-04-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "sector/finance": { name: "Finance" },
      "group/alpha": { name: "AlphaLock" },
      "group/beta": { name: "BetaSpider" },
      "attack-type/encryption": { name: "Encryption" },
    },
    ent: {
      groups: {
        "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-1": "attributed" }, techniques: ["technique/t1190"] },
        "group/beta": { name: "BetaSpider", cves: {}, techniques: ["technique/t1078"] },
      },
      vulns: { "vuln/cve-1": { cve: "CVE-2025-1111", category: "product-category/vpn", cvss: 9.8, kev: "2025-02-01" } },
      techniques: {
        "technique/t1190": { id: "T1190", name: "Exploit App", mitigations: ["mitigation/m1048"] },
        "technique/t1078": { id: "T1078", name: "Valid Accounts", mitigations: ["mitigation/m1032"] },
      },
      mitigations: {
        "mitigation/m1048": { id: "M1048", name: "App Isolation" },
        "mitigation/m1032": { id: "M1032", name: "MFA" },
      },
      categories: { "product-category/vpn": "VPN" },
      weaknesses: {}, software: {}, campaigns: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2026-02-10", victim: "HealthOne", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: ["attack-type/encryption"], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2026-03-10", victim: "ClinicDE", named: true, victim_grade: "claimed", sector: "sector/healthcare", country: "DE", groups: ["group/beta"], vulns: [], vulns_inferred: [], techniques: ["technique/t1078"], entry: [], types: ["attack-type/encryption"], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/3", date: "2026-04-05", victim: "FinBank", named: true, victim_grade: "attributed", sector: "sector/finance", country: "FR", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: [], entry: [], types: ["attack-type/encryption"], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2020; S.to = 2026; S.grade = "claimed"; S.region = "";
  KG.build(D.ent, topSelection(), null);
  WS.init(D, topSelection);
  drawGraph();

  // 1. ActionGraph node select updates #gv-lens-dock
  const alphaAg = AGVIEW.nodes.get("group|group/alpha");
  assert(alphaAg, "AlphaLock node exists in ActionGraph");
  alphaAg.g.dispatch("click");
  await new Promise((r) => setTimeout(r, 10));
  const dock = $("gv-lens-dock");
  assert(dock.querySelector(".lens-card"), "ActionGraph selection populated #gv-lens-dock");
  assert(dock.textContent.includes("AlphaLock"), "Lens dock shows selected AlphaLock scope");
  assert(dock.textContent.includes("2 attacks"), "AlphaLock matches 2 attacks, got: " + dock.textContent);

  // 2. GraphView single select & multi-select
  setGraphMode("free", { focus: { kind: "group", key: "group/alpha" } });
  GVIEW.select("group|group/alpha");
  assert(dock.textContent.includes("AlphaLock") && dock.textContent.includes("2 attacks"), "Free Graph single select updates dock");

  // Add sector/healthcare node to canvas and multi-select both -> AND scope (1 attack!)
  GVIEW.reveal("group|group/alpha", "sector", "sector/healthcare", "targeted", "confirmed");
  GVIEW.selectMultiple(["group|group/alpha", "sector|sector/healthcare"]);
  assert($("gv-panel").textContent.includes("Visualize below ↓"), "Multi-select summary renders Visualize below ↓ button in #gv-panel");
  assert(dock.textContent.includes("1 attack"), "Multi-select AND scope (AlphaLock AND Healthcare) matches 1 attack, got: " + dock.textContent);

  // 3. Top filter change (e.g. region = europe) refreshes #gv-lens-dock (US dropped -> 0 matches for AlphaLock AND Healthcare!)
  S.region = "europe";
  syncGraph();
  assert(dock.textContent.includes("0 attacks"), "Filter change refreshed #gv-lens-dock to 0 attacks, got: " + dock.textContent);

  // 4. Visual Query Builder Lens switcher bar
  S.region = "";
  syncGraph();
  WS._state.qb = { rootKind: "attack", clauses: [], aggMode: "rows", minGrade: "claimed", sparqlMode: "named-graphs" };
  WS.setTab("builder");
  const qbHost = $("panel-ws-builder");
  const qbLensBar = qbHost.querySelector(".ws-qb-lens-bar");
  assert(qbLensBar, "Visual Query Builder Section 3 renders .ws-qb-lens-bar");
  for (const lbl of ["Query Table", "World Map", "Monthly Trend", "Top Breakdown", "Coverage Matrix"]) {
    assert(qbLensBar.textContent.includes(lbl), "QB lens bar missing " + lbl);
  }
  const mapBtn = qbLensBar.querySelectorAll("button").find((b) => b.textContent === "World Map");
  mapBtn.dispatch("click");
  assert(qbHost.querySelector("path[data-code]"), "QB World Map lens rendered SVG country paths");
  const trendBtn = qbHost.querySelector(".ws-qb-lens-bar").querySelectorAll("button").find((b) => b.textContent === "Monthly Trend");
  trendBtn.dispatch("click");
  assert(qbHost.querySelector(".line"), "QB Monthly Trend lens rendered SVG line chart");

  console.log("EXPLORE_AND_QB_LENSES_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "explore_lens_dock_smoke.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Explore/QB lens smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "EXPLORE_AND_QB_LENSES_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_charts_widget_codec_base64url_and_caps(tmp_path):
    """Charts exposes MAX_WIDGETS = 12 and an unpadded RFC 4648 §5 base64url codec (encodeWidgets /
    decodeWidgets) that round-trips UTF-8 titles, strips unknown keys, rejects invalid alphabet/padding/
    length/version/corrupted JSON returning [], rejects invalid scopes/lenses, and caps at 12 widgets.
    explore.html exposes the 5th workspace tab (#tab-ws-dashboard / #panel-ws-dashboard)."""
    html = (SITE / "explore.html").read_text(encoding="utf-8")
    assert 'id="tab-ws-dashboard"' in html
    assert 'aria-controls="panel-ws-dashboard"' in html
    assert 'data-ws="dashboard"' in html
    assert '5 · My Dashboard' in html
    assert 'id="panel-ws-dashboard"' in html
    assert 'aria-labelledby="tab-ws-dashboard"' in html
    assert html.index('id="tab-ws-canvas"') < html.index('id="tab-ws-dashboard"')
    assert html.index('id="panel-ws-canvas"') < html.index('id="panel-ws-dashboard"')

    shim = r"""
"use strict";
globalThis.window = globalThis;
globalThis.document = {
  createElement: () => ({ setAttribute() {}, append() {}, replaceChildren() {}, addEventListener() {}, style: {} }),
  createElementNS: () => ({ setAttribute() {}, append() {}, addEventListener() {}, style: {} }),
  createTextNode: (t) => ({ _text: String(t) }),
  getElementById: () => null,
};
globalThis.innerWidth = 1280;
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  assert(Charts.MAX_WIDGETS === 12, "Expected Charts.MAX_WIDGETS === 12");

  // 1. Round-trip with UTF-8 non-ASCII titles, entities scope, qb scope, optional dim, wd=1/2, unknown keys stripped
  const sampleWidgets = [
    {
      title: "Group × Sector — Café",
      scope: { mode: "entities", entities: [{ kind: "group", key: "group/alpha", extra: "drop" }] },
      lens: "matrix",
      dim: "sector",
      wd: 2,
      unknownKey: "should-be-stripped",
    },
    {
      title: "Global Trend",
      scope: { mode: "entities", entities: [] },
      lens: "trend",
      wd: 1,
    },
    {
      title: "QB View",
      scope: {
        mode: "qb",
        qb: {
          rootKind: "attack",
          minGrade: "attributed",
          sparqlMode: "named-graphs",
          aggMode: "rows",
          clauses: [{ id: "c_1", mode: "must", p: "attackedBy", dir: "out", targetKind: "group", filterId: null, showCol: true, children: [], bad: 1 }],
          bogus: true,
        },
      },
      lens: "map",
      wd: 2,
    },
    { title: "Bad Lens", scope: { mode: "entities", entities: [] }, lens: "pie" },
    { title: "Bad Scope", scope: { mode: "bogus" }, lens: "bars" },
  ];

  const encoded = Charts.encodeWidgets(sampleWidgets);
  assert(typeof encoded === "string" && encoded.length > 0, "encodeWidgets returned non-empty string");
  assert(/^[A-Za-z0-9\-_]+$/.test(encoded), "Encoded string must use unpadded base64url alphabet (no +, /, =): " + encoded);
  assert(!encoded.includes("+") && !encoded.includes("/") && !encoded.includes("="), "Must not contain +, /, or =");

  // Inspect raw decoded JSON uses short keys { v: 1, w: [{ t, s, l, d, wd }] }
  const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  const bin = atob(b64);
  const rawJson = new TextDecoder("utf-8").decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  const wire = JSON.parse(rawJson);
  assert(wire.v === 1 && Array.isArray(wire.w) && wire.w.length === 3, "Expected wire v:1 and 3 valid widgets");
  assert(wire.w[0].t === "Group × Sector — Café" && wire.w[0].l === "matrix" && wire.w[0].d === "sector" && wire.w[0].wd === 2, "Short keys mismatch: " + JSON.stringify(wire.w[0]));
  assert(!("unknownKey" in wire.w[0]) && !("extra" in wire.w[0].s.entities[0]), "Unknown keys must be stripped on encode");
  assert(!("bogus" in wire.w[2].s.qb) && !("bad" in wire.w[2].s.qb.clauses[0]), "Unknown QB keys must be stripped on encode");

  const decoded = Charts.decodeWidgets(encoded);
  assert(decoded.length === 3, "Expected 3 decoded widgets, got " + decoded.length);
  assert(decoded[0].title === "Group × Sector — Café", "UTF-8 title did not round-trip");
  assert(decoded[0].lens === "matrix" && decoded[0].dim === "sector" && decoded[0].wd === 2, "Widget 0 fields mismatch");
  assert(!("unknownKey" in decoded[0]), "Unknown keys must not appear after decode");
  assert(decoded[1].wd === 1 && decoded[1].lens === "trend", "Widget 1 fields mismatch");
  assert(decoded[2].scope.mode === "qb" && decoded[2].scope.qb.rootKind === "attack", "Widget 2 QB scope mismatch");

  // 2. Hard cap at MAX_WIDGETS = 12 (encode and decode)
  const twenty = Array.from({ length: 20 }, (_, i) => ({
    title: "W" + i,
    scope: { mode: "entities", entities: [] },
    lens: "bars",
    dim: "sector",
    wd: 1,
  }));
  const enc20 = Charts.encodeWidgets(twenty);
  const dec20 = Charts.decodeWidgets(enc20);
  assert(dec20.length === 12, "Expected cap at 12 widgets, got " + dec20.length);
  assert(dec20[11].title === "W11", "Expected first 12 widgets kept");

  // Decode-side cap when crafted payload holds >12 items
  const crafted = JSON.stringify({ v: 1, w: Array.from({ length: 15 }, (_, i) => ({ t: "C" + i, s: { mode: "entities", entities: [] }, l: "table", wd: 1 })) });
  const cBytes = new TextEncoder().encode(crafted);
  let cBin = "";
  for (const byte of cBytes) cBin += String.fromCharCode(byte);
  const cParam = btoa(cBin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  assert(Charts.decodeWidgets(cParam).length === 12, "decodeWidgets must cap crafted payload at 12");

  // 3. Strict rejection of invalid base64url, padding, %4===1 length, corrupted JSON, wrong version
  const makeB64u = (str) => {
    const bytes = new TextEncoder().encode(str);
    let b = "";
    for (const byte of bytes) b += String.fromCharCode(byte);
    return btoa(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  for (const bad of [
    "",
    null,
    undefined,
    123,
    "abc+",
    "abc/",
    "abc=",
    "abc!",
    "abc def",
    "a",         // length % 4 === 1
    "abcde",     // length % 4 === 1
    makeB64u("{not json"),
    makeB64u(JSON.stringify({ v: 2, w: [] })),
    makeB64u(JSON.stringify({ v: 1, w: "not-array" })),
    makeB64u(JSON.stringify(["not-object"])),
    makeB64u(JSON.stringify({ v: 1, w: [{ l: "pie", s: { mode: "entities", entities: [] } }] })),
    makeB64u(JSON.stringify({ v: 1, w: [{ l: "map", s: { mode: "nope" } }] })),
  ]) {
    const out = Charts.decodeWidgets(bad);
    assert(Array.isArray(out) && out.length === 0, "Expected [] for invalid input: " + String(bad));
  }

  // Strip unknown keys even on a crafted payload with extra keys
  const craftedExtra = makeB64u(JSON.stringify({
    v: 1,
    evil: "x",
    w: [{ t: "Ok", s: { mode: "entities", entities: [{ kind: "sector", key: "sector/tech", __proto__: { x: 1 }, z: 9 }] }, l: "bars", d: "bad_dim", wd: 99, extra: true }],
  }));
  const decExtra = Charts.decodeWidgets(craftedExtra);
  assert(decExtra.length === 1, "Crafted valid entry kept");
  assert(decExtra[0].wd === 1, "Invalid wd normalized to 1");
  assert(decExtra[0].dim === undefined, "Invalid dim stripped");
  assert(!("extra" in decExtra[0]) && !("z" in decExtra[0].scope.entities[0]), "Unknown keys stripped on decode");

  console.log("CODEC_OK");
})();
"""
    bundle = tmp_path / "charts_codec.js"
    bundle.write_text(shim + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Widget codec test failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "CODEC_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_custom_dashboard_pin_starter_presets_and_controls_dom_smoke(tmp_path):
    """Custom Dashboard tab (#panel-ws-dashboard) renders empty-state starter presets, updates
    #tab-ws-dashboard label count as widgets are pinned, enforces MAX_WIDGETS = 12, and supports
    inline Lens switching, 1×/2× width toggle, move left/right reordering, remove (×), and Clear all."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.disabled = false; this.clientWidth = 720;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k === "disabled") this.disabled = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; if (k === "disabled") this.disabled = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    if (ev === "click" && this.disabled) return;
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
  focus() {}
  scrollIntoView() {}
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1 · 360° Entity Dossiers"], ["paths", "2 · Multi-Hop Path Finder"], ["builder", "3 · Visual Query Builder (SPARQL)"], ["canvas", "4 · Layered Graph & Model Map"], ["dashboard", "5 · My Dashboard"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "div");
}
makeEl("tip");
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
"""
    scripts = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "workspace.js"))
    driver = r"""
(() => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  Charts.setWorld({
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z" },
    other: [],
  });
  const D = {
    meta: { attacks: 2, first_date: "2026-02-01", last_date: "2026-04-01", generated: "2026-04-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: { "group/alpha": { name: "Alpha" }, "group/beta": { name: "Beta" }, "sector/healthcare": { name: "Healthcare" }, "sector/finance": { name: "Finance" } },
    ent: {
      groups: { "group/alpha": { name: "Alpha", cves: {}, techniques: [] }, "group/beta": { name: "Beta", cves: {}, techniques: [] } },
      vulns: {}, techniques: {}, mitigations: {}, campaigns: {}, weaknesses: {}, categories: {}, software: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2026-02-10", victim: "H1", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2026-04-01", victim: "F1", named: true, victim_grade: "claimed", sector: "sector/finance", country: "DE", groups: ["group/beta"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
  };
  globalThis.D = D;
  D.ent = KG.build(D.ent, D.rows, null).ent;
  WS.init(D, () => D.rows);

  const tab = $("tab-ws-dashboard");
  const panel = $("panel-ws-dashboard");
  assert(tab.textContent === "5 · My Dashboard", "Initial dashboard tab label has no count");

  WS.setTab("dashboard");
  assert(!panel.hidden, "Dashboard panel visible when active");
  assert(panel.textContent.includes("My Custom Dashboard"), "Header title present");
  assert(panel.textContent.includes("0 / 12"), "Shows 0 / 12 widget count");

  // 1. Starter presets in empty state
  for (const label of [
    "+ Pin Global Threat Footprint Map",
    "+ Pin Monthly Incident Trend",
    "+ Pin Group × Sector Coverage Matrix",
  ]) {
    assert(panel.textContent.includes(label), "Missing starter preset: " + label);
  }
  const presetMapBtn = panel.querySelectorAll("button").find((b) => b.textContent.includes("+ Pin Global Threat Footprint Map"));
  presetMapBtn.dispatch("click");
  assert(tab.textContent === "5 · My Dashboard (1)", "Badge updates to (1), got: " + tab.textContent);
  assert(panel.textContent.includes("1 / 12"), "Header shows 1 / 12");
  const cardsAfter1 = panel.querySelectorAll(".ws-dash-widget");
  assert(cardsAfter1.length === 1 && cardsAfter1[0].classList.contains("is-wide"), "Map preset pinned as double-width widget");
  assert(cardsAfter1[0].querySelector("path[data-code]"), "Map widget rendered SVG country paths");

  // Pin second widget via WS.pinWidget
  const added2 = WS.pinWidget({ title: "Custom Alpha Bars", scope: { mode: "entities", entities: [{ kind: "group", key: "group/alpha" }] }, lens: "bars", dim: "sector", wd: 1 });
  assert(added2 === true, "Second pinWidget returned true");
  assert(tab.textContent === "5 · My Dashboard (2)", "Badge updates to (2)");
  assert(panel.querySelectorAll(".ws-dash-widget").length === 2, "2 widgets rendered");

  // 2. Inline Lens switching on widget 0 (map -> trend)
  const w0 = panel.querySelectorAll(".ws-dash-widget")[0];
  const trendPill = w0.querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "trend");
  assert(trendPill, "Inline trend pill present in widget");
  trendPill.dispatch("click");
  assert(WS.getWidgets()[0].lens === "trend", "Inline lens switch updated widget state to trend");

  // 3. Width toggle (1× / 2×) on widget 1 (starts at 1 -> toggle to 2 -> toggle back to 1)
  const w1 = panel.querySelectorAll(".ws-dash-widget")[1];
  const wToggle = w1.querySelectorAll("button").find((b) => b.textContent === "2×" || b.textContent === "1×");
  assert(wToggle, "Width toggle button present");
  assert(WS.getWidgets()[1].wd === 1, "Widget 1 starts at width 1");
  wToggle.dispatch("click");
  assert(WS.getWidgets()[1].wd === 2, "Width toggle expanded widget 1 to 2×");
  assert(panel.querySelectorAll(".ws-dash-widget")[1].classList.contains("is-wide"), "Expanded widget has .is-wide class");

  // 4. Move left (←) / right (→) reordering
  const w1After = panel.querySelectorAll(".ws-dash-widget")[1];
  const moveLeftBtn = w1After.querySelectorAll("button").find((b) => b.textContent === "←");
  assert(moveLeftBtn, "Move left button present");
  moveLeftBtn.dispatch("click");
  assert(WS.getWidgets()[0].title === "Custom Alpha Bars", "Widget moved left to index 0");

  const w0Now = panel.querySelectorAll(".ws-dash-widget")[0];
  const moveRightBtn = w0Now.querySelectorAll("button").find((b) => b.textContent === "→");
  moveRightBtn.dispatch("click");
  assert(WS.getWidgets()[1].title === "Custom Alpha Bars", "Widget moved right back to index 1");

  // 5. Remove (×) single widget
  const remBtn = panel.querySelectorAll(".ws-dash-widget")[1].querySelectorAll("button").find((b) => b.textContent === "×");
  assert(remBtn, "Remove button present");
  remBtn.dispatch("click");
  assert(WS.getWidgets().length === 1 && tab.textContent === "5 · My Dashboard (1)", "Remove dropped widget count to 1");

  // 6. Cap at MAX_WIDGETS = 12
  for (let i = 0; i < 15; i++) {
    WS.pinWidget({ title: "Cap " + i, scope: { mode: "entities", entities: [] }, lens: "table", wd: 1 });
  }
  assert(WS.getWidgets().length === 12, "Hard cap enforced at 12 widgets");
  assert(tab.textContent === "5 · My Dashboard (12)", "Badge capped at (12)");
  assert(WS.pinWidget({ title: "Overflow", scope: { mode: "entities", entities: [] }, lens: "table" }) === false, "13th pinWidget returns false");

  // 7. Clear all resets to empty state & starter presets
  const clearBtn = panel.querySelectorAll("button").find((b) => b.textContent === "Clear all");
  assert(clearBtn, "Clear all button present when N > 0");
  clearBtn.dispatch("click");
  assert(WS.getWidgets().length === 0, "Clear all emptied widgets");
  assert(tab.textContent === "5 · My Dashboard", "Badge reset to plain label");
  assert(panel.textContent.includes("+ Pin Global Threat Footprint Map"), "Starter presets restored after Clear all");

  console.log("DASHBOARD_CONTROLS_OK");
})();
"""
    bundle = tmp_path / "dashboard_controls.js"
    bundle.write_text(harness + "\n" + scripts + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Dashboard controls smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "DASHBOARD_CONTROLS_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_custom_dashboard_share_url_hydration_and_filter_sync_dom_smoke(tmp_path):
    """End-to-end smoke test: pin from #gv-lens-dock and Tab 3 Visual Query Builder (both showing
    'Pinned ✓ (Open My Dashboard →)'), copy shareable #ws=dashboard&w=... link (unpadded base64url,
    < 2 KB), hydrate a fresh workspace from that exact hash URL via fromHash(), verify live filter
    sync re-projects every Pinned Widget, reject corrupted hash cleanly, and verify no HTML injection."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.disabled = false; this.clientWidth = 800;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k === "disabled") this.disabled = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; if (k === "disabled") this.disabled = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    if (ev === "click" && this.disabled) return;
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel.startsWith(".") && cur.classList.contains(sel.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  focus() {}
  scrollIntoView() {}
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1 · 360° Entity Dossiers"], ["paths", "2 · Multi-Hop Path Finder"], ["builder", "3 · Visual Query Builder (SPARQL)"], ["canvas", "4 · Layered Graph & Model Map"], ["dashboard", "5 · My Dashboard"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "div");
}
for (const id of [
  "gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-lens-dock", "gv-list",
  "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
  "f-from", "f-to", "f-region", "f-grade",
]) {
  const n = makeEl(id);
  if (id === "gv-list" || id === "query") n.append(new FakeNode("div"));
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
let CLIPBOARD_TEXT = "";
Object.defineProperty(globalThis, "navigator", {
  value: { clipboard: { writeText: async (t) => { CLIPBOARD_TEXT = String(t); } } },
  configurable: true,
});
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = {
      force: (k, fn) => (fn !== undefined ? (forces.set(k, fn), sim) : (forces.get(k) || fakeForce())),
      alphaDecay: () => sim, on: () => sim, stop: () => sim, restart: () => sim,
      nodes: () => sim, alpha: () => 0, alphaMin: () => 0.01, tick: () => {},
    };
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = [(SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js")]
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    assert explore_src.rstrip().endswith("main();")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  Charts.setWorld({
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z", FR: "M50,10L60,10L60,20Z" },
    other: [],
  });
  D = {
    lo: 2020, hi: 2026,
    meta: { attacks: 3, first_date: "2026-01-10", last_date: "2026-04-05", generated: "2026-04-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "sector/finance": { name: "Finance" },
      "group/alpha": { name: "AlphaLock" },
      "group/beta": { name: "BetaSpider" },
    },
    ent: {
      groups: {
        "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-1": "attributed" }, techniques: ["technique/t1190"] },
        "group/beta": { name: "BetaSpider", cves: {}, techniques: [] },
      },
      vulns: { "vuln/cve-1": { cve: "CVE-2025-1111", category: "product-category/vpn", cvss: 9.8 } },
      techniques: { "technique/t1190": { id: "T1190", name: "Exploit App", mitigations: [] } },
      mitigations: {}, categories: { "product-category/vpn": "VPN" },
      weaknesses: {}, software: {}, campaigns: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2026-02-10", victim: "HealthOne", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2026-03-10", victim: "ClinicDE", named: true, victim_grade: "claimed", sector: "sector/healthcare", country: "DE", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/3", date: "2026-04-05", victim: "FinBank", named: true, victim_grade: "attributed", sector: "sector/finance", country: "FR", groups: ["group/beta"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2020; S.to = 2026; S.grade = "claimed"; S.region = "";
  KG.build(D.ent, topSelection(), null);
  WS.init(D, topSelection);
  drawGraph();

  // 1. Pin from #gv-lens-dock (Tab 4)
  renderLensDock({ mode: "entities", entities: [{ kind: "group", key: "group/alpha" }] });
  const dock = $("gv-lens-dock");
  const dockPinBtn = dock.querySelectorAll("button").find((b) => b.textContent === "Pin to My Dashboard");
  assert(dockPinBtn, "#gv-lens-dock exposes Pin to My Dashboard button");
  dockPinBtn.dispatch("click");
  assert($("tab-ws-dashboard").textContent === "5 · My Dashboard (1)", "Pin from dock updates tab badge to (1)");
  assert(dock.textContent.includes("Pinned ✓ (Open My Dashboard →)"), "Dock displays confirmation feedback");

  // 2. Pin from Tab 3 Visual Query Builder Lens bar
  WS._state.qb = { rootKind: "attack", clauses: [], aggMode: "rows", minGrade: "claimed", sparqlMode: "named-graphs" };
  WS.setTab("builder");
  const qbHost = $("panel-ws-builder");
  const mapLensBtn = qbHost.querySelector(".ws-qb-lens-bar").querySelectorAll("button").find((b) => b.textContent === "World Map");
  mapLensBtn.dispatch("click");
  const qbPinBtn = qbHost.querySelector(".ws-qb-lens-bar").querySelectorAll("button").find((b) => b.textContent === "Pin to My Dashboard");
  assert(qbPinBtn, "Tab 3 QB Lens bar exposes Pin to My Dashboard button");
  qbPinBtn.dispatch("click");
  assert($("tab-ws-dashboard").textContent === "5 · My Dashboard (2)", "Pin from QB updates tab badge to (2)");
  assert(qbHost.querySelector(".ws-qb-lens-bar").textContent.includes("Pinned ✓ (Open My Dashboard →)"), "QB displays confirmation feedback");
  assert(WS.getWidgets()[1].scope.mode === "qb" && WS.getWidgets()[1].lens === "map", "QB widget cloned qb scope + active map lens");

  // 3. Open My Dashboard via confirmation link and Copy Shareable Dashboard Link
  const openDashBtn = qbHost.querySelector(".ws-qb-lens-bar").querySelectorAll("button").find((b) => b.textContent.includes("Pinned ✓ (Open My Dashboard →)"));
  openDashBtn.dispatch("click");
  assert(WS._state.tab === "dashboard", "Clicking confirmation link opened My Dashboard tab");

  const dashPanel = $("panel-ws-dashboard");
  const copyBtn = dashPanel.querySelectorAll("button").find((b) => b.textContent === "Copy Shareable Dashboard Link");
  assert(copyBtn, "Copy Shareable Dashboard Link button present");
  copyBtn.dispatch("click");
  await new Promise((r) => setTimeout(r, 10));
  assert(CLIPBOARD_TEXT.includes("#ws=dashboard&w="), "Clipboard received shareable hash URL: " + CLIPBOARD_TEXT);
  const hash = globalThis.location.hash;
  assert(hash.startsWith("#ws=dashboard&w="), "location.hash updated to shareable link");
  assert(hash.length < 2048, "Shareable hash stays compact (< 2 KB), got " + hash.length);
  const wParam = new URLSearchParams(hash.slice(1)).get("w");
  assert(/^[A-Za-z0-9\-_]+$/.test(wParam), "w param uses unpadded base64url");

  // 4. Hydrate a fresh workspace state from that exact hash URL via fromHash()
  assert(typeof fromHash === "function", "explore.js exposes top-level fromHash()");
  WS.setWidgets([]);
  WS.setTab("dossiers", { updateHash: false });
  assert(WS.getWidgets().length === 0 && WS._state.tab === "dossiers", "Workspace reset before hydration");
  globalThis.location.hash = hash;
  fromHash();
  assert(WS._state.tab === "dashboard", "fromHash restored dashboard tab");
  assert(WS.getWidgets().length === 2, "fromHash restored exact 2 widgets, got " + WS.getWidgets().length);
  assert($("tab-ws-dashboard").textContent === "5 · My Dashboard (2)", "Hydrated dashboard restored badge count");
  assert(dashPanel.querySelectorAll(".ws-dash-widget").length === 2, "Hydrated dashboard rendered 2 widget cards");

  // 5. Live filter sync re-projects every Pinned Widget
  const w0Before = dashPanel.querySelectorAll(".ws-dash-widget")[0].textContent;
  assert(w0Before.includes("2 attacks"), "Before region filter, AlphaLock widget shows 2 attacks: " + w0Before);
  S.region = "europe";
  $("f-region").value = "europe";
  syncGraph();
  const w0After = dashPanel.querySelectorAll(".ws-dash-widget")[0].textContent;
  const w1After = dashPanel.querySelectorAll(".ws-dash-widget")[1].textContent;
  assert(w0After.includes("1 attack") && !w0After.includes("1 attacks"), "After europe filter, AlphaLock widget re-projected to 1 attack: " + w0After);
  assert(w1After.includes("2 attacks"), "After europe filter, QB all-attacks widget re-projected to 2 attacks: " + w1After);

  // 6. Corrupted hash & XSS payload safety
  globalThis.location.hash = "#ws=dashboard&w=not+valid=base64url!";
  fromHash();
  assert(WS._state.tab === "dashboard" && WS.getWidgets().length === 0, "Corrupted hash safely resets to empty dashboard");
  const xssTitle = '<img src=x onerror="alert(1)">';
  const xssHash = "#ws=dashboard&w=" + Charts.encodeWidgets([{ title: xssTitle, scope: { mode: "entities", entities: [] }, lens: "table", wd: 1 }]);
  globalThis.location.hash = xssHash;
  fromHash();
  assert(dashPanel.querySelectorAll("img").length === 0, "No <img> element injected from XSS title");
  assert(dashPanel.textContent.includes(xssTitle), "XSS title escaped safely as literal text");

  console.log("DASHBOARD_SHARE_AND_SYNC_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "dashboard_share_sync.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Dashboard share/sync smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "DASHBOARD_SHARE_AND_SYNC_OK" in r.stdout


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_review_fixes_charts_explore_and_workspace(tmp_path):
    """Regression coverage for ADR 0017 stated-only vuln scoping/dims, trend toYear cap,
    onCountryClick/onDimChange/onMatrixChange callbacks, matrixDims (md) widget codec,
    explore.js LENS_STATE dim persistence + single action-mode render + renderLensDock proj return,
    and workspace.js Tab 3 filter forwarding/pill sync/matrixDims capture + Dashboard inline sync."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.disabled = false; this.clientWidth = 800; this.selected = false;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k === "disabled") this.disabled = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; if (k === "disabled") this.disabled = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    if (ev === "click" && this.disabled) return;
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel.startsWith(".") && cur.classList.contains(sel.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  focus() {}
  scrollIntoView() {}
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1"], ["paths", "2"], ["builder", "3"], ["canvas", "4"], ["dashboard", "5 · My Dashboard"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "div");
}
for (const id of [
  "gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-lens-dock", "gv-list",
  "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
  "f-from", "f-to", "f-region", "f-grade",
]) {
  const n = makeEl(id);
  if (id === "gv-list" || id === "query") n.append(new FakeNode("div"));
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = {
      force: (k, fn) => (fn !== undefined ? (forces.set(k, fn), sim) : (forces.get(k) || fakeForce())),
      alphaDecay: () => sim, on: () => sim, stop: () => sim, restart: () => sim,
      nodes: () => sim, alpha: () => 0, alphaMin: () => 0.01, tick: () => {},
    };
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = [(SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js")]
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  Charts.setWorld({
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z" },
    other: [],
  });
  D = {
    lo: 2021, hi: 2026,
    meta: { attacks: 3, first_date: "2022-01-10", last_date: "2026-04-05", generated: "2026-04-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "sector/finance": { name: "Finance" },
      "group/alpha": { name: "AlphaLock" },
      "group/beta": { name: "BetaSpider" },
    },
    ent: {
      groups: {
        "group/alpha": { name: "AlphaLock", cves: { "vuln/cve-1": "attributed" }, techniques: ["technique/t1190"] },
        "group/beta": { name: "BetaSpider", cves: {}, techniques: [] },
      },
      vulns: { "vuln/cve-1": { cve: "CVE-2025-1111", category: "product-category/vpn", cvss: 9.8 }, "vuln/cve-2": { cve: "CVE-2025-2222", cvss: 7.0 } },
      techniques: { "technique/t1190": { id: "T1190", name: "Exploit App", mitigations: [] } },
      mitigations: {}, categories: { "product-category/vpn": "VPN" },
      weaknesses: {}, software: {}, campaigns: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2022-02-10", victim: "HealthOne", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: ["vuln/cve-1"], vulns_inferred: [], techniques: ["technique/t1190"], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2022-05-10", victim: "ClinicDE", named: true, victim_grade: "claimed", sector: "sector/finance", country: "DE", groups: ["group/beta"], vulns: [], vulns_inferred: ["vuln/cve-1"], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2021; S.to = 2022; S.grade = "claimed"; S.region = "";
  $("f-from").value = "2021"; $("f-to").value = "2022"; $("f-region").value = "";
  KG.build(D.ent, topSelection(), null);
  WS.init(D, topSelection);

  // 1. ADR 0017: direct vuln projection uses stated vulns only (excludes attack/2 inferred-only).
  const vp = Charts.projectScope({ mode: "entities", entities: [{ kind: "vuln", key: "vuln/cve-1" }] }, D.rows, D.meta);
  assert(vp.rows.map((r) => r.id).join(",") === "attack/1", "direct vuln must exclude vulns_inferred, got " + vp.rows.map((r) => r.id));

  // DIM_DEFS.vuln counts stated vulns only.
  const host = new FakeNode("div");
  Charts.renderLensCard(host, { scope: { mode: "entities", entities: [] }, lens: "bars", dim: "vuln", rows: D.rows, meta: D.meta });
  host.querySelector(".lens-tbl-toggle").dispatch("click");
  const vulnBody = host.querySelector("tbody").textContent;
  assert(vulnBody === "CVE-2025-11111", "vuln breakdown table should show 1 stated attack, got: " + vulnBody);

  // 2. _buildMonthSeries respects toYear (stops at 2022-12, not 2026).
  Charts.renderLensCard(host, { scope: { mode: "entities", entities: [] }, lens: "trend", rows: D.rows, meta: D.meta, fromYear: 2022, toYear: 2022 });
  host.querySelector(".lens-tbl-toggle").dispatch("click");
  assert(host.textContent.includes("2022-12"), "trend stops at 2022-12");
  assert(!host.textContent.includes("2023-01"), "trend must NOT extend past toYear=2022");

  // 3. renderLensCard forwards onCountryClick, onDimChange, onMatrixChange.
  let clickedCountry = null, changedDim = null, changedMatrix = null;
  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "map", rows: D.rows, meta: D.meta,
    onCountryClick: (code) => { clickedCountry = code; },
  });
  const usPath = host.querySelectorAll("path").find((p) => p.dataset.code === "US");
  assert(usPath, "US path rendered");
  usPath.parentNode.dispatch("click");
  assert(clickedCountry === "US", "onCountryClick invoked with US");

  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "bars", dim: "sector", rows: D.rows, meta: D.meta,
    onDimChange: (d) => { changedDim = d; },
  });
  const dimSel = host.querySelector(".lens-dim-sel");
  dimSel.value = "country"; dimSel.dispatch("change");
  assert(changedDim === "country", "onDimChange invoked with country");

  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "matrix", matrixDims: ["group", "sector"], rows: D.rows, meta: D.meta,
    onMatrixChange: (md) => { changedMatrix = md; },
  });
  const mSels = host.querySelectorAll(".lens-dim-sel");
  mSels[1].value = "country"; mSels[1].dispatch("change");
  assert(Array.isArray(changedMatrix) && changedMatrix[0] === "group" && changedMatrix[1] === "country", "onMatrixChange invoked with [group, country]");

  // 4. Widget codec preserves optional md (matrixDims) and stays v:1 backwards-compatible.
  const encMd = Charts.encodeWidgets([{ scope: { mode: "entities", entities: [] }, lens: "matrix", matrixDims: ["group", "country"], wd: 2 }]);
  const decMd = Charts.decodeWidgets(encMd);
  assert(decMd.length === 1 && decMd[0].matrixDims[0] === "group" && decMd[0].matrixDims[1] === "country", "matrixDims round-tripped");
  const encPlain = Charts.encodeWidgets([{ scope: { mode: "entities", entities: [] }, lens: "trend", wd: 1 }]);
  const decPlain = Charts.decodeWidgets(encPlain);
  assert(!("matrixDims" in decPlain[0]), "omitted matrixDims stays absent");

  // 5. explore.js: LENS_STATE persists dim + matrixDims across Pin, returns proj, captures matrixDims, single action render.
  drawGraph();
  const retProj = renderLensDock({ mode: "entities", entities: [] });
  assert(retProj && Array.isArray(retProj.rows) && retProj.rows.length === 2, "renderLensDock returns proj");
  const dock = $("gv-lens-dock");
  dock.querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "matrix").dispatch("click");
  const dockSels = dock.querySelectorAll(".lens-dim-sel");
  dockSels[0].value = "sector"; dockSels[0].dispatch("change");
  dockSels[1].value = "country"; dockSels[1].dispatch("change");
  assert(LENS_STATE.matrixDims[0] === "sector" && LENS_STATE.matrixDims[1] === "country", "LENS_STATE tracks matrixDims");
  dock.querySelector(".lens-pin-btn").dispatch("click");
  const pinnedDock = WS.getWidgets()[0];
  assert(pinnedDock.matrixDims && pinnedDock.matrixDims[0] === "sector" && pinnedDock.matrixDims[1] === "country", "dock pin captured matrixDims");
  assert(dock.querySelectorAll(".lens-dim-sel")[0].value === "sector", "pinning preserved selected dim");

  // Click country on dock map narrows scope to that country.
  dock.querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "map").dispatch("click");
  const dockUs = dock.querySelectorAll("path").find((p) => p.dataset.code === "US");
  dockUs.parentNode.dispatch("click");
  assert(LENS_STATE.scope.entities.some((e) => e.kind === "country" && e.key === "US"), "map click narrowed scope to US");

  // syncGraph in action mode does NOT double-render renderLensDock.
  let dockCalls = 0;
  const origRenderCard = Charts.renderLensCard;
  Charts.renderLensCard = (...args) => { dockCalls++; return origRenderCard(...args); };
  KG_UI.mode = "action";
  syncGraph();
  Charts.renderLensCard = origRenderCard;
  assert(dockCalls === 1, "action-mode syncGraph must call renderLensCard once, got " + dockCalls);

  // 6. workspace.js: Tab 3 forwards toYear=2022, syncs qbLensBar on inner table click, captures matrixDims.
  WS._state.qb = { rootKind: "attack", clauses: [], aggMode: "rows", minGrade: "claimed", sparqlMode: "named-graphs" };
  WS._state.qbLens = "trend";
  WS.setTab("builder");
  const qbHost = $("panel-ws-builder");
  qbHost.querySelector(".lens-tbl-toggle").dispatch("click");
  assert(qbHost.textContent.includes("2022-12") && !qbHost.textContent.includes("2023-01"), "Tab 3 trend respected f-to=2022");
  qbHost.querySelector(".ws-qb-lens-host").querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "table").dispatch("click");
  const queryPill = qbHost.querySelector(".ws-qb-lens-bar").querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "query");
  assert(queryPill.classList.contains("on"), "inner Attack Table click updated outer qbLensBar pill");

  // 7. workspace.js: Dashboard inline dim/matrix axis changes sync S.widgets and location.hash.
  WS.setWidgets([{ scope: { mode: "entities", entities: [] }, lens: "matrix", matrixDims: ["group", "sector"], wd: 2 }]);
  WS.setTab("dashboard", { updateHash: true });
  const dash = $("panel-ws-dashboard");
  const dashSels = dash.querySelectorAll(".lens-dim-sel");
  dashSels[1].value = "country"; dashSels[1].dispatch("change");
  assert(WS.getWidgets()[0].matrixDims[1] === "country", "dashboard widget matrixDims updated");
  const decHash = Charts.decodeWidgets(new URLSearchParams(globalThis.location.hash.slice(1)).get("w"));
  assert(decHash[0].matrixDims && decHash[0].matrixDims[1] === "country", "dashboard hash synced matrixDims");

  console.log("REVIEW_FIXES_FRONTEND_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "review_fixes_frontend.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Frontend review-fixes smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "REVIEW_FIXES_FRONTEND_OK" in r.stdout


def _yaml_jobs(text: str) -> dict[str, str]:
    """Extract two-space-indented job blocks under top-level `jobs:` without requiring PyYAML."""
    m = re.search(r"^jobs:\s*\n", text, re.M)
    assert m, "workflow missing top-level `jobs:` section"
    rest = text[m.end():]
    jobs: dict[str, str] = {}
    matches = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*\n", rest, re.M))
    for i, jm in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(rest)
        jobs[jm.group(1)] = rest[jm.start():end]
    return jobs


def test_ci_workflow_and_pages_predeploy_gate():
    """CI workflow runs fast-checks and full-suite, and pages.yml gates deploy and sync-space on check."""
    workflows = Path(__file__).parent.parent / ".github" / "workflows"
    ci_path = workflows / "ci.yml"
    assert ci_path.exists(), ".github/workflows/ci.yml is missing"
    ci = ci_path.read_text(encoding="utf-8")

    # Triggers on push to main and pull_request
    on_match = re.search(r"^on:\s*\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)", ci, re.M | re.S)
    assert on_match, "ci.yml missing top-level `on:` section"
    on_block = on_match.group(1)
    assert re.search(r"^  push:\s*\n(?:    .*\n)*?    branches:\s*\[main\]", on_block, re.M), "ci.yml must trigger on push to [main]"
    assert re.search(r"^  pull_request:", on_block, re.M), "ci.yml must trigger on pull_request"

    ci_jobs = _yaml_jobs(ci)
    assert "fast-checks" in ci_jobs, "ci.yml missing fast-checks job"
    fast = ci_jobs["fast-checks"]
    assert "python-version:" in fast and "3.12" in fast, "fast-checks must set up Python 3.12"
    assert "node-version:" in fast and "22" in fast, "fast-checks must set up Node 22"
    assert "PYTHONPATH=src pytest -q tests/test_mcp.py tests/test_sparql_http.py tests/test_site.py" in fast
    assert "cyberkg.mcp_server" in fast and "cyberkg.mcp_adapters" in fast and "rdflib" in fast, "fast-checks must assert zero rdflib import for cyberkg.mcp_server and cyberkg.mcp_adapters"
    assert ".innerHTML" in fast and "--exclude-dir=__pycache__" in fast and "site/" in fast and "src/cyberkg/" in fast, "fast-checks must ban .innerHTML in site/ and src/cyberkg/ excluding __pycache__"

    assert "full-suite" in ci_jobs, "ci.yml missing full-suite job"
    full = ci_jobs["full-suite"]
    assert "python-version:" in full and "3.12" in full, "full-suite must set up Python 3.12"
    assert "node-version:" in full and "22" in full, "full-suite must set up Node 22"
    assert "-e '.[dev]'" in full, "full-suite must install -e '.[dev]'"
    assert re.search(r"\bpytest -q\b", full), "full-suite must run pytest -q"

    pages = (workflows / "pages.yml").read_text(encoding="utf-8")
    pages_jobs = _yaml_jobs(pages)
    assert "check" in pages_jobs, "pages.yml missing check job"
    check = pages_jobs["check"]
    assert "python-version:" in check and "3.12" in check, "pages.yml check job must set up Python 3.12"
    assert "node-version:" in check and "22" in check, "pages.yml check job must set up Node 22"
    assert "PYTHONPATH=src pytest -q tests/test_mcp.py tests/test_sparql_http.py tests/test_site.py" in check
    assert "cyberkg.mcp_server" in check and "cyberkg.mcp_adapters" in check and "rdflib" in check, "pages.yml check job must assert zero rdflib import"
    assert ".innerHTML" in check and "--exclude-dir=__pycache__" in check and "site/" in check and "src/cyberkg/" in check, "pages.yml check job must ban .innerHTML excluding __pycache__"

    for gated in ("deploy", "sync-space"):
        assert gated in pages_jobs, f"pages.yml missing {gated} job"
        assert re.search(r"^    needs:\s*check\b", pages_jobs[gated], re.M), f"pages.yml {gated} must declare needs: check"


def test_explore_compact_inline_filter_bar():
    """Explorer sticky top filter bar uses a compact horizontal inline layout without affecting index.html."""
    explore_html = (SITE / "explore.html").read_text(encoding="utf-8")
    index_html = (SITE / "index.html").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")

    m = re.search(r'<form\b[^>]*\bid="filters"[^>]*>', explore_html)
    assert m, "explore.html missing #filters form"
    cls_m = re.search(r'\bclass="([^"]*)"', m.group(0))
    assert cls_m and "filters-inline" in cls_m.group(1).split(), f"explore.html #filters must have class filters-inline: {m.group(0)}"

    idx_m = re.search(r'<form\b[^>]*\bid="filters"[^>]*>', index_html)
    assert idx_m and "filters-inline" not in idx_m.group(0), "index.html #filters must remain untouched"

    inline_rule = re.search(r"\.filters\.filters-inline\s*\{([^}]*)\}", css)
    assert inline_rule and re.search(r"flex-direction\s*:\s*row\b", inline_rule.group(1)), "style.css missing .filters.filters-inline { flex-direction: row }"

    label_rule = re.search(r"\.filters\.filters-inline\s+label\s*\{([^}]*)\}", css)
    assert label_rule and re.search(r"flex-direction\s*:\s*row\b", label_rule.group(1)), "style.css missing .filters.filters-inline label { flex-direction: row }"


def test_charts_drilldown_removable_chips_and_csv_export_dom_smoke(tmp_path):
    """Bidirectional Lens drill-down (bar/cell clicks), removable scope chips, Clear scope, and RFC 4180 CSV export."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.disabled = false; this.clientWidth = 800; this.selected = false;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k === "disabled") this.disabled = true;
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; if (k === "disabled") this.disabled = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    if (ev === "click" && this.disabled) return;
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  click() {
    if (this.tagName.toLowerCase() === "a" && this._attrs.download) {
      DOWNLOADS.push({ download: this._attrs.download, href: this._attrs.href });
    }
    this.dispatch("click");
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      const attrM = sel.match(/^(\w+)\[data-([a-z]+)\]$/);
      if (attrM) return n.tagName.toLowerCase() === attrM[1] && (`data-${attrM[2]}` in n._attrs);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel.startsWith(".") && cur.classList.contains(sel.slice(1))) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  focus() {}
  scrollIntoView() {}
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
const BLOBS = [];
const DOWNLOADS = [];
globalThis.Blob = class FakeBlob {
  constructor(parts, opts) { this.text = parts.join(""); this.type = (opts && opts.type) || ""; }
};
const _origURL = globalThis.URL;
globalThis.URL = Object.assign(function(...args) { return new _origURL(...args); }, {
  createObjectURL: (blob) => { BLOBS.push(blob); return "blob:test/" + (BLOBS.length - 1); },
  revokeObjectURL: () => {},
});
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1"], ["paths", "2"], ["builder", "3"], ["canvas", "4"], ["dashboard", "5 · My Dashboard"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "div");
}
for (const id of [
  "gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-lens-dock", "gv-list",
  "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
  "f-from", "f-to", "f-region", "f-grade",
]) {
  const n = makeEl(id);
  if (id === "gv-list" || id === "query") n.append(new FakeNode("div"));
}
const fakeBody = new FakeNode("body");
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: fakeBody,
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = {
      force: (k, fn) => (fn !== undefined ? (forces.set(k, fn), sim) : (forces.get(k) || fakeForce())),
      alphaDecay: () => sim, on: () => sim, stop: () => sim, restart: () => sim,
      nodes: () => sim, alpha: () => 0, alphaMin: () => 0.01, tick: () => {},
    };
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = [(SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js")]
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  Charts.setWorld({
    viewBox: "0 0 1000 500",
    countries: { US: "M10,10L20,10L20,20Z", DE: "M30,10L40,10L40,20Z" },
    other: [],
  });
  D = {
    lo: 2022, hi: 2022,
    meta: { attacks: 2, first_date: "2022-01-10", last_date: "2022-05-10", generated: "2022-05-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "sector/finance": { name: "Finance, \"Banking\"" },
      "group/alpha": { name: "AlphaLock" },
      "group/beta": { name: "BetaSpider" },
    },
    ent: {
      groups: {
        "group/alpha": { name: "AlphaLock", cves: {}, techniques: [] },
        "group/beta": { name: "BetaSpider", cves: {}, techniques: [] },
      },
      vulns: {}, techniques: {}, mitigations: {}, categories: {}, weaknesses: {}, software: {}, campaigns: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2022-02-10", victim: "Health, \"One\"", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
      { id: "attack/2", date: "2022-05-10", victim: "FinCorp", named: true, victim_grade: "claimed", sector: "sector/finance", country: "DE", groups: ["group/beta"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2022; S.to = 2022; S.grade = "claimed"; S.region = "";
  KG.build(D.ent, topSelection(), null);
  WS.init(D, topSelection);

  const host = new FakeNode("div");

  // 1. Clicking a bar in Top Breakdown invokes onBarClick(dim, key)
  let barHit = null;
  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "bars", dim: "sector", rows: D.rows, meta: D.meta,
    onBarClick: (dim, key) => { barHit = [dim, key]; },
  });
  const barMarks = host.querySelectorAll("g");
  assert(barMarks.length >= 2, "expected bar <g> marks");
  assert(barMarks[0].getAttribute("role") === "button", "clickable bar mark must have role=button");
  assert(barMarks[0].getAttribute("tabindex") === "0", "clickable bar mark must have tabindex=0");
  barMarks[0].dispatch("click");
  assert(barHit && barHit[0] === "sector" && (barHit[1] === "sector/healthcare" || barHit[1] === "sector/finance"),
    "onBarClick not fired with (dim, key), got " + JSON.stringify(barHit));
  barHit = null;
  let barSpacePrevented = false;
  barMarks[0].dispatch("keydown", { key: " ", preventDefault() { barSpacePrevented = true; } });
  assert(barHit && barHit[0] === "sector" && barSpacePrevented, "Space key must trigger onBarClick and preventDefault");
  barHit = null;
  barMarks[0].dispatch("keydown", { key: "Enter" });
  assert(barHit && barHit[0] === "sector", "Enter key must trigger onBarClick");

  // 2. Clicking a cell in Coverage Matrix invokes onCellClick(rDim, rKey, cDim, cKey) & sets dynamic aria-label
  let cellHit = null;
  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "matrix", matrixDims: ["group", "sector"], rows: D.rows, meta: D.meta,
    onCellClick: (rDim, rKey, cDim, cKey) => { cellHit = [rDim, rKey, cDim, cKey]; },
  });
  const mSvg = host.querySelector("svg");
  assert(mSvg && mSvg.getAttribute("aria-label") === "Attacks by attacker group and sector",
    "dynamic matrix aria-label mismatch: " + (mSvg && mSvg.getAttribute("aria-label")));
  const cellMarks = host.querySelectorAll("g");
  assert(cellMarks.length >= 4, "expected matrix cell <g> marks");
  assert(cellMarks[0].getAttribute("role") === "button", "clickable heatmap cell must have role=button");
  assert(cellMarks[0].getAttribute("tabindex") === "0", "clickable heatmap cell must have tabindex=0");
  cellMarks[0].dispatch("click");
  assert(cellHit && cellHit[0] === "group" && cellHit[2] === "sector" && cellHit[1] && cellHit[3],
    "onCellClick not fired with (rDim, rKey, cDim, cKey), got " + JSON.stringify(cellHit));
  cellHit = null;
  let cellSpacePrevented = false;
  cellMarks[0].dispatch("keydown", { key: " ", preventDefault() { cellSpacePrevented = true; } });
  assert(cellHit && cellHit[0] === "group" && cellHit[2] === "sector" && cellSpacePrevented,
    "Space key must trigger onCellClick and preventDefault");

  // 3. Direct heatmap 7th argument onCellClick(rKey, cKey) and default/custom 8th param ariaLabel
  let hmHit = null;
  const hmHost = new FakeNode("div");
  heatmap(hmHost, ["r1"], ["c1"], () => 3, (k) => k, (k) => k, (r, c) => { hmHit = [r, c]; });
  assert(hmHost.querySelector("svg").getAttribute("aria-label") === "Attacks by group and sector", "heatmap default aria-label mismatch");
  hmHost.querySelectorAll("g")[0].dispatch("click");
  assert(hmHit && hmHit[0] === "r1" && hmHit[1] === "c1", "heatmap onCellClick failed: " + JSON.stringify(hmHit));
  const hmHost2 = new FakeNode("div");
  heatmap(hmHost2, ["r1"], ["c1"], () => 3, (k) => k, (k) => k, null, "Custom matrix label");
  assert(hmHost2.querySelector("svg").getAttribute("aria-label") === "Custom matrix label", "heatmap custom aria-label mismatch");
  assert(hmHost2.querySelectorAll("g")[0].getAttribute("role") === null, "non-clickable heatmap cell must not have role=button");

  // 4. Removable scope chips + Clear scope button
  let removedIdx = -1;
  let cleared = false;
  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [{ kind: "group", key: "group/alpha" }, { kind: "sector", key: "sector/healthcare" }] },
    lens: "table", rows: D.rows, meta: D.meta,
    onRemoveEntity: (i) => { removedIdx = i; },
    onClearScope: () => { cleared = true; },
  });
  const rmBtns = host.querySelectorAll(".lens-chip-rm");
  assert(rmBtns.length === 2, "expected 2 removable chip buttons, got " + rmBtns.length);
  rmBtns[1].dispatch("click");
  assert(removedIdx === 1, "onRemoveEntity should receive index 1, got " + removedIdx);
  const clearBtn = host.querySelector(".lens-clear-btn");
  assert(clearBtn && clearBtn.textContent.includes("Clear scope"), "expected Clear scope button");
  clearBtn.dispatch("click");
  assert(cleared === true, "onClearScope should have fired");

  // 5. No Clear scope button when scope has 0 entities
  Charts.renderLensCard(host, {
    scope: { mode: "entities", entities: [] }, lens: "table", rows: D.rows, meta: D.meta,
    onClearScope: () => {},
  });
  assert(!host.querySelector(".lens-clear-btn"), "Clear scope must not render when entities empty");

  // 6. Charts.toCsv matches active lens and escapes RFC 4180 commas/quotes
  assert(typeof Charts.toCsv === "function", "Charts.toCsv must be exported");
  const proj = Charts.projectScope({ mode: "entities", entities: [] }, D.rows, D.meta);
  const csvMap = Charts.toCsv(proj, { lens: "map", meta: D.meta });
  assert(csvMap.startsWith("Country,Attacks\n"), "map CSV header: " + csvMap);
  const csvTrend = Charts.toCsv(proj, { lens: "trend", meta: D.meta, fromYear: 2022, toYear: 2022 });
  assert(csvTrend.startsWith("Month,Attacks\n") && csvTrend.includes("2022-02,1"), "trend CSV: " + csvTrend);
  const csvBars = Charts.toCsv(proj, { lens: "bars", dim: "sector", meta: D.meta });
  assert(csvBars.startsWith("Sector,Attacks\n") && csvBars.includes('"Finance, ""Banking""' + '",1'), "bars CSV escaping failed: " + csvBars);
  const csvMatrix = Charts.toCsv(proj, { lens: "matrix", matrixDims: ["group", "sector"], meta: D.meta });
  assert(csvMatrix.includes("AlphaLock") && csvMatrix.includes('"Finance, ""Banking""' + '"'), "matrix CSV escaping failed: " + csvMatrix);
  const csvTable = Charts.toCsv(proj, { lens: "table", meta: D.meta });
  assert(csvTable.startsWith("Date,Victim,Group,Sector,Country,Evidence\n") && csvTable.includes('"Health, ""One""' + '"'), "table CSV escaping failed: " + csvTable);

  // 6b. CSV formula injection neutralization (prefix leading =, +, -, @, \t, \r with ')
  const formulaRows = [
    { id: "attack/f1", date: "2022-03-01", victim: "=SUM(A1)", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/f2", date: "2022-03-02", victim: "=HYPERLINK(\"http://x\",\"y\")", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/f3", date: "2022-03-03", victim: "+1+1", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/f4", date: "2022-03-04", victim: "@cmd", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/f5", date: "2022-03-05", victim: "-cmd", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    { id: "attack/f6", date: "2022-03-06", victim: "\tlead", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: [], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
  ];
  const csvFormula = Charts.toCsv({ rows: formulaRows }, { lens: "table", meta: D.meta });
  assert(csvFormula.includes("'=SUM(A1)"), "leading = must be prefixed with ': " + csvFormula);
  assert(csvFormula.includes("\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""), "leading = with comma/quotes must be prefixed then quoted: " + csvFormula);
  assert(csvFormula.includes("'+1+1"), "leading + must be prefixed with ': " + csvFormula);
  assert(csvFormula.includes("'@cmd"), "leading @ must be prefixed with ': " + csvFormula);
  assert(csvFormula.includes("'-cmd"), "leading - must be prefixed with ': " + csvFormula);
  assert(csvFormula.includes("'\tlead"), "leading tab must be prefixed with ': " + csvFormula);

  // Clicking CSV button triggers download
  const csvBtn = host.querySelector(".lens-csv-btn");
  assert(csvBtn && csvBtn.textContent.trim() === "CSV", "expected CSV button in renderLensCard");
  csvBtn.dispatch("click");
  assert(BLOBS.length === 1 && BLOBS[0].text === csvTable, "CSV button download content mismatch");
  assert(DOWNLOADS.length === 1 && DOWNLOADS[0].download.endsWith(".csv"), "CSV download filename must end in .csv");

  // 7. explore.js renderLensDock wires onBarClick, onCellClick, onRemoveEntity, onClearScope
  renderLensDock({ mode: "entities", entities: [] });
  const dock = $("gv-lens-dock");
  dock.querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "bars").dispatch("click");
  const dDim = dock.querySelector(".lens-dim-sel");
  dDim.value = "sector"; dDim.dispatch("change");
  dock.querySelectorAll("g")[0].dispatch("click");
  assert(LENS_STATE.scope.entities.some((e) => e.kind === "sector"), "dock bar click narrowed scope to sector");
  // Clicking matrix cell adds group + sector without duplicating sector
  renderLensDock({ mode: "entities", entities: [] });
  dock.querySelectorAll(".lens-pill").find((b) => b.dataset.lens === "matrix").dispatch("click");
  const mSels = dock.querySelectorAll(".lens-dim-sel");
  mSels[0].value = "group"; mSels[0].dispatch("change");
  mSels[1].value = "sector"; mSels[1].dispatch("change");
  dock.querySelectorAll("g")[0].dispatch("click");
  assert(LENS_STATE.scope.entities.length === 2, "dock matrix cell click sets 2 entities, got " + JSON.stringify(LENS_STATE.scope.entities));
  // Remove one chip
  dock.querySelectorAll(".lens-chip-rm")[0].dispatch("click");
  assert(LENS_STATE.scope.entities.length === 1, "removing chip leaves 1 entity, got " + JSON.stringify(LENS_STATE.scope.entities));
  // Clear scope
  dock.querySelector(".lens-clear-btn").dispatch("click");
  assert(LENS_STATE.scope.entities.length === 0, "Clear scope resets to 0 entities");

  console.log("LENS_DRILLDOWN_CSV_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "lens_drilldown_csv.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Cycle 2 DOM smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "LENS_DRILLDOWN_CSV_OK" in r.stdout


def test_custom_dashboard_rename_and_portals_dom_smoke(tmp_path):
    """5 · My Dashboard supports inline widget renaming (synced to URL hash) and Open in Graph / Edit Query portals."""
    harness = r"""
"use strict";
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(s) { this._set = new Set((s || "").trim().split(/\s+/).filter(Boolean)); }
  _syncToAttr() { this._el._attrs.class = [...this._set].join(" "); }
  add(...cs) { cs.forEach((c) => c && this._set.add(c)); this._syncToAttr(); }
  remove(...cs) { cs.forEach((c) => this._set.delete(c)); this._syncToAttr(); }
  toggle(c, force) {
    const on = force === undefined ? !this._set.has(c) : Boolean(force);
    if (on) this._set.add(c); else this._set.delete(c);
    this._syncToAttr();
    return on;
  }
  contains(c) { return this._set.has(c); }
}
class FakeNode {
  constructor(tag, ns = null) {
    this.tagName = tag; this.ns = ns; this._attrs = {}; this.children = [];
    this.parentNode = null; this.listeners = {}; this.style = {}; this.dataset = {};
    this.classList = new ClassList(this); this._text = ""; this.hidden = false;
    this.value = ""; this.disabled = false; this.clientWidth = 800; this.selected = false;
  }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text; }
  set textContent(v) { this.children = []; this._text = v == null ? "" : String(v); }
  get className() { return this._attrs.class || ""; }
  set className(v) { this._attrs.class = String(v); this.classList._syncFromAttr(v); }
  setAttribute(k, v) {
    this._attrs[k] = String(v);
    if (k === "class") this.classList._syncFromAttr(String(v));
    if (k === "hidden") this.hidden = true;
    if (k === "disabled") this.disabled = true;
    if (k === "value") this.value = String(v);
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  removeAttribute(k) { delete this._attrs[k]; if (k === "disabled") this.disabled = false; }
  append(...nodes) {
    for (const n of nodes) {
      if (n == null || n === false) continue;
      if (Array.isArray(n)) { this.append(...n); continue; }
      const child = n instanceof FakeNode ? n : Object.assign(new FakeNode("#text"), { _text: String(n) });
      child.parentNode = this;
      this.children.push(child);
    }
  }
  replaceChildren(...nodes) { this.children = []; this._text = ""; this.append(...nodes); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatch(ev, evtObj = {}) {
    if (ev === "click" && this.disabled) return;
    const e = Object.assign({ type: ev, target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} }, evtObj);
    for (const fn of this.listeners[ev] || []) fn(e);
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      const attrExact = sel.match(/^\[([a-zA-Z0-9_-]+)="([^"]*)"\]$/);
      if (attrExact) return n.getAttribute(attrExact[1]) === attrExact[2];
      if (sel.startsWith("[role=") && sel.endsWith("]")) {
        const want = sel.slice(6, -1).replace(/^"|"$/g, "");
        return n.getAttribute("role") === want;
      }
      if (sel.startsWith(".")) return sel.slice(1).split(".").filter(Boolean).every((c) => n.classList.contains(c));
      if (sel.startsWith("#")) return n.getAttribute("id") === sel.slice(1);
      return n.tagName.toLowerCase() === sel.toLowerCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  focus() {}
  select() {}
  scrollIntoView() {}
  getBBox() { return { x: 10, y: 10, width: 40, height: 30 }; }
}
globalThis.Node = FakeNode;
const ELEMENTS = new Map();
function makeEl(id, tag = "div") {
  const n = new FakeNode(tag);
  n.setAttribute("id", id);
  ELEMENTS.set(id, n);
  return n;
}
const wsTabs = makeEl("ws-tabs");
for (const [key, lbl] of [["dossiers", "1"], ["paths", "2"], ["builder", "3"], ["canvas", "4"], ["dashboard", "5 · My Dashboard"]]) {
  const b = new FakeNode("button");
  b.setAttribute("id", "tab-ws-" + key);
  b.setAttribute("role", "tab");
  b.dataset.ws = key;
  b.textContent = lbl;
  wsTabs.append(b);
  ELEMENTS.set("tab-ws-" + key, b);
  makeEl("panel-ws-" + key, "div");
}
for (const id of [
  "gv-tools", "gv-action-strip", "gv", "gv-panel", "gv-legend", "gv-lens-dock", "gv-list",
  "tip", "detail", "detail-body", "detail-close", "pop", "meta", "builder", "view", "query", "model", "claims",
  "f-from", "f-to", "f-region", "f-grade",
]) {
  const n = makeEl(id);
  if (id === "gv-list" || id === "query") n.append(new FakeNode("div"));
}
globalThis.document = {
  createElement: (t) => new FakeNode(t),
  createElementNS: (ns, t) => new FakeNode(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode("#text"), { _text: String(t) }),
  getElementById: (id) => ELEMENTS.get(id) || null,
  querySelector: (sel) => sel === ".kg-section" ? new FakeNode("section") : ELEMENTS.get(sel.replace(/^#/, "")) || null,
  addEventListener: () => {},
  body: new FakeNode("body"),
};
globalThis.window = globalThis;
globalThis.location = { search: "", hash: "", pathname: "/explore.html", href: "https://example.test/explore.html", origin: "https://example.test" };
globalThis.history = { replaceState: (_s, _t, u) => { if (u) globalThis.location.hash = u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
globalThis.matchMedia = () => ({ matches: true });
globalThis.innerWidth = 1280;
globalThis.CYBERKG_NOW = "2026-04-15T12:00:00Z";
globalThis.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
const fakeForce = () => {
  const f = () => {};
  for (const m of ["id", "distance", "strength", "distanceMax", "iterations", "links", "x", "y"]) f[m] = () => f;
  return f;
};
globalThis.d3 = {
  forceSimulation: () => {
    const forces = new Map();
    const sim = {
      force: (k, fn) => (fn !== undefined ? (forces.set(k, fn), sim) : (forces.get(k) || fakeForce())),
      alphaDecay: () => sim, on: () => sim, stop: () => sim, restart: () => sim,
      nodes: () => sim, alpha: () => 0, alphaMin: () => 0.01, tick: () => {},
    };
    return sim;
  },
  forceLink: fakeForce, forceManyBody: fakeForce, forceCollide: fakeForce, forceX: fakeForce, forceY: fakeForce,
};
"""
    scripts = [(SITE / f).read_text(encoding="utf-8") for f in ("common.js", "charts.js", "graph.js", "graphview.js", "actiongraph.js", "workspace.js")]
    explore_src = (SITE / "explore.js").read_text(encoding="utf-8")
    scripts.append(explore_src.rstrip()[:-len("main();")])

    driver = r"""
(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Assertion failed: " + msg); };
  D = {
    lo: 2022, hi: 2022,
    meta: { attacks: 2, first_date: "2022-01-10", last_date: "2022-05-10", generated: "2022-05-15T00:00:00Z", id_base: "https://example.org/id/", vocab_base: "https://example.org/vocab/" },
    dict: {
      "sector/healthcare": { name: "Healthcare" },
      "group/alpha": { name: "AlphaLock" },
    },
    ent: {
      groups: { "group/alpha": { name: "AlphaLock", cves: {}, techniques: [] } },
      vulns: {}, techniques: {}, mitigations: {}, categories: {}, weaknesses: {}, software: {}, campaigns: {}, packages: {},
    },
    rows: [
      { id: "attack/1", date: "2022-02-10", victim: "HealthOne", named: true, victim_grade: "confirmed", sector: "sector/healthcare", country: "US", groups: ["group/alpha"], vulns: [], vulns_inferred: [], techniques: [], entry: [], types: [], campaigns: [], ai_roles: [], swarm: [], source_kinds: [] },
    ],
    victims: new Map(),
  };
  S.from = 2022; S.to = 2022; S.grade = "claimed"; S.region = "";
  KG.build(D.ent, topSelection(), null);
  WS.init(D, topSelection, {
    onOpenEntityScope: (scope) => openEntityScopeInGraph(scope),
  });

  const qbSpec = {
    rootKind: "attack", minGrade: "confirmed", sparqlMode: "named-graphs", aggMode: "rows",
    clauses: [],
  };
  WS.setWidgets([
    { title: "Original Title", scope: { mode: "entities", entities: [{ kind: "group", key: "group/alpha" }] }, lens: "bars", wd: 1 },
    { title: "Saved QB View", scope: { mode: "qb", qb: qbSpec }, lens: "table", wd: 1 },
    { title: "Global Trend", scope: { mode: "entities", entities: [] }, lens: "trend", wd: 1 },
  ]);
  WS.setTab("dashboard", { updateHash: true });
  const dash = $("panel-ws-dashboard");
  const widgets = dash.querySelectorAll(".ws-dash-widget");
  assert(widgets.length === 3, "expected 3 dashboard widgets");

  // 1. Inline Rename: open editor -> Cancel preserves title -> reopen -> Save updates title and hash
  const renameBtn0 = widgets[0].querySelector('[aria-label="Rename widget"]');
  assert(renameBtn0 && renameBtn0.textContent.trim() === "✎", "expected ✎ Rename widget button");
  renameBtn0.dispatch("click");
  let w0 = dash.querySelectorAll(".ws-dash-widget")[0];
  let rInput = w0.querySelector(".ws-dash-rename-input");
  assert(rInput && rInput.value === "Original Title", "rename input should prefill current title");
  rInput.value = "Discarded";
  w0.querySelector(".ws-dash-rename-cancel").dispatch("click");
  assert(WS.getWidgets()[0].title === "Original Title", "Cancel must not mutate widget title");

  dash.querySelectorAll(".ws-dash-widget")[0].querySelector('[aria-label="Rename widget"]').dispatch("click");
  w0 = dash.querySelectorAll(".ws-dash-widget")[0];
  rInput = w0.querySelector(".ws-dash-rename-input");
  rInput.value = "AlphaLock Focus";
  w0.querySelector(".ws-dash-rename-save").dispatch("click");
  assert(WS.getWidgets()[0].title === "AlphaLock Focus", "Save must update widget title");
  assert(dash.querySelectorAll(".ws-dash-widget")[0].textContent.includes("AlphaLock Focus"), "card heading should show new title");
  const dec = Charts.decodeWidgets(new URLSearchParams(globalThis.location.hash.slice(1)).get("w"));
  assert(dec[0].title === "AlphaLock Focus", "URL hash must persist renamed title");

  // 2. Portal visibility: entity-scoped (>=1) has Open in Graph ↗; qb has Edit Query ↗; empty entity scope has neither
  const wCards = dash.querySelectorAll(".ws-dash-widget");
  const openGraphBtn = wCards[0].querySelector(".ws-dash-portal-btn");
  assert(openGraphBtn && openGraphBtn.textContent.includes("Open in Graph"), "entity-scoped widget needs Open in Graph ↗");
  const editQueryBtn = wCards[1].querySelector(".ws-dash-portal-btn");
  assert(editQueryBtn && editQueryBtn.textContent.includes("Edit Query"), "qb-scoped widget needs Edit Query ↗");
  assert(!wCards[2].querySelector(".ws-dash-portal-btn"), "empty-scope widget must not render portal button");

  // 3. Edit Query ↗ clones w.scope.qb into WS._state.qb and switches to Tab 3 builder
  editQueryBtn.dispatch("click");
  assert(WS._state.tab === "builder", "Edit Query ↗ must switch to Tab 3 builder, got " + WS._state.tab);
  assert(WS._state.qb && WS._state.qb.minGrade === "confirmed" && WS._state.qb !== qbSpec, "Edit Query ↗ must load a clone of w.scope.qb");

  // 4. Open in Graph ↗ switches to Tab 4 canvas and restores scope into #gv-lens-dock
  WS.setTab("dashboard", { updateHash: true });
  dash.querySelectorAll(".ws-dash-widget")[0].querySelector(".ws-dash-portal-btn").dispatch("click");
  assert(WS._state.tab === "canvas", "Open in Graph ↗ must switch to Tab 4 canvas, got " + WS._state.tab);
  assert(LENS_STATE.scope && LENS_STATE.scope.entities.some((e) => e.kind === "group" && e.key === "group/alpha"),
    "Open in Graph ↗ must restore entity scope into Lens dock");

  console.log("DASHBOARD_RENAME_PORTALS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    bundle = tmp_path / "dash_rename_portals.js"
    bundle.write_text(harness + "\n" + "\n".join(scripts) + "\n" + driver, encoding="utf-8")
    r = subprocess.run(["node", str(bundle)], capture_output=True, text=True)
    assert r.returncode == 0, f"Cycle 3 DOM smoke failed:\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}"
    assert "DASHBOARD_RENAME_PORTALS_OK" in r.stdout


def test_dashboard_mcp_card_and_sparql_mcp_link():
    """Landing Ask tab includes #mcp-card with Streamable HTTP /mcp, cyberkg-mcp stdio JSON, and My Dashboard link."""
    html = (SITE / "index.html").read_text(encoding="utf-8")
    js = (SITE / "app.js").read_text(encoding="utf-8")
    space_py = (Path(__file__).parent.parent / "src" / "cyberkg" / "space.py").read_text(encoding="utf-8")

    # #mcp-card must be a <div class="card wide" id="mcp-card"></div> inside <section id="ask">
    ask_m = re.search(r'<section id="ask"[^>]*>(.*?)</section>', html, re.S)
    assert ask_m, "index.html missing <section id=\"ask\">"
    assert '<div class="card wide" id="mcp-card"></div>' in ask_m.group(1), "index.html #ask missing <div class=\"card wide\" id=\"mcp-card\"></div>"
    assert 'id="c-mcp"' not in html, "MCP card must not use figure id=c-* (keeps test_every_dashboard_card_has_its_place green)"

    assert '$("mcp-card")' in js, "app.js must populate #mcp-card"
    assert "/mcp" in js, "app.js must reference /mcp endpoint"
    assert "cyberkg-mcp" in js, "app.js must include zero-config cyberkg-mcp stdio config"
    assert "explore.html#ws=dashboard" in js, "app.js #mcp-card must link to explore.html#ws=dashboard"
    assert ".innerHTML" not in js, "app.js must stay free of .innerHTML"

    assert 'href="/mcp"' in space_py or "/mcp" in space_py, "space.py SPARQL_FORM must point to /mcp"
    assert "Model Context Protocol" in space_py, "space.py SPARQL_FORM must mention Model Context Protocol"
    assert ".innerHTML" not in space_py, "space.py must stay free of .innerHTML"





