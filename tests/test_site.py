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
    common = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js", "graphview.js", "actiongraph.js"))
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
    common_js = "\n".join((SITE / f).read_text(encoding="utf-8") for f in ("common.js", "graph.js"))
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


