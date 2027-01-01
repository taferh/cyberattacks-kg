"""Clean-slate workbench tests (Ticket #19+).

Preserves CI workflow gates, Node.js syntax checks, and the zero-.innerHTML security invariant,
and exercises site/core.js, site/index.html, site/style.css, site/explore.html, and
site/methods.html in a lightweight headless Node.js DOM runtime.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SITE = ROOT / "site"
SRC = ROOT / "src" / "cyberkg"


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
    workflows = ROOT / ".github" / "workflows"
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


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_js_syntax_valid_with_node():
    """Every JavaScript file under site/ parses cleanly with Node.js."""
    scripts = sorted(SITE.glob("*.js"))
    assert scripts, "expected JS files in site/"
    for script in scripts:
        r = subprocess.run(["node", "--check", str(script)], capture_output=True, text=True)
        assert r.returncode == 0, f"{script.name}: {r.stderr[:500]}"


def test_zero_innerhtml_across_site_and_src():
    """Ban .innerHTML across site/ and src/cyberkg/ (excluding __pycache__)."""
    offenders: list[str] = []
    for base in (SITE, SRC):
        for path in sorted(base.rglob("*")):
            if "__pycache__" in path.parts or not path.is_file():
                continue
            if path.suffix in {".js", ".mjs", ".html", ".htm", ".py", ".css", ".svg"}:
                text = path.read_text(encoding="utf-8", errors="ignore")
                if ".innerHTML" in text:
                    offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"Unsafe .innerHTML usage in: {offenders}"


# ------------------------------------------------------------------ Reusable headless Node.js DOM harness

NODE_DOM_HARNESS = r"""
"use strict";
const { TextEncoder, TextDecoder } = require("util");
const { URL } = require("url");
const assert = require("assert");

class FakeClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFromAttr(val) {
    this._set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  _syncToAttr() {
    this._el._attrs.set("class", [...this._set].join(" "));
  }
  add(...names) { for (const n of names) if (n) this._set.add(n); this._syncToAttr(); }
  remove(...names) { for (const n of names) this._set.delete(n); this._syncToAttr(); }
  toggle(n, force) {
    const has = this._set.has(n);
    const next = force === undefined ? !has : Boolean(force);
    if (next) this._set.add(n); else this._set.delete(n);
    this._syncToAttr();
    return next;
  }
  contains(n) { return this._set.has(n); }
}

class FakeNode {
  constructor(nodeType, nodeName) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.parentNode = null;
    this.childNodes = [];
  }
  get textContent() {
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.childNodes = [];
    if (v != null && String(v) !== "") this.appendChild(new FakeText(String(v)));
  }
  appendChild(child) {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) { this.childNodes.splice(idx, 1); child.parentNode = null; }
    return child;
  }
  append(...items) {
    for (const item of items) {
      if (item == null) continue;
      this.appendChild(item instanceof FakeNode ? item : new FakeText(String(item)));
    }
  }
  replaceChildren(...items) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    this.append(...items);
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  contains(node) {
    let cur = node;
    while (cur) { if (cur === this) return true; cur = cur.parentNode; }
    return false;
  }
}

class FakeText extends FakeNode {
  constructor(text) { super(3, "#text"); this._text = text; }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
}

class FakeEvent {
  constructor(type, opts = {}) {
    this.type = type;
    this.bubbles = Boolean(opts.bubbles);
    this.cancelable = Boolean(opts.cancelable);
    this.defaultPrevented = false;
    this.target = opts.target || null;
    this.currentTarget = null;
    this.key = opts.key || "";
    this.code = opts.code || "";
    this.metaKey = Boolean(opts.metaKey);
    this.ctrlKey = Boolean(opts.ctrlKey);
    this.shiftKey = Boolean(opts.shiftKey);
    this.altKey = Boolean(opts.altKey);
    this.clientX = opts.clientX ?? 0;
    this.clientY = opts.clientY ?? 0;
    this._stopped = false;
  }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this._stopped = true; }
}

class FakeElement extends FakeNode {
  constructor(tag, doc, ns = null) {
    super(1, String(tag).toUpperCase());
    this.tagName = ns ? String(tag) : String(tag).toUpperCase();
    this.localName = String(tag).toLowerCase();
    this.namespaceURI = ns;
    this.ownerDocument = doc;
    this._attrs = new Map();
    this._listeners = new Map();
    this.classList = new FakeClassList(this);
    this.dataset = new Proxy({}, {
      get: (_, prop) => this._attrs.get("data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase())),
      set: (_, prop, val) => {
        const attr = "data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
        if (val == null || val === false) this._attrs.delete(attr);
        else this._attrs.set(attr, String(val));
        return true;
      },
    });
    this.style = {
      setProperty: (k, v) => { this.style[k] = v; },
      getPropertyValue: (k) => this.style[k] || "",
    };
    this._value = "";
    this._checked = false;
    this.isContentEditable = false;
    this.tabIndex = 0;
  }
  get id() { return this._attrs.get("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get className() { return this._attrs.get("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get hidden() { return this._attrs.has("hidden"); }
  set hidden(v) { if (v) this._attrs.set("hidden", ""); else this._attrs.delete("hidden"); }
  get disabled() { return this._attrs.has("disabled"); }
  set disabled(v) { if (v) this._attrs.set("disabled", ""); else this._attrs.delete("disabled"); }
  get checked() { return this._checked; }
  set checked(v) { this._checked = Boolean(v); }
  get value() { return this._value; }
  set value(v) { this._value = v == null ? "" : String(v); }
  get href() { return this._attrs.get("href") || ""; }
  set href(v) { this.setAttribute("href", v); }
  get type() { return this._attrs.get("type") || ""; }
  set type(v) { this.setAttribute("type", v); }
  get children() { return this.childNodes.filter((c) => c instanceof FakeElement); }
  setAttribute(k, v) {
    const key = String(k).toLowerCase();
    const val = String(v);
    this._attrs.set(key, val);
    if (key === "class") this.classList._syncFromAttr(val);
    if (key === "value") this._value = val;
    if (key === "checked") this._checked = true;
    if (key === "contenteditable") this.isContentEditable = val !== "false";
    if (key === "tabindex") this.tabIndex = Number(val);
  }
  getAttribute(k) {
    const key = String(k).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }
  hasAttribute(k) { return this._attrs.has(String(k).toLowerCase()); }
  removeAttribute(k) {
    const key = String(k).toLowerCase();
    this._attrs.delete(key);
    if (key === "class") this.classList._syncFromAttr("");
    if (key === "checked") this._checked = false;
    if (key === "contenteditable") this.isContentEditable = false;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const i = arr.indexOf(fn);
    if (i >= 0) arr.splice(i, 1);
  }
  dispatchEvent(evt) {
    if (!evt.target) evt.target = this;
    let cur = this;
    while (cur) {
      evt.currentTarget = cur;
      const list = cur._listeners && cur._listeners.get(evt.type);
      if (list) for (const fn of [...list]) fn.call(cur, evt);
      if (evt._stopped || !evt.bubbles) break;
      cur = cur.parentNode;
    }
    return !evt.defaultPrevented;
  }
  click() {
    this.dispatchEvent(new FakeEvent("click", { bubbles: true, cancelable: true, target: this }));
  }
  focus() {
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
    this.dispatchEvent(new FakeEvent("focus", { bubbles: false, target: this }));
  }
  blur() {
    if (this.ownerDocument && this.ownerDocument.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body;
    }
    this.dispatchEvent(new FakeEvent("blur", { bubbles: false, target: this }));
  }
  getBoundingClientRect() { return { x: 0, y: 0, left: 0, top: 0, right: 100, bottom: 24, width: 100, height: 24 }; }
  matches(sel) {
    return String(sel).split(",").some((part) => _matchSimple(this, part.trim()));
  }
  closest(sel) {
    let cur = this;
    while (cur && cur instanceof FakeElement) {
      if (cur.matches(sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(sel) {
    const out = [];
    const parts = String(sel).split(",").map((s) => s.trim()).filter(Boolean);
    const walk = (node) => {
      for (const ch of node.childNodes) {
        if (ch instanceof FakeElement) {
          if (parts.some((p) => _matchSelector(ch, p))) out.push(ch);
          walk(ch);
        }
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

function _matchSimple(el, simple) {
  if (!simple) return false;
  let rest = simple;
  const tagMatch = rest.match(/^[a-zA-Z][a-zA-Z0-9-]*/);
  if (tagMatch) {
    if (el.localName !== tagMatch[0].toLowerCase()) return false;
    rest = rest.slice(tagMatch[0].length);
  }
  const tokens = rest.match(/(#[a-zA-Z0-9_-]+|\.[a-zA-Z0-9_-]+|\[[^\]]+\])/g) || [];
  for (const tok of tokens) {
    if (tok[0] === "#") { if (el.id !== tok.slice(1)) return false; }
    else if (tok[0] === ".") { if (!el.classList.contains(tok.slice(1))) return false; }
    else if (tok[0] === "[") {
      const m = tok.slice(1, -1).match(/^([a-zA-Z0-9_-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?$/);
      if (!m) return false;
      const attr = m[1].toLowerCase();
      const expected = m[2] ?? m[3] ?? m[4];
      if (expected === undefined) { if (!el.hasAttribute(attr)) return false; }
      else if (el.getAttribute(attr) !== expected) return false;
    }
  }
  return true;
}

function _matchSelector(el, sel) {
  const parts = sel.trim().split(/\s+/);
  if (!_matchSimple(el, parts[parts.length - 1])) return false;
  let cur = el.parentNode;
  for (let i = parts.length - 2; i >= 0; i--) {
    let found = false;
    while (cur && cur instanceof FakeElement) {
      if (_matchSimple(cur, parts[i])) { found = true; cur = cur.parentNode; break; }
      cur = cur.parentNode;
    }
    if (!found) return false;
  }
  return true;
}

function createDomEnv(options = {}) {
  const storage = new Map(Object.entries(options.localStorage || {}));
  const localStorage = {
    getItem: (k) => storage.has(k) ? storage.get(k) : null,
    setItem: (k, v) => { storage.set(String(k), String(v)); },
    removeItem: (k) => { storage.delete(String(k)); },
    clear: () => { storage.clear(); },
  };
  const doc = {
    nodeType: 9,
    documentElement: null,
    head: null,
    body: null,
    activeElement: null,
    readyState: "complete",
    _listeners: new Map(),
    createElement: (tag) => new FakeElement(tag, doc),
    createElementNS: (ns, tag) => new FakeElement(tag, doc, ns),
    createTextNode: (text) => new FakeText(String(text)),
    getElementById: (id) => doc.documentElement.querySelector("#" + id),
    querySelector: (sel) => doc.documentElement.querySelector(sel),
    querySelectorAll: (sel) => doc.documentElement.querySelectorAll(sel),
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = this._listeners.get(type);
      if (!arr) return;
      const i = arr.indexOf(fn);
      if (i >= 0) arr.splice(i, 1);
    },
    dispatchEvent(evt) {
      const list = this._listeners.get(evt.type);
      if (list) for (const fn of [...list]) fn.call(doc, evt);
      return !evt.defaultPrevented;
    },
  };
  const html = new FakeElement("html", doc);
  const head = new FakeElement("head", doc);
  const body = new FakeElement("body", doc);
  html.appendChild(head);
  html.appendChild(body);
  doc.documentElement = html;
  doc.head = head;
  doc.body = body;
  doc.activeElement = body;

  const location = {
    href: options.href || "https://example.test/",
    pathname: options.pathname || "/",
    search: options.search || "",
    hash: options.hash || "",
    replace(u) { this._replaced = u; const p = new URL(u, "https://example.test/"); this.href = p.href; this.pathname = p.pathname; this.search = p.search; this.hash = p.hash; },
  };
  const history = {
    _calls: [],
    replaceState(state, title, url) {
      this._calls.push({ state, title, url });
      if (url != null) {
        if (String(url).startsWith("#")) location.hash = String(url);
        else {
          const p = new URL(String(url), location.href);
          location.href = p.href;
          location.pathname = p.pathname;
          location.search = p.search;
          location.hash = p.hash;
        }
      }
    },
    pushState(state, title, url) { this.replaceState(state, title, url); },
  };

  globalThis.window = globalThis;
  globalThis.document = doc;
  globalThis.Node = FakeNode;
  globalThis.Element = FakeElement;
  globalThis.Event = FakeEvent;
  globalThis.KeyboardEvent = FakeEvent;
  globalThis.TextEncoder = TextEncoder;
  globalThis.TextDecoder = TextDecoder;
  globalThis.URL = URL;
  globalThis.localStorage = localStorage;
  globalThis.location = location;
  globalThis.history = history;
  globalThis.innerWidth = 1440;
  globalThis.innerHeight = 900;
  globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
  if (options.config) globalThis.CYBERKG = options.config;
  if (options.fetch) globalThis.fetch = options.fetch;
  return { doc, location, history, localStorage, assert };
}

function buildWorkbenchDom(doc) {
  const mk = (tag, attrs = {}, ...kids) => {
    const e = doc.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "text") e.textContent = v;
      else if (k === "hidden") { if (v) e.hidden = true; }
      else e.setAttribute(k, v);
    }
    e.append(...kids);
    return e;
  };
  const body = doc.body;
  body.append(
    mk("header", { class: "topbar" },
      mk("div", { class: "brand" }, mk("h1", { text: "Cyberattacks KG" }), mk("span", { id: "meta-heartbeat", text: "Loading" })),
      mk("div", { class: "topbar-actions" },
        mk("button", { type: "button", id: "omnibox-open", text: "Search" }),
        mk("button", { type: "button", id: "theme-toggle", "aria-pressed": "false", text: "Light" }),
        mk("a", { href: "methods.html", text: "Methods" }),
        mk("a", { id: "sparql-link", href: "/sparql", text: "SPARQL" }),
      ),
    ),
    mk("section", { id: "scope-bar", "aria-label": "Epistemic Scope Bar" },
      mk("div", { id: "evidence-floor", role: "radiogroup", "aria-label": "Evidence Floor" },
        ...["confirmed", "attributed", "claimed", "all"].map((fl) =>
          mk("button", { type: "button", role: "radio", "data-floor": fl, "aria-checked": fl === "claimed" ? "true" : "false" },
            mk("span", { class: "floor-label", text: fl }),
            mk("span", { class: "floor-count", "data-floor-count": fl, text: "0" }),
          )
        ),
      ),
      mk("button", { type: "button", id: "toggle-inferred", "aria-pressed": "false", text: "Inferred Leads" }),
      mk("input", { type: "date", id: "scope-from" }),
      mk("input", { type: "date", id: "scope-to" }),
      mk("div", { class: "scope-presets" },
        mk("button", { type: "button", "data-preset": "all", text: "All" }),
        mk("button", { type: "button", "data-preset": "90d", text: "90d" }),
        mk("button", { type: "button", "data-preset": "1y", text: "1y" }),
      ),
      mk("div", { id: "scope-chips" }),
      mk("button", { type: "button", id: "scope-undo", text: "Undo" }),
      mk("button", { type: "button", id: "scope-reset", text: "Reset" }),
      mk("div", { id: "status-live", role: "status", "aria-live": "polite" }),
    ),
    mk("div", { class: "tabs", role: "tablist", "aria-label": "Workbench modes" },
      ...[["pulse", "Pulse"], ["defend", "Defend"], ["graph", "Graph"], ["query", "Query & AI"]].map(([m, label], idx) =>
        mk("button", {
          type: "button", role: "tab", id: "tab-" + m,
          "aria-controls": "panel-" + m, "aria-selected": idx === 0 ? "true" : "false",
          tabindex: idx === 0 ? "0" : "-1", "data-mode": m, text: label,
        })
      ),
    ),
    mk("main", { id: "main" },
      ...["pulse", "defend", "graph", "query"].map((m, idx) =>
        mk("section", { role: "tabpanel", id: "panel-" + m, "aria-labelledby": "tab-" + m, hidden: idx !== 0 })
      ),
    ),
    mk("aside", { id: "inspector", hidden: true, "aria-label": "Inspector Dossier" },
      mk("button", { type: "button", id: "inspector-close", "aria-label": "Close inspector", text: "×" }),
      mk("div", { id: "inspector-body" }),
    ),
    mk("div", { id: "omnibox-dialog", role: "dialog", "aria-modal": "true", "aria-labelledby": "omnibox-title", hidden: true },
      mk("div", { class: "omnibox-panel" },
        mk("h2", { id: "omnibox-title", text: "Search" }),
        mk("input", {
          id: "omnibox-input", type: "text", role: "combobox",
          "aria-expanded": "false", "aria-controls": "omnibox-results", "aria-autocomplete": "list",
        }),
        mk("ul", { id: "omnibox-results", role: "listbox" }),
        mk("button", { type: "button", id: "omnibox-close", text: "Close" }),
      ),
    ),
    mk("div", { id: "tip", class: "tip", role: "tooltip", hidden: true }),
  );
}
"""


def _run_node(script: str, tmp_path: Path, name: str = "test.js") -> str:
    target = tmp_path / name
    target.write_text(NODE_DOM_HARNESS + "\n" + script, encoding="utf-8")
    r = subprocess.run(["node", str(target)], capture_output=True, text=True)
    assert r.returncode == 0, f"Node harness failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    return r.stdout


# ------------------------------------------------------------------ Cycle 1: Decoder, Shard Hash, CSV, base64url

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_cycle1_columnar_decoder_shard_csv_and_base64url(tmp_path):
    from cyberkg.views import CLAIM_SHARDS, COLUMNS, claim_shard, encode

    assert len(COLUMNS) == 33, f"expected 33 columns, got {len(COLUMNS)}"
    sample_rows = [
        {
            "id": "attack/alpha-001", "date": "2026-03-10", "date_kind": "attack",
            "victim": "Acme Corp", "named": True, "sector": "sector/healthcare", "country": "US",
            "size": "large", "logo": "logos/ab/acme.png", "disclosed": "2026-03-20",
            "records": 12000, "downtime_days": 5, "ransom_usd": 500000, "ransom_paid_usd": None,
            "ai_agents": None, "human_role": None, "directed_by": "criminal",
            "types": ["encryption", "data-theft"], "groups": ["group/lockbit"],
            "techniques": ["T1486"], "campaigns": ["camp/c1"], "entry": ["vuln"],
            "ai_roles": [], "swarm": [], "vulns": ["CVE-2026-1000"],
            "vulns_inferred": ["CVE-2025-9999"], "later_reported": [], "disputed": ["records"],
            "victim_grade": "confirmed", "group_grade": "attributed", "ai_grade": None,
            "sources": 3, "source_kinds": ["regulator", "news"],
        },
        {
            "id": "attack/alpha-002", "date": "2026-04-02", "date_kind": "listed",
            "victim": None, "named": False, "sector": "sector/finance", "country": "DE",
            "size": "medium", "logo": None, "disclosed": None,
            "records": None, "downtime_days": None, "ransom_usd": None, "ransom_paid_usd": None,
            "ai_agents": 12, "human_role": "autonomous", "directed_by": "criminal",
            "types": ["data-theft"], "groups": ["group/akira"],
            "techniques": [], "campaigns": [], "entry": ["credentials"],
            "ai_roles": ["weapon"], "swarm": ["parallel"], "vulns": [],
            "vulns_inferred": [], "later_reported": ["attack/reg-9"], "disputed": [],
            "victim_grade": "claimed", "group_grade": "claimed", "ai_grade": "claimed",
            "sources": 1, "source_kinds": ["leak-site"],
        },
        {
            "id": "attack/alpha-003", "date": "2026-05-01", "date_kind": "listed",
            "victim": None, "named": False, "sector": "sector/energy", "country": "JP",
            "size": "small", "logo": None, "disclosed": None,
            "records": 0, "downtime_days": 0, "ransom_usd": None, "ransom_paid_usd": None,
            "ai_agents": None, "human_role": None, "directed_by": "criminal",
            "types": ["disruption"], "groups": [],
            "techniques": [], "campaigns": [], "entry": [],
            "ai_roles": [], "swarm": [], "vulns": [],
            "vulns_inferred": [], "later_reported": [], "disputed": [],
            "victim_grade": "speculative", "group_grade": None, "ai_grade": None,
            "sources": 1, "source_kinds": ["news"],
        },
    ]
    encoded = encode(sample_rows)
    encoded["dict"] = {"sector/healthcare": "Healthcare", "group/lockbit": "LockBit"}

    shard_inputs = [
        "attack/alpha-001",
        "attack/2026-07-huggingface-swarm",
        "attack/café-über-日本語",
        "a-1",
    ]
    expected_shards = {s: claim_shard(s) for s in shard_inputs}

    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    script = core_js + f"""
const env = createDomEnv();
const payload = {json.dumps(encoded)};
const expectedRows = {json.dumps(sample_rows)};
const expectedCols = {json.dumps(COLUMNS)};
const expectedShards = {json.dumps(expected_shards)};
const shardCount = {CLAIM_SHARDS};

const decoded = window.CKG.decodeAttacks(payload);
assert.strictEqual(decoded.rows.length, expectedRows.length, "row count mismatch");
assert.deepStrictEqual(decoded.dict, payload.dict, "dict must be preserved");
for (let i = 0; i < expectedRows.length; i++) {{
  assert.deepStrictEqual(Object.keys(decoded.rows[i]).sort(), [...expectedCols].sort(), "must decode all 33 columns");
  assert.deepStrictEqual(decoded.rows[i], expectedRows[i], "row " + i + " mismatch");
}}

// FNV-1a parity with Python views.claim_shard (including UTF-8 multibyte)
for (const [id, want] of Object.entries(expectedShards)) {{
  assert.strictEqual(window.CKG.claimShard(id, shardCount), want, "shard mismatch for " + id);
}}

// RFC 4180 CSV formula-injection neutralization
const csv = window.CKG.toCsv(
  ["Name", "Formula", "Note"],
  [
    ["=SUM(A1)", "  +cmd|' /C calc'!A0", "hello, \\"world\\""],
    ["-1+2", "@risk", "\\tleading-tab"],
    ["\\rleading-cr", "safe", "line1\\nline2"],
  ]
);
// Parse line/cell assertions robustly
assert.ok(csv.startsWith("Name,Formula,Note\\r\\n"), "header row");
assert.ok(csv.includes("'=SUM(A1)"), "neutralizes =");
assert.ok(csv.includes("'  +cmd"), "neutralizes leading-whitespace +");
assert.ok(csv.includes("'-1+2"), "neutralizes -");
assert.ok(csv.includes("'@risk"), "neutralizes @");
assert.ok(csv.includes("'\\tleading-tab"), "neutralizes tab");
assert.ok(csv.includes("\\"'\\rleading-cr\\""), "neutralizes and quotes CR");
assert.ok(csv.includes('"hello, ""world""\x22'), "RFC 4180 quote doubling");
assert.ok(csv.includes('"line1\\nline2"'), "RFC 4180 newline quoting");

// Unpadded RFC 4648 §5 base64url JSON codec (UTF-8 safe)
const complex = {{ title: "Östergötland ⚡ 日本語", list: [1, 2, 3], nested: {{ a: "x+y/z=?" }} }};
const b64 = window.CKG.encodeFragmentObj(complex);
assert.ok(!/[+/=]/.test(b64), "must be unpadded base64url: " + b64);
assert.deepStrictEqual(window.CKG.decodeFragmentObj(b64), complex, "base64url round-trip");
assert.strictEqual(window.CKG.decodeFragmentObj("%%%not-valid%%%"), null, "invalid base64url returns null");
console.log("CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "cycle1.js")
    assert "CYCLE1_OK" in out


# ------------------------------------------------------------------ Cycle 2: Single-shell HTML/CSS, APG Tabs, Theme Toggle

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_cycle2_shell_html_css_apg_tabs_and_theme(tmp_path):
    html = (SITE / "index.html").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")
    core_js = (SITE / "core.js").read_text(encoding="utf-8")

    # Semantic HTML shell invariants
    assert len(re.findall(r"<h1\b", html, re.I)) == 1, "index.html must contain exactly one <h1>"
    assert re.search(r"<title>[^<]+</title>", html), "missing descriptive <title>"
    assert re.search(r'<meta\s+name="description"\s+content="[^"]+"', html), "missing meta description"
    assert 'src="config.js"' in html and 'src="core.js"' in html
    for legacy in ("app.js", "explore.js", "workspace.js", "actiongraph.js", "graphview.js", "graph.js", "charts.js", "common.js"):
        assert legacy not in html, f"legacy script {legacy} must not be loaded by index.html"

    # Required shell landmarks & IDs
    for marker in (
        'id="meta-heartbeat"',
        'id="omnibox-open"',
        'id="theme-toggle"',
        'href="methods.html"',
        'id="sparql-link"',
        'id="scope-bar"',
        'id="evidence-floor"',
        'id="toggle-inferred"',
        'id="scope-from"',
        'id="scope-to"',
        'id="scope-chips"',
        'id="scope-undo"',
        'id="scope-reset"',
        'id="status-live"',
        'role="status"',
        'aria-live="polite"',
        'role="tablist"',
        'id="tab-pulse"',
        'id="tab-defend"',
        'id="tab-graph"',
        'id="tab-query"',
        'id="panel-pulse"',
        'id="panel-defend"',
        'id="panel-graph"',
        'id="panel-query"',
        'id="inspector"',
        'id="inspector-close"',
        'id="inspector-body"',
        'id="omnibox-dialog"',
        'aria-modal="true"',
        'role="combobox"',
        'id="omnibox-results"',
        'role="listbox"',
        'id="tip"',
    ):
        assert marker in html, f"index.html missing required landmark {marker}"

    # CSS design tokens & WCAG / Chartability v2 invariants
    assert "hsl(220, 18%, 8%)" in css, "missing Warm Obsidian --bg-canvas"
    assert "hsl(220, 16%, 11%)" in css, "missing Warm Obsidian --bg-panel"
    assert "hsl(220, 14%, 15%)" in css, "missing Warm Obsidian --bg-elevated"
    assert '[data-theme="light"]' in css, "missing Paper Light theme"
    assert ":focus-visible" in css, "missing :focus-visible outline"
    assert "prefers-reduced-motion" in css, "missing prefers-reduced-motion support"
    assert "background-clip: text" not in css, "gradient headline text is forbidden"
    # No sub-12px font sizes anywhere
    tiny_fonts = [m.group(0) for m in re.finditer(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css) if float(m.group(1)) < 12]
    assert not tiny_fonts, f"font-size below 12px found: {tiny_fonts}"

    # Runtime APG manual-activation tabs & theme toggle
    script = core_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const tabsCtrl = window.CKG.initTabs(env.doc, (mode) => {
  window.__activatedMode = mode;
});
const themeCtrl = window.CKG.initTheme(env.doc);

const tabPulse = env.doc.getElementById("tab-pulse");
const tabDefend = env.doc.getElementById("tab-defend");
const tabQuery = env.doc.getElementById("tab-query");
const panelPulse = env.doc.getElementById("panel-pulse");
const panelDefend = env.doc.getElementById("panel-defend");
const panelQuery = env.doc.getElementById("panel-query");

// Manual activation: ArrowRight moves focus WITHOUT activating panel
tabPulse.focus();
tabPulse.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
assert.strictEqual(env.doc.activeElement, tabDefend, "ArrowRight moves focus to Defend tab");
assert.strictEqual(tabPulse.getAttribute("aria-selected"), "true", "Pulse stays selected until Enter/Space");
assert.strictEqual(panelPulse.hidden, false, "Pulse panel stays visible until manual activation");
assert.strictEqual(panelDefend.hidden, true, "Defend panel stays hidden until manual activation");

// Enter activates Defend
tabDefend.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
assert.strictEqual(tabDefend.getAttribute("aria-selected"), "true", "Enter selects Defend");
assert.strictEqual(tabDefend.getAttribute("tabindex"), "0");
assert.strictEqual(tabPulse.getAttribute("aria-selected"), "false");
assert.strictEqual(tabPulse.getAttribute("tabindex"), "-1");
assert.strictEqual(panelDefend.hidden, false, "Defend panel shown");
assert.strictEqual(panelPulse.hidden, true, "Pulse panel hidden");
assert.strictEqual(window.__activatedMode, "defend");

// ArrowLeft wraps from first tab to last tab (query)
tabPulse.focus();
tabPulse.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
assert.strictEqual(env.doc.activeElement, tabQuery, "ArrowLeft wraps to last tab");
// Space activates Query
tabQuery.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
assert.strictEqual(tabQuery.getAttribute("aria-selected"), "true", "Space activates Query");
assert.strictEqual(panelQuery.hidden, false);

// ArrowRight wraps from last tab to first tab (pulse)
tabQuery.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
assert.strictEqual(env.doc.activeElement, tabPulse, "ArrowRight wraps from last to first tab");

// Theme toggle (dark default -> light -> persisted)
assert.strictEqual(env.doc.documentElement.getAttribute("data-theme"), "dark", "default theme is dark");
const toggleBtn = env.doc.getElementById("theme-toggle");
toggleBtn.click();
assert.strictEqual(env.doc.documentElement.getAttribute("data-theme"), "light");
assert.strictEqual(toggleBtn.getAttribute("aria-pressed"), "true");
assert.strictEqual(env.localStorage.getItem("ckg-theme"), "light");
toggleBtn.click();
assert.strictEqual(env.doc.documentElement.getAttribute("data-theme"), "dark");
assert.strictEqual(toggleBtn.getAttribute("aria-pressed"), "false");

console.log("CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "cycle2.js")
    assert "CYCLE2_OK" in out


# ------------------------------------------------------------------ Cycle 3: Epistemic Filter Scope Algebra

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_cycle3_epistemic_scope_algebra_and_fragment_sync(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    script = core_js + r"""
const env = createDomEnv({ hash: "" });
buildWorkbenchDom(env.doc);

const rows = [
  {
    id: "a1", date: "2026-01-10", victim: "Hospital One", named: true,
    sector: "sector/healthcare", country: "US", victim_grade: "confirmed",
    groups: ["g/lockbit"], types: ["encryption"], entry: ["vuln"],
    vulns: ["CVE-2026-1111"], vulns_inferred: [], later_reported: ["reg-1"],
    disputed: [], ai_roles: [], source_kinds: ["regulator"],
  },
  {
    id: "a2", date: "2026-02-15", victim: "Bank Two", named: true,
    sector: "sector/finance", country: "DE", victim_grade: "attributed",
    groups: ["g/akira"], types: ["data-theft"], entry: ["credentials"],
    vulns: [], vulns_inferred: ["CVE-2025-2222"], later_reported: [],
    disputed: ["records"], ai_roles: ["weapon"], source_kinds: ["vendor"],
  },
  {
    id: "a3", date: "2026-03-20", victim: "Clinic Three", named: true,
    sector: "sector/healthcare", country: "FR", victim_grade: "claimed",
    groups: ["g/lockbit"], types: ["encryption", "extortion"], entry: ["vuln"],
    vulns: [], vulns_inferred: ["CVE-2025-2222"], later_reported: [],
    disputed: [], ai_roles: [], source_kinds: ["leak-site"],
  },
  {
    id: "a4", date: "2026-04-05", victim: null, named: false,
    sector: "sector/finance", country: "JP", victim_grade: "speculative",
    groups: ["g/akira"], types: ["disruption"], entry: ["phishing"],
    vulns: ["CVE-2026-1111"], vulns_inferred: [], later_reported: [],
    disputed: [], ai_roles: [], source_kinds: ["news"],
  },
];

const store = window.CKG.createStore(rows);
let notifications = 0;
const unsub = store.subscribe(() => { notifications++; });

// Default floor is claimed (excludes speculative a4)
assert.strictEqual(store.getState().floor, "claimed");
assert.strictEqual(store.getState().showInferred, false);
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2", "a3"]);
assert.deepStrictEqual(store.countsByFloor(), { confirmed: 1, attributed: 2, claimed: 3, all: 4 });

// Evidence floor switching
store.setFloor("attributed");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2"]);
store.setFloor("confirmed");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1"]);
store.setFloor("all");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2", "a3", "a4"]);

// Undo restores previous floor step by step
assert.ok(store.undo());
assert.strictEqual(store.getState().floor, "confirmed");
assert.ok(store.undo());
assert.strictEqual(store.getState().floor, "attributed");
assert.ok(store.undo());
assert.strictEqual(store.getState().floor, "claimed");
assert.strictEqual(store.undo(), false, "empty undo stack returns false");

// OR-within facet (region: north-america OR europe), AND-across facet (sector: healthcare)
store.toggleFacet("region", "north-america");
store.toggleFacet("region", "europe");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2", "a3"]);
store.toggleFacet("sector", "sector/healthcare");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a3"]);
assert.deepStrictEqual(store.countsByFloor(), { confirmed: 1, attributed: 1, claimed: 2, all: 2 });

// Reset returns to default scope and stays undoable
store.reset();
assert.strictEqual(store.getState().floor, "claimed");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2", "a3"]);
assert.ok(store.undo(), "reset itself is undoable");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a3"]);

// Orthogonal showInferred flag controls vulns_inferred matching without changing floor counts
store.reset();
const baseCounts = store.countsByFloor();
store.setShowInferred(true);
assert.deepStrictEqual(store.countsByFloor(), baseCounts, "showInferred must not alter floor counts");
store.setShowInferred(false);
store.toggleFacet("vuln", "CVE-2025-2222");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), [], "inferred CVE excluded when showInferred=false");
store.setShowInferred(true);
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a2", "a3"], "inferred CVE included when showInferred=true");

// Flags: namedOnly, disputedOnly, confirmedLeakOnly
store.reset();
store.setFloor("all");
store.setFlag("namedOnly", true);
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1", "a2", "a3"]);
store.setFlag("disputedOnly", true);
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a2"]);
store.reset();
store.setFlag("confirmedLeakOnly", true);
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a1"]);

// Date range window
store.reset();
store.setDateRange("2026-02-01", "2026-03-31");
assert.deepStrictEqual(store.filterRows().map((r) => r.id), ["a2", "a3"]);

// Lossless URL fragment round-trip (including pins, comma in value, flags, inspectorTarget)
store.reset();
store.setMode("defend", "patch");
store.setFloor("attributed");
store.setShowInferred(true);
store.setDateRange("2026-01-01", "2026-06-30");
store.toggleFacet("region", "europe");
store.toggleFacet("group", "Group, Inc.");
store.setFlag("disputedOnly", true);
store.setInspector({ kind: "attack", id: "a2" });
store.addPin({ id: "p1", title: "Europe Trend — ⚡", lens: "timeline" });

const hash = store.toFragment();
const restored = window.CKG.createStore(rows);
restored.fromFragment(hash);
const st = restored.getState();
assert.strictEqual(st.mode, "defend");
assert.strictEqual(st.subview, "patch");
assert.strictEqual(st.floor, "attributed");
assert.strictEqual(st.showInferred, true);
assert.strictEqual(st.from, "2026-01-01");
assert.strictEqual(st.to, "2026-06-30");
assert.deepStrictEqual(st.facets.region, ["europe"]);
assert.deepStrictEqual(st.facets.group, ["Group, Inc."], "comma in facet value preserved losslessly");
assert.strictEqual(st.flags.disputedOnly, true);
assert.deepStrictEqual(st.inspectorTarget, { kind: "attack", id: "a2" });
assert.deepStrictEqual(st.pins, [{ id: "p1", title: "Europe Trend — ⚡", lens: "timeline" }]);

// Legacy #ask anchor maps to query mode
restored.fromFragment("#ask");
assert.strictEqual(restored.getState().mode, "query");

// Pins capped at 12, undo capped at 30
for (let i = 0; i < 16; i++) store.addPin({ id: "pin-" + i, title: "Pin " + i });
assert.strictEqual(store.getState().pins.length, 12, "pins capped at 12");
const undoStore = window.CKG.createStore(rows);
for (let i = 0; i < 40; i++) undoStore.setDateRange("2026-01-" + String((i % 28) + 1).padStart(2, "0"), null);
assert.strictEqual(undoStore.getUndoDepth(), 30, "undo stack capped at 30");

// Scope bar DOM wiring
const domStore = window.CKG.createStore(rows);
window.CKG.initScopeBar(env.doc, domStore, { dict: { "sector/healthcare": "Healthcare" } });
assert.strictEqual(env.doc.querySelector('[data-floor-count="claimed"]').textContent, "3");
assert.strictEqual(env.doc.querySelector('[data-floor-count="all"]').textContent, "4");
env.doc.querySelector('[data-floor="confirmed"]').click();
assert.strictEqual(domStore.getState().floor, "confirmed");
assert.strictEqual(env.doc.querySelector('[data-floor="confirmed"]').getAttribute("aria-checked"), "true");
assert.ok(env.doc.getElementById("status-live").textContent.includes("1"), "polite status announcer updated");
env.doc.getElementById("toggle-inferred").click();
assert.strictEqual(domStore.getState().showInferred, true);
assert.strictEqual(env.doc.getElementById("toggle-inferred").getAttribute("aria-pressed"), "true");
domStore.toggleFacet("sector", "sector/healthcare");
assert.strictEqual(env.doc.getElementById("scope-chips").querySelectorAll(".chip").length, 1);
env.doc.getElementById("scope-chips").querySelector(".chip-remove").click();
assert.strictEqual(domStore.getState().facets.sector.length, 0);
env.doc.getElementById("scope-undo").click();
assert.deepStrictEqual(domStore.getState().facets.sector, ["sector/healthcare"]);
env.doc.getElementById("scope-reset").click();
assert.strictEqual(domStore.getState().floor, "claimed");
assert.strictEqual(domStore.getState().showInferred, false);

unsub();
assert.ok(notifications > 5);
console.log("CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "cycle3.js")
    assert "CYCLE3_OK" in out


# ------------------------------------------------------------------ Cycle 4: Global Omnibox

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_cycle4_global_omnibox_search_and_keyboard(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    script = core_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const data = {
  dict: { "sector/healthcare": "Healthcare", "group/lockbit": "LockBit" },
  rows: [
    { id: "attack/named-1", victim: "St. Jude Medical", named: true, sector: "sector/healthcare", country: "US", date: "2026-03-01", victim_grade: "confirmed" },
    { id: "attack/anon-99", victim: "SECRET_PERSON_NAME", named: false, sector: "sector/healthcare", country: "DE", date: "2026-03-02", victim_grade: "speculative" },
  ],
  entities: {
    groups: {
      "group/lockbit": { name: "LockBit", aliases: ["LockBit 3.0", "Bitwise Spider"], state: "RU" },
    },
    vulns: {
      "CVE-2024-3400": { cve: "CVE-2024-3400", name: "PAN-OS Command Injection", vendor: "Palo Alto Networks", product: "PAN-OS" },
    },
    packages: {
      "pkg/pypi/requests": { name: "requests-evil", purl: "pkg:pypi/requests-evil@1.0.0", ecosystem: "PyPI" },
    },
    techniques: {
      "T1486": { id: "T1486", name: "Data Encrypted for Impact" },
    },
    mitigations: {
      "M1053": { id: "M1053", name: "Data Backup" },
    },
    software: {
      "S0002": { id: "S0002", name: "Mimikatz" },
    },
    campaigns: {
      "C0029": { id: "C0029", name: "SolarWinds Compromise" },
    },
  },
  campaigns: [
    { id: "camp/moveit-wave", name: "MOVEit Wave", inferred: true },
  ],
};

const index = window.CKG.buildSearchIndex(data);

// Anonymous victims are NEVER indexed or returned
assert.strictEqual(window.CKG.searchIndex(index, "SECRET_PERSON_NAME").length, 0, "anonymous victim must be withheld");
assert.strictEqual(window.CKG.searchIndex(index, "anon-99").length, 0, "anonymous attack id must not leak");

// Named attacks, group aliases, CVEs, packages, techniques, mitigations, software, campaigns, sectors, countries, CQ1-CQ14
assert.ok(window.CKG.searchIndex(index, "St. Jude").some((x) => x.kind === "attack" && x.id === "attack/named-1"));
assert.ok(window.CKG.searchIndex(index, "Bitwise Spider").some((x) => x.kind === "group" && x.id === "group/lockbit"));
assert.ok(window.CKG.searchIndex(index, "Palo Alto").some((x) => x.kind === "vuln" && x.id === "CVE-2024-3400"));
assert.ok(window.CKG.searchIndex(index, "pkg:pypi/requests-evil").some((x) => x.kind === "package"));
assert.ok(window.CKG.searchIndex(index, "T1486").some((x) => x.kind === "technique"));
assert.ok(window.CKG.searchIndex(index, "M1053").some((x) => x.kind === "mitigation"));
assert.ok(window.CKG.searchIndex(index, "Mimikatz").some((x) => x.kind === "software"));
assert.ok(window.CKG.searchIndex(index, "MOVEit").some((x) => x.kind === "campaign" && x.inferred === true));
assert.ok(window.CKG.searchIndex(index, "SolarWinds").some((x) => x.kind === "campaign"));
assert.ok(window.CKG.searchIndex(index, "Healthcare").some((x) => x.kind === "sector"));
assert.ok(window.CKG.searchIndex(index, "Germany").some((x) => x.kind === "country"));
assert.ok(window.CKG.searchIndex(index, "CQ14").some((x) => x.kind === "cq" && x.id === "CQ14"));
assert.ok(window.CKG.searchIndex(index, "CQ1").some((x) => x.kind === "cq" && x.id === "CQ1"));

// Keyboard shortcuts guarded against inputs/textareas/selects/contentEditable
let selectedItem = null;
const omni = window.CKG.initOmnibox(env.doc, index, (item) => { selectedItem = item; });
const dialog = env.doc.getElementById("omnibox-dialog");
const input = env.doc.getElementById("omnibox-input");
const results = env.doc.getElementById("omnibox-results");

const textField = env.doc.createElement("input");
textField.type = "text";
env.doc.body.appendChild(textField);
textField.focus();
env.doc.dispatchEvent(new KeyboardEvent("keydown", { key: "/", bubbles: true, cancelable: true, target: textField }));
assert.strictEqual(dialog.hidden, true, "/ inside input must not open omnibox");
env.doc.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true, cancelable: true, target: textField }));
assert.strictEqual(dialog.hidden, true, "Ctrl+K inside input must not open omnibox");

const editable = env.doc.createElement("div");
editable.setAttribute("contenteditable", "true");
env.doc.body.appendChild(editable);
editable.focus();
env.doc.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: true, bubbles: true, cancelable: true, target: editable }));
assert.strictEqual(dialog.hidden, true, "Cmd+K inside contentEditable must not open omnibox");

// Open via / from a real invoker button, check focus return on Escape
const invoker = env.doc.getElementById("theme-toggle");
invoker.focus();
env.doc.dispatchEvent(new KeyboardEvent("keydown", { key: "/", bubbles: true, cancelable: true, target: invoker }));
assert.strictEqual(dialog.hidden, false, "/ outside inputs opens omnibox");
assert.strictEqual(env.doc.activeElement, input, "focus moves into combobox input");
assert.strictEqual(input.getAttribute("aria-expanded"), "true");

// Search and navigate with ArrowDown updating aria-activedescendant
input.value = "lock";
input.dispatchEvent(new Event("input", { bubbles: true }));
const options = results.querySelectorAll('[role="option"]');
assert.ok(options.length >= 1, "expected matching options for 'lock'");
input.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, cancelable: true }));
const activeId = input.getAttribute("aria-activedescendant");
assert.ok(activeId, "ArrowDown must set aria-activedescendant");
const activeEl = env.doc.getElementById(activeId);
assert.ok(activeEl && activeEl.getAttribute("aria-selected") === "true", "active option marked aria-selected=true");

// Escape closes dialog and restores focus to exact invoker
input.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
assert.strictEqual(dialog.hidden, true, "Escape closes omnibox");
assert.strictEqual(input.getAttribute("aria-expanded"), "false");
assert.strictEqual(env.doc.activeElement, invoker, "Escape restores focus to exact invoker");

// Open via Cmd+K, search CQ14, press Enter to select
const openBtn = env.doc.getElementById("omnibox-open");
openBtn.focus();
env.doc.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: true, bubbles: true, cancelable: true, target: openBtn }));
assert.strictEqual(dialog.hidden, false, "Cmd+K opens omnibox");
input.value = "CQ14";
input.dispatchEvent(new Event("input", { bubbles: true }));
input.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, cancelable: true }));
input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
assert.ok(selectedItem && selectedItem.kind === "cq" && selectedItem.id === "CQ14", "Enter selects active CQ14 item");
assert.strictEqual(dialog.hidden, true, "Enter closes omnibox");

console.log("CYCLE4_OK");
"""
    out = _run_node(script, tmp_path, "cycle4.js")
    assert "CYCLE4_OK" in out


# ------------------------------------------------------------------ Cycle 5: Redirect shim, methods.html, safeUrl

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_cycle5_legacy_redirect_shim_methods_and_safe_url(tmp_path):
    explore_html = (SITE / "explore.html").read_text(encoding="utf-8")
    methods_html = (SITE / "methods.html").read_text(encoding="utf-8")
    core_js = (SITE / "core.js").read_text(encoding="utf-8")

    # Zero legacy scripts and zero .innerHTML in explore.html
    assert ".innerHTML" not in explore_html
    for legacy in ("app.js", "explore.js", "workspace.js", "actiongraph.js", "graphview.js", "graph.js", "charts.js", "common.js"):
        assert legacy not in explore_html, f"explore.html still references legacy {legacy}"
    assert 'href="./"' in explore_html

    # methods.html updated nav points back to ./ and uses style.css without broken explore.html link
    assert 'href="style.css"' in methods_html
    assert 'href="./"' in methods_html
    assert 'href="explore.html"' not in methods_html, "methods.html should not link to retired explore.html page"
    assert 'class="doc-page"' in methods_html

    m = re.search(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", explore_html, re.S | re.I)
    assert m, "explore.html must contain inline redirect script"
    redirect_js = m.group(1)

    script = core_js + f"""
// Extract and test explore.html redirect function on legacy hashes
function runRedirect(hash) {{
  const env = createDomEnv({{ href: "https://example.test/explore.html" + hash, pathname: "/explore.html", hash }});
  {redirect_js}
  return env.location._replaced || env.location.href;
}}

const cases = [
  ["#ws=dossiers&e=group/lockbit", (u) => {{
    assert.ok(u.startsWith("./#"), u);
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    const extra = window.CKG.decodeFragmentObj(p.get("x"));
    assert.strictEqual(extra.focus, "group/lockbit");
    assert.deepStrictEqual(window.CKG.decodeFragmentObj(p.get("ins")), {{ kind: "entity", id: "group/lockbit" }});
  }}],
  ["#ws=paths&from=group/lockbit&to=CVE-2024-3400", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    assert.strictEqual(p.get("sub"), "paths");
    const extra = window.CKG.decodeFragmentObj(p.get("x"));
    assert.strictEqual(extra.pathFrom, "group/lockbit");
    assert.strictEqual(extra.pathTo, "CVE-2024-3400");
  }}],
  ["#ws=builder", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "query");
    assert.strictEqual(p.get("sub"), "builder");
  }}],
  ["#ws=canvas&mode=free", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    assert.strictEqual(p.get("sub"), "force");
  }}],
  ["#ws=canvas", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    assert.strictEqual(p.get("sub"), "layers");
  }}],
  ["#ws=dashboard&w=abc123", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "query");
    assert.strictEqual(p.get("sub"), "pinboard");
    const extra = window.CKG.decodeFragmentObj(p.get("x"));
    assert.strictEqual(extra.widget, "abc123");
  }}],
  ["#playbook=ransomware-triage", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "defend");
    const extra = window.CKG.decodeFragmentObj(p.get("x"));
    assert.strictEqual(extra.playbook, "ransomware-triage");
  }}],
  ["#path=attack/1->group/lockbit", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    assert.strictEqual(p.get("sub"), "paths");
    const extra = window.CKG.decodeFragmentObj(p.get("x"));
    assert.strictEqual(extra.path, "attack/1->group/lockbit");
  }}],
  ["#mode=free", (u) => {{
    const p = new URLSearchParams(u.slice(3));
    assert.strictEqual(p.get("mode"), "graph");
    assert.strictEqual(p.get("sub"), "force");
  }}],
  ["", (u) => {{
    assert.strictEqual(u, "./");
  }}],
];

for (const [hash, check] of cases) {{
  check(runRedirect(hash));
}}

// safeUrl strict allowlist & suppression
const env = createDomEnv();
assert.strictEqual(window.CKG.safeUrl("https://www.cisa.gov/kev"), "https://www.cisa.gov/kev");
assert.strictEqual(window.CKG.safeUrl("http://example.org/advisory"), "http://example.org/advisory");
assert.strictEqual(window.CKG.safeUrl("http://abcdef123456.onion/leak"), null, "reject .onion");
assert.strictEqual(window.CKG.safeUrl("https://sub.abcdef.ONION./path"), null, "reject uppercase trailing-dot .onion");
assert.strictEqual(window.CKG.safeUrl("http://hidden.i2p/post"), null, "reject .i2p");
assert.strictEqual(window.CKG.safeUrl("javascript:alert(1)"), null, "reject javascript:");
assert.strictEqual(window.CKG.safeUrl("data:text/html,<script>alert(1)</script>"), null, "reject data:");
assert.strictEqual(window.CKG.safeUrl("ftp://example.com/file"), null, "reject ftp:");
assert.strictEqual(window.CKG.safeUrl("//evil.example/x"), null, "reject protocol-relative");

console.log("CYCLE5_OK");
"""
    out = _run_node(script, tmp_path, "cycle5.js")
    assert "CYCLE5_OK" in out




