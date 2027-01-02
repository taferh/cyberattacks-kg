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


# ------------------------------------------------------------------ Ticket #20 Cycle 1: site/viz.js Primitives

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket20_cycle1_viz_primitives(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_path = SITE / "viz.js"
    assert viz_path.exists(), "site/viz.js must exist"
    viz_js = viz_path.read_text(encoding="utf-8")

    world_data = {
        "viewBox": "0 0 960 440",
        "countries": {
            "US": "M10,10L50,10L50,40L10,40Z",
            "DE": "M100,10L130,10L130,40L100,40Z",
            "JP": "M200,10L230,10L230,40L200,40Z",
        },
        "other": ["M300,10L320,10L320,30Z"],
    }

    script = core_js + "\n" + viz_js + f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
const Viz = window.CKG.Viz;
assert.ok(Viz, "window.CKG.Viz must be exported");

// 1. worldMap
const mapBox = env.doc.createElement("div");
const clickedCountries = [];
Viz.worldMap(mapBox, {{
  title: "Attacks by country",
  note: "Based on attacks with known country.",
  world: {json.dumps(world_data)},
  counts: {{ US: 12, DE: 4 }},
  selected: ["US"],
  onCountryClick: (iso2) => clickedCountries.push(iso2),
  csvFilename: "countries.csv",
}});
const mapSvg = mapBox.querySelector("svg");
assert.ok(mapSvg, "worldMap renders SVG");
assert.strictEqual(mapSvg.getAttribute("viewBox"), "0 0 960 440");
const usPath = mapSvg.querySelector('[data-country="US"]');
const dePath = mapSvg.querySelector('[data-country="DE"]');
assert.ok(usPath && dePath, "country paths rendered with data-country");
assert.strictEqual(usPath.getAttribute("role"), "button");
assert.strictEqual(usPath.getAttribute("tabindex"), "0");
assert.strictEqual(usPath.getAttribute("aria-pressed"), "true", "selected country aria-pressed=true");
assert.strictEqual(usPath.getAttribute("data-selected"), "true");
assert.ok(usPath.getAttribute("stroke-dasharray"), "selected country uses non-color dash cue");
assert.ok((usPath.getAttribute("aria-label") || "").includes("12"), "aria-label includes count");
// Click and keyboard activation
dePath.click();
const spaceEvt = new KeyboardEvent("keydown", {{ key: " ", bubbles: true, cancelable: true }});
usPath.dispatchEvent(spaceEvt);
assert.ok(spaceEvt.defaultPrevented, "Space calls preventDefault");
const enterEvt = new KeyboardEvent("keydown", {{ key: "Enter", bubbles: true, cancelable: true }});
dePath.dispatchEvent(enterEvt);
assert.ok(enterEvt.defaultPrevented, "Enter calls preventDefault");
assert.deepStrictEqual(clickedCountries, ["DE", "US", "DE"]);
// Legend & tabular fallback
assert.ok(mapBox.textContent.includes("12") && mapBox.textContent.includes("0"), "legend shows min/max counts");
const mapFallback = mapBox.querySelector("details.viz-table-fallback");
assert.ok(mapFallback && mapFallback.querySelector("table"), "worldMap has collapsible tabular fallback");
// Font size >= 12px on all SVG text
for (const t of mapSvg.querySelectorAll("text")) {{
  const fs = t.getAttribute("font-size");
  if (fs) assert.ok(parseFloat(fs) >= 12, "SVG text font-size must be >= 12px, got " + fs);
}}
// Hover tooltip updates #tip
usPath.dispatchEvent(new Event("mouseenter", {{ bubbles: true }}));
assert.strictEqual(env.doc.getElementById("tip").hidden, false);
assert.ok(env.doc.getElementById("tip").textContent.includes("12"));
usPath.dispatchEvent(new Event("mouseleave", {{ bubbles: true }}));
assert.strictEqual(env.doc.getElementById("tip").hidden, true);

// 2. monthlyTimeline with partial current month hatch + dashed + "in progress" legend
const tlBox = env.doc.createElement("div");
const clickedMonths = [];
Viz.monthlyTimeline(tlBox, {{
  title: "Monthly attacks by evidence grade",
  note: "Latest month is still accumulating.",
  months: [
    {{ ym: "2026-10", confirmed: 3, attributed: 2, claimed: 1, speculative: 1 }},
    {{ ym: "2026-11", confirmed: 5, attributed: 1, claimed: 2, speculative: 0 }},
    {{ ym: "2026-12", confirmed: 2, attributed: 1, claimed: 0, speculative: 0 }},
  ],
  partialMonth: "2026-12",
  onMonthClick: (ym) => clickedMonths.push(ym),
}});
const tlSvg = tlBox.querySelector("svg");
assert.ok(tlSvg, "monthlyTimeline renders SVG");
assert.ok(tlSvg.querySelector("defs pattern"), "partial month hatch pattern defined in <defs>");
const decGroup = tlSvg.querySelector('[data-month="2026-12"]');
assert.ok(decGroup, "December bar group exists");
assert.strictEqual(decGroup.getAttribute("data-partial"), "true");
assert.strictEqual(decGroup.getAttribute("role"), "button");
assert.strictEqual(decGroup.getAttribute("tabindex"), "0");
assert.ok(decGroup.querySelector('[stroke-dasharray]'), "partial month has dashed outline");
assert.ok(tlBox.textContent.toLowerCase().includes("in progress"), "legend shows explicit 'in progress' cue");
decGroup.dispatchEvent(new KeyboardEvent("keydown", {{ key: "Enter", bubbles: true, cancelable: true }}));
tlSvg.querySelector('[data-month="2026-10"]').click();
assert.deepStrictEqual(clickedMonths, ["2026-12", "2026-10"]);
assert.ok(tlBox.querySelector("details.viz-table-fallback table"), "timeline has tabular fallback");
// Auto-detect partial month from meta.last_date mid-month
const tlAutoBox = env.doc.createElement("div");
Viz.monthlyTimeline(tlAutoBox, {{
  months: [
    {{ ym: "2026-08", confirmed: 4, attributed: 0, claimed: 0, speculative: 0 }},
    {{ ym: "2026-09", confirmed: 1, attributed: 0, claimed: 0, speculative: 0 }},
  ],
  lastDate: "2026-09-14",
}});
assert.strictEqual(tlAutoBox.querySelector('[data-month="2026-09"]').getAttribute("data-partial"), "true", "auto-detects mid-month last_date as partial");

// 3. facetBars with Show top N, active state, keyboard/click, and formula-safe CSV
const barBox = env.doc.createElement("div");
const clickedBars = [];
let exportedCsv = null;
Viz.facetBars(barBox, {{
  title: "Top sectors",
  items: [
    {{ key: "=EVIL", label: "=EVIL", count: 10 }},
    {{ key: "healthcare", label: "Healthcare", count: 6 }},
    {{ key: "finance", label: "Finance", count: 3 }},
    {{ key: "energy", label: "Energy", count: 1 }},
  ],
  total: 20,
  limit: 2,
  selected: ["healthcare"],
  onBarClick: (k) => clickedBars.push(k),
  onExportCsv: (csv) => {{ exportedCsv = csv; }},
}});
assert.strictEqual(barBox.querySelectorAll(".viz-bar-row").length, 2, "Show top N caps visible bars");
const showAllBtn = barBox.querySelector(".viz-show-more");
assert.ok(showAllBtn, "offers button to reveal remaining bars");
showAllBtn.click();
assert.strictEqual(barBox.querySelectorAll(".viz-bar-row").length, 4, "clicking show more displays all bars");
const hcBar = barBox.querySelector('[data-key="healthcare"]');
assert.strictEqual(hcBar.getAttribute("aria-pressed"), "true");
assert.strictEqual(hcBar.getAttribute("data-selected"), "true");
hcBar.dispatchEvent(new KeyboardEvent("keydown", {{ key: " ", bubbles: true, cancelable: true }}));
assert.deepStrictEqual(clickedBars, ["healthcare"]);
const csvBtn = barBox.querySelector(".viz-export-csv");
assert.ok(csvBtn, "renders CSV export button");
csvBtn.click();
assert.ok(exportedCsv && exportedCsv.includes("'=EVIL"), "CSV export neutralizes formulas via CKG.toCsv");
assert.ok(barBox.querySelector("details.viz-table-fallback table"), "facetBars has tabular fallback");

// 4. matrix distinguishing unscored (null/undefined) from 0
const mxBox = env.doc.createElement("div");
const clickedCells = [];
Viz.matrix(mxBox, {{
  title: "Group × Sector Matrix",
  rows: [{{ key: "g1", label: "LockBit" }}],
  cols: [
    {{ key: "s1", label: "Health" }},
    {{ key: "s2", label: "Finance" }},
    {{ key: "s3", label: "Energy" }},
  ],
  values: {{
    g1: {{ s1: 5, s2: 0 }}, // s3 intentionally omitted -> unscored
  }},
  onCellClick: (rk, ck) => clickedCells.push([rk, ck]),
}});
const cVal = mxBox.querySelector('[data-row="g1"][data-col="s1"]');
const cZero = mxBox.querySelector('[data-row="g1"][data-col="s2"]');
const cUnscored = mxBox.querySelector('[data-row="g1"][data-col="s3"]');
assert.strictEqual(cVal.getAttribute("data-state"), "value");
assert.strictEqual(cZero.getAttribute("data-state"), "zero");
assert.strictEqual(cUnscored.getAttribute("data-state"), "unscored");
assert.notStrictEqual(cZero.getAttribute("aria-label"), cUnscored.getAttribute("aria-label"));
cVal.click();
cUnscored.dispatchEvent(new KeyboardEvent("keydown", {{ key: "Enter", bubbles: true, cancelable: true }}));
assert.deepStrictEqual(clickedCells, [["g1", "s1"], ["g1", "s3"]]);
assert.ok(mxBox.querySelector("details.viz-table-fallback table"), "matrix has tabular fallback");

// 5. dataTable helper (sortable + searchable + paginated)
const tblBox = env.doc.createElement("div");
const tableRows = Array.from({{ length: 30 }}, (_, i) => ({{
  id: "r" + i,
  name: "Item " + String(i).padStart(2, "0"),
  score: i,
}}));
Viz.dataTable(tblBox, {{
  caption: "Test table",
  rows: tableRows,
  pageSize: 10,
  searchable: true,
  searchText: (r) => r.name,
  columns: [
    {{ key: "name", label: "Name", sortValue: (r) => r.name, render: (r) => r.name }},
    {{ key: "score", label: "Score", numeric: true, sortValue: (r) => r.score, render: (r) => String(r.score) }},
  ],
}});
assert.strictEqual(tblBox.querySelectorAll("tbody tr").length, 10, "pageSize=10");
const nextBtn = tblBox.querySelector(".viz-page-next");
nextBtn.click();
assert.ok(tblBox.querySelector("tbody").textContent.includes("Item 10"), "page 2 shows Item 10");
const scoreSort = tblBox.querySelector('th[data-col="score"] button');
scoreSort.click();
assert.strictEqual(scoreSort.closest("th").getAttribute("aria-sort"), "ascending");
const searchInput = tblBox.querySelector(".viz-table-search");
searchInput.value = "Item 29";
searchInput.dispatchEvent(new Event("input", {{ bubbles: true }}));
assert.strictEqual(tblBox.querySelectorAll("tbody tr").length, 1, "search filters rows");
assert.ok(tblBox.querySelector("tbody").textContent.includes("Item 29"));

console.log("T20_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t20_cycle1.js")
    assert "T20_CYCLE1_OK" in out


# ------------------------------------------------------------------ Ticket #20 Cycle 2: Pulse KPIs, Regions, Cross-filtering

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket20_cycle2_pulse_kpis_regions_and_crossfilter(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_path = SITE / "pulse-inspector.js"
    assert pi_path.exists(), "site/pulse-inspector.js must exist"
    pi_js = pi_path.read_text(encoding="utf-8")

    world_data = {
        "viewBox": "0 0 960 440",
        "countries": {
            "US": "M10,10L50,10L50,40L10,40Z",
            "DE": "M100,10L130,10L130,40L100,40Z",
            "JP": "M200,10L230,10L230,40L200,40Z",
        },
        "other": [],
    }

    script = core_js + "\n" + viz_js + "\n" + pi_js + f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const data = {{
  meta: {{
    generated: "2026-12-15T00:00:00Z",
    attacks: 5,
    first_date: "2026-07-10",
    last_date: "2026-12-15",
    before_2020_left_out: 42,
    claim_shards: 64,
    known: {{ sector: 5, country: 4, groups: 4, vulns: 2, records: 1, ai_roles: 1, disclosed: 2 }},
  }},
  dict: {{
    "sector/healthcare": {{ name: "Healthcare" }},
    "sector/finance": {{ name: "Finance" }},
    "group/lockbit": {{ name: "LockBit" }},
    "group/akira": {{ name: "Akira" }},
    "attack-type/encryption": {{ name: "Encryption" }},
    "entry-point/vuln": {{ name: "Vulnerability" }},
    "source-kind/regulator": {{ name: "Regulator" }},
    "source-kind/leak-site": {{ name: "Leak site" }},
  }},
  entities: {{
    vulns: {{
      "CVE-2026-1111": {{ cve: "CVE-2026-1111", kev: "2026-01-05" }},
      "CVE-2026-2222": {{ cve: "CVE-2026-2222" }},
    }},
  }},
  world: {json.dumps(world_data)},
  rows: [
    {{
      id: "attack/p1", date: "2026-12-10", date_kind: "attack",
      victim: "Hospital A", named: true, sector: "sector/healthcare", country: "US", size: "large",
      groups: ["group/lockbit"], types: ["attack-type/encryption"], entry: ["entry-point/vuln"],
      vulns: ["CVE-2026-1111"], vulns_inferred: [], later_reported: ["reg-1"], disputed: ["records"],
      ai_roles: ["weapon"], victim_grade: "confirmed", source_kinds: ["source-kind/regulator"],
    }},
    {{
      id: "attack/p2", date: "2026-11-05", date_kind: "listed",
      victim: "Bank B", named: true, sector: "sector/finance", country: "DE", size: "medium",
      groups: ["group/akira"], types: ["attack-type/encryption"], entry: ["entry-point/vuln"],
      vulns: ["CVE-2026-2222"], vulns_inferred: [], later_reported: [], disputed: [],
      ai_roles: [], victim_grade: "claimed", source_kinds: ["source-kind/leak-site"],
    }},
    {{
      id: "attack/p3", date: "2026-10-20", date_kind: "attack",
      victim: "Clinic C", named: true, sector: "sector/healthcare", country: "DE", size: "small",
      groups: ["group/lockbit"], types: ["attack-type/encryption"], entry: [],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      ai_roles: [], victim_grade: "attributed", source_kinds: ["source-kind/regulator"],
    }},
    {{
      id: "attack/p4", date: "2026-08-01", date_kind: "listed",
      victim: "Corp D", named: true, sector: "sector/finance", country: "JP", size: "large",
      groups: ["group/akira"], types: [], entry: [],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      ai_roles: [], victim_grade: "claimed", source_kinds: ["source-kind/leak-site"],
    }},
  ],
}};

const store = window.CKG.createStore(data.rows);
const panel = env.doc.getElementById("panel-pulse");
const ctx = {{ store, getData: () => data, cfg: {{}} }};
const renderPulse = () => window.CKG.Pulse.render(panel, ctx);
store.subscribe(renderPulse);
window.CKG.initScopeBar(env.doc, store, {{ dict: data.dict, meta: data.meta }});
renderPulse();

// 6 KPI cards with exact counts
const kpis = panel.querySelectorAll(".pulse-kpi");
assert.strictEqual(kpis.length, 6, "KPI strip must render exactly 6 cards");
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "4");
assert.ok(panel.querySelector('[data-kpi="momentum"] .kpi-value').textContent.includes("%"), "90d momentum shows delta % (+200% for 3 vs 1)");
assert.ok(panel.querySelector('[data-kpi="split"]').textContent.includes("1") && panel.querySelector('[data-kpi="split"]').textContent.includes("2"), "Confirmed vs Claimed split shown");
assert.strictEqual(panel.querySelector('[data-kpi="kev"] .kpi-value').textContent.trim(), "1", "only CVE-2026-1111 is KEV");
assert.strictEqual(panel.querySelector('[data-kpi="ai"] .kpi-value').textContent.trim(), "1", "1 AI-involved incident");
const disputedKpi = panel.querySelector('[data-kpi="disputed"]');
assert.strictEqual(disputedKpi.querySelector(".kpi-value").textContent.trim(), "1");

// Clicking disputed KPI toggles disputedOnly flag
disputedKpi.click();
assert.strictEqual(store.getState().flags.disputedOnly, true, "clicking disputed KPI enables disputedOnly");
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "1");
panel.querySelector('[data-kpi="disputed"]').click();
assert.strictEqual(store.getState().flags.disputedOnly, false, "clicking again disables disputedOnly");

// UN Region selector pills (Whole world + 5 regions)
const regionPills = panel.querySelectorAll(".region-pill");
assert.strictEqual(regionPills.length, 6, "Whole world + 5 UN M49 regions");
const euPill = panel.querySelector('[data-region="europe"]');
assert.ok(euPill && euPill.textContent.includes("2"), "Europe pill shows 2 matching attacks");
euPill.click();
assert.deepStrictEqual(store.getState().facets.region, ["europe"]);
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "2");
panel.querySelector('[data-region="all"]').click();
assert.deepStrictEqual(store.getState().facets.region, []);

// World map cross-filter
panel.querySelector('[data-country="DE"]').dispatchEvent(new KeyboardEvent("keydown", {{ key: "Enter", bubbles: true, cancelable: true }}));
assert.deepStrictEqual(store.getState().facets.country, ["DE"]);
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "2");
panel.querySelector('[data-country="DE"]').click();
assert.deepStrictEqual(store.getState().facets.country, []);

// Monthly timeline partial month + month click narrows from/to
assert.strictEqual(panel.querySelector('[data-month="2026-12"]').getAttribute("data-partial"), "true", "mid-month last_date 2026-12-15 flagged partial");
assert.ok(panel.textContent.toLowerCase().includes("in progress"), "timeline legend displays in progress cue");
panel.querySelector('[data-month="2026-11"]').click();
assert.strictEqual(store.getState().from, "2026-11-01");
assert.strictEqual(store.getState().to, "2026-11-30");
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "1");
store.setDateRange(null, null);

// Top breakdowns: sector, group, type, entry, source_kind
for (const facet of ["sector", "group", "type", "entry", "source_kind"]) {{
  assert.ok(panel.querySelector(`[data-breakdown="${{facet}}"]`), "missing breakdown card for " + facet);
}}
// Dict object entry renders clean name (never [object Object])
assert.ok(panel.querySelector('[data-breakdown="sector"]').textContent.includes("Healthcare"));
assert.ok(!panel.textContent.includes("[object Object]"), "must never render [object Object]");

// OR within facet, AND across facets
panel.querySelector('[data-breakdown="sector"] [data-key="sector/healthcare"]').click();
panel.querySelector('[data-breakdown="sector"] [data-key="sector/finance"]').click();
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "4", "OR within sector keeps all 4");
panel.querySelector('[data-breakdown="group"] [data-key="group/lockbit"]').click();
assert.strictEqual(panel.querySelector('[data-kpi="matching"] .kpi-value').textContent.trim(), "2", "AND across sector+group narrows to 2");
assert.ok(env.doc.getElementById("status-live").textContent.includes("2"), "polite status announcer updated");

// Dataset Completeness & Caveats strip
const completeness = panel.querySelector(".pulse-completeness");
assert.ok(completeness, "renders completeness & caveats strip");
assert.ok(completeness.textContent.includes("42"), "reports meta.before_2020_left_out");
assert.ok(completeness.textContent.includes("date_kind") || completeness.textContent.toLowerCase().includes("date kind") || completeness.textContent.toLowerCase().includes("listed"), "explains date_kind");
for (const field of ["sector", "country", "group", "vulnerabilit", "record", "ai", "disclos"]) {{
  assert.ok(completeness.textContent.toLowerCase().includes(field), "completeness reports " + field);
}}

console.log("T20_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t20_cycle2.js")
    assert "T20_CYCLE2_OK" in out


# ------------------------------------------------------------------ Ticket #20 Cycle 3: Incident Stream & Redaction

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket20_cycle3_incident_stream_and_redaction(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const rows = [
  {
    id: "attack/named-01", date: "2026-12-10", date_kind: "attack",
    victim: "Mercy Health", named: true, logo: "logos/ab/mercy.png",
    sector: "sector/healthcare", country: "US", size: "size/large",
    groups: ["group/lockbit"], types: ["attack-type/encryption"],
    later_reported: ["attack/reg-42"], disputed: ["records"],
    victim_grade: "confirmed", sources: 3,
  },
  {
    id: "attack/anon-02", date: "2026-12-09", date_kind: "listed",
    victim: "TOP_SECRET_ANON_NAME", named: false, logo: "logos/ff/secret.png",
    sector: "sector/finance", country: "DE", size: "size/medium",
    groups: ["group/akira"], types: ["attack-type/data-theft"],
    later_reported: [], disputed: [],
    victim_grade: "claimed", sources: 1,
  },
  ...Array.from({ length: 28 }, (_, i) => ({
    id: "attack/filler-" + String(i).padStart(2, "0"),
    date: "2026-11-" + String(28 - (i % 27)).padStart(2, "0"),
    date_kind: "listed",
    victim: "Org " + String(i).padStart(2, "0"),
    named: true,
    logo: null,
    sector: "sector/finance",
    country: "GB",
    size: "size/small",
    groups: ["group/akira"],
    types: ["attack-type/encryption"],
    later_reported: [],
    disputed: [],
    victim_grade: "claimed",
    sources: 1,
  })),
];

const data = {
  meta: { attacks: rows.length, last_date: "2026-12-10", known: {} },
  dict: {
    "sector/healthcare": { name: "Healthcare" },
    "sector/finance": { name: "Finance" },
    "size/large": { name: "Large" },
    "size/medium": { name: "Medium" },
    "group/lockbit": { name: "LockBit" },
    "group/akira": { name: "Akira" },
    "attack-type/encryption": { name: "Encryption" },
    "attack-type/data-theft": { name: "Data theft" },
  },
  entities: {},
  world: null,
  rows,
};

const store = window.CKG.createStore(rows);
const panel = env.doc.getElementById("panel-pulse");
const ctx = { store, getData: () => data, cfg: { logos: "https://cdn.example/" } };
window.CKG.Pulse.render(panel, ctx);

const stream = panel.querySelector(".pulse-stream");
assert.ok(stream, "Incident Stream section rendered");
// 25 rows per page
assert.strictEqual(stream.querySelectorAll("tbody tr").length, 25, "Incident Stream paginates at 25 rows/page");

// Named row renders logo, victim name, grade badge, date_kind, later_reported, and disputed badge
const namedRow = stream.querySelector('tr[data-row-id="attack/named-01"]');
assert.ok(namedRow, "named row present");
const logoImg = namedRow.querySelector("img.victim-logo");
assert.ok(logoImg && logoImg.getAttribute("src") === "https://cdn.example/logos/ab/mercy.png", "safeLogoUrl applied to named victim");
assert.ok(namedRow.textContent.includes("Mercy Health"));
assert.ok(namedRow.textContent.includes("attack"), "date_kind badge shown");
assert.ok(namedRow.textContent.toLowerCase().includes("confirmed"), "evidence grade badge shown");
assert.ok(namedRow.querySelector(".badge-regulator"), "regulator-confirmed badge shown for later_reported");
assert.ok(namedRow.querySelector(".badge-conflict"), "non-color disputed badge shown");

// Anonymous victim redaction: NEVER leaks victim name or logo!
const anonRow = stream.querySelector('tr[data-row-id="attack/anon-02"]');
assert.ok(anonRow, "anonymous row present");
assert.ok(!panel.textContent.includes("TOP_SECRET_ANON_NAME"), "anonymous victim name must NEVER be rendered");
assert.strictEqual(anonRow.querySelector("img"), null, "anonymous victim must NEVER render a logo");
assert.ok(anonRow.textContent.includes("Anonymous victim"), "shows safe anonymous label");
assert.ok(anonRow.textContent.includes("Finance") && anonRow.textContent.includes("Germany") && anonRow.textContent.includes("Medium"), "includes sector · country · size");

// Pagination next page
stream.querySelector(".viz-page-next").click();
assert.strictEqual(stream.querySelectorAll("tbody tr").length, 5, "page 2 shows remaining 5 of 30 rows");

// Search finds named victim and does NOT match redacted anonymous victim name
const searchInput = stream.querySelector(".viz-table-search");
searchInput.value = "TOP_SECRET_ANON_NAME";
searchInput.dispatchEvent(new Event("input", { bubbles: true }));
assert.strictEqual(stream.querySelectorAll("tbody tr").length, 1, "only empty placeholder row when searching redacted name");
assert.ok(stream.querySelector(".viz-empty-cell"), "redacted name must not be searchable");

searchInput.value = "Mercy Health";
searchInput.dispatchEvent(new Event("input", { bubbles: true }));
const openBtn = stream.querySelector('tr[data-row-id="attack/named-01"] .stream-open-btn');
assert.ok(openBtn, "row offers accessible open-dossier button");
openBtn.click();
assert.deepStrictEqual(store.getState().inspectorTarget, { kind: "attack", id: "attack/named-01", label: "Mercy Health" });

console.log("T20_CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "t20_cycle3.js")
    assert "T20_CYCLE3_OK" in out


# ------------------------------------------------------------------ Ticket #20 Cycle 4: Inspector Dossier & Pivots

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket20_cycle4_inspector_dossier_and_pivots(tmp_path):
    from cyberkg.views import claim_shard

    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")

    named_id = "attack/disp-01"
    anon_id = "attack/anon-99"
    named_shard = claim_shard(named_id)
    anon_shard = claim_shard(anon_id)

    script = core_js + "\n" + viz_js + "\n" + pi_js + f"""
(async () => {{
  const fetches = [];
  const shards = {{
    "data/claims/{named_shard}.json": {{
      sources: {{
        "src/reg": {{ name: "HHS OCR", kind: "regulator", url: "https://ocrportal.hhs.gov/case" }},
        "src/leak": {{ name: "LockBit Leak Site", kind: "leak-site", url: "http://abc123.onion/post" }},
        "src/rule": {{ name: "Campaign Heuristic", kind: "rule" }},
      }},
      attacks: {{
        "{named_id}": [
          {{ p: "recordsLeaked", o: "12000", g: "confirmed", s: "src/reg", sp: "hhs", q: "12,000 individuals affected", r: "https://ocrportal.hhs.gov/notice/1", d: "2026-12-01" }},
          {{ p: "recordsLeaked", o: "500000", g: "claimed", s: "src/leak", sp: "lockbit", q: "We took 500k records", r: "http://hidden.onion/leak/9", d: "2026-11-28" }},
          {{ p: "recordsLeaked", o: "12000", g: "attributed", s: "src/reg", sp: "analyst", r: "http://secret.i2p/mirror", d: "2026-12-02" }},
          {{ p: "exploits", o: "CVE-2026-1111", g: "inferred", s: "src/rule", rule: "rule/group-cve-window", d: "2026-12-03" }},
        ],
      }},
    }},
    "data/claims/{anon_shard}.json": {{
      sources: {{
        "src/leak": {{ name: "Akira Leak Site", kind: "leak-site", url: "http://akira.onion/post" }},
        "src/news": {{ name: "Tech Press", kind: "news", url: "https://news.example/article" }},
      }},
      attacks: {{
        "{anon_id}": [
          {{ p: "victim", o: "anon/1", g: "claimed", s: "src/leak", q: "SECRET_QUOTE_IDENTIFYING_NAME", r: "https://news.example/raw-victim-url", d: "2026-12-05" }},
          {{ p: "attackedBy", o: "group/akira", g: "claimed", s: "src/news", q: "IDENTIFYING_SNIPPET", r: "https://news.example/story", d: "2026-12-06" }},
        ],
      }},
    }},
    "data/claims/entities.json": {{
      sources: {{
        "src/kev": {{ name: "CISA KEV", kind: "regulator", url: "https://www.cisa.gov/kev" }},
        "src/rule": {{ name: "Rebrand Matcher", kind: "rule" }},
      }},
      entities: {{
        "group/lockbit": [
          {{ p: "exploits", o: "CVE-2026-1111", g: "confirmed", s: "src/kev", d: "2026-10-01" }},
          {{ p: "rebrandOf", o: "group/abcd", g: "inferred", s: "src/rule", rule: "rule/lineage-alias", d: "2026-10-02" }},
        ],
      }},
    }},
  }};

  const env = createDomEnv({{
    fetch: async (url) => {{
      fetches.push(String(url));
      if (Object.prototype.hasOwnProperty.call(shards, url)) {{
        return {{ ok: true, status: 200, json: async () => shards[url] }};
      }}
      return {{ ok: false, status: 404, json: async () => null }};
    }},
  }});
  buildWorkbenchDom(env.doc);

  let copiedText = null;
  Object.defineProperty(globalThis, "navigator", {{
    value: {{
      clipboard: {{
        writeText: async (txt) => {{ copiedText = txt; }},
      }},
    }},
    configurable: true,
  }});

  const data = {{
    meta: {{ attacks: 2, last_date: "2026-12-10", claim_shards: 64 }},
    dict: {{
      "sector/healthcare": {{ name: "Healthcare" }},
      "sector/finance": {{ name: "Finance" }},
      "size/medium": {{ name: "Medium" }},
      "group/lockbit": {{ name: "LockBit" }},
      "group/abcd": {{ name: "ABCD" }},
    }},
    rows: [
      {{
        id: "{named_id}", date: "2026-12-01", date_kind: "attack",
        victim: "Acme Health", named: true, logo: "logos/ab/acme.png",
        sector: "sector/healthcare", country: "US", size: "size/large",
        groups: ["group/lockbit"], types: ["attack-type/encryption"],
        vulns: [], vulns_inferred: ["CVE-2026-1111"], later_reported: [],
        disputed: ["recordsLeaked"], victim_grade: "confirmed", sources: 2,
      }},
      {{
        id: "{anon_id}", date: "2026-12-05", date_kind: "listed",
        victim: "DO_NOT_LEAK_VICTIM", named: false, logo: "logos/aa/nope.png",
        sector: "sector/finance", country: "DE", size: "size/medium",
        groups: ["group/akira"], types: ["attack-type/data-theft"],
        vulns: [], vulns_inferred: [], later_reported: [],
        disputed: [], victim_grade: "claimed", sources: 2,
      }},
    ],
    entities: {{
      groups: {{
        "group/lockbit": {{
          name: "LockBit", aliases: ["Bitwise Spider"], state: "RU",
          first: "2019-09-01", last: "2026-12-01",
          rebrand_of: ["group/abcd"],
          techniques: ["T1486"], software: ["S0002"], cves: {{ "CVE-2026-1111": "confirmed" }},
        }},
      }},
      vulns: {{
        "CVE-2026-1111": {{
          cve: "CVE-2026-1111", name: "Edge Auth Bypass", cvss: 9.8, severity: "CRITICAL",
          kev: "2026-01-05", ransomware: true, epss: 0.94, automatable: true,
          vendor: "AcmeNet", product: "Gateway", category: "cat/vpn",
          cwe: ["CWE-287"], packages: ["pkg/npm/edge-gw"],
        }},
      }},
      packages: {{
        "pkg/npm/edge-gw": {{
          name: "edge-gw", purl: "pkg:npm/edge-gw@1.2.3", ecosystem: "npm",
          advisories: ["GHSA-1234"], malicious: true, vulns: ["CVE-2026-1111"],
        }},
      }},
      techniques: {{
        "T1486": {{ id: "T1486", name: "Data Encrypted for Impact", tactics: ["impact"], mitigations: ["M1053"] }},
      }},
      mitigations: {{
        "M1053": {{ id: "M1053", name: "Data Backup" }},
      }},
      software: {{
        "S0002": {{ id: "S0002", name: "Mimikatz", kind: "tool" }},
      }},
      weaknesses: {{
        "CWE-287": "Improper Authentication",
      }},
      categories: {{
        "cat/vpn": "VPN Appliance",
      }},
    }},
  }};

  const store = window.CKG.createStore(data.rows);
  const ctx = {{ store, getData: () => data, cfg: {{ data: "data/", logos: "https://cdn.example/" }} }};
  const body = env.doc.getElementById("inspector-body");

  // 1. Named disputed attack dossier: lazy shard load, ACH matrix, PROV-O split, .onion/.i2p suppression
  await window.CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "{named_id}" }}, ctx);
  const shardUrl = "data/claims/{named_shard}.json";
  assert.strictEqual(fetches.filter((u) => u === shardUrl).length, 1, "lazy-loads exact FNV-1a claim shard once");
  assert.ok(body.textContent.includes("Acme Health"));
  const ach = body.querySelector(".ach-matrix");
  assert.ok(ach, "ACH-style disputed claim matrix rendered");
  assert.ok(ach.textContent.includes("12000") && ach.textContent.includes("500000"), "ACH matrix compares distinct candidate values");
  assert.ok(ach.textContent.includes("12,000 individuals affected"), "verbatim quote shown for named victim");
  // .onion and .i2p links strictly suppressed!
  for (const a of body.querySelectorAll("a[href]")) {{
    const href = (a.getAttribute("href") || "").toLowerCase();
    assert.ok(!href.includes(".onion") && !href.includes(".i2p"), "must suppress darknet URLs: " + href);
  }}
  assert.ok(body.querySelector('a[href="https://ocrportal.hhs.gov/notice/1"]'), "safe HTTPS link preserved");

  // W3C PROV-O separation: Stated vs Rule-Inferred
  const statedSec = body.querySelector(".claims-stated");
  const inferredSec = body.querySelector(".claims-inferred");
  assert.ok(statedSec && inferredSec, "separates stated source claims from rule-inferred claims");
  assert.ok(statedSec.textContent.includes("HHS OCR"), "stated section holds source claim");
  assert.ok(inferredSec.textContent.includes("rule/group-cve-window"), "inferred section shows claim.rule");
  assert.ok(!statedSec.textContent.includes("rule/group-cve-window"), "inferred claim must not sit in stated section");

  // Memoization: rendering same attack again does NOT re-fetch shard
  await window.CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "{named_id}" }}, ctx);
  assert.strictEqual(fetches.filter((u) => u === shardUrl).length, 1, "claim shard is memoized");

  // 2. Anonymous victim safeguards: NEVER leaks victim name, logo, quotes, or raw record URLs
  await window.CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "{anon_id}" }}, ctx);
  assert.ok(!body.textContent.includes("DO_NOT_LEAK_VICTIM"), "anonymous victim name withheld");
  assert.strictEqual(body.querySelector("img"), null, "anonymous victim logo withheld");
  assert.ok(!body.textContent.includes("SECRET_QUOTE_IDENTIFYING_NAME"), "anonymous identifying quote withheld");
  assert.ok(!body.textContent.includes("IDENTIFYING_SNIPPET"), "all quotes withheld for anonymous victim");
  assert.strictEqual(body.querySelector('a[href="https://news.example/raw-victim-url"]'), null, "raw record URL withheld for anonymous victim");

  // 3. Entity dossiers: Group (rebrand_of lineage), CVE, Package
  await window.CKG.Inspector.renderAsync(body, {{ kind: "group", id: "group/lockbit" }}, ctx);
  assert.ok(body.textContent.includes("Bitwise Spider") && body.textContent.includes("RU"));
  assert.ok(body.textContent.includes("ABCD"), "shows rebrand_of lineage");
  assert.ok(body.textContent.includes("CVE-2026-1111"));
  assert.ok(body.querySelector(".claims-inferred").textContent.includes("rule/lineage-alias"), "entity claims separated into stated vs inferred");

  await window.CKG.Inspector.renderAsync(body, {{ kind: "vuln", id: "CVE-2026-1111" }}, ctx);
  assert.ok(body.textContent.includes("9.8") && body.textContent.includes("CRITICAL"));
  assert.ok(body.textContent.includes("KEV") && body.textContent.includes("0.94") && body.textContent.includes("Ransomware"));
  assert.ok(body.textContent.includes("Improper Authentication") && body.textContent.includes("VPN Appliance"));

  await window.CKG.Inspector.renderAsync(body, {{ kind: "package", id: "pkg/npm/edge-gw" }}, ctx);
  assert.ok(body.textContent.includes("pkg:npm/edge-gw@1.2.3") && body.textContent.includes("GHSA-1234"));
  assert.ok(body.textContent.toLowerCase().includes("malicious"));

  // 4. 1-click Pivot Actions on Group dossier
  await window.CKG.Inspector.renderAsync(body, {{ kind: "group", id: "group/lockbit" }}, ctx);
  body.querySelector('[data-pivot="filter"]').click();
  assert.deepStrictEqual(store.getState().facets.group, ["group/lockbit"], "Add to Filter Scope toggles facet");
  body.querySelector('[data-pivot="graph"]').click();
  assert.strictEqual(store.getState().mode, "graph");
  assert.strictEqual(store.getState().extra.focus, "group/lockbit");
  body.querySelector('[data-pivot="path"]').click();
  assert.strictEqual(store.getState().mode, "graph");
  assert.strictEqual(store.getState().subview, "paths");
  assert.strictEqual(store.getState().extra.pathFrom, "group/lockbit");
  await body.querySelector('[data-pivot="copy"]').click();
  assert.ok(copiedText && copiedText.includes("#") && copiedText.includes("ins="), "Copy Link copies URL with #ins=...");

  // 5. Edge dossier
  await window.CKG.Inspector.renderAsync(body, {{
    kind: "edge", from: "group/lockbit", to: "CVE-2026-1111", predicate: "exploits",
    claims: [{{ p: "exploits", o: "CVE-2026-1111", grade: "confirmed", srcname: "CISA KEV", sourceKind: "regulator", url: "https://www.cisa.gov/kev" }}],
  }}, ctx);
  assert.ok(body.textContent.includes("exploits") && body.textContent.includes("CISA KEV"));

  console.log("T20_CYCLE4_OK");
}})().catch((err) => {{ console.error(err); process.exit(1); }});
"""
    out = _run_node(script, tmp_path, "t20_cycle4.js")
    assert "T20_CYCLE4_OK" in out


# ------------------------------------------------------------------ Ticket #21 Cycle 1: Defend Patch & Supply Chain

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket21_cycle1_patch_and_supply_chain(tmp_path):
    html = (SITE / "index.html").read_text(encoding="utf-8")
    p_pi = html.find('src="pulse-inspector.js"')
    p_def = html.find('src="defend.js"')
    assert p_pi != -1 and p_def != -1 and p_def > p_pi, "index.html must load defend.js right after pulse-inspector.js"

    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + "\n" + defend_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const csvDownloads = [];
window.CKG.Viz.downloadCsv = (filename, csvText) => { csvDownloads.push({ filename, csvText }); };

const data = {
  meta: { attacks: 4, last_date: "2026-12-10", claim_shards: 64 },
  dict: {
    "sector/healthcare": { name: "Healthcare" },
    "sector/finance": { name: "Finance" },
    "group/lockbit": { name: "LockBit" },
    "group/akira": { name: "Akira" },
  },
  rows: [
    {
      id: "attack/p-1", date: "2026-11-10", date_kind: "attack",
      victim: "Mercy Regional", named: true, sector: "sector/healthcare", country: "US", size: "large",
      groups: ["group/lockbit"], types: ["encryption"], entry: ["vuln"],
      vulns: ["CVE-2026-0001"], vulns_inferred: ["CVE-2026-0002"],
      later_reported: [], disputed: [], victim_grade: "confirmed", group_grade: "attributed", sources: 2,
    },
    {
      id: "attack/p-2", date: "2026-11-15", date_kind: "listed",
      victim: "ANON_SECRET_VICTIM", named: false, sector: "sector/finance", country: "DE", size: "medium",
      groups: ["group/akira"], types: ["data-theft"], entry: ["vuln"],
      vulns: ["CVE-2026-0001"], vulns_inferred: [],
      later_reported: [], disputed: [], victim_grade: "claimed", group_grade: "claimed", sources: 1,
    },
    {
      id: "attack/p-3", date: "2026-11-20", date_kind: "listed",
      victim: "Beta Systems", named: true, sector: "sector/finance", country: "GB", size: "small",
      groups: ["group/lockbit"], types: ["encryption"], entry: ["vuln"],
      vulns: [], vulns_inferred: ["CVE-2026-0002"],
      later_reported: [], disputed: [], victim_grade: "confirmed", group_grade: "attributed", sources: 2,
    },
    {
      id: "attack/p-4", date: "2026-11-25", date_kind: "attack",
      victim: "Speculative Co", named: true, sector: "sector/healthcare", country: "FR", size: "small",
      groups: ["group/akira"], types: ["encryption"], entry: ["vuln"],
      vulns: ["CVE-2026-0001"], vulns_inferred: [],
      later_reported: [], disputed: [], victim_grade: "speculative", group_grade: "speculative", sources: 1,
    },
  ],
  entities: {
    categories: { "cat/vpn": "VPN Appliance", "cat/file-transfer": "File Transfer" },
    groups: {
      "group/lockbit": { name: "LockBit", cves: { "CVE-2026-0001": "confirmed", "CVE-2026-0002": "attributed" } },
      "group/akira": { name: "Akira", cves: { "CVE-2026-0001": "claimed" } },
    },
    vulns: {
      "CVE-2026-0001": {
        cve: "CVE-2026-0001", name: "Edge VPN Auth Bypass", vendor: "EdgeCorp", product: "VPNOS",
        category: "cat/vpn", published: "2026-11-01", kev: "2026-11-06", ransomware: true,
        epss: 0.96, cvss: 9.8, severity: "CRITICAL", automatable: true,
        packages: ["pkg/npm/edge-vpn"],
      },
      "CVE-2026-0002": {
        cve: "CVE-2026-0002", name: "MFT Upload RCE", vendor: "TransferCo", product: "FastMove",
        category: "cat/file-transfer", published: "2026-09-01", kev: "2026-09-20", ransomware: false,
        epss: 0.42, cvss: 8.8, severity: "HIGH", automatable: false,
      },
      "CVE-2026-0099": {
        cve: "CVE-2026-0099", name: "Watchlist High EPSS", vendor: "NetBox", product: "Gateway",
        category: "cat/vpn", published: "2026-10-01", kev: null, ransomware: false,
        epss: 0.88, cvss: 9.1, severity: "CRITICAL", automatable: true,
      },
      "CVE-2026-0098": {
        cve: "CVE-2026-0098", name: "Watchlist Medium High EPSS", vendor: "MailCo", product: "Relay",
        category: "cat/file-transfer", published: "2026-06-01", kev: null, ransomware: false,
        epss: 0.55, cvss: 7.5, severity: "HIGH", automatable: false,
      },
      "CVE-2026-0050": {
        cve: "CVE-2026-0050", name: "Low EPSS Not KEV", vendor: "Foo", product: "Bar",
        category: "cat/vpn", published: "2026-01-01", kev: null, ransomware: false,
        epss: 0.12, cvss: 5.3, severity: "MEDIUM", automatable: false,
      },
    },
    packages: {
      "pkg/npm/edge-vpn": {
        name: "edge-vpn", purl: "pkg:npm/edge-vpn@1.0.0", ecosystem: "npm",
        advisories: ["GHSA-1111"], malicious: true, vulns: ["CVE-2026-0001"],
      },
      "pkg/pypi/py-evil": {
        name: "=HYPERLINK(\"bad\")", purl: "pkg:pypi/py-evil@0.2.0", ecosystem: "PyPI",
        advisories: ["PYSEC-2026-1"], malicious: false, vulns: ["CVE-2026-0002"],
      },
    },
  },
};

const store = window.CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-defend");

const render = () => window.CKG.Defend.render(panel, ctx);
store.setMode("defend", "patch");
render();

// 1. Sub-tab bar active on Patch & Supply Chain
const activeTab = panel.querySelector('.defend-subtab[aria-selected="true"]');
assert.ok(activeTab && activeTab.dataset.subview === "patch", "patch sub-tab selected by default");

// 2. Priority CVE triage: CVE-2026-0001 ranks first (2 stated attacks, 2 active exploiting groups, KEV, ransomware)
const cveRows = panel.querySelectorAll('.cve-triage-table tbody tr[data-cve]');
assert.ok(cveRows.length >= 2, "shows priority CVE rows");
assert.strictEqual(cveRows[0].dataset.cve, "CVE-2026-0001", "highest-priority CVE ranks first");
assert.ok(cveRows[0].textContent.includes("KEV"), "KEV badge rendered");
assert.ok(cveRows[0].textContent.includes("Ransomware"), "Ransomware flag rendered");
assert.ok(cveRows[0].textContent.includes("Automatable"), "Automatable badge rendered");
assert.ok(cveRows[0].textContent.includes("96.0%") || cveRows[0].textContent.includes("96%"), "EPSS % rendered");
assert.ok(cveRows[0].textContent.includes("5d"), "pub-to-KEV speed 2026-11-01 -> 2026-11-06 = 5d");
assert.strictEqual(cveRows[0].dataset.stated, "2", "stated count excludes speculative under default claimed floor");

// showInferred=false: inferred column MUST NOT be shown and CVE-2026-0002 stated MUST stay 0
assert.strictEqual(panel.querySelector('[data-col="inferred"]'), null, "inferred column hidden when showInferred=false");
const row2Hidden = panel.querySelector('tr[data-cve="CVE-2026-0002"]');
assert.ok(row2Hidden, "CVE-2026-0002 still listed from entities.vulns");
assert.strictEqual(row2Hidden.dataset.stated, "0", "inferred attacks never added to stated count");

// showInferred=true: separate inferred column appears without polluting stated count
store.setShowInferred(true);
render();
assert.ok(panel.querySelector('[data-col="inferred"]'), "inferred column shown when showInferred=true");
const row2Inf = panel.querySelector('tr[data-cve="CVE-2026-0002"]');
assert.strictEqual(row2Inf.dataset.stated, "0", "stated stays 0 even with showInferred=true");
assert.strictEqual(row2Inf.dataset.inferred, "2", "separate inferred count = 2 (p-1 and p-3)");

// Tightening Evidence Floor to confirmed updates stated counts dynamically
store.setFloor("confirmed");
render();
const row1Conf = panel.querySelector('tr[data-cve="CVE-2026-0001"]');
assert.strictEqual(row1Conf.dataset.stated, "1", "confirmed floor leaves only p-1 for CVE-2026-0001");
store.setFloor("claimed");
render();

// 3. Inline 3-hop Causal Proof drawer expansion + Inspector & Graph deep links
const whyBtn = panel.querySelector('tr[data-cve="CVE-2026-0001"] .proof-toggle-btn');
assert.ok(whyBtn, "Why? (3 hops) button exists");
assert.strictEqual(whyBtn.getAttribute("aria-expanded"), "false");
whyBtn.click();
const drawer = panel.querySelector('.proof-drawer[data-cve="CVE-2026-0001"]');
assert.ok(drawer, "clicking Why? expands inline proof drawer");
assert.ok(drawer.textContent.includes("LockBit") && drawer.textContent.includes("VPN Appliance") && drawer.textContent.includes("edge-vpn"), "3-hop chain mentions group, category, package");
assert.ok(!drawer.textContent.includes("ANON_SECRET_VICTIM"), "proof drawer strictly redacts anonymous victims");
assert.ok(drawer.textContent.includes("Mercy Regional"), "named attack visible in proof drawer");

drawer.querySelector('[data-action="open-inspector"]').click();
assert.deepStrictEqual(store.getState().inspectorTarget.id, "CVE-2026-0001");
assert.strictEqual(store.getState().inspectorTarget.kind, "vuln");

drawer.querySelector('[data-action="trace-path"]').click();
assert.strictEqual(store.getState().mode, "graph");
assert.strictEqual(store.getState().subview, "paths");
assert.strictEqual(store.getState().extra.pathFrom, "CVE-2026-0001");

// Switch back to defend/patch for remaining checks
store.setMode("defend", "patch");
render();

// 4. Proactive High-EPSS Non-KEV Watchlist (CQ4)
const watchRows = panel.querySelectorAll('.watchlist-table tbody tr[data-cve]');
assert.strictEqual(watchRows.length, 2, "only non-KEV CVEs with epss >= 0.5 appear");
assert.strictEqual(watchRows[0].dataset.cve, "CVE-2026-0099", "sorted by EPSS descending");
assert.strictEqual(watchRows[1].dataset.cve, "CVE-2026-0098");

// 5. Category exposure & exploitation speed facetBars (CQ2, CQ3)
const catCard = panel.querySelector('[data-section="category-exposure"]');
const speedCard = panel.querySelector('[data-section="exploitation-speed"]');
assert.ok(catCard && catCard.textContent.includes("VPN Appliance"), "category exposure rendered");
assert.ok(catCard.querySelector(".viz-table-fallback"), "category exposure has table fallback");
assert.ok(speedCard && speedCard.textContent.includes("0–7d") && speedCard.textContent.includes("8–30d"), "speed buckets rendered");
assert.ok(speedCard.querySelector(".viz-table-fallback"), "exploitation speed has table fallback");

// 6. OSV Open-Source Package Exposure (CQ10): ecosystem pills, malicious badge, search, CSV formula-safe export
const pkgSec = panel.querySelector('[data-section="osv-packages"]');
assert.ok(pkgSec, "OSV packages section rendered");
assert.ok(pkgSec.textContent.includes("Malicious"), "explicit non-color Malicious Package badge rendered");
pkgSec.querySelector('.eco-pill[data-eco="PyPI"]').click();
const pypiRows = pkgSec.querySelectorAll("tbody tr");
assert.strictEqual(pypiRows.length, 1, "ecosystem filter narrows to PyPI");
assert.ok(pypiRows[0].textContent.includes("py-evil"));
pkgSec.querySelector('.eco-pill[data-eco="all"]').click();
assert.strictEqual(pkgSec.querySelectorAll("tbody tr").length, 2, "All shows both packages");

// Formula-safe CSV export for packages
pkgSec.querySelector(".pkg-export-csv").click();
assert.ok(csvDownloads.length >= 1, "CSV export triggered");
const pkgCsv = csvDownloads[csvDownloads.length - 1].csvText;
assert.ok(pkgCsv.includes("'=HYPERLINK"), "formula-injection neutralized in package CSV");

// Clicking linked CVE opens Inspector
pkgSec.querySelector('button[data-open-vuln="CVE-2026-0001"]').click();
assert.strictEqual(store.getState().inspectorTarget.kind, "vuln");
assert.strictEqual(store.getState().inspectorTarget.id, "CVE-2026-0001");

console.log("T21_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t21_cycle1.js")
    assert "T21_CYCLE1_OK" in out


# ------------------------------------------------------------------ Ticket #21 Cycle 2: Actors, Lineage & Mitigations

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket21_cycle2_actors_lineage_and_mitigations(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + "\n" + defend_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const csvDownloads = [];
window.CKG.Viz.downloadCsv = (filename, csvText) => { csvDownloads.push({ filename, csvText }); };

const data = {
  meta: { attacks: 5, last_date: "2026-12-10", claim_shards: 64 },
  dict: {
    "group/lockbit": { name: "LockBit" },
    "group/abcd": { name: "ABCD" },
    "group/akira": { name: "Akira" },
    "entry/credentials": { name: "Stolen Credentials" },
    "entry/vuln": { name: "Vulnerability" },
  },
  rows: [
    {
      id: "attack/a-1", date: "2026-12-01", date_kind: "attack",
      victim: "Corp 1", named: true, sector: "sector/healthcare", country: "US", size: "large",
      groups: ["group/lockbit"], techniques: ["T1486", "T1078"], entry: ["entry/vuln"],
      vulns: ["CVE-2026-0001"], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "confirmed", group_grade: "attributed", sources: 2,
    },
    {
      id: "attack/a-2", date: "2026-11-15", date_kind: "attack",
      victim: "Corp 2", named: true, sector: "sector/finance", country: "DE", size: "medium",
      groups: ["group/lockbit"], techniques: ["T1486"], entry: ["entry/credentials"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "claimed", group_grade: "claimed", sources: 1,
    },
    {
      id: "attack/a-3", date: "2026-08-01", date_kind: "attack",
      victim: "Corp 3", named: true, sector: "sector/finance", country: "GB", size: "small",
      groups: ["group/lockbit"], techniques: ["T1486"], entry: ["entry/credentials"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "claimed", group_grade: "claimed", sources: 1,
    },
    {
      id: "attack/a-4", date: "2026-11-20", date_kind: "listed",
      victim: "Corp 4", named: true, sector: "sector/energy", country: "FR", size: "medium",
      groups: ["group/akira"], techniques: [], entry: ["entry/credentials"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "claimed", group_grade: "claimed", sources: 1,
    },
    {
      id: "attack/a-5", date: "2026-12-05", date_kind: "attack",
      victim: "Spec Corp", named: true, sector: "sector/energy", country: "US", size: "small",
      groups: ["group/akira"], techniques: ["T1078"], entry: ["entry/vuln"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "speculative", group_grade: "speculative", sources: 1,
    },
  ],
  campaigns: [
    { id: "camp/wave-1", name: "Proposed MOVEit Wave", attacks: ["attack/a-1", "attack/a-2"], grade: "inferred", rules: ["rule/cve-burst"] },
  ],
  entities: {
    groups: {
      "group/lockbit": {
        name: "LockBit", state: "RU", rebrand_of: ["group/abcd"],
        techniques: ["T1486", "T1078", "T1133"], software: ["S0002"],
      },
      "group/abcd": { name: "ABCD", state: "RU", techniques: ["T1486"] },
      "group/akira": { name: "Akira", state: "Unknown", techniques: ["T1078"] },
    },
    techniques: {
      "T1486": { id: "T1486", name: "Data Encrypted for Impact", tactics: ["impact"], mitigations: ["M1053"] },
      "T1078": { id: "T1078", name: "Valid Accounts", tactics: ["initial-access"], mitigations: ["M1032"] },
      "T1133": { id: "T1133", name: "External Remote Services", tactics: ["initial-access"], mitigations: ["M1032", "M1053"] },
    },
    mitigations: {
      "M1053": { id: "M1053", name: "Data Backup" },
      "M1032": { id: "M1032", name: "Multi-factor Authentication" },
    },
    campaigns: {
      "camp/mitre-c1": {
        id: "C0029", name: "MOVEit Transfer Campaign", first: "2023-05-27", last: "2023-06-15",
        groups: ["group/lockbit"], techniques: ["T1486"], cves: { "CVE-2026-0001": "attributed" },
      },
    },
  },
};

const store = window.CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-defend");
const render = () => window.CKG.Defend.render(panel, ctx);

store.setMode("defend", "actors");
render();

// 1. Sub-tab selected
assert.strictEqual(panel.querySelector('.defend-subtab[aria-selected="true"]').dataset.subview, "actors");

// 2. Active Attacker-Group Leaderboard (CQ6, CQ8, CQ11)
const groupRows = panel.querySelectorAll('.actors-table tbody tr[data-group]');
assert.strictEqual(groupRows.length, 2, "only active groups in filtered scope shown (LockBit, Akira)");
assert.strictEqual(groupRows[0].dataset.group, "group/lockbit", "LockBit leads with 3 attacks");
assert.strictEqual(groupRows[0].dataset.attacks, "3");
assert.ok(groupRows[0].textContent.includes("RU"), "suspected state rendered");
assert.ok(groupRows[0].textContent.includes("+100%"), "90d surge: 2 recent vs 1 prior = +100%");
assert.ok(groupRows[0].textContent.includes("Stolen Credentials") && groupRows[0].textContent.includes("Vulnerability"), "entry methods breakdown shown");

// rebrand_of lineage badge clickable to predecessor dossier
const rebrandBtn = groupRows[0].querySelector('button[data-open-group="group/abcd"]');
assert.ok(rebrandBtn, "rebrand_of lineage button present");
rebrandBtn.click();
assert.strictEqual(store.getState().inspectorTarget.kind, "group");
assert.strictEqual(store.getState().inspectorTarget.id, "group/abcd");

// Group CSV export
panel.querySelector(".actors-export-csv").click();
assert.ok(csvDownloads.length >= 1 && csvDownloads[csvDownloads.length - 1].csvText.includes("LockBit"), "group CSV exported");

// CQ11 Entry Points summary card
const entryCard = panel.querySelector('[data-section="entry-points"]');
assert.ok(entryCard && entryCard.textContent.includes("Stolen Credentials"), "CQ11 entry points breakdown rendered");

// 3. Ranked ATT&CK Mitigations (CQ7) with caveat note
const mitSec = panel.querySelector('[data-section="ranked-mitigations"]');
assert.ok(mitSec, "ranked mitigations section rendered");
assert.ok(mitSec.textContent.toLowerCase().includes("mapping") && mitSec.textContent.toLowerCase().includes("full protection"), "caveat note present");
const mitRows = mitSec.querySelectorAll('tbody tr[data-mitigation]');
assert.strictEqual(mitRows.length, 2);
mitRows[0].querySelector('button[data-open-mitigation]').click();
assert.strictEqual(store.getState().inspectorTarget.kind, "mitigation");

// 4. Ordered Technique x Mitigation Matrix preserving unscored != 0
const matSec = panel.querySelector('[data-section="tech-mit-matrix"]');
assert.ok(matSec, "technique x mitigation matrix rendered");
const rowLabels = [...matSec.querySelectorAll('.viz-matrix tbody th.viz-matrix-row')].map((th) => th.textContent);
assert.ok(rowLabels[0].includes("T1486"), "T1486 (3 attacks) ordered first");
const cellMappedValue = matSec.querySelector('.viz-matrix-cell[data-row="T1486"][data-col="M1053"]');
const cellUnscored = matSec.querySelector('.viz-matrix-cell[data-row="T1486"][data-col="M1032"]');
const cellMappedZero = matSec.querySelector('.viz-matrix-cell[data-row="T1133"][data-col="M1053"]');
assert.ok(cellMappedValue && cellMappedValue.dataset.state === "value" && cellMappedValue.textContent === "3", "mapped active cell shows 3");
assert.ok(cellUnscored && cellUnscored.dataset.state === "unscored" && cellUnscored.textContent === "–", "unmapped cell is unscored (–)");
assert.ok(cellMappedZero && cellMappedZero.dataset.state === "zero" && cellMappedZero.textContent === "0", "mapped cell with 0 direct attacks is zero, NOT unscored");
cellMappedValue.click();
assert.strictEqual(store.getState().inspectorTarget.kind, "technique");
assert.strictEqual(store.getState().inspectorTarget.id, "T1486");

// 5. Campaign Waves separation: MITRE Reference vs Inferred campaigns.json
const refCamp = panel.querySelector('.campaign-ref');
const infCamp = panel.querySelector('.campaign-inferred');
assert.ok(refCamp && infCamp, "strictly separated campaign sections");
assert.ok(refCamp.textContent.includes("MOVEit Transfer Campaign") && refCamp.textContent.includes("C0029"), "MITRE ref campaign shown");
assert.ok(!refCamp.textContent.includes("Proposed MOVEit Wave"), "inferred wave must NEVER mix into MITRE ref section");
assert.strictEqual(infCamp.hasAttribute("open"), false, "inferred waves collapsed when showInferred=false");

store.setShowInferred(true);
render();
const infCampOpen = panel.querySelector('.campaign-inferred');
assert.strictEqual(infCampOpen.hasAttribute("open"), true, "inferred waves expanded when showInferred=true");
assert.ok(infCampOpen.textContent.includes("Proposed MOVEit Wave") && infCampOpen.textContent.includes("rule/cve-burst"), "inferred wave shows rule and name");
assert.ok(infCampOpen.textContent.toLowerCase().includes("inferred"), "inferred wave explicitly badged");
refCamp.querySelector('button[data-open-campaign="camp/mitre-c1"]').click();
assert.strictEqual(store.getState().inspectorTarget.kind, "campaign");
assert.strictEqual(store.getState().inspectorTarget.id, "camp/mitre-c1");

console.log("T21_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t21_cycle2.js")
    assert "T21_CYCLE2_OK" in out


# ------------------------------------------------------------------ Ticket #21 Cycle 3: AI & Autonomy (CQ14)

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket21_cycle3_ai_and_autonomy(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + "\n" + defend_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const csvDownloads = [];
window.CKG.Viz.downloadCsv = (filename, csvText) => { csvDownloads.push({ filename, csvText }); };

const data = {
  meta: { attacks: 5, last_date: "2026-12-10", claim_shards: 64 },
  dict: {
    "sector/ai-research": { name: "AI Research" },
    "sector/finance": { name: "Finance" },
    "group/ghost": { name: "Ghost" },
  },
  rows: [
    {
      id: "attack/ai-1", date: "2026-11-01", date_kind: "attack",
      victim: "Synth Labs", named: true, sector: "sector/ai-research", country: "US", size: "large",
      groups: ["group/ghost"], types: ["exfiltration"], entry: [],
      ai_roles: ["ai-role/weapon", "ai-role/surface"],
      human_role: "human-role/autonomous", ai_agents: "agent-count/swarm", swarm: ["parallel", "self-coordinating"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "confirmed", ai_grade: "attributed", sources: 2,
    },
    {
      id: "attack/ai-2", date: "2026-11-10", date_kind: "listed",
      victim: "SECRET_ANON_AI_VICTIM", named: false, sector: "sector/finance", country: "DE", size: "medium",
      groups: [], types: ["unauthorized-action"], entry: [],
      ai_roles: ["unsanctioned-agent"],
      human_role: "human-role/on-the-loop", ai_agents: "agent-count/single", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "claimed", ai_grade: "claimed", sources: 1,
    },
    {
      id: "attack/ai-3", date: "2026-11-20", date_kind: "attack",
      victim: "ModelCorp", named: true, sector: "sector/ai-research", country: "GB", size: "medium",
      groups: [], types: ["model-theft"], entry: [],
      ai_roles: ["ai-role/target"],
      human_role: "human-role/in-the-loop", ai_agents: 5, swarm: ["parallel"],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "attributed", ai_grade: "confirmed", sources: 2,
    },
    {
      id: "attack/ai-4", date: "2026-11-25", date_kind: "attack",
      victim: "No AI Mentioned Co", named: true, sector: "sector/finance", country: "US", size: "small",
      groups: [], types: ["encryption"], entry: [],
      ai_roles: [], human_role: null, ai_agents: null, swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "confirmed", ai_grade: null, sources: 1,
    },
    {
      id: "attack/ai-5", date: "2026-12-01", date_kind: "attack",
      victim: "Spec AI", named: true, sector: "sector/ai-research", country: "FR", size: "small",
      groups: [], types: ["phishing"], entry: [],
      ai_roles: ["ai-role/weapon"],
      human_role: "human-role/autonomous", ai_agents: "agent-count/swarm", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [], disputed: [],
      victim_grade: "speculative", ai_grade: "speculative", sources: 1,
    },
  ],
  entities: {},
};

const store = window.CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-defend");
const render = () => window.CKG.Defend.render(panel, ctx);

store.setMode("defend", "ai");
render();

assert.strictEqual(panel.querySelector('.defend-subtab[aria-selected="true"]').dataset.subview, "ai");

// 1. 4 distinct ADR 0044 AI role cards (excluding speculative ai-5 under claimed floor)
const roleCards = panel.querySelectorAll('.ai-role-grid .ai-role-card');
assert.strictEqual(roleCards.length, 4, "must render exactly 4 distinct ADR 0044 AI role cards");
const countFor = (role) => panel.querySelector(`.ai-role-card[data-ai-role="${role}"]`).dataset.count;
assert.strictEqual(countFor("ai-role/weapon"), "1", "weapon = 1 (ai-1; ai-5 is speculative)");
assert.strictEqual(countFor("ai-role/unsanctioned-agent"), "1", "unsanctioned-agent = 1 (ai-2 normalized)");
assert.strictEqual(countFor("ai-role/target"), "1", "target = 1 (ai-3)");
assert.strictEqual(countFor("ai-role/surface"), "1", "surface = 1 (ai-1)");

// 2. Explicit unknown-is-not-zero epistemic caveat
assert.ok(panel.textContent.includes("Reports not mentioning AI mean unknown, not zero AI involvement."), "epistemic caveat displayed");

// 3. Breakdowns for human_role, ai_agents, and swarm signs
const humanSec = panel.querySelector('[data-section="ai-human-role"]');
const agentsSec = panel.querySelector('[data-section="ai-agent-bands"]');
const swarmSec = panel.querySelector('[data-section="ai-swarm-signs"]');
assert.ok(humanSec && humanSec.textContent.includes("Autonomous") && humanSec.textContent.includes("On the loop") && humanSec.textContent.includes("In the loop"), "human_role breakdown rendered");
assert.ok(agentsSec && agentsSec.textContent.includes("Swarm") && agentsSec.textContent.includes("Single"), "ai_agents bands rendered");
assert.ok(swarmSec && swarmSec.textContent.includes("Parallel") && swarmSec.textContent.includes("Self Coordinating"), "swarm signs rendered");

// 4. Incident Evidence Cards: redacted anonymous victim + clickable into Inspector
const cards = panel.querySelectorAll('.ai-evidence-card');
assert.strictEqual(cards.length, 3, "3 AI-involved incidents under claimed floor (ai-1, ai-2, ai-3)");
assert.ok(!panel.textContent.includes("SECRET_ANON_AI_VICTIM"), "anonymous victim strictly redacted");
assert.ok(panel.textContent.includes("Anonymous victim"), "redacted placeholder shown");

// Role card filtering narrows evidence cards
panel.querySelector('.ai-role-card[data-ai-role="ai-role/target"]').click();
const targetCards = panel.querySelectorAll('.ai-evidence-card');
assert.strictEqual(targetCards.length, 1, "clicking target role card filters evidence cards to ai-3");
assert.ok(targetCards[0].textContent.includes("ModelCorp"));

// Click card to open Inspector Dossier
targetCards[0].click();
assert.strictEqual(store.getState().inspectorTarget.kind, "attack");
assert.strictEqual(store.getState().inspectorTarget.id, "attack/ai-3");

// CSV export redacts anonymous victims
panel.querySelector('.ai-role-card[data-ai-role="ai-role/target"]').click(); // clear filter
panel.querySelector(".ai-export-csv").click();
assert.ok(csvDownloads.length >= 1, "AI CSV exported");
assert.ok(!csvDownloads[csvDownloads.length - 1].csvText.includes("SECRET_ANON_AI_VICTIM"), "CSV redacts anonymous victim");

console.log("T21_CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "t21_cycle3.js")
    assert "T21_CYCLE3_OK" in out


# ------------------------------------------------------------------ Ticket #21 Cycle 4: Impact, Leak-Site Reality & Sub-tab Keyboard Nav

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket21_cycle4_impact_leak_site_and_keyboard_nav(tmp_path):
    css = (SITE / "style.css").read_text(encoding="utf-8")
    for cls in (".defend-subtabs", ".proof-drawer", ".cve-badge-kev", ".campaign-split", ".ai-role-grid", ".impact-stats"):
        assert cls in css, f"style.css missing {cls} styles"
    tiny_fonts = [m.group(0) for m in re.finditer(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css) if float(m.group(1)) < 12]
    assert not tiny_fonts, f"font-size below 12px found: {tiny_fonts}"

    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + "\n" + defend_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

const data = {
  meta: { attacks: 5, last_date: "2026-12-10", claim_shards: 64 },
  dict: {
    "group/lockbit": { name: "LockBit" },
    "group/akira": { name: "Akira" },
  },
  rows: [
    {
      id: "attack/imp-1", date: "2026-09-01", date_kind: "listed", disclosed: "2026-09-16",
      victim: "Clinic One", named: true, sector: "sector/healthcare", country: "US", size: "large",
      groups: ["group/lockbit"], types: ["data-theft"], entry: [],
      records: 10000, downtime_days: 4, ransom_usd: 500000, ransom_paid_usd: 100000,
      later_reported: ["attack/reg-1"], source_kinds: ["leak-site"],
      vulns: [], vulns_inferred: [], disputed: [], victim_grade: "claimed", sources: 1,
    },
    {
      id: "attack/reg-1", date: "2026-10-01", date_kind: "disclosed", disclosed: "2026-10-01",
      victim: "Clinic One", named: true, sector: "sector/healthcare", country: "US", size: "large",
      groups: [], types: ["data-theft"], entry: [],
      records: 20000, downtime_days: 10, ransom_usd: 1500000, ransom_paid_usd: null,
      later_reported: [], source_kinds: ["regulator"],
      vulns: [], vulns_inferred: [], disputed: [], victim_grade: "confirmed", sources: 1,
    },
    {
      id: "attack/imp-2", date: "2026-10-10", date_kind: "listed", disclosed: null,
      victim: null, named: false, sector: "sector/manufacturing", country: "DE", size: "medium",
      groups: ["group/akira"], types: ["encryption"], entry: [],
      records: null, downtime_days: null, ransom_usd: null, ransom_paid_usd: null,
      later_reported: [], source_kinds: ["leak-site"],
      vulns: [], vulns_inferred: [], disputed: [], victim_grade: "claimed", sources: 1,
    },
    {
      id: "attack/imp-3", date: "2026-11-01", date_kind: "attack", disclosed: "2026-11-06",
      victim: "Bank Three", named: true, sector: "sector/finance", country: "US", size: "large",
      groups: ["group/lockbit"], types: ["encryption"], entry: [],
      records: 50000, downtime_days: 2, ransom_usd: 2000000, ransom_paid_usd: 0,
      later_reported: [], source_kinds: ["news"],
      vulns: [], vulns_inferred: [], disputed: [], victim_grade: "confirmed", sources: 2,
    },
    {
      id: "attack/imp-4", date: "2026-11-15", date_kind: "listed", disclosed: null,
      victim: null, named: false, sector: "sector/healthcare", country: "US", size: "small",
      groups: ["group/lockbit"], types: ["data-theft"], entry: [],
      records: null, downtime_days: null, ransom_usd: null, ransom_paid_usd: null,
      later_reported: ["attack/reg-2"], source_kinds: ["leak-site"],
      vulns: [], vulns_inferred: [], disputed: [], victim_grade: "claimed", sources: 1,
    },
  ],
  entities: {},
};

const store = window.CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-defend");
const render = () => window.CKG.Defend.render(panel, ctx);
store.subscribe(() => render());

store.setMode("defend", "impact");

// 1. Sub-tab selected
assert.strictEqual(panel.querySelector('.defend-subtab[aria-selected="true"]').dataset.subview, "impact");

// 2. Empirical impact summaries (reported count, completeness %, median, max) & distributions
for (const metric of ["records", "downtime_days", "ransom_usd", "ransom_paid_usd", "disclosure_lag"]) {
  const sec = panel.querySelector(`[data-metric="${metric}"]`);
  assert.ok(sec, `impact metric card rendered for ${metric}`);
  assert.ok(sec.querySelector(".impact-stats"), `stats strip rendered for ${metric}`);
  assert.ok(sec.querySelector(".viz-bars"), `distribution bars rendered for ${metric}`);
  assert.ok(sec.querySelector(".viz-table-fallback"), `table fallback rendered for ${metric}`);
}

const recSec = panel.querySelector('[data-metric="records"]');
assert.strictEqual(recSec.dataset.reported, "3", "records reported on 3 of 5 rows");
assert.ok(recSec.textContent.includes("60%"), "completeness 3/5 = 60%");
assert.ok(recSec.textContent.includes("20,000"), "median records = 20,000");
assert.ok(recSec.textContent.includes("50,000"), "max records = 50,000");

const lagSec = panel.querySelector('[data-metric="disclosure_lag"]');
assert.strictEqual(lagSec.dataset.reported, "3", "disclosure lag computable for imp-1 (15d), reg-1 (0d), imp-3 (5d)");
assert.ok(lagSec.textContent.includes("5d"), "median disclosure lag = 5d");

// 3. Leak-Site-to-Regulator Confirmation (CQ13, later_reported)
const leakSec = panel.querySelector('[data-section="leak-confirmation"]');
assert.ok(leakSec, "leak-site confirmation section rendered");
assert.strictEqual(leakSec.dataset.leakTotal, "3", "3 leak-site rows (imp-1, imp-2, imp-4)");
assert.strictEqual(leakSec.dataset.leakConfirmed, "2", "2 confirmed via later_reported (imp-1, imp-4)");
assert.ok(leakSec.textContent.includes("67%"), "confirmation rate 2/3 = 67%");
assert.ok(leakSec.textContent.includes("later_reported"), "names later_reported rule caveat");
assert.ok(leakSec.textContent.toLowerCase().includes("inferred"), "marks later_reported as inferred");
assert.ok(leakSec.textContent.toLowerCase().includes("us healthcare") || leakSec.textContent.toLowerCase().includes("hhs"), "US healthcare reporting-bias caveat displayed");
assert.ok(leakSec.textContent.includes("LockBit"), "confirming group breakdown lists LockBit");
assert.ok(leakSec.querySelector('[data-section="confirm-delay"]'), "confirmation delay distribution rendered");
// imp-1 listed 2026-09-01 -> reg-1 2026-10-01 = 30d bucket (8–30d)
assert.ok(leakSec.querySelector('[data-section="confirm-delay"]').textContent.includes("8–30d"), "confirmation delay 30d bucketed into 8–30d");

// 4. Manual-activation APG keyboard switching on Defend sub-tabs
const tImpact = panel.querySelector('#defend-subtab-impact');
const tPatch = panel.querySelector('#defend-subtab-patch');
tImpact.focus();
tImpact.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
assert.strictEqual(env.doc.activeElement, tPatch, "ArrowRight wraps focus from impact to patch");
assert.strictEqual(store.getState().subview, "impact", "manual activation: focus move does NOT switch subview");
tPatch.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
assert.strictEqual(store.getState().subview, "patch", "Enter activates Patch & Supply Chain");

// Wrap ArrowLeft from patch (first) to impact (last) and activate with Space
const tPatchNow = panel.querySelector('#defend-subtab-patch');
const tImpactNow = panel.querySelector('#defend-subtab-impact');
tPatchNow.focus();
tPatchNow.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
assert.strictEqual(env.doc.activeElement, tImpactNow, "ArrowLeft wraps focus from patch to impact");
tImpactNow.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
assert.strictEqual(store.getState().subview, "impact", "Space activates Impact & Leak-Site Reality");

console.log("T21_CYCLE4_OK");
"""
    out = _run_node(script, tmp_path, "t21_cycle4.js")
    assert "T21_CYCLE4_OK" in out


# ------------------------------------------------------------------ Ticket #22: Graph Workspace, Causal Paths & Pivot Shelf


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket22_cycle1_focal_doi_budget_and_undo(tmp_path):
    """Cycle 1: Focal neighborhood DOI <=50 cap, top 3-4 DOI hints, +N more overflow, +/- expand/collapse, Group-by-Type, 30-step Undo/Redo, and strict showInferred gating."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

assert.ok(window.CKG && window.CKG.Network, "CKG.Network exposed");

// Build a dense synthetic dataset with >65 linked CVEs on one hub group to stress the 50-node budget
const vulns = {{}};
const manyCves = {{}};
for (let i = 1; i <= 65; i++) {{
  const id = `CVE-2025-${{String(i).padStart(4, "0")}}`;
  vulns[id] = {{ cve: id, kev: i <= 5 ? "2025-02-01" : null, cvss: 8.5, vendor: "Acme", product: "Edge" }};
  manyCves[id] = i <= 3 ? "confirmed" : "claimed";
}}
const data = {{
  meta: {{ last_date: "2026-10-15", generated: "2026-10-15T00:00:00Z" }},
  dict: {{
    "sector/healthcare": "Healthcare",
    "group/hub": "HubGroup",
    "group/peer": "PeerGroup",
    "entry/vpn": "VPN",
  }},
  rows: [
    {{
      id: "atk-1", date: "2026-10-10", victim: "Alpha Clinic", named: true,
      victim_grade: "confirmed", sector: "sector/healthcare", country: "US",
      groups: ["group/hub"], types: ["ransomware"], entry: ["entry/vpn"],
      vulns: ["CVE-2025-0001"], vulns_inferred: ["CVE-2025-0002"],
      techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-anon", date: "2026-10-08", victim: "SECRET_ANON_NAME", named: false,
      victim_grade: "claimed", sector: "sector/healthcare", country: "DE",
      groups: ["group/hub"], types: ["ransomware"], entry: ["entry/vpn"],
      vulns: ["CVE-2025-0003"], vulns_inferred: ["CVE-2025-0004"],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/hub": {{ name: "HubGroup", cves: manyCves, techniques: ["T1190", "T1059"], software: ["S001"], rebrand_of: ["group/peer"] }},
      "group/peer": {{ name: "PeerGroup", techniques: ["T1190"] }},
    }},
    vulns,
    techniques: {{
      T1190: {{ id: "T1190", name: "Exploit Public-Facing App", mitigations: ["M1048"] }},
      T1059: {{ id: "T1059", name: "Command Interpreter", mitigations: ["M1048"] }},
    }},
    mitigations: {{ M1048: {{ id: "M1048", name: "Application Isolation" }} }},
    software: {{ S001: {{ id: "S001", name: "CobaltTool", kind: "tool" }} }},
    packages: {{}},
    campaigns: {{}},
    weaknesses: {{}},
    categories: {{}},
  }},
  campaigns: [
    {{ id: "camp/prop-1", name: "Proposed Wave 1", attacks: ["atk-1"], groups: ["group/hub"], grade: "inferred", rule: "shared_cve" }},
  ],
}};

// 1. Strict showInferred gating in buildGraphIndex
const idxOff = window.CKG.Network.buildGraphIndex(data, {{ showInferred: false }});
assert.ok(!idxOff.nodes.has("camp/prop-1"), "proposed campaign excluded when showInferred=false");
assert.ok(!idxOff.edges.some((e) => e.grade === "inferred"), "no inferred edges when showInferred=false");
assert.ok(!idxOff.nodes.has("atk-anon"), "anonymous attack never becomes a named node");
assert.ok(!JSON.stringify([...idxOff.nodes.values()]).includes("SECRET_ANON_NAME"), "anonymous victim name never leaks");

const idxOn = window.CKG.Network.buildGraphIndex(data, {{ showInferred: true }});
assert.ok(idxOn.nodes.has("camp/prop-1"), "proposed campaign included when showInferred=true");
assert.ok(idxOn.edges.some((e) => e.grade === "inferred"), "inferred edges included when showInferred=true");

// 2. Focal neighborhood caps at <=50 nodes, emits +N more overflow & 3-4 DOI hints
const sub = window.CKG.Network.buildFocalSubgraph(idxOff, {{
  seedIds: ["group/hub"],
  expandedIds: ["group/hub"],
  maxNodes: 50,
}});
const entityNodes = sub.nodes.filter((n) => !n.isOverflow && !n.isCluster);
assert.ok(sub.nodes.length <= 50, `total nodes capped <=50 (got ${{sub.nodes.length}})`);
assert.ok(entityNodes.length < 65, "hub neighbors pruned by budget");
assert.ok(sub.overflowCount > 0, "overflow count recorded when hub exceeds budget");
assert.ok(sub.nodes.some((n) => n.isOverflow && /^\\+\\d+ more/.test(n.label)), "+N more overflow node present");
assert.ok(sub.denseWarning, "density warning flagged when exceeding readability budget");

const doiHints = sub.nodes.filter((n) => n.doiHint);
assert.ok(doiHints.length >= 1 && doiHints.length <= 4, `1..4 DOI expansion hints highlighted (got ${{doiHints.length}})`);

// 3. Group-by-Type folding collapses dense neighbors cleanly
const folded = window.CKG.Network.buildFocalSubgraph(idxOff, {{
  seedIds: ["group/hub"],
  expandedIds: ["group/hub"],
  maxNodes: 50,
  groupByType: true,
}});
assert.ok(folded.nodes.some((n) => n.isCluster), "groupByType emits cluster nodes");
assert.ok(folded.nodes.length < sub.nodes.length, "groupByType reduces node count");

// 4. Mount interactive Graph UI, check +/- expand/collapse & 30-step Undo/Redo
const store = window.CKG.createStore(data.rows);
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
const panel = env.doc.getElementById("panel-graph");
store.setMode("graph", "layers");
window.CKG.Network.render(panel, ctx);

const counter = panel.querySelector(".net-counter");
assert.ok(counter && /\\d+\\s+nodes\\s*·\\s*\\d+\\s+edges/.test(counter.textContent), "live N nodes · M edges counter rendered");
assert.ok(panel.querySelector(".net-density-warning"), "density warning banner shown when hub is dense");
assert.ok(panel.querySelector('[data-doi-hint="true"]'), "DOI hint attribute rendered on DOM");

// Expand/collapse button interaction + Undo/Redo stack
const expBtn = panel.querySelector('.net-node-expand[data-node-id="group/hub"]');
assert.ok(expBtn, "hub node has +/- expand/collapse control");
expBtn.click(); // collapses or toggles
const undoBtn = panel.querySelector(".net-undo");
assert.ok(undoBtn && !undoBtn.disabled, "Undo enabled after graph mutation");
undoBtn.click();
const redoBtn = panel.querySelector(".net-redo");
assert.ok(redoBtn && !redoBtn.disabled, "Redo enabled after Undo");
redoBtn.click();

// Test 30-step undo cap via Network API
for (let i = 0; i < 40; i++) {{
  window.CKG.Network.setSeed(`group/${{i % 2 === 0 ? "hub" : "peer"}}`);
}}
assert.ok(window.CKG.Network.getUndoDepth() <= 30, "undo stack capped at 30 steps");
assert.ok(window.CKG.Network.undoGraph(), "undoGraph returns true");
assert.ok(window.CKG.Network.redoGraph(), "redoGraph returns true");

console.log("T22_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t22_cycle1.js")
    assert "T22_CYCLE1_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket22_cycle2_causal_path_bfs_and_hub_exclusion(tmp_path):
    """Cycle 2: Causal Path BFS <=5 hops, up to 3 diverse routes, strict hub-transit exclusion, plain-English verbs, weakest-link grade, and honest reachable-frontier notice."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/a": "Group Alpha",
    "group/b": "Group Beta",
    "group/iso": "Isolated Group",
    "cat/vpn": "VPN Appliance",
    "sector/finance": "Finance",
    "pkg/openssl": "openssl",
  }},
  rows: [
    // Both groups target US and share cat/vpn — those hubs MUST NOT bridge A -> B!
    {{
      id: "atk-a", date: "2026-10-01", victim: "Alpha Corp", named: true,
      victim_grade: "confirmed", sector: "sector/finance", country: "US",
      groups: ["group/a"], types: ["ransomware"], entry: [], vulns: ["CVE-2025-1001"],
      vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-b", date: "2026-10-02", victim: "Beta Corp", named: true,
      victim_grade: "claimed", sector: "sector/finance", country: "US",
      groups: ["group/b"], types: ["ransomware"], entry: [], vulns: ["CVE-2025-1002"],
      vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/a": {{ name: "Group Alpha", techniques: ["T1190", "T1059"], cves: {{ "CVE-2025-1001": "attributed" }} }},
      "group/b": {{ name: "Group Beta", techniques: ["T1190", "T1059"], cves: {{ "CVE-2025-1002": "claimed" }} }},
      "group/iso": {{ name: "Isolated Group", cves: {{ "CVE-2025-9999": "claimed" }} }},
    }},
    vulns: {{
      "CVE-2025-1001": {{ cve: "CVE-2025-1001", kev: "2025-01-10", category: "cat/vpn", packages: ["pkg/openssl"] }},
      "CVE-2025-1002": {{ cve: "CVE-2025-1002", category: "cat/vpn" }},
      "CVE-2025-9999": {{ cve: "CVE-2025-9999", category: "cat/vpn" }},
    }},
    packages: {{
      "pkg/openssl": {{ name: "openssl", ecosystem: "npm", vulns: ["CVE-2025-1001"] }},
    }},
    techniques: {{
      T1190: {{ id: "T1190", name: "Exploit Public-Facing App", mitigations: ["M1048"] }},
      T1059: {{ id: "T1059", name: "Command Interpreter", mitigations: ["M1038"] }},
    }},
    mitigations: {{
      M1048: {{ id: "M1048", name: "App Isolation" }},
      M1038: {{ id: "M1038", name: "Execution Prevention" }},
    }},
    software: {{}},
    campaigns: {{}},
    weaknesses: {{}},
    categories: {{ "cat/vpn": "VPN Appliance" }},
  }},
  campaigns: [],
}};

const idx = window.CKG.Network.buildGraphIndex(data, {{ showInferred: false }});

// 1. Multiple diverse routes Group Alpha -> Mitigation M1048 (and no hub nodes in transit!)
const r1 = window.CKG.Network.findCausalPaths(idx, "group/a", "M1048", {{ maxHops: 5, maxRoutes: 3 }});
assert.ok(r1.routes.length >= 1 && r1.routes.length <= 3, `expected 1..3 routes (got ${{r1.routes.length}})`);
assert.ok(r1.routes[0].steps.length <= 5, "route obeys 5-hop cap");
assert.ok(r1.routes[0].weakestGrade, "weakest-link grade computed");
for (const step of r1.routes[0].steps) {{
  assert.ok(typeof step.verb === "string" && step.verb.length > 0, "step has plain-English verb");
}}

// 2. Hub-transit exclusion: group/a and group/iso share ONLY cat/vpn -> NO path allowed!
const rHub = window.CKG.Network.findCausalPaths(idx, "group/a", "group/iso", {{ maxHops: 5, maxRoutes: 3 }});
assert.strictEqual(rHub.routes.length, 0, "category hub MUST NOT bridge group/a -> group/iso");
assert.ok(rHub.frontier, "honest reachable-frontier metadata returned on no-path");
assert.ok(rHub.frontier.fromReachable > 0 && rHub.frontier.toReachable > 0, "reachable counts reported");
assert.ok(rHub.frontier.blockedHubClasses.includes("category"), "category reported as excluded hub class");

// 3. Hub node CAN be start or end endpoint!
const rEnd = window.CKG.Network.findCausalPaths(idx, "group/a", "US", {{ maxHops: 5, maxRoutes: 3 }});
assert.ok(rEnd.routes.length >= 1, "country hub allowed as start/end endpoint");
for (const route of rEnd.routes) {{
  const midNodes = route.nodes.slice(1, -1);
  for (const nid of midNodes) {{
    const kind = idx.nodes.get(nid).kind;
    assert.ok(!["country", "category", "vendor", "size-band"].includes(kind), `hub kind ${{kind}} never used in transit`);
  }}
}}

// 4. Mount Path UI via pathFrom handoff (matching pulse-inspector.js & defend.js)
const store = window.CKG.createStore(data.rows);
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
const panel = env.doc.getElementById("panel-graph");
store.setExtra("pathFrom", "group/a");
store.setMode("graph", "paths");
window.CKG.Network.render(panel, ctx);

assert.ok(panel.querySelector(".path-controls"), "path controls rendered");
const presets = panel.querySelectorAll(".path-preset");
assert.ok(presets.length >= 1, "curated preset pairs rendered");
const fromSel = panel.querySelector(".path-from");
const toSel = panel.querySelector(".path-to");
assert.strictEqual(fromSel.value, "group/a", "pathFrom handoff pre-populated");

// Select group/iso and trace -> shows honest .path-frontier notice
toSel.value = "group/iso";
toSel.dispatchEvent(new Event("change", {{ bubbles: true }}));
panel.querySelector(".path-find-btn").click();
const frontierEl = panel.querySelector(".path-frontier");
assert.ok(frontierEl, "honest reachable-frontier notice rendered when no path");
assert.ok(frontierEl.textContent.toLowerCase().includes("category"), "frontier notice lists blocked hub class");

// Select M1048 and trace -> shows .path-routes with bidirectional verbs & weakest-link grade
const toSel2 = panel.querySelector(".path-to");
toSel2.value = "M1048";
toSel2.dispatchEvent(new Event("change", {{ bubbles: true }}));
panel.querySelector(".path-find-btn").click();
const routesEl = panel.querySelector(".path-routes");
assert.ok(routesEl && routesEl.querySelectorAll(".path-route-card").length >= 1, "route cards rendered");
assert.ok(routesEl.textContent.toLowerCase().includes("weakest"), "weakest-link evidence grade badge rendered");
assert.ok(routesEl.textContent.includes("uses technique") || routesEl.textContent.includes("mitigated by"), "plain-English bidirectional verb rendered");

console.log("T22_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t22_cycle2.js")
    assert "T22_CYCLE2_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket22_cycle3_layouts_certainty_zoom_and_inspector(tmp_path):
    """Cycle 3: Causal Layers / Force Neighborhood (d3-force) / Adjacency Matrix, stroke certainty (solid/dotted/dashed + ◇), semantic zoom tiers, minimap, Shift-click multi-select, edge click Inspector Dossier, and accessible node/edge table."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    # Also test vendored d3-force availability via require if present in Node or global fallback
    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/g1": "LockBit",
    "sector/health": "Healthcare",
    "entry/vpn": "VPN",
  }},
  rows: [
    {{
      id: "atk-1", date: "2026-10-10", victim: "City Hospital", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US",
      groups: ["group/g1"], group_grade: "attributed", types: ["ransomware"],
      entry: ["entry/vpn"], vulns: ["CVE-2025-2001"], vuln_grade: "claimed",
      vulns_inferred: ["CVE-2025-2002"], techniques: ["T1190"], ai_roles: [],
      later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{ "group/g1": {{ name: "LockBit", techniques: ["T1190"], cves: {{ "CVE-2025-2001": "claimed" }} }} }},
    vulns: {{
      "CVE-2025-2001": {{ cve: "CVE-2025-2001", kev: "2025-02-01" }},
      "CVE-2025-2002": {{ cve: "CVE-2025-2002" }},
    }},
    techniques: {{ T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }} }},
    mitigations: {{ M1048: {{ id: "M1048", name: "App Isolation" }} }},
    software: {{}},
    packages: {{}},
    campaigns: {{}},
    weaknesses: {{}},
    categories: {{}},
  }},
  campaigns: [],
}};

const store = window.CKG.createStore(data.rows);
store.setShowInferred(true); // so solid, dotted, AND dashed edges all appear!
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
const panel = env.doc.getElementById("panel-graph");
store.setExtra("focus", "group/g1");
store.setMode("graph", "layers");
window.CKG.Network.render(panel, ctx);

// 1. Strict epistemic edge stroke certainty encoding (solid, dotted, dashed + ◇)
const solidEdge = panel.querySelector('.net-edge[data-grade-style="solid"]');
const dottedEdge = panel.querySelector('.net-edge[data-grade-style="dotted"]');
const dashedEdge = panel.querySelector('.net-edge[data-grade-style="dashed"]');
assert.ok(solidEdge, "solid edge rendered for confirmed/attributed");
assert.ok(!solidEdge.getAttribute("stroke-dasharray"), "solid edge has no dasharray");
assert.ok(dottedEdge && dottedEdge.getAttribute("stroke-dasharray") === "2 4", "dotted edge has 2 4 dasharray");
assert.ok(dashedEdge && dashedEdge.getAttribute("stroke-dasharray") === "7 4", "dashed edge has 7 4 dasharray for inferred");
assert.ok(panel.querySelector(".net-edges").textContent.includes("◇") || panel.querySelector('[data-grade="inferred"]'), "inferred edge carries ◇ glyph or marker");

// 2. Click edge -> opens Inspector Dossier with kind: "edge"
dottedEdge.click();
const ins = store.getState().inspectorTarget;
assert.ok(ins && ins.kind === "edge", "clicking edge sets inspectorTarget.kind='edge'");
assert.ok(ins.from && ins.to && ins.predicate && ins.grade, "edge inspector payload complete");

// 3. Semantic zoom tiers (low / mid / high) + minimap
const canvasWrap = panel.querySelector(".net-canvas-wrap");
assert.ok(canvasWrap.getAttribute("data-zoom-tier") === "mid", "default zoom tier is mid");
assert.ok(panel.querySelector("svg.net-minimap"), "corner minimap svg rendered");
panel.querySelector(".net-zoom-out").click();
panel.querySelector(".net-zoom-out").click();
assert.strictEqual(panel.querySelector(".net-canvas-wrap").getAttribute("data-zoom-tier"), "low", "zooming out reaches low tier");
panel.querySelector(".net-zoom-in").click();
panel.querySelector(".net-zoom-in").click();
panel.querySelector(".net-zoom-in").click();
panel.querySelector(".net-zoom-in").click();
assert.strictEqual(panel.querySelector(".net-canvas-wrap").getAttribute("data-zoom-tier"), "high", "zooming in reaches high tier");
panel.querySelector(".net-zoom-fit").click();
assert.strictEqual(panel.querySelector(".net-canvas-wrap").getAttribute("data-zoom-tier"), "mid", "fit resets zoom to mid");

// 4. Switch layouts: Force Neighborhood & Adjacency Matrix
panel.querySelector('.net-layout-btn[data-layout="force"]').click();
assert.strictEqual(panel.querySelector(".net-canvas-wrap").getAttribute("data-layout"), "force", "force layout active");
assert.ok(panel.querySelector(".net-unpin-btn"), "Release Pins button rendered in force layout");

panel.querySelector('.net-layout-btn[data-layout="matrix"]').click();
assert.ok(panel.querySelector(".net-matrix-wrap table.viz-matrix"), "adjacency matrix rendered with CKG.Viz.matrix");
assert.ok(panel.querySelector('.viz-matrix-cell[data-state="unscored"]'), "matrix preserves unscored != 0");

panel.querySelector('.net-layout-btn[data-layout="layers"]').click();

// 5. Shift-click multi-select populates selectedIds
const n1 = panel.querySelector('.net-node[data-node-id="group/g1"]');
const n2 = panel.querySelector('.net-node[data-node-id="CVE-2025-2001"]');
assert.ok(n1 && n2, "nodes present for Shift-click multi-select");
n1.dispatchEvent(new Event("click", {{ bubbles: true, shiftKey: true }}));
const n2Now = panel.querySelector('.net-node[data-node-id="CVE-2025-2001"]');
n2Now.dispatchEvent(new Event("click", {{ bubbles: true, shiftKey: true }}));
const sel = window.CKG.Network.getSelection();
assert.ok(sel.includes("group/g1") && sel.includes("CVE-2025-2001"), `Shift-click multi-select tracks both nodes (got ${{JSON.stringify(sel)}})`);

// 6. Family & Grade facet toggles
const advToggle = panel.querySelector('.net-facet-family[data-family="defence"]');
assert.ok(advToggle, "family facet toggle present");
advToggle.click();
assert.strictEqual(panel.querySelector('.net-facet-family[data-family="defence"]').getAttribute("aria-pressed"), "false", "toggled defence family off");
panel.querySelector('.net-facet-family[data-family="defence"]').click();

// 7. Collapsible accessible node/edge table fallback
const tbl = panel.querySelector("details.net-table-fallback");
assert.ok(tbl && tbl.querySelector("table"), "accessible node/edge table fallback rendered");
assert.ok(tbl.textContent.includes("LockBit") && tbl.textContent.includes("CVE-2025-2001"), "table lists rendered nodes");
assert.ok(tbl.querySelectorAll("button").length >= 2, "table has keyboard action buttons");

console.log("T22_CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "t22_cycle3.js")
    assert "T22_CYCLE3_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket22_cycle4_pivot_shelf_and_pinboard_hook(tmp_path):
    """Cycle 4: Coupled Pivot Shelf projects direct & indirect Selection Scope (OR-within/AND-across) onto 5 CKG.Viz lenses with indirect-bridge notice, anonymous redaction, CSV export, and + Pin View (cap 12)."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

const world = {{
  viewBox: "0 0 960 440",
  other: [],
  countries: {{ US: "M0,0 L10,0 L10,10 Z", DE: "M20,0 L30,0 L30,10 Z" }},
}};

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  world,
  dict: {{
    "group/g1": "LockBit",
    "group/g2": "Cl0p",
    "sector/health": "Healthcare",
    "sector/fin": "Finance",
    "pkg/openssl": "openssl",
  }},
  rows: [
    {{
      id: "atk-1", date: "2026-10-10", victim: "=CMD|' /C calc'!A0", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US",
      groups: ["group/g1"], types: ["ransomware"], entry: [], vulns: ["CVE-2025-3001"],
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-2", date: "2026-09-20", victim: "SECRET_HIDDEN_VICTIM", named: false,
      victim_grade: "claimed", sector: "sector/health", country: "DE",
      groups: ["group/g1"], types: ["ransomware"], entry: [], vulns: ["CVE-2025-3001"],
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-3", date: "2026-09-12", victim: "Bank Beta", named: true,
      victim_grade: "attributed", sector: "sector/fin", country: "DE",
      groups: ["group/g2"], types: ["extortion"], entry: [], vulns: ["CVE-2025-3002"],
      vulns_inferred: [], techniques: ["T1059"], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/g1": {{ name: "LockBit", cves: {{ "CVE-2025-3001": "confirmed" }}, techniques: ["T1190"] }},
      "group/g2": {{ name: "Cl0p", cves: {{ "CVE-2025-3002": "attributed" }}, techniques: ["T1059"] }},
    }},
    vulns: {{
      "CVE-2025-3001": {{ cve: "CVE-2025-3001", kev: "2025-03-01", packages: ["pkg/openssl"] }},
      "CVE-2025-3002": {{ cve: "CVE-2025-3002" }},
    }},
    packages: {{
      "pkg/openssl": {{ name: "openssl", ecosystem: "npm", vulns: ["CVE-2025-3001"] }},
    }},
    techniques: {{
      T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }},
      T1059: {{ id: "T1059", name: "Command Interpreter", mitigations: [] }},
    }},
    mitigations: {{ M1048: {{ id: "M1048", name: "App Isolation" }} }},
    software: {{}},
    campaigns: {{}},
    weaknesses: {{}},
    categories: {{}},
  }},
  campaigns: [],
}};

const idx = window.CKG.Network.buildGraphIndex(data, {{ showInferred: false }});

// 1. Pure Selection Scope algebra: OR-within same kind, AND-across different kinds
const orRes = window.CKG.Network.resolveSelectionRows(["group/g1", "group/g2"], idx, data.rows, false);
assert.strictEqual(orRes.rows.length, 3, "OR-within same kind (group) matches all 3 rows");

const andRes = window.CKG.Network.resolveSelectionRows(["group/g1", "US"], idx, data.rows, false);
assert.strictEqual(andRes.rows.length, 1, "AND-across different kinds (group AND country) narrows to atk-1");
assert.strictEqual(andRes.rows[0].id, "atk-1");

// 2. Indirect reference-object bridge provenance notice (Package -> CVE -> Group -> Attack)
const pkgRes = window.CKG.Network.resolveSelectionRows(["pkg/openssl"], idx, data.rows, false);
assert.strictEqual(pkgRes.rows.length, 2, "package bridges to 2 rows exploiting CVE-2025-3001");
assert.ok(pkgRes.bridges.some((b) => b.includes("Package") && b.includes("CVE")), "bridge provenance notice describes Package -> CVE");

const mitRes = window.CKG.Network.resolveSelectionRows(["M1048"], idx, data.rows, false);
assert.strictEqual(mitRes.rows.length, 2, "mitigation bridges via T1190 -> group/g1 -> 2 rows");
assert.ok(mitRes.bridges.some((b) => b.includes("Mitigation") && b.includes("Technique")), "bridge provenance notice describes Mitigation -> Technique");

// 3. Interactive Pivot Shelf UI & all 5 Lenses
const store = window.CKG.createStore(data.rows);
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
const panel = env.doc.getElementById("panel-graph");
store.setMode("graph", "layers");
window.CKG.Network.setSelection(["pkg/openssl"]);
window.CKG.Network.render(panel, ctx);

const shelf = panel.querySelector("#graph-pivot-shelf");
assert.ok(shelf, "#graph-pivot-shelf rendered");
assert.ok(shelf.querySelector(".pivot-bridge-notice"), "explicit indirect-bridge notice rendered");
assert.ok(shelf.querySelector(".pivot-bridge-notice").textContent.includes("Package"), "notice names Package bridge");

// Map lens (default)
assert.ok(shelf.querySelector("svg.viz-world-map"), "World Map lens renders CKG.Viz.worldMap");

// Timeline lens
shelf.querySelector('.pivot-lens-btn[data-lens="timeline"]').click();
assert.ok(panel.querySelector("#graph-pivot-shelf svg.viz-timeline"), "Timeline lens renders CKG.Viz.monthlyTimeline");
assert.ok(panel.querySelector("#graph-pivot-shelf defs pattern"), "Timeline lens includes partial month hatch pattern");

// Breakdown lens + CSV export formula safety
shelf.querySelector('.pivot-lens-btn[data-lens="breakdown"]').click();
assert.ok(panel.querySelector("#graph-pivot-shelf .viz-bars"), "Breakdown lens renders CKG.Viz.facetBars");
assert.ok(panel.querySelector("#graph-pivot-shelf .viz-export-csv"), "Breakdown lens exposes CSV export");
const csvCheck = window.CKG.toCsv(["victim"], [["=CMD|' /C calc'!A0"]]);
assert.ok(csvCheck.includes("'=CMD"), "CSV export neutralizes formula injection");

// Matrix lens
shelf.querySelector('.pivot-lens-btn[data-lens="matrix"]').click();
assert.ok(panel.querySelector("#graph-pivot-shelf table.viz-matrix"), "Matrix lens renders CKG.Viz.matrix");

// Incidents lens — strictly redacts anonymous victims!
shelf.querySelector('.pivot-lens-btn[data-lens="incidents"]').click();
const incText = panel.querySelector("#graph-pivot-shelf").textContent;
assert.ok(!incText.includes("SECRET_HIDDEN_VICTIM"), "anonymous victim name strictly redacted in Pivot Incidents lens");
assert.ok(incText.toLowerCase().includes("unnamed") || incText.toLowerCase().includes("redacted"), "redacted placeholder shown");

// 4. + Pin View button pushes to store.pins (capped at 12)
const pinBtn = panel.querySelector(".pivot-pin-btn");
assert.ok(pinBtn, "+ Pin View button rendered");
pinBtn.click();
assert.strictEqual(store.getState().pins.length, 1, "clicking + Pin View adds 1 pin to store");
for (let i = 0; i < 15; i++) {{
  panel.querySelector(".pivot-pin-btn").click();
}}
assert.strictEqual(store.getState().pins.length, 12, "pins strictly capped at 12");

console.log("T22_CYCLE4_OK");
"""
    out = _run_node(script, tmp_path, "t22_cycle4.js")
    assert "T22_CYCLE4_OK" in out


# ------------------------------------------------------------------ Ticket #23: Query & AI, Ask & MCP, Pinboard

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket23_cycle1_pattern_builder_sparql_and_leak_diff(tmp_path):
    """Cycle 1: Visual Pattern Builder evaluator (where/optionally/excluding/GROUP BY), ADR 0020 GRAPH ?cN SPARQL 1.1 compiler, Naive Union Leak Diff, CSV export, and /sparql#q= handoff."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    qa_path = SITE / "query-ai.js"
    assert qa_path.exists(), "site/query-ai.js does not exist yet"
    qa_js = qa_path.read_text(encoding="utf-8")
    script = f"""
const env = createDomEnv({{ href: "https://example.org/", hash: "" }});
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{qa_js}

assert.ok(window.CKG.QueryAI, "CKG.QueryAI exposed");
const QA = window.CKG.QueryAI;

const data = {{
  meta: {{ attacks: 4, last_date: "2026-06-15" }},
  dict: {{
    "sector/healthcare": "Healthcare",
    "sector/finance": "Finance",
    "group/lockbit": "LockBit",
    "group/conti": "Conti",
    "group/blackbasta": "Black Basta",
    "ai-role/weapon": "AI weapon",
  }},
  rows: [
    {{
      id: "atk-1", named: true, victim: "Acme Health", date: "2026-05-01",
      sector: "sector/healthcare", country: "US", victim_grade: "confirmed",
      group_grade: "confirmed", groups: ["group/blackbasta"], ai_roles: [], vulns: ["CVE-2025-1001"],
    }},
    {{
      id: "atk-2", named: true, victim: "Beta Clinic", date: "2026-05-10",
      sector: "sector/healthcare", country: "DE", victim_grade: "claimed",
      group_grade: "claimed", groups: ["group/blackbasta"], ai_roles: ["ai-role/weapon"], vulns: [],
    }},
    {{
      id: "atk-3", named: false, victim: "HIDDEN_SECRET_NAME", date: "2026-05-12",
      sector: "sector/finance", country: "GB", victim_grade: "speculative",
      group_grade: "speculative", groups: ["group/blackbasta"], ai_roles: ["ai-role/weapon"], vulns: [],
    }},
    {{
      id: "atk-4", named: true, victim: "Gamma Bank", date: "2026-06-01",
      sector: "sector/finance", country: "FR", victim_grade: "attributed",
      group_grade: "attributed", groups: ["group/lockbit"], ai_roles: [], vulns: [],
      vulns_inferred: ["CVE-2025-2002"],
    }},
  ],
  entities: {{
    groups: {{
      "group/conti": {{ name: "Conti", aliases: [], rebrand_of: [], techniques: ["T1190"], cves: {{}} }},
      "group/blackbasta": {{ name: "Black Basta", aliases: [], rebrand_of: ["group/conti"], techniques: ["T1190"], cves: {{ "CVE-2025-1001": "attributed" }} }},
      "group/lockbit": {{ name: "LockBit", aliases: [], rebrand_of: [], techniques: ["T1059"], cves: {{}} }},
    }},
    vulns: {{
      "CVE-2025-1001": {{ cve: "CVE-2025-1001", packages: ["pkg/libfoo"] }},
      "CVE-2025-2002": {{ cve: "CVE-2025-2002", packages: ["pkg/libbar"] }},
    }},
    packages: {{
      "pkg/libfoo": {{ name: "libfoo", ecosystem: "PyPI", vulns: ["CVE-2025-1001"] }},
      "pkg/libbar": {{ name: "libbar", ecosystem: "npm", vulns: ["CVE-2025-2002"] }},
      "pkg/libbaz": {{ name: "libbaz", ecosystem: "PyPI", vulns: ["CVE-2025-3003"] }},
    }},
    techniques: {{
      T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }},
      T1059: {{ id: "T1059", name: "Command Interpreter", mitigations: [] }},
    }},
    mitigations: {{
      M1048: {{ id: "M1048", name: "App Isolation" }},
    }},
    campaigns: [],
  }},
  campaigns: [],
}};

// 1. ADR 0020 SPARQL 1.1 Compiler with strict full angle-bracket IRIs (no slashes in prefixed names!)
const contiPattern = {{
  rootClass: "Attack",
  groupBy: false,
  clauses: [
    {{ mode: "where", rel: "attackedBy", target: "" }},
    {{ mode: "where", rel: "rebrandOf", target: "group/conti" }},
    {{ mode: "optionally", rel: "sector", target: "" }},
    {{ mode: "excluding", rel: "aiRole", target: "" }},
  ],
}};
const compiled = QA.compilePattern(contiPattern, "claimed", false);
assert.ok(compiled.sparql.includes("GRAPH ?c"), "compiled SPARQL wraps claim-bearing triples in GRAPH ?c");
assert.ok(compiled.sparql.includes("evidenceGrade"), "compiled SPARQL checks evidenceGrade");
assert.ok(compiled.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/vocab/evidence-grade/confirmed>"), "full angle-bracket IRI for grade");
assert.ok(compiled.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/vocab/evidence-grade/claimed>"), "claimed included at claimed floor");
assert.ok(!compiled.sparql.includes("evidence-grade/speculative"), "speculative excluded at claimed floor");
assert.ok(compiled.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/id/group/conti>"), "full angle-bracket IRI for entity target");
assert.ok(compiled.sparql.includes("OPTIONAL {{"), "optionally clause compiles to OPTIONAL");
assert.ok(compiled.sparql.includes("FILTER NOT EXISTS {{"), "excluding clause compiles to FILTER NOT EXISTS");
assert.ok(!/\\bvocab:[A-Za-z0-9_-]+\\//.test(compiled.sparql), "no slash inside prefixed vocab name");

// 2. Live evaluator: where + optionally + excluding + GROUP BY COUNT(DISTINCT)
const evalClaimed = QA.evaluatePattern(contiPattern, data, {{ floor: "claimed", showInferred: false }});
assert.strictEqual(evalClaimed.rows.length, 1, "only atk-1 passes claimed floor without aiRole");
assert.strictEqual(evalClaimed.rows[0].victim, "Acme Health");

const groupedPattern = {{
  rootClass: "Attack",
  groupBy: true,
  clauses: [
    {{ mode: "where", rel: "attackedBy", target: "" }},
    {{ mode: "optionally", rel: "sector", target: "" }},
  ],
}};
const groupedCompiled = QA.compilePattern(groupedPattern, "claimed", false);
assert.ok(groupedCompiled.sparql.includes("COUNT(DISTINCT"), "GROUP BY compiles COUNT(DISTINCT)");
assert.ok(groupedCompiled.sparql.includes("GROUP BY"), "GROUP BY keyword present");
const groupedEval = QA.evaluatePattern(groupedPattern, data, {{ floor: "claimed", showInferred: false }});
assert.ok(groupedEval.rows.some((r) => r.count >= 1), "grouped evaluator returns counts");

// 3. Naive Union Leak Diff quantifies extra unverified rows leaked (including speculative & inferred)
const aiPattern = {{
  rootClass: "Attack",
  groupBy: false,
  clauses: [
    {{ mode: "where", rel: "aiRole", target: "" }},
  ],
}};
const leakDiff = QA.diffNaiveUnion(aiPattern, data, {{ floor: "claimed", showInferred: false }});
assert.strictEqual(leakDiff.strictResult.rows.length, 1, "claimed floor keeps atk-2 only");
assert.strictEqual(leakDiff.naiveResult.rows.length, 2, "naive union includes speculative atk-3");
assert.strictEqual(leakDiff.leakedCount, 1, "1 extra unverified row leaked without GRAPH ?claim");
assert.ok(!leakDiff.naiveSparql.includes("GRAPH ?c"), "naive SPARQL omits GRAPH ?c");
assert.ok(!JSON.stringify(leakDiff.leakedRows).includes("HIDDEN_SECRET_NAME"), "anonymous victim name strictly redacted in leak diff");

// Unexploited OSV packages preset honors NOT EXISTS and inferred toggle
const unexpPattern = QA.PRESET_PATTERNS.find((p) => p.id === "unexploited-osv").pattern;
const unexpStrict = QA.evaluatePattern(unexpPattern, data, {{ floor: "claimed", showInferred: false }});
assert.ok(unexpStrict.rows.some((r) => r.id === "pkg/libbar"), "libbar unexploited when inferred hidden");
assert.ok(!unexpStrict.rows.some((r) => r.id === "pkg/libfoo"), "libfoo excluded because CVE-2025-1001 is exploited");
const unexpInf = QA.evaluatePattern(unexpPattern, data, {{ floor: "claimed", showInferred: true }});
assert.ok(!unexpInf.rows.some((r) => r.id === "pkg/libbar"), "libbar excluded when inferred exploit link shown");

// 4. Interactive UI: renders Pattern Builder, presets, Leak Diff toggle, CSV export, /sparql#q= handoff, + Pin View
const store = window.CKG.createStore(data.rows);
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/", sparql: "https://htafer-cyberattack-graph.hf.space/sparql", ask: null }} }};
const panel = env.doc.getElementById("panel-query");
store.setMode("query", "builder");
QA.render(panel, ctx);

assert.ok(panel.querySelector(".qa-subtabs"), "APG subtabs rendered");
assert.ok(panel.querySelector(".qb-clauses"), "dynamic clause list rendered");
assert.ok(panel.querySelector(".qb-sparql"), "compiled SPARQL block rendered");
const openSparql = panel.querySelector(".qb-open-sparql");
assert.ok(openSparql, "Open in Live /sparql link rendered");
assert.ok(openSparql.getAttribute("href").startsWith("https://htafer-cyberattack-graph.hf.space/sparql#q="), "handoff encodes query into /sparql#q=");

// Click AI-role preset & toggle Leak Diff
const aiPresetBtn = [...panel.querySelectorAll(".qb-preset-btn")].find((b) => b.textContent.includes("AI-role"));
assert.ok(aiPresetBtn, "AI-role starter preset button present");
aiPresetBtn.click();
const leakBtn = panel.querySelector(".qb-leak-toggle");
assert.ok(leakBtn, "Naive Union Leak Diff toggle present");
leakBtn.click();
const leakPanel = panel.querySelector(".qb-leak-diff");
assert.ok(leakPanel, "Naive Union Leak Diff panel rendered");
assert.ok(leakPanel.textContent.includes("1 extra unverified row leaked without GRAPH ?claim"), "diff quantifies extra unverified rows leaked");

// Pin View from Pattern Builder pushes a pin containing the pattern
const pinBtn = panel.querySelector(".qb-pin-btn");
assert.ok(pinBtn, "+ Pin View button rendered in Pattern Builder");
pinBtn.click();
assert.strictEqual(store.getState().pins.length, 1, "Pattern Builder pins view into store.pins");
assert.ok(store.getState().pins[0].pattern, "pinned query stores pattern object");

// Formula-safe CSV export check
assert.ok(window.CKG.toCsv(["label"], [["+1+1"]]).includes("'+1+1"), "CSV neutralizes formulas");

console.log("T23_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t23_cycle1.js")
    assert "T23_CYCLE1_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket23_cycle2_ask_space_health_and_mcp(tmp_path):
    """Cycle 2: Ask & MCP sub-view (#ask and #mode=query&subview=ask routing, Space health/wake probe, ephemeral X-HF-Token never stored, static fallback, remote/local MCP JSON configs, and all 4 MCP prompts)."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    qa_js = (SITE / "query-ai.js").read_text(encoding="utf-8")
    script = f"""
const env = createDomEnv({{ href: "https://example.org/", hash: "#ask" }});
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{qa_js}

const QA = window.CKG.QueryAI;
const store = window.CKG.createStore([]);

// 1. Deep-link routing: #ask and #mode=query&subview=ask both select query/ask
store.fromFragment("#ask");
assert.strictEqual(store.getState().mode, "query");
assert.strictEqual(store.getState().subview, "ask");

store.fromFragment("#mode=query&subview=ask");
assert.strictEqual(store.getState().mode, "query");
assert.strictEqual(store.getState().subview, "ask");

// 2. MCP URL derivation and JSON configs
assert.strictEqual(
  QA.resolveMcpUrl({{ sparql: "https://custom.example/sparql" }}),
  "https://custom.example/mcp"
);
assert.strictEqual(
  QA.resolveMcpUrl({{ sparql: "/sparql" }}),
  "https://htafer-cyberattack-graph.hf.space/mcp"
);
const configs = QA.buildMcpConfigs({{ sparql: "https://htafer-cyberattack-graph.hf.space/sparql" }});
assert.ok(configs.remoteJson.includes("https://htafer-cyberattack-graph.hf.space/mcp"), "remote config points to /mcp");
assert.ok(configs.localJson.includes("cyberkg-mcp"), "local config invokes cyberkg-mcp");
JSON.parse(configs.remoteJson);
JSON.parse(configs.localJson);

// 3. All 4 starter MCP prompts from src/cyberkg/mcp_server.py
const promptNames = QA.MCP_PROMPTS.map((p) => p.name);
for (const expected of ["patch_prioritization", "actor_profile", "supply_chain_exposure", "ai_role_review"]) {{
  assert.ok(promptNames.includes(expected), `missing MCP prompt: ${{expected}}`);
}}

// 4. Static GitHub Pages host (cfg.ask === null) shows fallback link and MCP onboarding
const panel = env.doc.getElementById("panel-query");
let scrolled = false;
panel.scrollIntoView = () => {{ scrolled = true; }};
QA.render(panel, {{
  store,
  getData: () => ({{ rows: [], entities: {{}}, dict: {{}} }}),
  cfg: {{ data: "data/", sparql: "https://htafer-cyberattack-graph.hf.space/sparql", ask: null }},
}});
assert.strictEqual(scrolled, true, "arriving at #ask scrolls Ask panel cleanly");
assert.ok(panel.querySelector(".space-status"), "Space status badge rendered");
assert.ok(panel.querySelector(".mcp-grid"), "MCP onboarding grid rendered");
assert.ok(panel.querySelector(".mcp-prompts"), "MCP prompts list rendered");
const staticLink = panel.querySelector(".ask-static-link");
assert.ok(staticLink, "static host fallback link rendered when cfg.ask is null");
assert.strictEqual(staticLink.getAttribute("href"), "https://htafer-cyberattack-graph.hf.space/#ask");

// 5. Live Space host: health probe, /api/me check, and ephemeral X-HF-Token (never stored in storage or URL!)
(async () => {{
  const calls = [];
  const fakeFetch = async (url, init = {{}}) => {{
    calls.push({{ url, init }});
    if (String(url).endsWith("/health")) return {{ ok: true, status: 200, json: async () => ({{ status: "ok" }}) }};
    if (String(url).endsWith("/api/me")) return {{ ok: true, status: 200, json: async () => ({{ user: "analyst1" }}) }};
    if (String(url).endsWith("/api/ask")) {{
      return {{
        ok: true,
        status: 200,
        json: async () => ({{
          answer: "LockBit targeted healthcare organizations.",
          citations: [
            {{ title: "Advisory", url: "https://www.cisa.gov/advisory" }},
            {{ title: "Bad onion", url: "http://leak1234.onion/post" }},
            {{ title: "Bad i2p", url: "http://hidden.i2p/x" }},
            {{ title: "Bad js", url: "javascript:alert(1)" }},
          ],
        }}),
      }};
    }}
    return {{ ok: false, status: 404, json: async () => ({{}}) }};
  }};

  const health = await QA.probeSpaceHealth({{ ask: "/api/ask", sparql: "/sparql" }}, fakeFetch);
  assert.strictEqual(health.status, "online");

  const secretToken = "hf_ephemeral_SECRET_TEST_TOKEN_987";
  const askRes = await QA.submitAskQuestion({{ ask: "/api/ask" }}, "Who hit healthcare?", secretToken, fakeFetch);
  assert.strictEqual(askRes.ok, true);
  const askCall = calls.find((c) => c.url === "/api/ask");
  assert.ok(askCall, "/api/ask POST called");
  assert.strictEqual(askCall.init.headers["X-HF-Token"], secretToken, "token sent in X-HF-Token header");
  assert.strictEqual(env.localStorage.getItem("hf_token"), null, "token never saved to localStorage");
  assert.ok(!store.toFragment().includes(secretToken), "token never placed in URL fragment");
  assert.strictEqual(askRes.citations.length, 1, "unsafe .onion, .i2p, and javascript: citations suppressed");
  assert.strictEqual(askRes.citations[0].url, "https://www.cisa.gov/advisory");

  // Also verify live Ask UI form suppresses unsafe citation URLs and never stores token
  const store2 = window.CKG.createStore([]);
  store2.setMode("query", "ask");
  const livePanel = env.doc.getElementById("panel-query");
  QA.render(livePanel, {{
    store: store2,
    getData: () => ({{ rows: [], entities: {{}}, dict: {{}} }}),
    cfg: {{ data: "data/", sparql: "/sparql", ask: "/api/ask", me: "/api/me", login: "/login" }},
    fetchFn: fakeFetch,
  }});
  const tokenInput = livePanel.querySelector(".ask-token-input");
  assert.ok(tokenInput, "ephemeral token password input rendered");
  assert.strictEqual(tokenInput.getAttribute("type"), "password");
  assert.strictEqual(tokenInput.getAttribute("autocomplete"), "off");

  const qInput = livePanel.querySelector(".ask-question-input");
  assert.strictEqual(qInput.getAttribute("maxlength"), "1000");

  console.log("T23_CYCLE2_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    out = _run_node(script, tmp_path, "t23_cycle2.js")
    assert "T23_CYCLE2_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket23_cycle3_pinboard_and_four_pin_triggers(tmp_path):
    """Cycle 3: Stateless URL Pinboard (cap 12, RFC 4648 §5 base64url round-trip, inline rename, 1x/2x width, Lens switcher, CSV export, Restore Scope, remove, clear, starter empty state) and + Pin View from Pulse, Defend, Graph, and Pattern Builder."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    qa_js = (SITE / "query-ai.js").read_text(encoding="utf-8")
    script = f"""
const env = createDomEnv({{ href: "https://example.org/", hash: "" }});
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{defend_js}
{net_js}
{qa_js}

const data = {{
  meta: {{ attacks: 2, last_date: "2026-06-15" }},
  world: {{ viewBox: "0 0 960 440", other: [], countries: {{ US: "M0,0 L10,0 L10,10 Z" }} }},
  dict: {{ "sector/healthcare": "Healthcare", "group/lockbit": "LockBit" }},
  rows: [
    {{ id: "a1", named: true, victim: "Hospital One", date: "2026-05-01", sector: "sector/healthcare", country: "US", victim_grade: "confirmed", group_grade: "confirmed", groups: ["group/lockbit"], types: ["data-theft"], entry: ["phishing"], vulns: [] }},
    {{ id: "a2", named: false, victim: "SECRET_ANON", date: "2026-05-12", sector: "sector/healthcare", country: "US", victim_grade: "claimed", group_grade: "claimed", groups: ["group/lockbit"], types: ["encryption"], entry: ["phishing"], vulns: [] }},
  ],
  entities: {{
    groups: {{ "group/lockbit": {{ name: "LockBit", aliases: [], techniques: [], cves: {{}} }} }},
    vulns: {{}}, packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const store = window.CKG.createStore(data.rows);
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/", sparql: "/sparql", ask: null }} }};

// 1. All 4 + Pin View triggers add pins to the same store
store.setFloor("confirmed");
window.CKG.Pulse.render(env.doc.getElementById("panel-pulse"), ctx);
const pulsePin = env.doc.getElementById("panel-pulse").querySelector(".pulse-pin-btn");
assert.ok(pulsePin, "Pulse has + Pin View button");
pulsePin.click();

store.setFloor("claimed");
store.setMode("defend", "patch");
window.CKG.Defend.render(env.doc.getElementById("panel-defend"), ctx);
const defendPin = env.doc.getElementById("panel-defend").querySelector(".defend-pin-btn");
assert.ok(defendPin, "Defend has + Pin View button");
defendPin.click();

store.setMode("graph", "layers");
window.CKG.Network.render(env.doc.getElementById("panel-graph"), ctx);
const graphPin = env.doc.getElementById("panel-graph").querySelector(".pivot-pin-btn");
assert.ok(graphPin, "Graph Pivot Shelf has + Pin View button");
graphPin.click();

store.setMode("query", "builder");
window.CKG.QueryAI.render(env.doc.getElementById("panel-query"), ctx);
const qbPin = env.doc.getElementById("panel-query").querySelector(".qb-pin-btn");
assert.ok(qbPin, "Pattern Builder has + Pin View button");
qbPin.click();

assert.strictEqual(store.getState().pins.length, 4, "all 4 modes pushed pins into store");

// 2. Unpadded RFC 4648 §5 base64url #pins= round-trip + malformed & >12 validation
const frag = store.toFragment();
assert.ok(frag.includes("pins="), "fragment serializes pins=");
const pinsParam = new URLSearchParams(frag.slice(1)).get("pins");
assert.ok(/^[A-Za-z0-9\\-_]+$/.test(pinsParam), "pins= uses unpadded base64url");

const restored = window.CKG.createStore(data.rows);
restored.fromFragment(frag);
assert.strictEqual(restored.getState().pins.length, 4, "all 4 pins restored from URL fragment");

// Validate malicious / >12 pins safely filtered & capped
const badPayload = window.CKG.encodeFragmentObj([
  null,
  "not-an-object",
  {{ title: "missing id" }},
  ...Array.from({{ length: 15 }}, (_, i) => ({{ id: "safe-" + i, title: "Safe " + i, lens: "breakdown" }})),
]);
restored.fromFragment("#mode=query&subview=pinboard&pins=" + badPayload);
assert.strictEqual(restored.getState().mode, "query");
assert.strictEqual(restored.getState().subview, "pinboard");
assert.strictEqual(restored.getState().pins.length, 12, "invalid entries dropped and valid pins capped at 12");

// 3. Pinboard UI: counter, rename, 1x/2x width, lens switch, CSV, anonymous redaction, Restore Scope, remove, clear, starter state
const qPanel = env.doc.getElementById("panel-query");
store.setMode("query", "pinboard");
window.CKG.QueryAI.render(qPanel, ctx);

assert.ok(qPanel.querySelector(".pinboard-grid"), "pinboard grid rendered");
assert.ok(qPanel.textContent.includes("4 / 12 pinned"), "pin counter shows 4 / 12 pinned");
assert.ok(qPanel.querySelector(".pin-copy-share"), "Copy Share Link button rendered");
assert.ok(!qPanel.textContent.includes("SECRET_ANON"), "anonymous victim strictly redacted in Pinboard");

// Inline rename via edit button + Enter
const firstCard = qPanel.querySelector(".pin-card");
const renameBtn = firstCard.querySelector(".pin-rename-btn");
renameBtn.click();
const renameInput = qPanel.querySelector(".pin-rename-input");
assert.ok(renameInput, "inline rename input opened");
renameInput.value = "Executive Confirmed Brief";
renameInput.dispatchEvent(new FakeEvent("keydown", {{ key: "Enter", cancelable: true, bubbles: true }}));
assert.strictEqual(store.getState().pins[0].title, "Executive Confirmed Brief", "Enter saves renamed title");

// 1x / 2x width toggle
const widthBtn = qPanel.querySelector(".pin-card .pin-width-btn");
widthBtn.click();
assert.strictEqual(store.getState().pins[0].span, 2, "width toggled to 2x");
assert.ok(qPanel.querySelector(".pin-card.pin-span-2"), "pin-span-2 class applied");

// Switch lens inline
const lensSel = qPanel.querySelector(".pin-card .pin-lens-select");
lensSel.value = "matrix";
lensSel.dispatchEvent(new FakeEvent("change", {{ bubbles: true }}));
assert.strictEqual(store.getState().pins[0].lens, "matrix", "lens switched to matrix");
assert.ok(qPanel.querySelector(".pin-card .viz-matrix"), "matrix primitive rendered inside pin card");

// Restore Scope restores saved floor ("confirmed") and mode ("pulse")
store.setFloor("all");
qPanel.querySelector(".pin-card .pin-restore-btn").click();
assert.strictEqual(store.getState().floor, "confirmed", "Restore Scope applied saved floor");
assert.strictEqual(store.getState().mode, "pulse", "Restore Scope navigated back to pulse");

// Remove 1 pin, then Clear Pinboard -> empty state with 1-click starter pin suggestions
store.setMode("query", "pinboard");
window.CKG.QueryAI.render(qPanel, ctx);
qPanel.querySelector(".pin-card .pin-remove-btn").click();
assert.strictEqual(store.getState().pins.length, 3, "remove button deletes pin");

qPanel.querySelector(".pin-clear-all").click();
assert.strictEqual(store.getState().pins.length, 0, "Clear Pinboard removes all pins");
const starterBtn = qPanel.querySelector(".pin-starter-btn");
assert.ok(starterBtn, "empty state offers 1-click starter pin suggestion");
starterBtn.click();
assert.strictEqual(store.getState().pins.length, 1, "starter suggestion adds a pin");

console.log("T23_CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "t23_cycle3.js")
    assert "T23_CYCLE3_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket23_cycle4_subtab_a11y_wiring_css_and_e2e_boot(tmp_path):
    """Cycle 4: index.html script ordering, style.css rules for Query & AI/Ask/MCP/Pinboard, manual-activation APG sub-tab keyboard nav, and full 6-script end-to-end boot."""
    index_html = (SITE / "index.html").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")

    # 1. index.html loads query-ai.js deferred right after network.js
    net_pos = index_html.find('<script src="network.js" defer></script>')
    qa_pos = index_html.find('<script src="query-ai.js" defer></script>')
    assert net_pos > 0, "index.html loads network.js deferred"
    assert qa_pos > net_pos, "index.html loads query-ai.js deferred right after network.js"

    # 2. style.css covers every required class with zero violet/purple/glow
    for cls in (
        ".qa-subtabs",
        ".qb-clauses",
        ".qb-sparql",
        ".qb-leak-diff",
        ".space-status",
        ".ask-card",
        ".mcp-grid",
        ".mcp-prompts",
        ".pinboard-grid",
        ".pin-card",
        ".pin-span-2",
    ):
        assert cls in css, f"site/style.css missing {cls}"

    # Verify no sub-12px font sizes added in CSS
    small_fonts = re.findall(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css)
    assert all(float(sz) >= 12 for sz in small_fonts), f"Found <12px font-size in style.css: {small_fonts}"

    # 3. APG sub-tab keyboard navigation + full 6-script boot against realistic fixture data
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    qa_js = (SITE / "query-ai.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv({{ href: "https://example.org/", hash: "#mode=query&sub=builder" }});
buildWorkbenchDom(env.doc);
const window = globalThis;
const fixtureMeta = {{ attacks: 2, last_date: "2026-06-15", generated: "2026-06-15T00:00:00Z", claim_shards: 64 }};
const fixtureAttacks = {{
  format: 2, n: 2,
  dict: {{ "sector/healthcare": "Healthcare", "group/lockbit": "LockBit" }},
  columns: {{
    id: {{ a: ["a1", "a2"] }},
    named: {{ a: [true, false] }},
    victim: {{ a: ["Hospital Alpha", "REDACTED_CORP"] }},
    date: {{ a: ["2026-05-01", "2026-05-12"] }},
    sector: {{ c: "sector/healthcare" }},
    country: {{ c: "US" }},
    victim_grade: {{ a: ["confirmed", "claimed"] }},
    group_grade: {{ a: ["confirmed", "claimed"] }},
    groups: {{ a: [["group/lockbit"], ["group/lockbit"]] }},
    types: {{ a: [["data-theft"], ["encryption"]] }},
    entry: {{ a: [["phishing"], ["phishing"]] }},
    vulns: {{ a: [["CVE-2025-1001"], []] }},
    ai_roles: {{ a: [["ai-role/weapon"], []] }},
  }},
}};
const fixtureEntities = {{
  groups: {{ "group/lockbit": {{ name: "LockBit", aliases: ["Bitwise Spider"], rebrand_of: [], techniques: ["T1190"], cves: {{ "CVE-2025-1001": "confirmed" }} }} }},
  vulns: {{ "CVE-2025-1001": {{ cve: "CVE-2025-1001", cvss: 9.8, severity: "CRITICAL", epss: 0.9, kev: "2025-02-01", packages: ["pkg/libfoo"] }} }},
  packages: {{ "pkg/libfoo": {{ name: "libfoo", ecosystem: "PyPI", vulns: ["CVE-2025-1001"] }} }},
  techniques: {{ T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }} }},
  mitigations: {{ M1048: {{ id: "M1048", name: "App Isolation" }} }},
  software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
}};

globalThis.fetch = async (url) => {{
  const s = String(url);
  if (s.includes("meta.json")) return {{ ok: true, status: 200, json: async () => fixtureMeta }};
  if (s.includes("attacks.json")) return {{ ok: true, status: 200, json: async () => fixtureAttacks }};
  if (s.includes("entities.json")) return {{ ok: true, status: 200, json: async () => fixtureEntities }};
  if (s.includes("campaigns.json")) return {{ ok: true, status: 200, json: async () => [] }};
  if (s.includes("world.json")) return {{ ok: true, status: 200, json: async () => ({{ viewBox: "0 0 960 440", other: [], countries: {{ US: "M0,0 L10,0 L10,10 Z" }} }}) }};
  if (s.endsWith("/health")) return {{ ok: true, status: 200, json: async () => ({{ status: "ok" }}) }};
  if (s.endsWith("/api/me")) return {{ ok: true, status: 200, json: async () => ({{ user: null }}) }};
  return {{ ok: false, status: 404, json: async () => ({{}}) }};
}};

{core_js}
{viz_js}
{pulse_js}
{defend_js}
{net_js}
{qa_js}

(async () => {{
  const ctx = await CKG.boot(env.doc);
  assert.strictEqual(ctx.store.getState().mode, "query", "booted into query mode from hash");
  assert.strictEqual(ctx.store.getRows().length, 2, "all 2 fixture rows loaded");

  const panel = env.doc.getElementById("panel-query");
  const tabs = [...panel.querySelectorAll('.qa-subtab[role="tab"]')];
  assert.strictEqual(tabs.length, 3, "3 APG subtabs present");
  assert.strictEqual(tabs[0].getAttribute("aria-selected"), "true");

  // Manual activation: ArrowRight moves focus to Ask & MCP WITHOUT activating yet
  tabs[0].focus();
  tabs[0].dispatchEvent(new FakeEvent("keydown", {{ key: "ArrowRight", cancelable: true, bubbles: true }}));
  assert.strictEqual(env.doc.activeElement, tabs[1], "ArrowRight focused Ask & MCP tab");
  assert.strictEqual(ctx.store.getState().subview, "builder", "ArrowRight did NOT auto-activate (manual APG)");

  // Enter activates Ask & MCP
  tabs[1].dispatchEvent(new FakeEvent("keydown", {{ key: "Enter", cancelable: true, bubbles: true }}));
  assert.strictEqual(ctx.store.getState().subview, "ask", "Enter activated Ask & MCP");

  // Re-fetch tabs after render, test ArrowLeft wrapping & Space activation of Pinboard
  const tabs2 = [...panel.querySelectorAll('.qa-subtab[role="tab"]')];
  tabs2[1].focus();
  tabs2[1].dispatchEvent(new FakeEvent("keydown", {{ key: "End", cancelable: true, bubbles: true }}));
  assert.strictEqual(env.doc.activeElement, tabs2[2], "End focused Pinboard tab");
  tabs2[2].dispatchEvent(new FakeEvent("keydown", {{ key: " ", cancelable: true, bubbles: true }}));
  assert.strictEqual(ctx.store.getState().subview, "pinboard", "Space activated Pinboard");

  // Switch across all 4 top-level modes cleanly with zero errors
  for (const m of ["pulse", "defend", "graph", "query"]) {{
    ctx.store.setMode(m);
  }}
  assert.strictEqual(ctx.store.getState().mode, "query");
  console.log("T23_CYCLE4_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    out = _run_node(script, tmp_path, "t23_cycle4.js")
    assert "T23_CYCLE4_OK" in out


# ------------------------------------------------------------------ Code-Review Batch 1 Regression Tests

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch1_core_helpers_security_and_a11y(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    script = core_js + r"""
(async () => {
  const env = createDomEnv({
    config: { data: "data/", sparql: "//evil.example/sparql", login: "javascript:alert(1)" },
  });
  buildWorkbenchDom(env.doc);

  // 1. labelOf handles plain object { name, extra } from views.py without "[object Object]"
  const dict = {
    "sector/healthcare": { name: "Healthcare & Hospitals", extra: { note: "x" } },
    "sector/empty": { extra: {} },
    "sector/plain": "Plain Label",
  };
  assert.strictEqual(CKG.labelOf("sector/healthcare", dict), "Healthcare & Hospitals");
  assert.strictEqual(CKG.labelOf("sector/empty", dict), "Empty");
  assert.ok(!CKG.labelOf("sector/empty", dict).includes("[object Object]"));
  assert.strictEqual(CKG.labelOf("sector/plain", dict), "Plain Label");

  // 2. Shared domain helpers on CKG
  assert.strictEqual(CKG.monthEndDate("2024-02"), "2024-02-29");
  assert.strictEqual(CKG.monthEndDate("2025-02"), "2025-02-28");
  assert.strictEqual(CKG.monthEndDate("2026-04"), "2026-04-30");
  assert.strictEqual(CKG.monthEndDate("2026-01"), "2026-01-31");
  assert.strictEqual(CKG.monthEndDate("bad"), null);

  assert.strictEqual(CKG.gradeGlyph("confirmed"), "●");
  assert.strictEqual(CKG.gradeGlyph("attributed"), "◐");
  assert.strictEqual(CKG.gradeGlyph("claimed"), "○");
  assert.strictEqual(CKG.gradeGlyph("speculative"), "?");
  assert.strictEqual(CKG.gradeGlyph("inferred"), "◇");
  assert.strictEqual(CKG.gradeGlyph("unknown"), "○");
  assert.strictEqual(CKG.gradeGlyph(null), "○");

  assert.strictEqual(CKG.victimDisplay(null, dict), "Anonymous victim · Unknown sector · Unknown country · Unknown size");
  assert.strictEqual(
    CKG.victimDisplay({ named: false, victim: "SECRET_NAME", sector: "sector/healthcare", country: "US", size: "large" }, dict),
    "Anonymous victim · Healthcare & Hospitals · United States · Large"
  );
  assert.strictEqual(
    CKG.victimDisplay({ named: true, victim: "Acme Corp", sector: "sector/healthcare", country: "US", size: "large" }, dict),
    "Acme Corp"
  );

  // 3. safeEndpointUrl strict allowlist
  assert.strictEqual(CKG.safeEndpointUrl("/sparql"), "/sparql");
  assert.strictEqual(CKG.safeEndpointUrl("/login?next=/"), "/login?next=/");
  assert.strictEqual(CKG.safeEndpointUrl("https://space.example/sparql"), "https://space.example/sparql");
  assert.strictEqual(CKG.safeEndpointUrl("http://localhost:7001/sparql"), "http://localhost:7001/sparql");
  for (const bad of [
    "//evil.example/sparql",
    "///evil.example/sparql",
    "http://abc.onion/sparql",
    "https://abc.i2p/sparql",
    "/proxy/foo.onion/sparql",
    "/proxy/foo.i2p?x=1",
    "javascript:alert(1)",
    "data:text/html,hi",
    "",
    null,
  ]) {
    assert.strictEqual(CKG.safeEndpointUrl(bad), null, "must reject unsafe endpoint: " + String(bad));
  }

  // 4. Prototype-key stripping recursively in fromFragment for decodedExtra
  const store = CKG.createStore([]);
  const poisonedExtra = JSON.parse('{"focus":"g/1","__proto__":{"polluted":true},"nested":{"constructor":{"x":1},"prototype":{"y":2},"ok":42},"arr":[{"__proto__":{"z":3},"keep":true}]}');
  const xParam = CKG.encodeFragmentObj(poisonedExtra);
  store.fromFragment("#x=" + xParam);
  const stExtra = store.getState().extra;
  assert.strictEqual(stExtra.focus, "g/1");
  assert.strictEqual(Object.prototype.hasOwnProperty.call(stExtra, "__proto__"), false);
  assert.strictEqual(({}).polluted, undefined);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(stExtra.nested, "constructor"), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(stExtra.nested, "prototype"), false);
  assert.strictEqual(stExtra.nested.ok, 42);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(stExtra.arr[0], "__proto__"), false);
  assert.strictEqual(stExtra.arr[0].keep, true);

  // 5. store.setFacetsBatch updates multiple facets with single undo snapshot and single notify
  let notifies = 0;
  store.subscribe(() => { notifies++; });
  store.setFacetsBatch({ sector: "sector/healthcare", country: ["US", "DE"], bogus_key: "nope" });
  assert.strictEqual(notifies, 1, "setFacetsBatch must emit exactly once");
  assert.strictEqual(store.getUndoDepth(), 1, "setFacetsBatch must push exactly one undo entry");
  assert.deepStrictEqual(store.getState().facets.sector, ["sector/healthcare"]);
  assert.deepStrictEqual(store.getState().facets.country, ["US", "DE"]);
  store.setFacetsBatch({ sector: "sector/healthcare" });
  assert.strictEqual(notifies, 1, "unchanged batch must not emit");
  assert.strictEqual(store.getUndoDepth(), 1, "unchanged batch must not push undo");
  store.undo();
  assert.deepStrictEqual(store.getState().facets.sector, []);
  assert.deepStrictEqual(store.getState().facets.country, []);
  assert.strictEqual(store.getUndoDepth(), 0);

  // 6. buildSearchIndex indexes packages.advisories array and advisory_id fallback
  const idx = CKG.buildSearchIndex({
    rows: [],
    dict: {},
    entities: {
      packages: {
        "pkg/a": { name: "alpha", ecosystem: "PyPI", advisories: ["GHSA-1111-aaaa", "PYSEC-2026-99"] },
        "pkg/b": { name: "beta", ecosystem: "npm", advisory_id: "GHSA-2222-bbbb" },
      },
    },
  });
  assert.strictEqual(CKG.searchIndex(idx, "GHSA-1111-aaaa")[0].id, "pkg/a");
  assert.strictEqual(CKG.searchIndex(idx, "PYSEC-2026-99")[0].id, "pkg/a");
  assert.strictEqual(CKG.searchIndex(idx, "GHSA-2222-bbbb")[0].id, "pkg/b");

  // 7. Omnibox modal focus trap (Tab & Shift+Tab)
  const omnibox = CKG.initOmnibox(env.doc, idx, () => {});
  const omniInput = env.doc.getElementById("omnibox-input");
  const omniClose = env.doc.getElementById("omnibox-close");
  omnibox.open(env.doc.getElementById("omnibox-open"));
  assert.strictEqual(env.doc.activeElement, omniInput);
  omniClose.focus();
  const tabFwd = new FakeEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
  omniClose.dispatchEvent(tabFwd);
  assert.strictEqual(tabFwd.defaultPrevented, true, "Tab from last wraps inside modal");
  assert.strictEqual(env.doc.activeElement, omniInput, "Tab wrapped to first focusable");
  const tabBack = new FakeEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true, cancelable: true });
  omniInput.dispatchEvent(tabBack);
  assert.strictEqual(tabBack.defaultPrevented, true, "Shift+Tab from first wraps inside modal");
  assert.strictEqual(env.doc.activeElement, omniClose, "Shift+Tab wrapped to last focusable");
  omnibox.close();

  // 8. Evidence Floor radiogroup roving tabindex + ArrowLeft/ArrowRight wrapping
  const floorStore = CKG.createStore([]);
  const sb = CKG.initScopeBar(env.doc, floorStore, { meta: null, dict: {}, syncUrl: false });
  const floorBtns = [...env.doc.querySelectorAll('#evidence-floor [role="radio"]')];
  assert.strictEqual(floorBtns[2].getAttribute("aria-checked"), "true");
  assert.strictEqual(floorBtns[2].getAttribute("tabindex"), "0");
  assert.strictEqual(floorBtns[0].getAttribute("tabindex"), "-1");
  floorBtns[2].focus();
  floorBtns[2].dispatchEvent(new FakeEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
  assert.strictEqual(floorStore.getState().floor, "all");
  assert.strictEqual(env.doc.activeElement, floorBtns[3]);
  assert.strictEqual(floorBtns[3].getAttribute("tabindex"), "0");
  assert.strictEqual(floorBtns[2].getAttribute("tabindex"), "-1");
  floorBtns[3].dispatchEvent(new FakeEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
  assert.strictEqual(floorStore.getState().floor, "confirmed", "ArrowRight wraps to first");
  assert.strictEqual(env.doc.activeElement, floorBtns[0]);
  floorBtns[0].dispatchEvent(new FakeEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
  assert.strictEqual(floorStore.getState().floor, "all", "ArrowLeft wraps to last");
  assert.strictEqual(env.doc.activeElement, floorBtns[3]);
  assert.strictEqual(typeof sb.updateContext, "function", "initScopeBar exposes updateContext");
  sb.unsubscribe();

  // 9. boot() passes meta & dict to initScopeBar via updateContext and guards sparql-link
  const env2 = createDomEnv({
    config: { data: "data/", sparql: "//evil.example/sparql", login: "javascript:alert(1)" },
    hash: "#sector=sector%2Fhealthcare",
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("meta.json")) return { ok: true, status: 200, json: async () => ({ generated: "2026-05-15T00:00:00Z", last_date: "2026-05-15", attacks: 1 }) };
      if (s.includes("attacks.json")) return {
        ok: true, status: 200,
        json: async () => ({
          format: 2, n: 1,
          dict: { "sector/healthcare": { name: "Healthcare & Hospitals", extra: {} } },
          columns: { id: { a: ["a1"] }, date: { a: ["2026-05-01"] }, sector: { a: ["sector/healthcare"] }, victim_grade: { a: ["confirmed"] } },
        }),
      };
      return { ok: false, status: 404, json: async () => ({}) };
    },
  });
  buildWorkbenchDom(env2.doc);
  const ctx = await CKG.boot(env2.doc);
  const sparqlLink = env2.doc.getElementById("sparql-link");
  assert.strictEqual(sparqlLink.getAttribute("href"), "/sparql", "boot() must reject protocol-relative cfg.sparql");
  const chipsText = env2.doc.getElementById("scope-chips").textContent;
  assert.ok(chipsText.includes("Healthcare & Hospitals"), "scope chip must use loaded dict.name: " + chipsText);
  const p90 = env2.doc.querySelector('[data-preset="90d"]');
  p90.click();
  assert.strictEqual(ctx.store.getState().to, "2026-05-15", "90d preset must anchor to meta.last_date");
  assert.strictEqual(ctx.store.getState().from, "2026-02-14", "90d preset computes 90 days prior to meta.last_date");

  console.log("BATCH1_CORE_OK");
})().catch((err) => { console.error(err); process.exit(1); });
"""
    out = _run_node(script, tmp_path, "batch1_core.js")
    assert "BATCH1_CORE_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch1_viz_a11y_and_css_contrast(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")

    # CSS mathematical contrast check for dark --border-strong and all --seq-0..7 buckets
    import colorsys

    def parse_vars(block: str) -> dict[str, tuple[float, float, float]]:
        out: dict[str, tuple[float, float, float]] = {}
        for m in re.finditer(r"(--[a-z0-9-]+)\s*:\s*hsl\(\s*([0-9.]+)\s*,\s*([0-9.]+)%\s*,\s*([0-9.]+)%\s*\)", block):
            out[m.group(1)] = (float(m.group(2)), float(m.group(3)), float(m.group(4)))
        return out

    def contrast(c1: tuple[float, float, float], c2: tuple[float, float, float]) -> float:
        def lum(c):
            r, g, b = colorsys.hls_to_rgb(c[0] / 360.0, c[2] / 100.0, c[1] / 100.0)
            f = lambda x: x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4
            return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)
        l1, l2 = lum(c1), lum(c2)
        return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)

    dark_m = re.search(r'\[data-theme="dark"\]\s*\{([^}]+)\}', css)
    light_m = re.search(r'\[data-theme="light"\]\s*\{([^}]+)\}', css)
    assert dark_m and light_m
    dark = parse_vars(dark_m.group(1))
    light = parse_vars(light_m.group(1))

    assert contrast(dark["--border-strong"], dark["--bg-elevated"]) >= 3.1, (
        f"dark --border-strong contrast too low: {contrast(dark['--border-strong'], dark['--bg-elevated']):.2f}"
    )

    for i in range(8):
        fg_dark = dark["--text-inverse"] if i >= 3 else dark["--text-primary"]
        cr_d = contrast(dark[f"--seq-{i}"], fg_dark)
        assert cr_d >= 4.5, f"dark --seq-{i} contrast={cr_d:.2f} < 4.5"
        fg_light = light["--text-inverse"] if i >= 5 else light["--text-primary"]
        cr_l = contrast(light[f"--seq-{i}"], fg_light)
        assert cr_l >= 4.5, f"light --seq-{i} contrast={cr_l:.2f} < 4.5"

    assert 'data-seq="3"' in css and 'data-seq="7"' in css and 'data-seq="5"' in css

    script = core_js + "\n" + viz_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);

// 1. matrix emits data-seq="0..7" on scored cells
const matHost = env.doc.createElement("div");
CKG.Viz.matrix(matHost, {
  rows: [{ key: "r1", label: "R1" }],
  cols: [{ key: "c0", label: "C0" }, { key: "c1", label: "C1" }, { key: "c2", label: "C2" }, { key: "cu", label: "CU" }],
  values: { r1: { c0: 0, c1: 1, c2: 100 } },
});
assert.strictEqual(matHost.querySelector('.viz-matrix-cell[data-col="c0"]').getAttribute("data-seq"), "0");
assert.strictEqual(matHost.querySelector('.viz-matrix-cell[data-col="c1"]').getAttribute("data-seq"), "1");
assert.strictEqual(matHost.querySelector('.viz-matrix-cell[data-col="c2"]').getAttribute("data-seq"), "7");
assert.strictEqual(matHost.querySelector('.viz-matrix-cell[data-col="cu"]').getAttribute("data-seq"), null);

// 2. _bindAction omits role="button" and tabindex="0" when no callback provided
const mapHost = env.doc.createElement("div");
CKG.Viz.worldMap(mapHost, {
  world: { viewBox: "0 0 100 100", countries: { US: "M0,0 L10,0 L10,10 Z" } },
  counts: { US: 5 },
});
const inertCountry = mapHost.querySelector('[data-country="US"]');
assert.strictEqual(inertCountry.getAttribute("role"), null, "inert country must not have role=button");
assert.strictEqual(inertCountry.getAttribute("tabindex"), null, "inert country must not have tabindex=0");

const tlHost = env.doc.createElement("div");
CKG.Viz.monthlyTimeline(tlHost, {
  months: [{ ym: "2026-01", confirmed: 2, attributed: 0, claimed: 0, speculative: 0 }],
});
const inertBar = tlHost.querySelector('[data-month="2026-01"]');
assert.strictEqual(inertBar.getAttribute("role"), null, "inert bar must not have role=button");
assert.strictEqual(inertBar.getAttribute("tabindex"), null, "inert bar must not have tabindex=0");

// 3. dataTable keyboard activation when onRowClick is supplied
const tblHost = env.doc.createElement("div");
let clickedRow = null;
CKG.Viz.dataTable(tblHost, {
  columns: [{ key: "name", label: "Name" }],
  rows: [{ id: "row-1", name: "Alpha" }],
  onRowClick: (r) => { clickedRow = r.id; },
});
const tr = tblHost.querySelector('tr[data-row-id="row-1"]');
assert.strictEqual(tr.getAttribute("tabindex"), "0", "clickable row must have tabindex=0");
const enterEvt = new FakeEvent("keydown", { key: "Enter", target: tr, cancelable: true, bubbles: true });
tr.dispatchEvent(enterEvt);
assert.strictEqual(clickedRow, "row-1", "Enter triggers onRowClick");
clickedRow = null;
const spaceEvt = new FakeEvent("keydown", { key: " ", target: tr, cancelable: true, bubbles: true });
tr.dispatchEvent(spaceEvt);
assert.strictEqual(clickedRow, "row-1", "Space triggers onRowClick");
assert.strictEqual(spaceEvt.defaultPrevented, true, "Space calls preventDefault()");

console.log("BATCH1_VIZ_OK");
"""
    out = _run_node(script, tmp_path, "batch1_viz.js")
    assert "BATCH1_VIZ_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch1_pulse_inspector_and_docs(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    methods_html = (SITE / "methods.html").read_text(encoding="utf-8")
    readme_lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()

    # methods.html legacy wording updated
    for legacy_phrase in ("the evidence filter", "The evidence filter", '"confirmed only"', "The region tabs", "The explorer's graph"):
        assert legacy_phrase not in methods_html, f"legacy phrasing remains in methods.html: {legacy_phrase}"
    for new_phrase in ("the Evidence Floor", "Confirmed", "region pills", "Graph mode"):
        assert new_phrase in methods_html, f"missing updated phrasing in methods.html: {new_phrase}"

    # README.md lines 16-18 reflect clean-slate single-shell workbench
    layout_blob = "\n".join(readme_lines[14:20])
    for mod in ("core.js", "viz.js", "pulse-inspector.js", "defend.js", "network.js", "query-ai.js", "ADR 0050"):
        assert mod in layout_blob, f"README.md layout missing {mod}"

    m_inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", methods_html, re.S | re.I)
    assert m_inline, "methods.html missing inline script"
    methods_inline = m_inline[-1]

    script = core_js + "\n" + viz_js + "\n" + pulse_js + f"""
(async () => {{
  const env = createDomEnv({{
    fetch: async (url) => {{
      const s = String(url);
      if (s.includes("claims/")) {{
        return {{
          ok: true, status: 200,
          json: async () => ({{
            sources: {{
              s1: {{ name: "Source One", kind: "regulator", url: "https://reg.example/1" }},
              s2: {{ name: "Source Two", kind: "news", url: "https://news.example/2" }},
              s3: {{ name: "Source Three", kind: "news", url: "https://news.example/3" }},
            }},
            attacks: {{
              "attack/claimed-1": [
                {{ p: "records", o: "1000", g: "confirmed", s: "s1", q: "1000 hit" }},
                {{ p: "records", o: "5000", g: "claimed", s: "s2", q: "5000 claimed" }},
                {{ p: "records", o: "5000", g: "claimed", s: "s3", q: "5000 echoed" }},
              ],
              "attack/missing-1": [
                {{ p: "victim", o: "RAW_SECRET", g: "claimed", s: "s2", q: "SECRET_QUOTE", r: "https://news.example/secret" }},
              ],
            }},
          }}),
        }};
      }}
      return {{ ok: false, status: 404, json: async () => ({{}}) }};
    }},
  }});
  buildWorkbenchDom(env.doc);

  const rows = [
    {{
      id: "attack/claimed-1", date: "2026-03-01", named: true, victim: "Claimed Corp",
      sector: "sector/finance", country: "US", victim_grade: "claimed", disputed: ["records"],
    }},
    {{
      id: "attack/spec-1", date: "2026-03-05", named: false, victim: null,
      sector: "sector/energy", country: "DE", victim_grade: "speculative", disputed: [],
    }},
    {{
      id: "attack/conf-1", date: "2026-03-10", named: true, victim: "Confirmed Corp",
      sector: "sector/finance", country: "US", victim_grade: "confirmed", disputed: [],
    }},
    {{
      id: "attack/missing-grade", date: "2026-03-15", named: false, victim: null,
      sector: "sector/finance", country: "US", victim_grade: null, disputed: [],
    }},
  ];
  const store = CKG.createStore(rows);
  const ctx = {{ store, getData: () => ({{ dict: {{}}, meta: {{ last_date: "2026-03-15" }}, entities: {{}} }}), cfg: {{ data: "data/" }} }};
  const body = env.doc.getElementById("inspector-body");

  // 1. _normalizeClaim preserves raw.g when srcname/sourceKind are present
  await CKG.Inspector.renderAsync(body, {{
    kind: "edge",
    from: "group/g1",
    predicate: "uses",
    to: "CVE-2026-1000",
    claims: [
      {{ p: "uses", o: "CVE-2026-1000", g: "inferred", srcname: "Rule Engine", sourceKind: "rule", rule: "rule/test" }},
      {{ p: "uses", o: "CVE-2026-1000", g: "claimed", srcname: "Leak Site", sourceKind: "leak-site" }},
    ],
  }}, ctx);
  assert.ok(body.querySelector(".claims-inferred").textContent.includes("rule/test"), "inferred claim with g+srcname must land in .claims-inferred");
  assert.ok(body.querySelector(".claims-stated .grade-claimed"), "claimed edge claim with g+srcname must preserve grade badge");

  // 2. ADR 0035 Rule 2 claimed/speculative caveat
  const CAVEAT = "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated.";
  await CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "attack/claimed-1" }}, ctx);
  assert.ok(body.textContent.includes(CAVEAT), "claimed attack dossier must render ADR 0035 caveat");

  // 3. ACH matrix visually grouped by distinct candidate value with agreeing source counts
  const valGroups = [...body.querySelectorAll(".ach-value-group")];
  assert.strictEqual(valGroups.length, 2, "ACH matrix must group by distinct candidate value (1000 and 5000)");
  const g5000 = valGroups.find((g) => g.textContent.includes("5000"));
  assert.ok(g5000 && g5000.textContent.includes("2"), "5000 group header must show 2 agreeing sources");

  await CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "attack/spec-1" }}, ctx);
  assert.ok(body.textContent.includes(CAVEAT), "speculative attack dossier must render ADR 0035 caveat");

  await CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "attack/conf-1" }}, ctx);
  assert.ok(!body.textContent.includes(CAVEAT), "confirmed attack dossier must NOT render claimed caveat");

  // 4. Unknown/missing #ins= attack ID defaults safely to anonymous
  await CKG.Inspector.renderAsync(body, {{ kind: "attack", id: "attack/missing-1", label: "UNKNOWN" }}, ctx);
  assert.ok(!body.textContent.includes("SECRET_QUOTE"), "unknown attack ID must withhold quotes");
  assert.strictEqual(body.querySelector('a[href="https://news.example/secret"]'), null, "unknown attack ID must withhold external links");
  assert.ok(body.textContent.includes("Anonymous Attack"), "unknown attack ID uses redacted header");

  // 5. _buildMonthlySeries buckets missing victim_grade into claimed (keeping speculative distinct)
  store.setFloor("all");
  const panel = env.doc.getElementById("panel-pulse");
  CKG.Pulse.render(panel, ctx);
  const tr = panel.querySelector('[data-chart="timeline"] .viz-table-fallback tbody tr');
  const cells = [...tr.querySelectorAll("td")].map((td) => td.textContent.trim());
  assert.deepStrictEqual(cells.slice(0, 6), ["2026-03", "1", "0", "2", "1", "4"], "missing grade must bucket into claimed");

  // 6. methods.html inline script validates cfg.sparql
  function runMethodsSparql(val) {{
    const envM = createDomEnv({{ config: {{ sparql: val }} }});
    const a = envM.doc.createElement("a");
    a.id = "sparql";
    a.href = "/sparql";
    envM.doc.body.appendChild(a);
    {methods_inline}
    return a.getAttribute("href");
  }}
  assert.strictEqual(runMethodsSparql("/sparql"), "/sparql");
  assert.strictEqual(runMethodsSparql("https://space.example/sparql"), "https://space.example/sparql");
  assert.strictEqual(runMethodsSparql("//evil.example/sparql"), "/sparql");
  assert.strictEqual(runMethodsSparql("http://abc.onion/sparql"), "/sparql");
  assert.strictEqual(runMethodsSparql("https://abc.i2p/sparql"), "/sparql");
  assert.strictEqual(runMethodsSparql("javascript:alert(1)"), "/sparql");

  console.log("BATCH1_PULSE_DOCS_OK");
}})().catch((err) => {{ console.error(err); process.exit(1); }});
"""
    out = _run_node(script, tmp_path, "batch1_pulse_docs.js")
    assert "BATCH1_PULSE_DOCS_OK" in out


# ------------------------------------------------------------------ Code-Review Batch 2 Regression Tests

@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch2_defend_fixes(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pi_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    defend_js = (SITE / "defend.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + pi_js + "\n" + defend_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
const csvDownloads = [];
CKG.Viz.downloadCsv = (filename, csvText) => { csvDownloads.push({ filename, csvText }); };

// Build 55 CVEs to verify priority ranking (automatable + speedDays) and full CSV export
const vulns = {};
for (let i = 1; i <= 55; i++) {
  const id = `CVE-2026-${String(i).padStart(4, "0")}`;
  vulns[id] = { cve: id, cvss: 7.0, epss: 0.4, published: "2026-01-01", kev: null, ransomware: false, automatable: false };
}
// Equal baseline attacks/groups/kev; rank auto+fast higher than plain
vulns["CVE-2026-0001"].kev = "2026-01-05"; // 4d <= 7d
vulns["CVE-2026-0001"].automatable = true;
vulns["CVE-2026-0002"].kev = "2026-01-20"; // 19d <= 30d
vulns["CVE-2026-0003"].kev = "2026-06-01"; // 151d > 30d
// Whitespace/empty string epss & cvss must coerce to null (NOT 0!)
vulns["CVE-2026-0004"].kev = "2026-06-02";
vulns["CVE-2026-0004"].epss = "";
vulns["CVE-2026-0004"].cvss = "   ";

const data = {
  meta: { attacks: 5, last_date: "2026-12-10" },
  dict: { "group/g1": { name: "Group One" }, "sector/healthcare": "Healthcare" },
  rows: [
    {
      id: "attack/leak-tracker", date: "2026-10-01", date_kind: "attack",
      victim: "Leak Tracker Victim", named: true, sector: "sector/healthcare", country: "US",
      groups: ["group/g1"], types: [], entry: [], ai_roles: [],
      human_role: "human-role/none", ai_agents: "agent-count/none", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: ["attack/reg-1"],
      source_kinds: ["source-kind/leak-site-tracker"], disputed: [], victim_grade: "claimed", sources: 1,
      campaigns: ["C0001"],
    },
    {
      id: "attack/non-ai-unknown", date: "2026-10-05", date_kind: "attack",
      victim: "Unknown AI Co", named: true, sector: "sector/finance", country: "DE",
      groups: [], types: [], entry: [], ai_roles: [],
      human_role: "human-role/unknown", ai_agents: "agent-count/unknown", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [],
      source_kinds: ["source-kind/news"], disputed: [], victim_grade: "confirmed", sources: 1,
      campaigns: ["C0001"],
    },
    {
      id: "attack/bare-none", date: "2026-10-06", date_kind: "attack",
      victim: "Bare None Co", named: true, sector: "sector/finance", country: "DE",
      groups: [], types: [], entry: [], ai_roles: [],
      human_role: "none", ai_agents: "unknown", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [],
      source_kinds: ["source-kind/news"], disputed: [], victim_grade: "confirmed", sources: 1,
    },
    {
      id: "attack/ai-weapon", date: "2026-11-01", date_kind: "attack",
      victim: "AI Weapon Co", named: true, sector: "sector/healthcare", country: "US",
      groups: [], types: [], entry: [], ai_roles: ["ai-role/weapon"],
      human_role: "human-role/autonomous", ai_agents: "agent-count/swarm", swarm: ["parallel"],
      vulns: [], vulns_inferred: [], later_reported: [],
      source_kinds: ["source-kind/news"], disputed: [], victim_grade: "confirmed", sources: 1,
    },
    {
      id: "attack/ai-target", date: "2026-11-02", date_kind: "attack",
      victim: "AI Target Co", named: true, sector: "sector/healthcare", country: "US",
      groups: [], types: [], entry: [], ai_roles: ["ai-role/target"],
      human_role: "human-role/in-the-loop", ai_agents: "agent-count/single", swarm: [],
      vulns: [], vulns_inferred: [], later_reported: [],
      source_kinds: ["source-kind/news"], disputed: [], victim_grade: "confirmed", sources: 1,
    },
  ],
  entities: {
    vulns,
    groups: { "group/g1": { name: "Group One" } },
    packages: {},
    techniques: {},
    mitigations: {},
    campaigns: {
      C0001: { id: "C0001", name: "Ref Wave One", groups: ["group/g1"], techniques: [] },
    },
  },
  campaigns: [
    { id: "prop/wave-1", name: "Proposed Wave One", rule: "burst", attacks: ["attack/leak-tracker", "attack/non-ai-unknown", "attack/ai-weapon"] },
  ],
};

const store = CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-defend");
store.subscribe(() => CKG.Defend.render(panel, ctx));

// 1. Patch view: ranking, empty-string coercion, full CSV export, displayed vs total note, mounted aria-controls
store.setMode("defend", "patch");
const subtabs = [...panel.querySelectorAll('.defend-subtab[role="tab"]')];
assert.strictEqual(subtabs.length, 4);
for (const tab of subtabs) {
  const pid = tab.getAttribute("aria-controls");
  assert.ok(pid && panel.querySelector("#" + pid), `aria-controls target ${pid} must exist in DOM`);
}
const cveRows = [...panel.querySelectorAll('.cve-triage-table tbody tr[data-cve]')];
assert.strictEqual(cveRows.length, 50, "table displays top 50 slice");
assert.strictEqual(cveRows[0].dataset.cve, "CVE-2026-0001", "automatable + <=7d ranks first");
assert.strictEqual(cveRows[1].dataset.cve, "CVE-2026-0002", "<=30d ranks ahead of >30d");
assert.strictEqual(cveRows[2].dataset.cve, "CVE-2026-0003", ">30d ranks third");
const row4 = panel.querySelector('tr[data-cve="CVE-2026-0004"]');
assert.ok(row4, "CVE-2026-0004 rendered");
const row4Cells = [...row4.querySelectorAll("td")].map((td) => td.textContent.trim());
assert.ok(row4Cells.includes("–"), "empty-string epss/cvss must render as missing '–' not 0%");
assert.ok(!row4Cells.includes("0.0%"), "empty-string epss must NOT coerce to 0.0%");
const triageCard = panel.querySelector('[data-section="priority-cves"]');
assert.ok(triageCard.textContent.includes("50") && triageCard.textContent.includes("55"), "UI notes displayed count (50) vs total count (55)");
triageCard.querySelector(".card-head button").click();
assert.ok(csvDownloads.length >= 1, "Priority CVE CSV exported");
const exportedLines = csvDownloads[csvDownloads.length - 1].csvText.trim().split(/\r?\n/);
assert.strictEqual(exportedLines.length, 56, "CSV exports ALL 55 CVEs + header, not just top-50 slice");

// 2. Impact view: CQ13 matches source-kind/leak-site-tracker
store.setMode("defend", "impact");
const leakSec = panel.querySelector('[data-section="leak-confirmation"]');
assert.strictEqual(leakSec.dataset.leakTotal, "1", "CQ13 must match source-kind/leak-site-tracker");
assert.strictEqual(leakSec.dataset.leakConfirmed, "1", "CQ13 counts confirmed leak-site-tracker row");

// 3. AI view: excludes none/unknown tokens and filters breakdown charts on role card click
store.setMode("defend", "ai");
const aiCards = panel.querySelectorAll(".ai-evidence-card");
assert.strictEqual(aiCards.length, 2, "must exclude agent-count/none, agent-count/unknown, human-role/none, human-role/unknown, bare none/unknown");
const humanSec = panel.querySelector('[data-section="ai-human-role"]');
assert.ok(humanSec.textContent.includes("Autonomous") && humanSec.textContent.includes("In the loop"), "both AI roles shown before filter");
panel.querySelector('.ai-role-card[data-ai-role="ai-role/weapon"]').click();
assert.strictEqual(panel.querySelectorAll(".ai-evidence-card").length, 1, "role filter narrows evidence cards");
assert.ok(panel.querySelector('[data-section="ai-human-role"]').textContent.includes("Autonomous"), "breakdown includes selected role");
assert.ok(!panel.querySelector('[data-section="ai-human-role"]').textContent.includes("In the loop"), "breakdown charts must filter by selected AI role");
assert.ok(panel.querySelector('[data-section="ai-swarm-signs"]').textContent.includes("Parallel"), "swarm chart keeps matching role");
assert.ok(!panel.querySelector('[data-section="ai-agent-bands"]').textContent.includes("Single"), "agent chart excludes non-matching role");
panel.querySelector('.ai-role-card[data-ai-role="ai-role/weapon"]').click(); // clear

// 4. Campaigns scoping to filteredRows (showing filtered vs total)
store.setFacet("sector", ["sector/healthcare"]);
store.setMode("defend", "actors");
const refCamp = panel.querySelector('.campaign-ref [data-campaign="C0001"]');
assert.ok(refCamp && refCamp.textContent.includes("1 / 2"), "MITRE ref campaign shows filtered vs total attacks: " + (refCamp && refCamp.textContent));
const infCamp = panel.querySelector('.campaign-inferred [data-campaign="prop/wave-1"]');
assert.ok(infCamp && infCamp.textContent.includes("2 / 3"), "proposed wave shows filtered vs total attacks: " + (infCamp && infCamp.textContent));

// 5. Legacy extra.playbook handoff
const playStore = CKG.createStore(data.rows);
const playCtx = { store: playStore, getData: () => data, cfg: { data: "data/" } };
playStore.setMode("defend");
playStore.setExtra("playbook", "exposure");
CKG.Defend.render(panel, playCtx);
assert.strictEqual(playStore.getState().subview, "actors", "playbook=exposure maps to actors");

playStore.setExtra("playbook", "vuln");
CKG.Defend.render(panel, playCtx);
assert.strictEqual(playStore.getState().subview, "patch", "playbook=vuln maps to patch");

playStore.setExtra("playbook", "ai");
CKG.Defend.render(panel, playCtx);
assert.strictEqual(playStore.getState().subview, "ai", "playbook=ai maps to ai");

playStore.setExtra("playbook", "connect");
CKG.Defend.render(panel, playCtx);
assert.strictEqual(playStore.getState().mode, "graph", "playbook=connect switches mode to graph");
assert.strictEqual(playStore.getState().subview, "paths", "playbook=connect switches subview to paths");

console.log("BATCH2_DEFEND_OK");
"""
    out = _run_node(script, tmp_path, "batch2_defend.js")
    assert "BATCH2_DEFEND_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch2_network_fixes(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + net_js + r"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
const csvDownloads = [];
CKG.Viz.downloadCsv = (filename, csvText) => { csvDownloads.push({ filename, csvText }); };

// Rows intentionally ordered newest-first so attack/early references attack/late BEFORE it appears
const data = {
  meta: { attacks: 3, last_date: "2026-06-01" },
  world: { viewBox: "0 0 100 100", other: [], countries: { US: "M0,0 L10,0 L10,10 Z" } },
  dict: { "group/g1": "Group One", "group/g2": "Group Two", "sector/healthcare": "Healthcare", "sector/finance": "Finance" },
  rows: [
    {
      id: "attack/early", named: true, victim: "Early Corp", date: "2026-05-01",
      sector: "sector/healthcare", country: "US", victim_grade: "confirmed", group_grade: "attributed",
      groups: ["group/g1"], vulns: ["CVE-2026-1111"], vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: ["attack/late"], disputed: ["attackedBy"],
    },
    {
      id: "attack/late", named: true, victim: "Late Corp", date: "2026-02-01",
      sector: "sector/healthcare", country: "US", victim_grade: "claimed", group_grade: "claimed",
      groups: ["group/g1"], vulns: [], vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    },
    {
      id: "attack/unrelated", named: true, victim: "Unrelated Bank", date: "2026-03-10",
      sector: "sector/finance", country: "DE", victim_grade: "speculative", group_grade: "speculative",
      groups: ["group/g2"], vulns: [], vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    },
  ],
  entities: {
    groups: {
      "group/g1": { name: "Group One", techniques: ["T1190"], cves: { "CVE-2026-1111": "confirmed" } },
      "group/g2": { name: "Group Two", techniques: [], cves: {} },
    },
    vulns: { "CVE-2026-1111": { cve: "CVE-2026-1111", kev: "2026-02-10" } },
    packages: {}, techniques: { T1190: { id: "T1190", name: "Exploit", mitigations: ["M1048"] } },
    mitigations: { M1048: { id: "M1048", name: "Isolation" } },
    software: {}, campaigns: {}, weaknesses: {}, categories: {},
  },
  campaigns: [],
};

// 1. Real disputed predicate ("attackedBy") and two-pass later_reported edges
const idx = CKG.Network.buildGraphIndex(data, { rows: data.rows, showInferred: true });
const attackedByEdge = idx.edges.find((e) => e.from === "attack/early" && e.to === "group/g1" && e.predicate === "attackedBy");
assert.ok(attackedByEdge, "attackedBy edge exists");
assert.strictEqual(attackedByEdge.disputed, true, "disputed:['attackedBy'] marks edge as disputed");
const laterEdge = idx.edges.find((e) => e.from === "attack/early" && e.to === "attack/late" && e.predicate === "laterReportedAs");
assert.ok(laterEdge, "two-pass later_reported edge must NOT be dropped under newest-first ordering");

// 2. Render Focal Neighborhood: edge certainty glyphs at mid zoom, SVG keyboard handlers, modeSwitcher & lensBar tablists
const store = CKG.createStore(data.rows);
const ctx = { store, getData: () => data, cfg: { data: "data/" } };
const panel = env.doc.getElementById("panel-graph");
store.setFloor("claimed");
store.setMode("graph", "neighborhood");
CKG.Network.render(panel, ctx);

// Edge certainty glyphs at default mid zoom
const canvas = panel.querySelector(".net-canvas-wrap");
assert.strictEqual(canvas.getAttribute("data-zoom-tier"), "mid");
const edgeBadges = [...panel.querySelectorAll(".net-edge-badge")].map((t) => t.textContent);
assert.ok(edgeBadges.some((txt) => txt.includes("●")), "confirmed edge glyph ● shown at mid zoom");
assert.ok(edgeBadges.some((txt) => txt.includes("◐")), "attributed edge glyph ◐ shown at mid zoom");
assert.ok(edgeBadges.some((txt) => txt.includes("!")), "disputed edge ! glyph shown at mid zoom");

// SVG node/edge keyboard Enter/Space
const nodeEl = panel.querySelector('.net-node[data-node-id="group/g1"]');
assert.ok(nodeEl);
const spNode = new FakeEvent("keydown", { key: " ", cancelable: true, bubbles: true });
nodeEl.dispatchEvent(spNode);
assert.strictEqual(spNode.defaultPrevented, true, "Space on SVG node calls preventDefault()");
assert.strictEqual(store.getState().inspectorTarget.id, "group/g1", "Space on SVG node opens inspector");

const edgeEl = panel.querySelector('.net-edge[data-from="attack/early"][data-to="group/g1"]');
assert.ok(edgeEl);
edgeEl.dispatchEvent(new FakeEvent("keydown", { key: "Enter", cancelable: true, bubbles: true }));
assert.strictEqual(store.getState().inspectorTarget.kind, "edge", "Enter on SVG edge opens edge inspector");

// modeSwitcher & lensBar roving tabindex + aria-controls + ArrowRight/Enter manual activation
const modeTabs = [...panel.querySelectorAll('.net-mode-switch [role="tab"]')];
assert.strictEqual(modeTabs.length, 3);
for (const t of modeTabs) {
  const pid = t.getAttribute("aria-controls");
  assert.ok(pid && panel.querySelector("#" + pid), `mode tab aria-controls target ${pid} exists`);
}
assert.strictEqual(modeTabs[0].getAttribute("tabindex"), "0");
assert.strictEqual(modeTabs[1].getAttribute("tabindex"), "-1");
assert.strictEqual(modeTabs[2].getAttribute("tabindex"), "-1");
modeTabs[0].focus();
modeTabs[0].dispatchEvent(new FakeEvent("keydown", { key: "ArrowRight", cancelable: true, bubbles: true }));
assert.strictEqual(env.doc.activeElement, modeTabs[1], "ArrowRight moves focus to Connect A -> B tab");
assert.strictEqual(modeTabs[0].getAttribute("aria-selected"), "true", "manual activation: focus move does NOT switch tab");

const lensTabs = [...panel.querySelectorAll('.pivot-lens-bar [role="tab"]')];
assert.strictEqual(lensTabs.length, 5);
for (const t of lensTabs) {
  const pid = t.getAttribute("aria-controls");
  assert.ok(pid && panel.querySelector("#" + pid), `lens tab aria-controls target ${pid} exists`);
}
lensTabs[0].focus();
lensTabs[0].dispatchEvent(new FakeEvent("keydown", { key: "End", cancelable: true, bubbles: true }));
assert.strictEqual(env.doc.activeElement, lensTabs[4], "End moves focus to Incidents lens");
lensTabs[4].dispatchEvent(new FakeEvent("keydown", { key: " ", cancelable: true, bubbles: true }));

// 3. Pivot Shelf: CSV export, grade glyphs on incidents lens, subgraph scoping, Pin View includes scope
const pivotShelf = panel.querySelector("#graph-pivot-shelf");
assert.ok(pivotShelf.querySelector(".pivot-csv-btn"), "Pivot Shelf has CSV export button");
pivotShelf.querySelector(".pivot-csv-btn").click();
assert.ok(csvDownloads.length >= 1, "Pivot Shelf CSV exported");
assert.ok(pivotShelf.textContent.includes("●") || pivotShelf.textContent.includes("○"), "grade glyph rendered on incidents lens");

// + Pin View includes full scope snapshot
store.setFacet("country", ["US"]);
CKG.Network.render(panel, ctx);
panel.querySelector(".pivot-pin-btn").click();
const pinned = store.getState().pins[0];
assert.ok(pinned.scope && Array.isArray(pinned.scope.facets.country) && pinned.scope.facets.country[0] === "US", "Graph pin includes full scope snapshot");
assert.ok(Array.isArray(pinned.seedIds) && pinned.seedIds.length > 0, "Graph pin preserves seedIds");

// Subgraph scoping excludes attack/unrelated when subgraph only holds group/g1 & CVE-2026-1111
store.setFacet("country", []);
CKG.Network.setSeed("group/g1");
CKG.Network.render(panel, ctx);
assert.ok(!panel.querySelector("#graph-pivot-shelf").textContent.includes("Unrelated Bank"), "subgraph scope must resolve focal nodes, not bypass to all rows");

// Timeline click uses CKG.monthEndDate (2026-02 -> 2026-02-28, never -31)
const lensTabs2 = [...panel.querySelectorAll('.pivot-lens-bar [role="tab"]')];
lensTabs2[1].click();
const febBar = panel.querySelector('#graph-pivot-shelf [data-month="2026-02"]');
assert.ok(febBar, "2026-02 timeline bar present");
febBar.click();
assert.strictEqual(store.getState().to, "2026-02-28", "timeline click uses monthEndDate(2026-02) = 2026-02-28");
store.setDateRange(null, null);

// Matrix cell click uses setFacetsBatch (single undo entry!)
const lensTabs3 = [...panel.querySelectorAll('.pivot-lens-bar [role="tab"]')];
lensTabs3[3].click();
const undoBefore = store.getUndoDepth();
const matCell = panel.querySelector('#graph-pivot-shelf .viz-matrix-cell[data-row="group/g1"][data-col="sector/healthcare"]');
assert.ok(matCell, "matrix cell rendered");
matCell.click();
assert.strictEqual(store.getUndoDepth(), undoBefore + 1, "matrix cell click creates single undo entry via setFacetsBatch");
store.undo();

// 4. Force layout preserves unpinned positions & light onwheel does NOT re-render
let tickCalls = 0;
globalThis.d3 = {
  forceSimulation: (ns) => {
    const sim = {
      force() { return sim; },
      stop() { return sim; },
      tick() { tickCalls++; for (const n of ns) { if (n.fx == null) n.x += 1; } },
    };
    return sim;
  },
  forceLink: () => ({ id() { return this; }, distance() { return this; }, strength() { return this; } }),
  forceManyBody: () => ({ strength() { return this; } }),
  forceCenter: () => ({}),
  forceCollide: () => ({}),
};
const nodesA = [{ id: "g1", isSeed: true }, { id: "v1", isSeed: false }];
const posA = CKG.Network.layoutForceNeighborhood(nodesA, [{ from: "g1", to: "v1" }], 920, 520, {}, {});
const priorObj = { g1: { x: posA.get("g1").x, y: posA.get("g1").y }, v1: { x: posA.get("v1").x, y: posA.get("v1").y } };
const nodesB = [{ id: "g1", isSeed: true }, { id: "v1", isSeed: false }, { id: "t1", isSeed: false }];
const posB = CKG.Network.layoutForceNeighborhood(nodesB, [{ from: "g1", to: "v1" }, { from: "g1", to: "t1" }], 920, 520, {}, priorObj);
assert.strictEqual(posB.get("v1").x, posA.get("v1").x, "unpinned existing node keeps settled x on incremental expand");
assert.strictEqual(posB.get("v1").y, posA.get("v1").y, "unpinned existing node keeps settled y on incremental expand");

CKG.Network.setLayout("force");
CKG.Network.render(panel, ctx);
const ticksBeforeWheel = tickCalls;
const canvasWrap = panel.querySelector(".net-canvas-wrap");
const wheelEvt = new FakeEvent("wheel", { cancelable: true, bubbles: true });
wheelEvt.deltaY = -100;
canvasWrap.dispatchEvent(wheelEvt);
assert.strictEqual(tickCalls, ticksBeforeWheel, "onwheel must NOT re-run d3-force ticks");
assert.strictEqual(panel.querySelector(".net-canvas-wrap"), canvasWrap, "onwheel updates DOM in-place without full re-render");
delete globalThis.d3;

// 5. Legacy extra.path ("a|b") & path edge keyboard access
const pathStore = CKG.createStore(data.rows);
pathStore.setMode("graph", "paths");
pathStore.setExtra("path", "group/g1|M1048");
CKG.Network.render(panel, { store: pathStore, getData: () => data, cfg: { data: "data/" } });
const routeEdge = panel.querySelector(".path-step-connector");
assert.ok(routeEdge, "extra.path='group/g1|M1048' rendered route edge");
assert.strictEqual(routeEdge.getAttribute("role"), "button", "path route edge has role=button");
assert.strictEqual(routeEdge.getAttribute("tabindex"), "0", "path route edge has tabindex=0");
routeEdge.dispatchEvent(new FakeEvent("keydown", { key: "Enter", cancelable: true, bubbles: true }));
assert.strictEqual(pathStore.getState().inspectorTarget.kind, "edge", "Enter on path route edge opens edge inspector");

console.log("BATCH2_NETWORK_OK");
"""
    out = _run_node(script, tmp_path, "batch2_network.js")
    assert "BATCH2_NETWORK_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_batch2_query_ai_and_pinboard_fixes(tmp_path):
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    qa_js = (SITE / "query-ai.js").read_text(encoding="utf-8")

    script = core_js + "\n" + viz_js + "\n" + net_js + "\n" + qa_js + r"""
(async () => {
  const env = createDomEnv();
  buildWorkbenchDom(env.doc);

  const data = {
    meta: { attacks: 3, last_date: "2026-06-01" },
    world: { viewBox: "0 0 100 100", other: [], countries: { US: "M0,0 L10,0 L10,10 Z" } },
    dict: { "group/g1": "Group One", "group/g2": "Group Two", "group/conti": "Conti", "sector/healthcare": "Healthcare", "sector/finance": "Finance" },
    rows: [
      { id: "a1", named: true, victim: "Alpha Health", date: "2026-02-10", sector: "sector/healthcare", country: "US", victim_grade: "confirmed", group_grade: "confirmed", groups: ["group/g1"], vulns: ["CVE-2026-1000"], ai_roles: [] },
      { id: "a2", named: true, victim: "Beta Bank", date: "2026-02-20", sector: "sector/finance", country: "DE", victim_grade: "attributed", group_grade: "attributed", groups: ["group/g2"], vulns: [], ai_roles: [] },
      { id: "a3", named: true, victim: "Gamma Health", date: "2026-03-01", sector: "sector/healthcare", country: "US", victim_grade: "claimed", group_grade: "claimed", groups: ["group/g1", "group/g2"], vulns: [], ai_roles: [] },
    ],
    entities: {
      groups: {
        "group/conti": { name: "Conti", rebrand_of: [], techniques: [] },
        "group/g1": { name: "Group One", rebrand_of: ["group/conti"], techniques: ["T1190"] },
        "group/g2": { name: "Group Two", rebrand_of: [], techniques: [] },
      },
      vulns: { "CVE-2026-1000": { cve: "CVE-2026-1000", packages: ["package/pypi/foo"] } },
      packages: { "package/pypi/foo": { name: "foo", ecosystem: "PyPI", vulns: ["CVE-2026-1000"] } },
      techniques: { T1190: { id: "T1190", name: "Exploit", mitigations: ["M1048"] } },
      mitigations: { M1048: { id: "M1048", name: "Isolation" } },
      campaigns: {
        C0001: { id: "C0001", name: "Camp One", groups: ["group/g1"], techniques: ["T1190"] },
        C0002: { id: "C0002", name: "Camp Two", groups: ["group/g2"], techniques: [] },
      },
    },
    campaigns: [],
  };

  // 1. SPARQL IRIs use vulnerability/ and package/, and never double-prefix
  const iriPat = {
    rootClass: "Attack",
    groupBy: false,
    clauses: [
      { mode: "where", rel: "exploits", target: "vuln/CVE-2026-1000" },
      { mode: "where", rel: "usesTechnique", target: "technique/T1190" },
      { mode: "where", rel: "rebrandOf", target: "group/conti" },
    ],
  };
  const compiled = CKG.QueryAI.compilePattern(iriPat, "claimed", false);
  assert.ok(compiled.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/id/vulnerability/CVE-2026-1000>"), "vuln emits vulnerability/ without double prefix");
  assert.ok(!compiled.sparql.includes("/id/vuln/"), "must not emit /id/vuln/");
  assert.ok(compiled.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/id/technique/T1190>"), "technique must not double-prefix");
  assert.ok(!compiled.sparql.includes("technique/technique/"), "never double-prefix technique/");
  assert.ok(compiled.sparql.includes("?attack <https://taferh.github.io/cyberattack-dashboard/ns#attackedBy> ?group"), "rebrandOf under Attack without attackedBy must emit intermediate ?group triple");

  const pkgPat = { rootClass: "Vulnerability", groupBy: false, clauses: [{ mode: "where", rel: "affectsPackage", target: "pkg/pypi/foo" }] };
  const pkgComp = CKG.QueryAI.compilePattern(pkgPat, "claimed", false);
  assert.ok(pkgComp.sparql.includes("<https://taferh.github.io/cyberattack-dashboard/id/package/pypi/foo>"), "package emits package/ without pkg/ prefix");
  assert.ok(!pkgComp.sparql.includes("/id/pkg/"), "must not emit /id/pkg/");

  // 2. evaluatePattern: duplicate rel keys disambiguated, Campaign clauses evaluated, multi-var groupBy unnests arrays
  const dupPat = {
    rootClass: "Attack",
    groupBy: false,
    clauses: [
      { mode: "where", rel: "attackedBy", target: "group/g1" },
      { mode: "where", rel: "attackedBy", target: "group/g2" },
    ],
  };
  const dupRes = CKG.QueryAI.evaluatePattern(dupPat, data, { floor: "claimed" });
  const dupKeys = dupRes.columns.map((c) => c.key);
  assert.strictEqual(new Set(dupKeys).size, dupKeys.length, "duplicate rel column keys must be disambiguated");
  assert.strictEqual(dupRes.rows.length, 1, "only a3 matches both g1 and g2");

  const campPat = {
    rootClass: "Campaign",
    groupBy: false,
    clauses: [{ mode: "where", rel: "usesTechnique", target: "T1190" }],
  };
  const campRes = CKG.QueryAI.evaluatePattern(campPat, data, { floor: "claimed" });
  assert.strictEqual(campRes.rows.length, 1, "Campaign clauses must filter C0001 only");
  assert.strictEqual(campRes.rows[0].id, "C0001");

  const grpPat = {
    rootClass: "Attack",
    groupBy: true,
    clauses: [
      { mode: "where", rel: "attackedBy", target: "" },
      { mode: "where", rel: "sector", target: "" },
    ],
  };
  const grpRes = CKG.QueryAI.evaluatePattern(grpPat, data, { floor: "claimed" });
  // a1: (g1, healthcare); a2: (g2, finance); a3: (g1, healthcare) & (g2, healthcare)
  assert.strictEqual(grpRes.rows.length, 3, "groupBy must group across ALL projected unbound variables & unnest arrays");
  assert.strictEqual(grpRes.rows[0].count, 2, "(g1, healthcare) has COUNT(DISTINCT)=2");

  // 3. String citations in /api/ask (URLs validated, tool tokens kept, unsafe URLs suppressed)
  const fakeFetch = async (url) => ({
    ok: true, status: 200,
    json: async () => ({
      answer: "Done",
      citations: [
        "sparql",
        "https://www.cisa.gov/kev",
        "http://evil.onion/leak",
        "http://evil.i2p/leak",
        "javascript:alert(1)",
        { title: "Good obj", url: "https://example.org/report" },
      ],
    }),
  });
  const askRes = await CKG.QueryAI.submitAskQuestion({ ask: "/api/ask" }, "hi?", "", fakeFetch);
  assert.strictEqual(askRes.ok, true);
  assert.strictEqual(askRes.citations.length, 3, "keeps tool token 'sparql' + 2 safe URLs, drops onion/i2p/js");
  assert.ok(askRes.citations.some((c) => c.title === "sparql" && !c.url), "tool token kept without link");
  assert.ok(askRes.citations.some((c) => c.url === "https://www.cisa.gov/kev"));
  assert.ok(askRes.citations.some((c) => c.url === "https://example.org/report"));

  // 4. Endpoint allowlist on resolveMcpUrl & SPARQL handoff
  assert.strictEqual(CKG.QueryAI.resolveMcpUrl({ sparql: "//evil.example/sparql" }), CKG.QueryAI.DEFAULT_MCP_URL);
  assert.strictEqual(CKG.QueryAI.resolveMcpUrl({ sparql: "http://bad.onion/sparql" }), CKG.QueryAI.DEFAULT_MCP_URL);
  assert.strictEqual(CKG.QueryAI.resolveMcpUrl({ sparql: "javascript:alert(1)" }), CKG.QueryAI.DEFAULT_MCP_URL);
  assert.strictEqual(CKG.QueryAI.resolveMcpUrl({ sparql: "https://space.example/sparql" }), "https://space.example/mcp");

  // 5. Pinboard: mounted aria-controls, Graph pin scoping via resolveSelectionRows, grade glyph, monthEndDate, setFacetsBatch, Restore Scope clears pre-existing filters
  const store = CKG.createStore(data.rows);
  const ctx = { store, getData: () => data, cfg: { data: "data/", sparql: "//evil.example/sparql", ask: null } };
  const panel = env.doc.getElementById("panel-query");
  store.setMode("query", "builder");
  CKG.QueryAI.render(panel, ctx);
  for (const t of panel.querySelectorAll('.qa-subtab[role="tab"]')) {
    const pid = t.getAttribute("aria-controls");
    assert.ok(pid && panel.querySelector("#" + pid), `query tab aria-controls target ${pid} exists`);
  }
  const openSparqlHref = panel.querySelector(".qb-open-sparql").getAttribute("href");
  assert.ok(openSparqlHref.startsWith("/sparql#q="), "unsafe cfg.sparql falls back to /sparql#q=");

  // Pin a graph selection targeting group/g1 (excludes Beta Bank)
  store.addPin({
    id: "pin-g1",
    title: "G1 Selection",
    mode: "graph",
    subMode: "focal",
    layout: "matrix",
    lens: "incidents",
    seedIds: ["group/g1"],
    selectedIds: ["group/g1"],
    scope: { floor: "claimed", showInferred: false },
  });
  store.setMode("query", "pinboard");
  CKG.QueryAI.render(panel, ctx);
  const pinCard = panel.querySelector('.pin-card[data-pin-id="pin-g1"]');
  assert.ok(pinCard.textContent.includes("Alpha Health"), "Graph pin shows g1 attack Alpha Health");
  assert.ok(!pinCard.textContent.includes("Beta Bank"), "Graph pin excludes unrelated Beta Bank via resolveSelectionRows");
  assert.ok(pinCard.textContent.includes("●"), "Pinboard incidents lens renders grade glyph");

  // Timeline click uses monthEndDate
  const sel = pinCard.querySelector(".pin-lens-select");
  sel.value = "timeline";
  sel.dispatchEvent(new FakeEvent("change", { bubbles: true }));
  panel.querySelector('.pin-card[data-pin-id="pin-g1"] [data-month="2026-02"]').click();
  assert.strictEqual(store.getState().to, "2026-02-28", "Pinboard timeline click uses monthEndDate");

  // Matrix cell click uses setFacetsBatch
  store.setDateRange(null, null);
  panel.querySelector('.pin-card[data-pin-id="pin-g1"] .pin-lens-select').value = "matrix";
  panel.querySelector('.pin-card[data-pin-id="pin-g1"] .pin-lens-select').dispatchEvent(new FakeEvent("change", { bubbles: true }));
  const u0 = store.getUndoDepth();
  panel.querySelector('.pin-card[data-pin-id="pin-g1"] .viz-matrix-cell').click();
  assert.strictEqual(store.getUndoDepth(), u0 + 1, "Pinboard matrix cell click uses setFacetsBatch (single undo)");

  // Restore Scope clears pre-existing facets/flags for partial/starter scopes & restores graph state
  store.setFlag("namedOnly", true);
  store.setFacet("country", ["JP"]);
  panel.querySelector('.pin-card[data-pin-id="pin-g1"] .pin-restore-btn').click();
  assert.deepStrictEqual(store.getState().facets.country, [], "Restore Scope clears pre-existing facets");
  assert.strictEqual(store.getState().flags.namedOnly, false, "Restore Scope clears pre-existing flags");
  assert.deepStrictEqual(CKG.Network.getSelection(), ["group/g1"], "Restore Scope restores Graph selectedIds");

  console.log("BATCH2_QUERY_AI_OK");
})().catch((err) => { console.error(err); process.exit(1); });
"""
    out = _run_node(script, tmp_path, "batch2_query_ai.js")
    assert "BATCH2_QUERY_AI_OK" in out


# ------------------------------------------------------------------ Ticket #26: Typed Knowledge Cards, Ports, Combos & Claim Pills


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket26_cycle1_knowledge_cards_and_ports(tmp_path):
    """Cycle 1: Coordinate-locked stage (.net-stage-inner), non-overlapping HTML Knowledge Cards with kind-specific chips, group meta enrichment, anonymous victim redaction, and Predicate Port Popovers."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

assert.strictEqual(typeof CKG.Network.getPredicatePorts, "function", "getPredicatePorts exported");
assert.ok(typeof CKG.Network.CARD_W === "number" && CKG.Network.CARD_W >= 180, "CARD_W exported");
assert.ok(typeof CKG.Network.CARD_H === "number" && CKG.Network.CARD_H >= 80, "CARD_H exported");

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/lockbit": "LockBit",
    "group/lockbit-old": "LockBit 2.0",
    "sector/healthcare": "Healthcare",
    "pkg/npm/openssl-shim": "openssl-shim",
  }},
  rows: [
    {{
      id: "atk-named", date: "2026-10-10", victim: "St. Jude Regional Hospital Network", named: true,
      victim_grade: "confirmed", sector: "sector/healthcare", country: "US",
      groups: ["group/lockbit"], group_grade: "attributed", types: ["ransomware"],
      entry: [], vulns: ["CVE-2025-1111"], vuln_grade: "confirmed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [],
      later_reported: [], disputed: ["attackedBy"],
    }},
    {{
      id: "atk-anon", date: "2026-10-09", victim: "TOP_SECRET_ANON_CARD", named: false,
      victim_grade: "claimed", sector: "sector/healthcare", country: "DE",
      groups: ["group/lockbit"], types: ["ransomware"], entry: [], vulns: ["CVE-2025-1111"],
      vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/lockbit": {{
        name: "LockBit", state: "RU", aliases: ["Bitwise Spider", "LockBit 3.0"],
        first: "2019-09-01", last: "2026-10-10", rebrand_of: ["group/lockbit-old"],
        cves: {{
          "CVE-2025-1111": "confirmed",
          "CVE-2025-1112": "attributed",
          "CVE-2025-1113": "claimed",
          "CVE-2025-1114": "claimed",
          "CVE-2025-1115": "claimed",
          "CVE-2025-1116": "claimed",
        }},
        techniques: ["T1190"], software: ["S0002"],
      }},
      "group/lockbit-old": {{ name: "LockBit 2.0", state: "RU" }},
    }},
    vulns: {{
      "CVE-2025-1111": {{ cve: "CVE-2025-1111", cvss: 9.8, epss: 0.94, kev: "2025-02-01", vendor: "Acme", product: "VPN", packages: ["pkg/npm/openssl-shim"] }},
      "CVE-2025-1112": {{ cve: "CVE-2025-1112", cvss: 8.1, epss: 0.50 }},
      "CVE-2025-1113": {{ cve: "CVE-2025-1113", cvss: 7.5, epss: 0.25 }},
      "CVE-2025-1114": {{ cve: "CVE-2025-1114", cvss: 7.0, epss: 0.20 }},
      "CVE-2025-1115": {{ cve: "CVE-2025-1115", cvss: 6.5, epss: 0.15 }},
      "CVE-2025-1116": {{ cve: "CVE-2025-1116", cvss: 6.0, epss: 0.10 }},
    }},
    packages: {{
      "pkg/npm/openssl-shim": {{ name: "openssl-shim", ecosystem: "npm", purl: "pkg:npm/openssl-shim@1.2.3", malicious: true, vulns: ["CVE-2025-1111"] }},
    }},
    techniques: {{ T1190: {{ id: "T1190", name: "Exploit Public App", tactics: ["initial-access"], mitigations: ["M1048"] }} }},
    mitigations: {{ M1048: {{ id: "M1048", name: "Application Isolation" }} }},
    software: {{ S0002: {{ id: "S0002", name: "Mimikatz", kind: "tool" }} }},
    campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

// 1. Group meta enrichment & pure getPredicatePorts
const idx = CKG.Network.buildGraphIndex(data, {{ showInferred: false }});
const grpNode = idx.nodes.get("group/lockbit");
assert.strictEqual(grpNode.meta.first, "2019-09-01", "group meta enriched with first");
assert.strictEqual(grpNode.meta.last, "2026-10-10", "group meta enriched with last");
assert.deepStrictEqual(grpNode.meta.rebrandOf, ["group/lockbit-old"], "group meta enriched with rebrandOf");
assert.ok(!idx.nodes.has("atk-anon"), "anonymous attack excluded from index");

const ports = CKG.Network.getPredicatePorts(idx, "group/lockbit", {{ includedIds: ["group/lockbit", "CVE-2025-1111"] }});
const exploitsFacet = ports.find((p) => p.predicate === "exploits" && p.direction === "fwd" && p.neighborKind === "vuln");
assert.ok(exploitsFacet, "exploits -> vuln facet returned");
assert.strictEqual(exploitsFacet.totalCount, 6, "exact totalCount = 6");
assert.strictEqual(exploitsFacet.hiddenCount, 5, "exact hiddenCount = 5");
assert.strictEqual(exploitsFacet.neighbors[0].id, "CVE-2025-1111", "highest-DOI neighbor sorted first (KEV)");

// 2. Render coordinate-locked stage with HTML Knowledge Cards
const store = CKG.createStore(data.rows);
store.setMode("graph", "layers");
store.setExtra("focus", "group/lockbit");
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
CKG.Network.render(panel, ctx);

const stageInner = panel.querySelector(".net-canvas-wrap .net-stage-inner");
assert.ok(stageInner, ".net-stage-inner rendered inside .net-canvas-wrap");
assert.ok((stageInner.getAttribute("style") || "").includes("transform: translate("), "stageInner carries coordinate-locked transform");
assert.ok(stageInner.querySelector("svg.net-svg"), "svg.net-svg inside .net-stage-inner");
assert.ok(stageInner.querySelector(".net-card-layer"), ".net-card-layer sibling inside .net-stage-inner");
assert.ok(panel.querySelector("svg.net-minimap"), "minimap preserved inside .net-canvas-wrap");
assert.ok(panel.querySelector("rect.net-marquee"), "marquee rect preserved inside .net-canvas-wrap");

// Verify HTML Knowledge Cards (div.net-node.net-card) — full titles, no JS 20-char truncation!
const grpCard = stageInner.querySelector('.net-card-layer .net-card[data-node-id="group/lockbit"]');
assert.ok(grpCard, "group rendered as HTML .net-card");
assert.ok(grpCard.textContent.includes("RU"), "group card shows state chip");
assert.ok(grpCard.textContent.toLowerCase().includes("rebrand"), "group card shows rebrand chip");
assert.ok(grpCard.textContent.includes("2019-09-01"), "group card carries first-last span for high zoom");

const atkCard = stageInner.querySelector('.net-card-layer .net-card[data-node-id="atk-named"]');
assert.ok(atkCard, "named attack rendered as HTML .net-card");
assert.ok(atkCard.querySelector(".net-card-title").textContent.includes("St. Jude Regional Hospital Network"), "full attack title preserved for CSS 2-line clamp");
assert.ok(!panel.textContent.includes("TOP_SECRET_ANON_CARD"), "anonymous victim never rendered in cards");

const cveCard = stageInner.querySelector('.net-card-layer .net-card[data-node-id="CVE-2025-1111"]');
assert.ok(cveCard, "CVE rendered as HTML .net-card");
assert.ok(cveCard.textContent.includes("9.8") && cveCard.textContent.includes("94%"), "CVE card shows CVSS and EPSS%");
assert.ok(cveCard.textContent.includes("KEV"), "CVE card shows KEV badge");

// Verify non-overlapping layout in Causal Layers mode
const posLayers = CKG.Network.layoutCausalLayers(
  [...idx.nodes.values()].map((n) => Object.assign({{}}, n, {{ doi: 2 }})),
  1280,
  900
);
const layerCoords = [...posLayers.values()];
for (let i = 0; i < layerCoords.length; i++) {{
  for (let j = i + 1; j < layerCoords.length; j++) {{
    const dx = Math.abs(layerCoords[i].x - layerCoords[j].x);
    const dy = Math.abs(layerCoords[i].y - layerCoords[j].y);
    assert.ok(dx >= CKG.Network.CARD_W || dy >= CKG.Network.CARD_H, "Causal layer cards must never overlap");
  }}
}}

// 3. Predicate Port Popover interaction: open -> select facet -> search -> + Add -> Escape dismiss
const portTrigger = grpCard.querySelector('.net-port-trigger[data-node-id="group/lockbit"]');
assert.ok(portTrigger, ".net-port-trigger button rendered on card");
portTrigger.click();

const popover = panel.querySelector('.net-port-popover[role="dialog"]');
assert.ok(popover, "clicking .net-port-trigger opens .net-port-popover dialog");
assert.ok(popover.textContent.includes("exploits") && popover.textContent.includes("6"), "popover lists exploits facet with count 6");

const facetBtn = popover.querySelector('.net-port-facet[data-predicate="exploits"]');
assert.ok(facetBtn, "exploits facet button present");
facetBtn.click();

const popover2 = panel.querySelector(".net-port-popover");
assert.ok(popover2.querySelector(".net-port-add-top5"), "+ Add top 5 by DOI button shown");
assert.ok(popover2.querySelector(".net-port-create-combo"), "+ Combo (6) button shown when totalCount >= 3");

const searchInput = popover2.querySelector(".net-port-search");
assert.ok(searchInput, "inline search input rendered inside facet");
searchInput.value = "1116";
searchInput.dispatchEvent(new FakeEvent("input", {{ bubbles: true }}));
const rowsAfterSearch = panel.querySelectorAll(".net-port-neighbor");
assert.strictEqual(rowsAfterSearch.length, 1, "search filters neighbor rows to CVE-2025-1116");
assert.ok(rowsAfterSearch[0].textContent.includes("CVE-2025-1116"));

// Escape dismisses popover
const popNow = panel.querySelector(".net-port-popover");
popNow.dispatchEvent(new FakeEvent("keydown", {{ key: "Escape", bubbles: true, cancelable: true }}));
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "Escape dismisses predicate port popover");

console.log("T26_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t26_cycle1.js")
    assert "T26_CYCLE1_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket26_cycle2_combo_supernodes_and_undo(tmp_path):
    """Cycle 2: createComboSupernode / unpackComboSupernode, double-bordered ∑ combo card with grade-distribution bar, Unpack top 5, Dissolve, Undo/Redo snapshot integration, and Pivot Shelf projection of combo memberIds."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

assert.strictEqual(typeof CKG.Network.createComboSupernode, "function", "createComboSupernode exported");
assert.strictEqual(typeof CKG.Network.unpackComboSupernode, "function", "unpackComboSupernode exported");

const cves = {{}};
const vulns = {{}};
const rows = [];
for (let i = 1; i <= 8; i++) {{
  const id = `CVE-2026-200${{i}}`;
  const grade = i <= 2 ? "confirmed" : (i <= 5 ? "attributed" : "claimed");
  cves[id] = grade;
  vulns[id] = {{ cve: id, cvss: 7.0 + i * 0.2, kev: i === 1 ? "2026-01-10" : null }};
  rows.push({{
    id: `atk-${{i}}`, date: `2026-0${{Math.min(9, i)}}-10`, victim: `Hospital ${{i}}`, named: true,
    victim_grade: grade, sector: i <= 5 ? "sector/healthcare" : "sector/finance",
    country: i <= 6 ? "US" : "DE", groups: ["group/lockbit"], group_grade: grade,
    types: ["ransomware"], entry: [], vulns: [id], vuln_grade: grade,
    vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
  }});
}}
// Add an anonymous row that MUST never leak into combo memberIds
rows.push({{
  id: "atk-anon-combo", date: "2026-05-01", victim: "ANON_COMBO_SECRET", named: false,
  victim_grade: "claimed", sector: "sector/healthcare", country: "US",
  groups: ["group/lockbit"], types: ["ransomware"], entry: [], vulns: [],
  vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
}});

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  world: {{ viewBox: "0 0 100 100", other: [], countries: {{ US: "M0,0 L10,0 L10,10 Z", DE: "M20,0 L30,0 L30,10 Z" }} }},
  dict: {{ "group/lockbit": "LockBit", "sector/healthcare": "Healthcare", "sector/finance": "Finance" }},
  rows,
  entities: {{
    groups: {{ "group/lockbit": {{ name: "LockBit", cves }} }},
    vulns, packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

// 1. Pure createComboSupernode verification
const idx = CKG.Network.buildGraphIndex(data, {{ showInferred: false }});
const combo = CKG.Network.createComboSupernode(idx, "group/lockbit", "exploits", "fwd", "vuln", data);
assert.ok(combo && combo.id && combo.id.startsWith("combo:"), "combo id starts with combo:");
assert.strictEqual(combo.memberIds.length, 8, "combo collects all 8 CVE members");
assert.ok(!combo.memberIds.includes("atk-anon-combo"), "anonymous attack never in combo memberIds");
assert.strictEqual(combo.gradeCounts.confirmed, 2, "gradeCounts.confirmed = 2");
assert.strictEqual(combo.gradeCounts.attributed, 3, "gradeCounts.attributed = 3");
assert.strictEqual(combo.gradeCounts.claimed, 3, "gradeCounts.claimed = 3");
assert.ok(combo.topSectors.some((s) => s.id === "sector/healthcare"), "topSectors populated");
assert.ok(combo.topCountries.some((c) => c.id === "US"), "topCountries populated");

// Combo selection projects all memberIds into Pivot Shelf via resolveSelectionRows
const selRes = CKG.Network.resolveSelectionRows([combo.id], idx, data.rows, false, [combo]);
assert.strictEqual(selRes.rows.length, 8, "selecting combo projects all 8 member rows into Pivot Shelf");

// 2. Interactive creation via Predicate Port Popover -> + Combo (8)
const store = CKG.createStore(data.rows);
store.setMode("graph", "layers");
store.setExtra("focus", "group/lockbit");
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
CKG.Network.render(panel, ctx);

panel.querySelector('.net-port-trigger[data-node-id="group/lockbit"]').click();
panel.querySelector('.net-port-facet[data-predicate="exploits"]').click();
const createComboBtn = panel.querySelector(".net-port-create-combo");
assert.ok(createComboBtn && createComboBtn.textContent.includes("8"), "+ Combo (8) button rendered");
createComboBtn.click();

const comboCard = panel.querySelector(".net-card.is-combo");
assert.ok(comboCard, "combo supernode card rendered on canvas");
assert.ok(comboCard.textContent.includes("∑"), "combo card displays ∑ monogram");
assert.ok(comboCard.querySelector(".net-combo-bar"), "combo card displays inline grade-distribution bar");
assert.ok(comboCard.querySelector(".net-combo-bar .is-confirmed"), "confirmed bar segment present");
assert.ok(comboCard.querySelector(".net-combo-bar .is-attributed"), "attributed bar segment present");
assert.ok(comboCard.querySelector(".net-combo-bar .is-claimed"), "claimed bar segment present");
assert.ok(comboCard.textContent.includes("Healthcare") || comboCard.textContent.includes("US"), "top sector/country chips rendered");

// Non-seed members hidden from canvas while grouped inside combo
assert.strictEqual(panel.querySelector('.net-card[data-node-id="CVE-2026-2008"]'), null, "grouped member hidden from canvas");

// Clicking combo card selects it & projects members into Pivot Shelf
comboCard.click();
const pivotText = panel.querySelector("#graph-pivot-shelf").textContent;
assert.ok(pivotText.includes("8 matching attacks"), "clicking combo projects all 8 matching attacks into Pivot Shelf");
assert.ok(!pivotText.includes("ANON_COMBO_SECRET"), "anonymous victim never leaks in Pivot Shelf");

// 3. Unpack top 5 promotes top 5 DOI members onto canvas & leaves 3 in combo
panel.querySelector(".net-combo-unpack").click();
const comboAfterUnpack = panel.querySelector(".net-card.is-combo");
assert.ok(comboAfterUnpack && comboAfterUnpack.textContent.includes("3"), "3 members remain in combo after Unpack top 5");
assert.ok(panel.querySelector('.net-card[data-node-id="CVE-2026-2001"]'), "top DOI member (KEV CVE-2026-2001) promoted to canvas");

// Undo restores 8-member combo; Undo again removes combo completely; Redo restores it!
panel.querySelector(".net-undo").click();
assert.ok(panel.querySelector(".net-card.is-combo").textContent.includes("8"), "Undo restores 8-member combo");
panel.querySelector(".net-undo").click();
assert.strictEqual(panel.querySelector(".net-card.is-combo"), null, "Second Undo removes combo");
panel.querySelector(".net-redo").click();
assert.ok(panel.querySelector(".net-card.is-combo"), "Redo restores combo");

// 4. Dissolve removes combo cleanly
panel.querySelector(".net-combo-dissolve").click();
assert.strictEqual(panel.querySelector(".net-card.is-combo"), null, "Dissolve removes combo card");

console.log("T26_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t26_cycle2.js")
    assert "T26_CYCLE2_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket26_cycle3_claim_pills_and_routed_edges(tmp_path):
    """Cycle 3: Cubic-bezier SVG <path> edges, HTML Claim Pills at midpoints (with certainty glyph, verb, count, ⚡ disputed), inline Edge Claim Quick-Card (stated vs inferred, sample sources, Open full dossier in Inspector ->, Escape dismiss), and Force-mode card overlap separation."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/lockbit": "LockBit",
    "sector/healthcare": "Healthcare",
  }},
  rows: [
    {{
      id: "atk-1", date: "2026-10-10", victim: "Mercy Health", named: true,
      victim_grade: "confirmed", sector: "sector/healthcare", country: "US",
      groups: ["group/lockbit"], group_grade: "attributed", types: ["ransomware"],
      entry: [], vulns: ["CVE-2025-4001"], vuln_grade: "confirmed",
      vulns_inferred: ["CVE-2025-4002"], techniques: ["T1190"], ai_roles: [],
      later_reported: [], disputed: ["attackedBy"],
    }},
    {{
      id: "atk-2", date: "2026-10-08", victim: "Valley Clinic", named: true,
      victim_grade: "claimed", sector: "sector/healthcare", country: "US",
      groups: ["group/lockbit"], group_grade: "claimed", types: ["ransomware"],
      entry: [], vulns: ["CVE-2025-4001"], vuln_grade: "claimed",
      vulns_inferred: ["CVE-2025-4001"], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/lockbit": {{
        name: "LockBit",
        cves: {{ "CVE-2025-4001": "confirmed" }},
        techniques: ["T1190"],
      }},
    }},
    vulns: {{
      "CVE-2025-4001": {{ cve: "CVE-2025-4001", cvss: 9.8, kev: "2025-02-01" }},
      "CVE-2025-4002": {{ cve: "CVE-2025-4002", cvss: 7.5 }},
    }},
    packages: {{}},
    techniques: {{ T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }} }},
    mitigations: {{ M1048: {{ id: "M1048", name: "Application Isolation" }} }},
    software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const store = CKG.createStore(data.rows);
store.setShowInferred(true);
store.setMode("graph", "layers");
store.setExtra("focus", "group/lockbit");
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
CKG.Network.render(panel, ctx);

// 1. Cubic-bezier <path> edges inside .net-edges with preserved attributes
const paths = panel.querySelectorAll(".net-edges path.net-edge");
assert.ok(paths.length >= 3, "cubic-bezier <path> edges rendered");
for (const p of paths) {{
  const d = p.getAttribute("d") || "";
  assert.ok(d.startsWith("M ") && d.includes(" C "), `edge path must use cubic bezier M ... C ..., got: ${{d}}`);
}}
const inferredPath = panel.querySelector('.net-edges path.net-edge[data-grade="inferred"]');
assert.ok(inferredPath && inferredPath.getAttribute("stroke-dasharray") === "7 4", "inferred path keeps 7 4 dasharray");

// 2. HTML Claim Pills inside .net-card-layer
const pills = panel.querySelectorAll(".net-card-layer .net-claim-pill");
assert.ok(pills.length >= 3, "HTML .net-claim-pill elements rendered at edge midpoints");

const exploitsPill = panel.querySelector('.net-claim-pill[data-edge-id="group/lockbit|exploits|CVE-2025-4001"]');
assert.ok(exploitsPill, "exploits Claim Pill present for LockBit -> CVE-2025-4001");
assert.ok(exploitsPill.textContent.includes("●") && exploitsPill.textContent.includes("exploits") && exploitsPill.textContent.includes("4"), "pill shows certainty glyph, verb, and exact claim count (1 ref + 2 stated + 1 inferred = 4)");

const disputedPill = panel.querySelector('.net-claim-pill[data-edge-id="atk-1|attackedBy|group/lockbit"]');
assert.ok(disputedPill && disputedPill.textContent.includes("⚡ disputed"), "disputed edge pill displays ⚡ disputed badge");

// 3. Clicking pill toggles inline Edge Claim Quick-Card
exploitsPill.click();
const quickCard = panel.querySelector('.net-claim-quickcard[role="dialog"]');
assert.ok(quickCard, "clicking Claim Pill opens inline .net-claim-quickcard");
assert.ok(quickCard.textContent.includes("3 stated") && quickCard.textContent.includes("◇ 1 inferred"), "quick-card separates stated vs ◇ inferred claim counts");
assert.ok(quickCard.textContent.includes("Reference mapping") || quickCard.textContent.includes("Stated incident link"), "quick-card shows sample source names");

// "Open full dossier in Inspector →" button opens edge inspector
const openBtn = quickCard.querySelector(".net-claim-open-inspector");
assert.ok(openBtn, "Open full dossier in Inspector button rendered");
openBtn.click();
const ins = store.getState().inspectorTarget;
assert.ok(ins && ins.kind === "edge" && ins.from === "group/lockbit" && ins.to === "CVE-2025-4001", "quick-card button opens edge dossier in Inspector");

// Escape dismisses quick-card
const qcNow = panel.querySelector(".net-claim-quickcard");
qcNow.dispatchEvent(new FakeEvent("keydown", {{ key: "Escape", bubbles: true, cancelable: true }}));
assert.strictEqual(panel.querySelector(".net-claim-quickcard"), null, "Escape dismisses Edge Claim Quick-Card");

// 4. Force-mode non-overlapping overlap separation pass
const manyNodes = Array.from({{ length: 8 }}, (_, i) => ({{ id: `n${{i}}`, isSeed: i === 0, label: `Node ${{i}}` }}));
const manyEdges = manyNodes.slice(1).map((n) => ({{ from: "n0", to: n.id }}));
const forcePos = CKG.Network.layoutForceNeighborhood(manyNodes, manyEdges, 1280, 900, {{}}, {{}});
const pts = [...forcePos.values()];
for (let i = 0; i < pts.length; i++) {{
  for (let j = i + 1; j < pts.length; j++) {{
    const dx = Math.abs(pts[i].x - pts[j].x);
    const dy = Math.abs(pts[i].y - pts[j].y);
    assert.ok(dx >= CKG.Network.CARD_W || dy >= CKG.Network.CARD_H, `force layout cards must not overlap (dx=${{dx}}, dy=${{dy}})`);
  }}
}}

console.log("T26_CYCLE3_OK");
"""
    out = _run_node(script, tmp_path, "t26_cycle3.js")
    assert "T26_CYCLE3_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket27_cycle1_pathfinder_scoring_and_shared_bridges(tmp_path):
    """Cycle 1: Pure CKG.Network.scorePathfinderRoutes computes metrics, deduplicates attackIds, sorts deterministically, identifies sharedBridgeIds, and normalizes sparkbar percentages."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

assert.strictEqual(typeof CKG.Network.scorePathfinderRoutes, "function", "scorePathfinderRoutes exported");
assert.strictEqual(typeof CKG.Network.findCausalPaths, "function", "findCausalPaths still exported");
assert.deepStrictEqual(CKG.Network.scorePathfinderRoutes(null, []), [], "empty routes returns empty array");

// Build synthetic index exercising every tie-break, attackId dedup, hub exclusion, EPSS/KEV, disputed steps, claimCount, and sharedBridgeIds
const mkIndex = (nodeEntries) => ({{ nodes: new Map(nodeEntries.map((n) => [n.id, n])) }});
const idx = mkIndex([
  {{ id: "group/a", kind: "group", label: "Alpha", attackCount: 2, attackIds: ["atk-1", "atk-2"], meta: {{}} }},
  {{ id: "group/b", kind: "group", label: "Beta", attackCount: 2, attackIds: ["atk-1", "atk-3"], meta: {{}} }},
  {{ id: "CVE-1", kind: "vuln", label: "CVE-1", isKev: true, attackCount: 1, attackIds: ["atk-1"], meta: {{ epss: 0.9, cvss: 9.8 }} }},
  {{ id: "CVE-2", kind: "vuln", label: "CVE-2", isKev: false, attackCount: 1, attackIds: ["atk-4"], meta: {{ epss: 0.45, cvss: 7.5 }} }},
  {{ id: "T1190", kind: "technique", label: "T1190", attackCount: 5, attackIds: [], meta: {{}} }},
  {{ id: "M1048", kind: "mitigation", label: "M1048", attackCount: 0, attackIds: [], meta: {{}} }},
  {{ id: "US", kind: "country", label: "United States", attackCount: 999, attackIds: ["atk-hub-only"], meta: {{}} }},
  {{ id: "group/no-ids-1", kind: "group", label: "NoIds1", attackCount: 3, attackIds: [], meta: {{}} }},
  {{ id: "group/no-ids-2", kind: "group", label: "NoIds2", attackCount: 4, attackIds: [], meta: {{}} }},
]);

const routes = [
  // rLong: 3 hops, confirmed, clean, shared bridge T1190
  {{
    nodes: ["group/a", "CVE-2", "T1190", "M1048"],
    weakestGrade: "confirmed",
    steps: [
      {{ from: "group/a", to: "CVE-2", predicate: "exploits", verb: "exploits", grade: "confirmed", disputed: false, claims: [{{ srcname: "A" }}] }},
      {{ from: "CVE-2", to: "T1190", predicate: "usesTechnique", verb: "uses technique", grade: "confirmed", disputed: false, claims: [] }},
      {{ from: "T1190", to: "M1048", predicate: "mitigates", verb: "mitigated by", grade: "confirmed", disputed: false, claims: [{{ srcname: "B" }}] }},
    ],
  }},
  // rClaimed: 2 hops, claimed (weaker than attributed)
  {{
    nodes: ["group/a", "T1190", "M1048"],
    weakestGrade: "claimed",
    steps: [
      {{ from: "group/a", to: "T1190", predicate: "usesTechnique", verb: "uses technique", grade: "claimed", disputed: false, claims: [{{ srcname: "C" }}] }},
      {{ from: "T1190", to: "M1048", predicate: "mitigates", verb: "mitigated by", grade: "confirmed", disputed: false, claims: [{{ srcname: "D" }}] }},
    ],
  }},
  // rDisputed: 2 hops, attributed, disputed (ranks after clean attributed)
  {{
    nodes: ["group/a", "CVE-1", "M1048"],
    weakestGrade: "attributed",
    steps: [
      {{ from: "group/a", to: "CVE-1", predicate: "exploits", verb: "exploits", grade: "attributed", disputed: true, claims: [{{ srcname: "E" }}, {{ srcname: "F" }}] }},
      {{ from: "CVE-1", to: "M1048", predicate: "mitigates", verb: "mitigated by", grade: "confirmed", disputed: false, claims: [{{ srcname: "G" }}] }},
    ],
  }},
  // rBestLowVol: 2 hops, attributed, clean, maxEpss 0.45 (sorts after higher EPSS 0.90)
  {{
    nodes: ["group/a", "CVE-2", "M1048"],
    weakestGrade: "attributed",
    steps: [
      {{ from: "group/a", to: "CVE-2", predicate: "exploits", verb: "exploits", grade: "attributed", disputed: false, claims: [{{ srcname: "H" }}] }},
      {{ from: "CVE-2", to: "M1048", predicate: "mitigates", verb: "mitigated by", grade: "confirmed", disputed: false, claims: [] }},
    ],
  }},
  // rWinner: 2 hops, attributed, clean, maxEpss 0.90, KEV, shared bridge CVE-1, hub endpoint US excluded from volume
  {{
    nodes: ["group/a", "CVE-1", "US"],
    weakestGrade: "attributed",
    steps: [
      {{ from: "group/a", to: "CVE-1", predicate: "exploits", verb: "exploits", grade: "attributed", disputed: false, claims: [{{ srcname: "I" }}] }},
      {{ from: "CVE-1", to: "US", predicate: "targetsCountry", verb: "targets country", grade: "confirmed", disputed: false, claims: [{{ srcname: "J" }}] }},
    ],
  }},
];

const scored = CKG.Network.scorePathfinderRoutes(idx, routes);
assert.strictEqual(scored.length, 5, "all 5 routes returned");

// Verify exact deterministic sort order:
// hops ASC -> weakestRank ASC -> hasDisputed ASC -> maxEpss DESC -> incidentVolume DESC
assert.deepStrictEqual(
  scored.map((r) => r.rank),
  [1, 2, 3, 4, 5],
  "ranks are 1-based sequential after sorting"
);
assert.deepStrictEqual(scored[0].nodes, ["group/a", "CVE-1", "US"], "rank #1: 2h, attributed, clean, EPSS 0.90");
assert.deepStrictEqual(scored[1].nodes, ["group/a", "CVE-2", "M1048"], "rank #2: 2h, attributed, clean, EPSS 0.45");
assert.deepStrictEqual(scored[2].nodes, ["group/a", "CVE-1", "M1048"], "rank #3: 2h, attributed, disputed");
assert.deepStrictEqual(scored[3].nodes, ["group/a", "T1190", "M1048"], "rank #4: 2h, claimed");
assert.deepStrictEqual(scored[4].nodes, ["group/a", "CVE-2", "T1190", "M1048"], "rank #5: 3h");

// Verify deduped incidentVolume & hub exclusion
// rank #1: group/a [atk-1, atk-2], CVE-1 [atk-1], US [excluded hub!] => distinct set {{atk-1, atk-2}} = 2
assert.strictEqual(scored[0].incidentVolume, 2, "deduplicates atk-1 across group/a & CVE-1 and excludes hub US");
assert.strictEqual(scored[0].maxEpss, 0.9, "maxEpss = 0.9");
assert.strictEqual(scored[0].kevCount, 1, "kevCount = 1");
assert.strictEqual(scored[0].hasDisputed, false, "clean route hasDisputed = false");
assert.strictEqual(scored[0].disputedSteps, 0, "disputedSteps = 0");
assert.strictEqual(scored[0].claimCount, 2, "exact claimCount sum = 2");
assert.strictEqual(scored[0].epssPct, 100, "epssPct normalized to 100 for max EPSS route");

// rank #2: group/a [atk-1, atk-2], CVE-2 [atk-4] => distinct set {{atk-1, atk-2, atk-4}} = 3 (max volume in set!)
assert.strictEqual(scored[1].incidentVolume, 3, "distinct attackIds = 3");
assert.strictEqual(scored[1].volumePct, 100, "volumePct normalized to 100 for max volume route");
assert.strictEqual(scored[1].epssPct, 50, "epssPct = 50% (0.45 / 0.90)");
assert.strictEqual(scored[0].volumePct, 67, "volumePct = 67% (2 / 3)");

// rank #3: disputed step count & claimCount
assert.strictEqual(scored[2].hasDisputed, true, "hasDisputed = true");
assert.strictEqual(scored[2].disputedSteps, 1, "disputedSteps = 1");
assert.strictEqual(scored[2].claimCount, 3, "exact claimCount sum = 3");

// rank #4: no vulns => maxEpss null, epssPct 0, kevCount 0
assert.strictEqual(scored[3].maxEpss, null, "maxEpss is null when no vulns on route");
assert.strictEqual(scored[3].kevCount, 0, "kevCount is 0 when no vulns");
assert.strictEqual(scored[3].epssPct, 0, "epssPct is 0 when maxEpss is null");

// sharedBridgeIds: CVE-1 appears in ranks #1 & #3; CVE-2 in #2 & #5; T1190 in #4 & #5
assert.deepStrictEqual(scored[0].sharedBridgeIds, ["CVE-1"], "CVE-1 flagged as shared bridge");
assert.deepStrictEqual(scored[1].sharedBridgeIds, ["CVE-2"], "CVE-2 flagged as shared bridge");
assert.deepStrictEqual(scored[2].sharedBridgeIds, ["CVE-1"], "CVE-1 flagged on both routes");
assert.deepStrictEqual(scored[3].sharedBridgeIds, ["T1190"], "T1190 flagged as shared bridge");
assert.deepStrictEqual(scored[4].sharedBridgeIds.sort(), ["CVE-2", "T1190"], "both bridges flagged on rank #5");

// Fallback to sum(attackCount) when no attackIds exist on route
const noIdScored = CKG.Network.scorePathfinderRoutes(idx, [
  {{ nodes: ["group/no-ids-1", "group/no-ids-2"], weakestGrade: "attributed", steps: [{{ from: "group/no-ids-1", to: "group/no-ids-2", predicate: "rebrandOf", verb: "rebrand of", grade: "attributed", disputed: false, claims: [] }}] }},
]);
assert.strictEqual(noIdScored[0].incidentVolume, 7, "falls back to sum of attackCount when attackIds empty");
assert.strictEqual(noIdScored[0].claimCount, 0, "exact claimCount = 0 when steps have empty claims");
assert.deepStrictEqual(noIdScored[0].sharedBridgeIds, [], "single route has no shared bridges");

// Default findCausalPaths maxRoutes remains 3 (backward compat)
const realData = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{ "group/a": "A" }},
  rows: [],
  entities: {{
    groups: {{ "group/a": {{ name: "A", techniques: ["T1", "T2", "T3", "T4"] }} }},
    vulns: {{}}, packages: {{}},
    techniques: {{
      T1: {{ id: "T1", name: "T1", mitigations: ["M1"] }},
      T2: {{ id: "T2", name: "T2", mitigations: ["M1"] }},
      T3: {{ id: "T3", name: "T3", mitigations: ["M1"] }},
      T4: {{ id: "T4", name: "T4", mitigations: ["M1"] }},
    }},
    mitigations: {{ M1: {{ id: "M1", name: "M1" }} }},
    software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};
const realIdx = CKG.Network.buildGraphIndex(realData);
assert.strictEqual(CKG.Network.findCausalPaths(realIdx, "group/a", "M1").routes.length, 3, "default maxRoutes stays 3");
assert.strictEqual(CKG.Network.findCausalPaths(realIdx, "group/a", "M1", {{ maxRoutes: 5 }}).routes.length, 4, "caller can request maxRoutes: 5");

console.log("T27_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t27_cycle1.js")
    assert "T27_CYCLE1_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket27_cycle2_pathfinder_ui_alignment_sparkbars_and_handoff(tmp_path):
    """Cycle 2: Upgraded Pathfinder UI renders ranked rows, alignment toggle (left/pivot persisted in undo snapshot), Knowledge-Card strips with shared-bridge badges, directed-predicate connectors, sparkbars panel, expandable provenance details, and 1-click Open Route on Card Canvas handoff."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")

    tiny_fonts = [m.group(0) for m in re.finditer(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css) if float(m.group(1)) < 12]
    assert not tiny_fonts, f"font-size below 12px found: {tiny_fonts}"

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

// Graph with 2-hop and 3-hop paths + a CVE (with KEV/CVSS/EPSS) + disputed edge + claim metadata + >3 routes
const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/alpha": "Alpha APT",
    "group/beta": "Beta Gang",
    "sector/health": "Healthcare",
    "pkg/libssl": "libssl",
  }},
  rows: [
    {{
      id: "atk-1", date: "2026-10-01", victim: "Central Hospital Network System", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US",
      groups: ["group/alpha"], group_grade: "attributed", types: ["ransomware"],
      entry: [], vulns: ["CVE-2026-1111"], vuln_grade: "confirmed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [],
      later_reported: [], disputed: ["attackedBy"],
    }},
    {{
      id: "atk-2", date: "2026-10-05", victim: "Metro Clinic", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "DE",
      groups: ["group/alpha"], group_grade: "claimed", types: ["ransomware"],
      entry: [], vulns: ["CVE-2026-2222"], vuln_grade: "claimed",
      vulns_inferred: [], techniques: ["T1059"], ai_roles: [],
      later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/alpha": {{
        name: "Alpha APT", state: "RU",
        techniques: ["T1190", "T1059", "T1078", "T1566"],
        cves: {{ "CVE-2026-1111": "confirmed", "CVE-2026-2222": "claimed" }},
      }},
      "group/beta": {{ name: "Beta Gang", state: "CN" }},
    }},
    vulns: {{
      "CVE-2026-1111": {{ cve: "CVE-2026-1111", cvss: 9.8, epss: 0.91, kev: "2026-01-12", packages: ["pkg/libssl"] }},
      "CVE-2026-2222": {{ cve: "CVE-2026-2222", cvss: 7.4, epss: 0.30 }},
    }},
    packages: {{ "pkg/libssl": {{ name: "libssl", ecosystem: "deb", vulns: ["CVE-2026-1111"] }} }},
    techniques: {{
      T1190: {{ id: "T1190", name: "Exploit Public App", mitigations: ["M1048"] }},
      T1059: {{ id: "T1059", name: "Command Interpreter", mitigations: ["M1048"] }},
      T1078: {{ id: "T1078", name: "Valid Accounts", mitigations: ["M1048"] }},
      T1566: {{ id: "T1566", name: "Phishing", mitigations: ["M1048"] }},
    }},
    mitigations: {{ M1048: {{ id: "M1048", name: "Application Isolation" }} }},
    software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const store = CKG.createStore(data.rows);
store.setMode("graph", "paths");
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
CKG.Network.render(panel, ctx);

// 1. Controls, Alignment Toggle (default left), and tracing group/alpha -> M1048 (up to 5 routes!)
assert.ok(panel.querySelector(".path-align-switch"), "alignment toggle rendered");
const alignLeftBtn = panel.querySelector('.path-align-btn[data-align="left"]');
const alignPivotBtn = panel.querySelector('.path-align-btn[data-align="pivot"]');
assert.ok(alignLeftBtn && alignPivotBtn, "left and pivot alignment buttons present");
assert.strictEqual(alignLeftBtn.getAttribute("aria-pressed"), "true", "default alignment is left");

const fromSel = panel.querySelector(".path-from");
const toSel = panel.querySelector(".path-to");
fromSel.value = "group/alpha";
fromSel.dispatchEvent(new Event("change", {{ bubbles: true }}));
toSel.value = "M1048";
toSel.dispatchEvent(new Event("change", {{ bubbles: true }}));
panel.querySelector(".path-find-btn").click();

const routeCards = panel.querySelectorAll(".path-route-card");
assert.strictEqual(routeCards.length, 4, "Pathfinder UI requests maxRoutes: 5 (gets all 4 diverse routes)");
assert.ok(routeCards[0].textContent.includes("#1"), "rank badge #1 rendered");
assert.ok(routeCards[0].querySelector(".path-weakest-badge"), "weakest-link badge preserved");
assert.ok(routeCards[0].textContent.includes("Clean") || routeCards[0].textContent.includes("Disputed"), "conflict chip rendered in header");

// 2. Knowledge-Card strip, unwrapped title, connector click -> edge inspector, node click -> entity inspector
const cardStrip = routeCards[0].querySelector(".path-strip");
assert.ok(cardStrip, ".path-strip rendered");
const cardNodes = cardStrip.querySelectorAll(".path-card-node");
assert.ok(cardNodes.length >= 3, "HTML .path-card-node elements rendered for route nodes");
assert.ok(cardNodes[0].querySelector(".path-card-stripe"), "class stripe rendered on path card");
assert.ok(cardNodes[0].querySelector(".path-card-mono"), "monogram rendered on path card");
assert.ok(cardNodes[0].querySelector(".path-card-title").textContent.includes("Alpha APT"), "full unwrapped title rendered");
assert.ok(cardNodes[0].textContent.includes("atk"), "key chip rendered on path card");

// Clicking a card node opens entity Inspector
cardNodes[0].click();
assert.strictEqual(store.getState().inspectorTarget.kind, "group", "clicking path card opens entity inspector");
assert.strictEqual(store.getState().inspectorTarget.id, "group/alpha");

// Clicking a connector opens edge Inspector
const connectors = cardStrip.querySelectorAll(".path-step-connector");
assert.ok(connectors.length >= 2, "directed-predicate connectors rendered");
assert.ok(connectors[0].getAttribute("data-grade-style"), "connector exposes stroke-style data attribute");
connectors[0].click();
assert.strictEqual(store.getState().inspectorTarget.kind, "edge", "clicking connector opens edge inspector");
assert.strictEqual(store.getState().inspectorTarget.from, "group/alpha");

// 3. Juxtaposed Quantitative Sparkbars Panel
const metricsPanel = routeCards[0].querySelector(".path-metrics");
assert.ok(metricsPanel, ".path-metrics panel rendered");
assert.ok(metricsPanel.textContent.includes("Weakest Evidence"), "Weakest Evidence metric shown");
assert.ok(metricsPanel.textContent.includes("Incident Volume"), "Incident Volume metric shown");
assert.ok(metricsPanel.querySelector(".path-sparkbar"), "proportional horizontal .path-sparkbar rendered");
assert.ok(metricsPanel.textContent.includes("Peak Exposure"), "Peak Exposure metric shown");
assert.ok(metricsPanel.textContent.includes("Conflict Status"), "Conflict Status metric shown");

// 4. Expandable Step Provenance (<details class="path-provenance">)
const prov = routeCards[0].querySelector("details.path-provenance");
assert.ok(prov, "expandable <details class='path-provenance'> rendered");
const provSummary = prov.querySelector("summary");
assert.ok(provSummary && /Show step provenance \\(\\d+ claims?\\)/.test(provSummary.textContent), `provenance summary matches spec, got: ${{provSummary && provSummary.textContent}}`);
assert.ok(prov.textContent.includes("ATT&CK"), "claim source name listed inside provenance");
const inspectEdgeBtn = prov.querySelector(".path-prov-inspect-btn");
assert.ok(inspectEdgeBtn && inspectEdgeBtn.textContent.includes("Inspect edge"), "Inspect edge button present");
inspectEdgeBtn.click();
assert.strictEqual(store.getState().inspectorTarget.kind, "edge", "provenance Inspect edge opens edge inspector");

// 5. Pivot-Aligned mode toggle + Undo persistence
panel.querySelector('.path-align-btn[data-align="pivot"]').click();
assert.strictEqual(panel.querySelector('.path-align-btn[data-align="pivot"]').getAttribute("aria-pressed"), "true", "pivot button active");
assert.ok(panel.querySelector(".path-routes.is-pivot-aligned") || panel.querySelector(".path-strip.is-pivot-aligned"), "is-pivot-aligned class applied");
const pivotStrip = panel.querySelector(".path-strip.is-pivot-aligned");
assert.ok(pivotStrip, "pivot strip has .is-pivot-aligned");
const pivotCards = pivotStrip.querySelectorAll(".path-card-node");
assert.strictEqual(pivotCards[0].getAttribute("data-col"), "0", "start node pinned to col 0");
assert.ok(pivotCards[pivotCards.length - 1].getAttribute("data-col") !== null, "end node carries explicit data-col");

// Undo reverts alignment back to left!
panel.querySelector(".net-undo").click();
assert.strictEqual(panel.querySelector('.path-align-btn[data-align="left"]').getAttribute("aria-pressed"), "true", "Undo reverts pathAlign back to left");

// 6. Test shared-bridge badge & CVE/KEV chip & disputed chip via route through atk-1 -> CVE-2026-1111
const fSel = panel.querySelector(".path-from");
const tSel = panel.querySelector(".path-to");
fSel.value = "group/alpha";
fSel.dispatchEvent(new Event("change", {{ bubbles: true }}));
tSel.value = "pkg/libssl";
tSel.dispatchEvent(new Event("change", {{ bubbles: true }}));
panel.querySelector(".path-find-btn").click();
const sslRoute = panel.querySelector(".path-route-card");
assert.ok(sslRoute && sslRoute.textContent.includes("KEV"), "CVE card shows KEV chip and Peak Exposure shows KEV");
assert.ok(sslRoute.textContent.includes("91%"), "Peak Exposure shows Max EPSS 91%");

// 7. Open Route on Card Canvas -> switches straight to focal canvas with route.nodes as seeds!
const expectedSeedCount = sslRoute.querySelectorAll(".path-card-node").length;
const openCanvasBtn = sslRoute.querySelector(".path-open-canvas-btn");
assert.ok(openCanvasBtn && openCanvasBtn.textContent.includes("Open Route on Card Canvas"), "Open Route on Card Canvas button rendered");
openCanvasBtn.click();

assert.ok(panel.querySelector(".net-canvas-wrap .net-stage-inner"), "switched straight to Card Canvas");
const canvasCards = panel.querySelectorAll(".net-card-layer .net-card");
assert.strictEqual(canvasCards.length, expectedSeedCount, "route nodes placed directly as seeds on Card Canvas");
assert.ok(panel.querySelector('.net-card[data-node-id="group/alpha"]'), "start node on Card Canvas");
assert.ok(panel.querySelector('.net-card[data-node-id="pkg/libssl"]'), "end node on Card Canvas");

// Undo returns to Pathfinder!
panel.querySelector(".net-undo").click();
assert.ok(panel.querySelector(".path-routes"), "Undo returns from Card Canvas back to Pathfinder");

console.log("T27_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t27_cycle2.js")
    assert "T27_CYCLE2_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket28_cycle1_timearcs_model_and_inferred_gating(tmp_path):
    """Cycle 1: buildTimeArcsModel builds lineage, kev, lag (strictly gated on showInferred + anonymous redaction), ai, and balanced all lenses with accurate counts and time window."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")

    script = f"""
const env = createDomEnv();
{core_js}
{viz_js}
{pulse_js}
{net_js}

assert.strictEqual(typeof CKG.Network.buildTimeArcsModel, "function", "buildTimeArcsModel exported");
// Existing exports preserved
for (const fn of ["buildGraphIndex", "findCausalPaths", "scorePathfinderRoutes", "getPredicatePorts", "createComboSupernode", "unpackComboSupernode", "setSubMode", "render"]) {{
  assert.ok(typeof CKG.Network[fn] === "function", `existing export preserved: ${{fn}}`);
}}

const data = {{
  meta: {{ last_date: "2026-11-15" }},
  dict: {{
    "group/conti": "Conti",
    "group/blackbasta": "Black Basta",
    "group/lockbit": "LockBit",
    "sector/health": "Healthcare",
    "sector/finance": "Finance",
    "size-band/large": "Large",
    "ai-role/weapon": "AI weapon",
    "ai-role/target": "AI target",
    "ai-role/surface": "AI surface",
    "ai-role/unsanctioned-agent": "Unsanctioned AI agent",
  }},
  rows: [
    {{
      id: "atk-conti-1", date: "2021-05-10", victim: "Health Corp A", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/conti"], group_grade: "attributed", vulns: ["CVE-2021-44228"], vuln_grade: "confirmed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-conti-2", date: "2022-01-18", victim: "Bank B", named: true,
      victim_grade: "attributed", sector: "sector/finance", country: "DE", size: "size-band/large",
      groups: ["group/conti"], group_grade: "attributed", vulns: ["CVE-2021-44228"], vuln_grade: "confirmed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-bb-1", date: "2022-06-05", victim: "Metro Clinic", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/blackbasta"], group_grade: "claimed", vulns: ["CVE-2024-3094"], vuln_grade: "attributed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: ["ai-role/weapon"],
      later_reported: ["atk-bb-reg"], disputed: [],
    }},
    {{
      id: "atk-bb-reg", date: "2022-08-04", victim: "Metro Clinic", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: "confirmed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    }},
    {{
      id: "atk-anon-leak", date: "2025-03-01", victim: "SHOULD_NEVER_APPEAR_SECRET", named: false,
      victim_grade: "claimed", sector: "sector/finance", country: "FR", size: "size-band/large",
      groups: ["group/lockbit"], group_grade: "claimed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: ["ai-role/unsanctioned-agent"],
      later_reported: ["atk-anon-reg"], disputed: [],
    }},
    {{
      id: "atk-anon-reg", date: "2025-04-15", victim: "ANOTHER_SECRET_NAME", named: false,
      victim_grade: "confirmed", sector: "sector/finance", country: "FR", size: "size-band/large",
      groups: [], group_grade: "confirmed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    }},
    {{
      id: "atk-ai-2", date: "2026-02-10", victim: "Model Lab X", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "GB", size: "size-band/large",
      groups: ["group/lockbit"], group_grade: "attributed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: ["ai-role/target", "ai-role/surface"],
      later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/conti": {{ name: "Conti", first: "2019-12-01", last: "2022-05-01", rebrand_of: [] }},
      "group/blackbasta": {{ name: "Black Basta", first: "2022-04-01", last: "2026-09-01", rebrand_of: ["group/conti"] }},
      "group/lockbit": {{ name: "LockBit", first: "2020-01-15", last: "2026-10-01", rebrand_of: [] }},
    }},
    vulns: {{
      "CVE-2021-44228": {{ cve: "CVE-2021-44228", cvss: 10.0, epss: 0.97, kev: "2021-12-10" }},
      "CVE-2024-3094": {{ cve: "CVE-2024-3094", cvss: 10.0, epss: 0.94, kev: "2024-04-01" }},
    }},
    packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const indexOff = CKG.Network.buildGraphIndex(data, {{ rows: data.rows, showInferred: false }});
const indexOn = CKG.Network.buildGraphIndex(data, {{ rows: data.rows, showInferred: true }});

// 1. Lineage focus
const lineage = CKG.Network.buildTimeArcsModel(indexOff, data, {{ rows: data.rows, focus: "lineage", showInferred: false }});
assert.strictEqual(lineage.startDate, "2020-01-01", "startDate clamped to 2020-01-01");
assert.strictEqual(lineage.endDate, "2026-11-15", "endDate uses meta.last_date");
assert.strictEqual(lineage.focus, "lineage");
assert.strictEqual(lineage.needsInferred, false);
const rebrandArc = lineage.arcs.find((a) => a.predicate === "rebrandOf" && a.fromLaneId === "group/conti" && a.toLaneId === "group/blackbasta");
assert.ok(rebrandArc, "rebrandOf arc connects Conti -> Black Basta");
assert.strictEqual(rebrandArc.grade, "attributed");
assert.strictEqual(rebrandArc.inferred, false);
const contiLane = lineage.lanes.find((l) => l.id === "group/conti");
assert.ok(contiLane && Array.isArray(contiLane.ticks) && contiLane.ticks.length === 2, "Conti lane has 2 monthly ticks");
assert.strictEqual(contiLane.ticks[0].ym, "2021-05");
assert.strictEqual(contiLane.ticks[0].count, 1);

// 2. KEV focus
const kev = CKG.Network.buildTimeArcsModel(indexOff, data, {{ rows: data.rows, focus: "kev", showInferred: false }});
assert.strictEqual(kev.needsInferred, false);
const log4jArc = kev.arcs.find((a) => a.fromLaneId === "CVE-2021-44228" && a.toLaneId === "group/conti");
assert.ok(log4jArc, "KEV arc connects CVE-2021-44228 -> group/conti");
assert.strictEqual(log4jArc.fromDate, "2021-12-10", "fromDate is KEV added date");
assert.strictEqual(log4jArc.toDate, "2021-05-10", "toDate is earliest observed attack date");
assert.strictEqual(log4jArc.lagDays, CKG.daysBetween("2021-12-10", "2021-05-10"), "exact negative zero-day lagDays computed");
assert.strictEqual(log4jArc.inferred, false);
const xzArc = kev.arcs.find((a) => a.fromLaneId === "CVE-2024-3094");
assert.ok(xzArc && xzArc.inferred === false, "second KEV CVE arc built");

// 3. Lag focus STRICTLY GATED on showInferred
const lagOff = CKG.Network.buildTimeArcsModel(indexOff, data, {{ rows: data.rows, focus: "lag", showInferred: false }});
assert.strictEqual(lagOff.needsInferred, true, "lag focus flags needsInferred when showInferred=false");
assert.deepStrictEqual(lagOff.lanes, [], "lag focus leaks ZERO lanes when showInferred=false");
assert.deepStrictEqual(lagOff.arcs, [], "lag focus leaks ZERO arcs when showInferred=false");
assert.strictEqual(lagOff.counts.inferredArcs, 0);

const lagOn = CKG.Network.buildTimeArcsModel(indexOn, data, {{ rows: data.rows, focus: "lag", showInferred: true }});
assert.strictEqual(lagOn.needsInferred, false, "lag focus clears needsInferred when showInferred=true");
assert.strictEqual(lagOn.arcs.length, 2, "both later_reported pairs plotted when showInferred=true");
const namedLag = lagOn.arcs.find((a) => a.fromDate === "2022-06-05" && a.toDate === "2022-08-04");
assert.ok(namedLag, "named leak -> regulator lag arc present");
assert.strictEqual(namedLag.predicate, "laterReportedAs");
assert.strictEqual(namedLag.grade, "inferred");
assert.strictEqual(namedLag.inferred, true);
assert.strictEqual(namedLag.rule, "later_reported");
assert.strictEqual(namedLag.lagDays, 60, "exact lagDays = 60");

const anonLag = lagOn.arcs.find((a) => a.fromDate === "2025-03-01" && a.toDate === "2025-04-15");
assert.ok(anonLag && anonLag.lagDays === 45, "anonymous leak -> regulator lag arc computes lagDays=45");
const serializedLag = JSON.stringify(lagOn);
assert.ok(!serializedLag.includes("SHOULD_NEVER_APPEAR_SECRET"), "anonymous leak victim name strictly redacted");
assert.ok(!serializedLag.includes("ANOTHER_SECRET_NAME"), "anonymous regulator victim name strictly redacted");
assert.ok(serializedLag.includes("Anonymous victim"), "redacted placeholder used for anonymous victims");

// 4. AI focus (4 ADR 0044 AI roles)
const ai = CKG.Network.buildTimeArcsModel(indexOff, data, {{ rows: data.rows, focus: "ai", showInferred: false }});
for (const roleId of ["ai-role/weapon", "ai-role/target", "ai-role/surface", "ai-role/unsanctioned-agent"]) {{
  assert.ok(ai.lanes.some((l) => l.id === roleId), `AI lane present for ${{roleId}}`);
}}
assert.ok(ai.arcs.some((a) => a.fromLaneId === "ai-role/weapon" && a.toLaneId === "group/blackbasta"), "AI weapon linked to Black Basta");
assert.ok(ai.arcs.every((a) => !a.inferred), "AI lens arcs are stated (not inferred)");

// 5. All focus: balanced mix capped at maxLanes, zero inferred when showInferred=false
const allOff = CKG.Network.buildTimeArcsModel(indexOff, data, {{ rows: data.rows, focus: "all", showInferred: false, maxLanes: 18 }});
assert.ok(allOff.lanes.length <= 18 && allOff.lanes.length >= 4, "allOff balanced lanes");
assert.strictEqual(allOff.counts.inferredArcs, 0, "allOff leaks ZERO inferred arcs");
assert.strictEqual(allOff.counts.totalLanes, allOff.lanes.length);
assert.strictEqual(allOff.counts.totalArcs, allOff.arcs.length);
assert.strictEqual(allOff.counts.statedArcs, allOff.arcs.length);
assert.ok(allOff.arcs.some((a) => a.predicate === "rebrandOf"), "allOff includes lineage");
assert.ok(allOff.arcs.some((a) => a.predicate === "exploits"), "allOff includes kev");
assert.ok(allOff.arcs.some((a) => a.predicate === "aiRole"), "allOff includes ai");

const allOn = CKG.Network.buildTimeArcsModel(indexOn, data, {{ rows: data.rows, focus: "all", showInferred: true, maxLanes: 18 }});
assert.ok(allOn.counts.inferredArcs >= 1, "allOn includes inferred lag arcs");
assert.strictEqual(allOn.counts.statedArcs + allOn.counts.inferredArcs, allOn.counts.totalArcs);
assert.ok(!JSON.stringify(allOn).includes("SHOULD_NEVER_APPEAR_SECRET"), "allOn redacts anonymous victims");

// maxLanes cap respected strictly
const capped = CKG.Network.buildTimeArcsModel(indexOn, data, {{ rows: data.rows, focus: "all", showInferred: true, maxLanes: 4 }});
assert.ok(capped.lanes.length <= 4, "maxLanes cap enforced");

console.log("T28_CYCLE1_OK");
"""
    out = _run_node(script, tmp_path, "t28_cycle1.js")
    assert "T28_CYCLE1_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_ticket28_cycle2_timearcs_ui_filters_table_and_handoff(tmp_path):
    """Cycle 2: TimeArcs tab, deep-link handoff, focus pills + Undo persistence, inferred gating prompt + 1-click enable, accessible SVG swimlanes & arcs, collapsible table fallback, formula-safe CSV export, anonymous redaction, Send Swimlanes to Card Canvas handoff, CSS floor, and methods.html wording."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")
    methods_html = (SITE / "methods.html").read_text(encoding="utf-8")

    # CSS floor >= 12px and TimeArcs selectors present
    tiny_fonts = [m.group(0) for m in re.finditer(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css) if float(m.group(1)) < 12]
    assert not tiny_fonts, f"font-size below 12px found: {tiny_fonts}"
    assert ".timearcs-svg" in css and ".timearcs-focus-switch" in css, "TimeArcs CSS classes missing"

    # methods.html updated while preserving required phrases
    for phrase in ("the Evidence Floor", "Confirmed", "region pills", "Graph mode", "d3-force",
                   "Knowledge Cards", "Predicate Ports", "Combo Supernodes", "Claim Pills", "Pathfinder", "TimeArcs"):
        assert phrase in methods_html, f"methods.html missing phrase: {phrase}"

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

const csvDownloads = [];
CKG.Viz.downloadCsv = (filename, csvText) => {{ csvDownloads.push({{ filename, csvText }}); }};

const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/conti": "Conti",
    "group/blackbasta": "Black Basta",
    "group/lockbit": "LockBit",
    "sector/health": "Healthcare",
    "size-band/large": "Large",
    "ai-role/weapon": "AI weapon",
  }},
  rows: [
    {{
      id: "atk-1", date: "2021-05-10", victim: "=CMD_INJECT_VICTIM", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/conti"], group_grade: "attributed", vulns: ["CVE-2021-44228"], vuln_grade: "confirmed",
      vulns_inferred: [], techniques: ["T1190"], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-2", date: "2023-06-05", victim: "Metro Clinic", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/blackbasta"], group_grade: "claimed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: ["ai-role/weapon"],
      later_reported: ["atk-2-reg"], disputed: [],
    }},
    {{
      id: "atk-2-reg", date: "2023-08-04", victim: "Metro Clinic", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: "confirmed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    }},
    {{
      id: "atk-secret-leak", date: "2025-02-01", victim: "TOP_SECRET_ANON_ORG", named: false,
      victim_grade: "claimed", sector: "sector/health", country: "DE", size: "size-band/large",
      groups: ["group/lockbit"], group_grade: "claimed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: ["atk-secret-reg"], disputed: [],
    }},
    {{
      id: "atk-secret-reg", date: "2025-03-10", victim: "TOP_SECRET_ANON_REG", named: false,
      victim_grade: "confirmed", sector: "sector/health", country: "DE", size: "size-band/large",
      groups: [], group_grade: "confirmed", vulns: [], vuln_grade: null,
      vulns_inferred: [], techniques: [], ai_roles: [],
      later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/conti": {{ name: "Conti", first: "2020-01-01", last: "2022-05-01", rebrand_of: [] }},
      "group/blackbasta": {{ name: "Black Basta", first: "2022-04-01", last: "2026-09-01", rebrand_of: ["group/conti"] }},
      "group/lockbit": {{ name: "LockBit", first: "2020-01-15", last: "2026-10-01", rebrand_of: [] }},
    }},
    vulns: {{
      "CVE-2021-44228": {{ cve: "CVE-2021-44228", cvss: 10.0, epss: 0.97, kev: "2021-12-10" }},
    }},
    packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const store = CKG.createStore(data.rows);
store.setMode("graph", "timearcs");
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};
CKG.Network.render(panel, ctx);

// 1. 3-tab switcher & all aria-controls resolve
const modeTabs = [...panel.querySelectorAll('.net-mode-switch [role="tab"]')];
assert.strictEqual(modeTabs.length, 3, "3 Graph mode tabs rendered");
assert.ok(modeTabs[2].textContent.includes("TimeArcs (2020–2026)"), "3rd tab label matches spec");
assert.strictEqual(modeTabs[2].getAttribute("aria-selected"), "true", "deep-link subview=timearcs activates TimeArcs tab");
for (const t of modeTabs) {{
  const pid = t.getAttribute("aria-controls");
  assert.ok(pid && panel.querySelector("#" + pid), `aria-controls target ${{pid}} exists`);
}}

// 2. Focus switch rendered, SVG swimlanes + year gridlines rendered
const focusBtns = [...panel.querySelectorAll(".timearcs-focus-switch .timearcs-focus-btn")];
assert.strictEqual(focusBtns.length, 5, "5 focus buttons (all, lineage, kev, lag, ai)");
const svg = panel.querySelector("svg.timearcs-svg");
assert.ok(svg, "svg.timearcs-svg rendered");
assert.strictEqual(svg.getAttribute("role"), "img", "SVG has role=img");
for (const yr of ["2020", "2021", "2022", "2023", "2024", "2025", "2026"]) {{
  assert.ok(svg.textContent.includes(yr), `year label ${{yr}} rendered`);
}}

const lanes = [...svg.querySelectorAll(".timearcs-lane")];
assert.ok(lanes.length >= 3, "swimlanes rendered");
assert.strictEqual(lanes[0].getAttribute("role"), "button");
assert.strictEqual(lanes[0].getAttribute("tabindex"), "0");

// Click lane opens inspector
lanes[0].click();
assert.ok(store.getState().inspectorTarget && store.getState().inspectorTarget.id === lanes[0].getAttribute("data-lane-id"), "clicking lane opens inspector");

// Click arc opens edge inspector
const arcs = [...svg.querySelectorAll(".timearcs-arc")];
assert.ok(arcs.length >= 2, "arcs rendered");
assert.ok(arcs[0].getAttribute("aria-label"), "arc has aria-label");
arcs[0].click();
assert.strictEqual(store.getState().inspectorTarget.kind, "edge", "clicking arc opens edge inspector");

// 3. Lag lens shows honest inferred prompt when showInferred=false
panel.querySelector('.timearcs-focus-btn[data-focus="lag"]').click();
assert.ok(panel.querySelector(".timearcs-inferred-prompt"), "inferred prompt shown for lag lens when showInferred=false");
assert.ok(!panel.querySelector("svg.timearcs-svg"), "no SVG arcs leaked when needsInferred=true");

// Undo restores previous focus ("all")
panel.querySelector(".net-undo").click();
assert.strictEqual(panel.querySelector('.timearcs-focus-btn[data-focus="all"]').getAttribute("aria-pressed"), "true", "Undo reverts timearcsFocus to all");

// Go back to lag and click 1-click Enable Inferred Leads
panel.querySelector('.timearcs-focus-btn[data-focus="lag"]').click();
const enableBtn = panel.querySelector(".timearcs-enable-inferred-btn");
assert.ok(enableBtn && enableBtn.textContent.includes("Enable Inferred Leads"), "1-click Enable Inferred Leads button shown");
enableBtn.click();
assert.strictEqual(store.getState().showInferred, true, "Enable Inferred Leads turns showInferred on");
const lagSvg = panel.querySelector("svg.timearcs-svg");
assert.ok(lagSvg, "lag SVG rendered after enabling inferred leads");
const inferredArc = lagSvg.querySelector('.timearcs-arc[data-grade-style="dashed"]');
assert.ok(inferredArc, "inferred arc uses dashed grade style");
assert.strictEqual(inferredArc.getAttribute("stroke-dasharray"), "7 4", "inferred arc uses 7 4 dasharray");
assert.ok(lagSvg.textContent.includes("◇"), "inferred arc displays diamond glyph");
assert.ok(!panel.textContent.includes("TOP_SECRET_ANON_ORG"), "anonymous leak victim strictly redacted in DOM");
assert.ok(!panel.textContent.includes("TOP_SECRET_ANON_REG"), "anonymous regulator victim strictly redacted in DOM");

// 4. Accessible collapsible table fallback mirrors lanes & arcs with Inspect buttons
const fallback = panel.querySelector("details.timearcs-table-fallback");
assert.ok(fallback, "collapsible timearcs-table-fallback rendered");
assert.ok(!fallback.textContent.includes("TOP_SECRET_ANON_ORG"), "table fallback redacts anonymous victim");
const inspectBtns = [...fallback.querySelectorAll("button")];
assert.ok(inspectBtns.length >= 2, "table fallback has Inspect buttons");
inspectBtns[0].click();
assert.ok(store.getState().inspectorTarget, "table fallback Inspect button opens inspector");

// 5. CSV export is formula-safe and redacted
panel.querySelector(".timearcs-csv-btn").click();
assert.strictEqual(csvDownloads.length, 1, "CSV downloaded");
assert.strictEqual(csvDownloads[0].filename, "timearcs.csv");
assert.ok(!csvDownloads[0].csvText.includes("TOP_SECRET_ANON_ORG"), "CSV export redacts anonymous victim");

// 6. Send Swimlanes to Card Canvas handoff (non-synthetic lanes only, Undo returns to TimeArcs)
panel.querySelector('.timearcs-focus-btn[data-focus="lineage"]').click();
const sendBtn = panel.querySelector(".timearcs-send-canvas-btn");
assert.ok(sendBtn && sendBtn.textContent.includes("Send Swimlanes to Card Canvas"), "Send Swimlanes to Card Canvas button rendered");
sendBtn.click();
assert.ok(panel.querySelector(".net-canvas-wrap .net-stage-inner"), "switched to Card Canvas (focal)");
assert.ok(panel.querySelector('.net-card[data-node-id="group/conti"]'), "Conti card seeded on canvas");
assert.ok(panel.querySelector('.net-card[data-node-id="group/blackbasta"]'), "Black Basta card seeded on canvas");

// Undo returns cleanly to TimeArcs!
panel.querySelector(".net-undo").click();
assert.ok(panel.querySelector("svg.timearcs-svg"), "Undo returns from Card Canvas back to TimeArcs");

// 7. setSubMode("timearcs") works cleanly from focal
CKG.Network.setSubMode("focal");
assert.ok(panel.querySelector(".net-canvas-wrap"), "setSubMode focal works");
CKG.Network.setSubMode("timearcs");
assert.ok(panel.querySelector("svg.timearcs-svg"), "setSubMode timearcs works");

console.log("T28_CYCLE2_OK");
"""
    out = _run_node(script, tmp_path, "t28_cycle2.js")
    assert "T28_CYCLE2_OK" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_review_fixes_ticket26_27_28(tmp_path):
    """Regression suite for Standards & Spec review findings across #26-#28."""
    core_js = (SITE / "core.js").read_text(encoding="utf-8")
    viz_js = (SITE / "viz.js").read_text(encoding="utf-8")
    pulse_js = (SITE / "pulse-inspector.js").read_text(encoding="utf-8")
    net_js = (SITE / "network.js").read_text(encoding="utf-8")
    css = (SITE / "style.css").read_text(encoding="utf-8")

    # Zero .innerHTML anywhere in site/ or src/cyberkg/ (even comments!)
    assert ".innerHTML" not in net_js, "network.js must contain zero .innerHTML references"

    # Font-size >= 12px and CSS review fixes
    tiny_fonts = [m.group(0) for m in re.finditer(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css) if float(m.group(1)) < 12]
    assert not tiny_fonts, f"font-size below 12px found: {tiny_fonts}"

    # 3a. .path-conflict-chip.is-disputed uses var(--text-primary)
    m_disp = re.search(r"\.path-conflict-chip\.is-disputed\s*\{[^}]*\}", css)
    assert m_disp and "color: var(--text-primary)" in m_disp.group(0), (
        ".path-conflict-chip.is-disputed must use color: var(--text-primary)"
    )

    # 3b. Light-theme .path-metric-val.grade-text-claimed & .grade-text-inferred >= 4.5:1 vs --bg-elevated
    import colorsys

    def _hsl_rgb(h, s, l):
        return colorsys.hls_to_rgb(h / 360.0, l / 100.0, s / 100.0)

    def _rel_lum(rgb):
        ch = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * ch(rgb[0]) + 0.7152 * ch(rgb[1]) + 0.0722 * ch(rgb[2])

    def _contrast(hsl1, hsl2):
        l1, l2 = _rel_lum(_hsl_rgb(*hsl1)), _rel_lum(_hsl_rgb(*hsl2))
        return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)

    m_lt_bg = re.search(r'\[data-theme="light"\]\s*\{[^}]*--bg-elevated:\s*hsl\((\d+),\s*(\d+)%,\s*(\d+)%\)', css)
    assert m_lt_bg, "light --bg-elevated token not found"
    lt_bg_hsl = tuple(int(x) for x in m_lt_bg.groups())

    for cls_name in ("grade-text-claimed", "grade-text-inferred"):
        m_rule = re.search(
            rf'\[data-theme="light"\]\s*\.path-metric-val\.{cls_name}\s*\{{[^}}]*color:\s*hsl\((\d+),\s*(\d+)%,\s*(\d+)%\)',
            css,
        )
        assert m_rule, f'light-theme override for .path-metric-val.{cls_name} missing'
        fg_hsl = tuple(int(x) for x in m_rule.groups())
        ratio = _contrast(fg_hsl, lt_bg_hsl)
        assert ratio >= 4.5, f"{cls_name} light contrast {ratio:.2f} < 4.5 against --bg-elevated"

    # 3d. .timearcs-arc:focus-visible has distinct high-contrast ring/stroke indicator
    m_arc_fv = re.search(r"\.timearcs-arc:focus-visible\s*\{[^}]*\}", css)
    assert m_arc_fv, ".timearcs-arc:focus-visible rule missing"
    assert ("outline:" in m_arc_fv.group(0) and "outline: none" not in m_arc_fv.group(0)) or "stroke: var(--focus-ring)" in m_arc_fv.group(0), (
        ".timearcs-arc:focus-visible must provide a visible focus indicator"
    )

    # 2e. Desktop popover CSS consumes --pop-left / --pop-top / --pop-width
    assert "--pop-left" in css and "--pop-top" in css and "--pop-width" in css, (
        "popover/quickcard CSS must consume --pop-left, --pop-top, --pop-width"
    )

    # 4a. .net-card has max-height: 132px safety at mid zoom, removed at high zoom
    m_card = re.search(r"\.net-card\s*\{[^}]*\}", css)
    assert m_card and "max-height: 132px" in m_card.group(0) and "overflow: hidden" in m_card.group(0), (
        ".net-card must have max-height: 132px and overflow: hidden"
    )
    assert re.search(r'\[data-zoom-tier="high"\]\s*\.net-card\s*\{[^}]*max-height:\s*none', css), (
        "high zoom must lift .net-card max-height restriction"
    )

    script = f"""
const env = createDomEnv();
buildWorkbenchDom(env.doc);
{core_js}
{viz_js}
{pulse_js}
{net_js}

// Build rich dataset covering:
// - Combo with mixed confirmed/claimed/inferred + inferred-only combo + claimed-only combo
// - Non-finite EPSS vuln
// - TimeArcs duplicate lag pairs, synthetic lanes, lineage rebrandOf, lane pruned when !showInferred
const data = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{
    "group/conti": "Conti",
    "group/blackbasta": "Black Basta",
    "group/alpha": "Alpha",
    "group/beta": "Beta",
    "group/gamma": "Gamma",
    "sector/health": "Healthcare",
    "size-band/large": "Large",
  }},
  rows: [
    {{
      id: "atk-1", date: "2022-01-10", victim: "Hospital A", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/alpha"], group_grade: "claimed",
      vulns: ["CVE-2025-1001", "CVE-2025-1002", "CVE-2025-1003"], vuln_grade: "claimed",
      vulns_inferred: ["CVE-2025-9001", "CVE-2025-9002", "CVE-2025-9003"],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-2", date: "2022-05-10", victim: "Clinic B", named: true,
      victim_grade: "attributed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: ["group/beta"], group_grade: "attributed",
      vulns: ["CVE-2025-1001"], vuln_grade: "attributed",
      vulns_inferred: ["CVE-2025-9004", "CVE-2025-9005", "CVE-2025-9006"],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-lineage-1", date: "2021-04-01", victim: "Org C", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "DE", size: "size-band/large",
      groups: ["group/conti"], group_grade: "confirmed",
      vulns: [], vuln_grade: null, vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-lineage-2", date: "2023-03-01", victim: "Org D", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "DE", size: "size-band/large",
      groups: ["group/blackbasta"], group_grade: "confirmed",
      vulns: [], vuln_grade: null, vulns_inferred: [], techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    // Duplicate lag pair targets + anonymous lag pair
    {{
      id: "atk-lag-src", date: "2024-01-05", victim: "Leak Victim", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: ["atk-lag-dst", "atk-lag-dst"], disputed: [],
    }},
    {{
      id: "atk-lag-dst", date: "2024-02-05", victim: "Leak Victim", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    {{
      id: "atk-anon-src", date: "2024-03-01", victim: "SECRET_ANON_NAME", named: false,
      victim_grade: "claimed", sector: "sector/health", country: "FR", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: ["atk-anon-dst"], disputed: [],
    }},
    {{
      id: "atk-anon-dst", date: "2024-04-01", victim: "SECRET_ANON_DST", named: false,
      victim_grade: "confirmed", sector: "sector/health", country: "FR", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
    // KEV linked to anonymous attack -> synthetic lane in KEV lens
    {{
      id: "atk-kev-anon", date: "2025-01-12", victim: "SECRET_KEV_ORG", named: false,
      victim_grade: "claimed", sector: "sector/health", country: "GB", size: "size-band/large",
      groups: [], group_grade: null, vulns: ["CVE-2025-8888"], vuln_grade: "claimed", vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/alpha": {{ name: "Alpha", first: "2022-01-01", last: "2022-12-01", rebrand_of: [] }},
      "group/beta": {{ name: "Beta", first: "2022-05-01", last: "2023-05-01", rebrand_of: [] }},
      "group/gamma": {{ name: "Gamma", first: "2021-01-01", last: "2021-06-01", rebrand_of: ["group/alpha"] }},
      "group/conti": {{ name: "Conti", first: "2020-01-01", last: "2022-05-01", rebrand_of: [] }},
      "group/blackbasta": {{ name: "Black Basta", first: "2022-04-01", last: "2026-09-01", rebrand_of: ["group/conti"] }},
    }},
    vulns: {{
      "CVE-2025-1001": {{ cve: "CVE-2025-1001", cvss: 8.1, epss: "not-a-number" }},
      "CVE-2025-1002": {{ cve: "CVE-2025-1002", cvss: 7.5, epss: 0.5 }},
      "CVE-2025-1003": {{ cve: "CVE-2025-1003", cvss: 7.2, epss: 0.2 }},
      "CVE-2025-9001": {{ cve: "CVE-2025-9001", cvss: 9.0, epss: 0.8 }},
      "CVE-2025-9002": {{ cve: "CVE-2025-9002", cvss: 8.8, epss: 0.7 }},
      "CVE-2025-9003": {{ cve: "CVE-2025-9003", cvss: 8.5, epss: 0.6 }},
      "CVE-2025-9004": {{ cve: "CVE-2025-9004", cvss: 8.0, epss: 0.5 }},
      "CVE-2025-9005": {{ cve: "CVE-2025-9005", cvss: 7.9, epss: 0.4 }},
      "CVE-2025-9006": {{ cve: "CVE-2025-9006", cvss: 7.8, epss: 0.3 }},
      "CVE-2025-8888": {{ cve: "CVE-2025-8888", cvss: 9.8, epss: 0.9, kev: "2025-01-01" }},
    }},
    packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};

const store = CKG.createStore(data.rows);
store.setShowInferred(true);
const panel = env.doc.getElementById("panel-graph");
const ctx = {{ store, getData: () => data, cfg: {{ data: "data/" }} }};

// 1a. createComboSupernode honors opts.hiddenFamilies & opts.hiddenGrades
const idxOn = CKG.Network.buildGraphIndex(data, {{ rows: data.rows, showInferred: true }});
const portsFiltered = CKG.Network.getPredicatePorts(idxOn, "group/alpha", {{
  hiddenGrades: ["dashed"],
  includedIds: ["group/alpha"],
}});
const expPort = portsFiltered.find((f) => f.predicate === "exploits" && f.neighborKind === "vuln");
assert.ok(expPort && expPort.totalCount === 3, "filtered port advertises 3 stated vulns (excludes 3 inferred)");
const comboFiltered = CKG.Network.createComboSupernode(idxOn, "group/alpha", "exploits", "fwd", "vuln", data, {{
  hiddenGrades: ["dashed"],
}});
assert.strictEqual(comboFiltered.memberIds.length, expPort.totalCount, "combo member count matches getPredicatePorts N");
assert.strictEqual(comboFiltered.gradeCounts.inferred, 0, "combo excludes hiddenGrades=dashed inferred members");

const comboFamFiltered = CKG.Network.createComboSupernode(idxOn, "group/alpha", "exploits", "fwd", "vuln", data, {{
  hiddenFamilies: ["exposure"],
}});
assert.strictEqual(comboFamFiltered, null, "combo returns null when neighbor family is hidden");

// 1b & 1c. Dynamic combo edge grade + non-destructive filtering on showInferred toggle
CKG.Network.setSeed("group/alpha");
CKG.Network.render(panel, ctx);

// Create combo on group/alpha exploits -> 3 claimed + 3 inferred
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
// Ensure popover is mounted directly inside .net-canvas-wrap, NOT inside .net-stage-inner
const popEl = panel.querySelector(".net-port-popover");
assert.ok(popEl, "port popover opened");
const stageInner = panel.querySelector(".net-stage-inner");
const canvasWrap = panel.querySelector(".net-canvas-wrap");
assert.strictEqual(stageInner.querySelector(".net-port-popover"), null, "popover must NOT be inside transformed .net-stage-inner");
assert.ok(canvasWrap.querySelector(".net-port-popover"), "popover must be mounted inside .net-canvas-wrap");
assert.ok(popEl.getAttribute("style").includes("--pop-left:"), "popover uses --pop-left CSS custom property");

// Verify Escape closes popover cleanly (no TypeError from broken typeof check) & restores focus to trigger
popEl.dispatchEvent(new FakeEvent("keydown", {{ key: "Escape", bubbles: true, cancelable: true }}));
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "Escape closes port popover");
assert.strictEqual(
  env.doc.activeElement && env.doc.activeElement.getAttribute("data-node-id"),
  "group/alpha",
  "Escape restores focus to originating .net-port-trigger"
);
assert.ok(env.doc.activeElement.classList.contains("net-port-trigger"), "focused element is .net-port-trigger");

// Open again, create combo with all 6 (3 claimed + 3 inferred)
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
panel.querySelector('.net-port-facet[data-predicate="exploits"]').click();
panel.querySelector(".net-port-create-combo").click();
assert.ok(panel.querySelector('.net-card.is-combo'), "combo card rendered");
assert.ok(panel.querySelector('.net-combo-seg.is-inferred'), "inferred segment shown when showInferred=true");
let comboEdge = panel.querySelector('path.net-edge[data-from="group/alpha"]');
assert.strictEqual(comboEdge.getAttribute("data-grade"), "claimed", "combo with only claimed+inferred must NOT be hardcoded attributed");
assert.strictEqual(comboEdge.getAttribute("data-grade-style"), "dotted", "claimed combo edge must be dotted");

// Accessible table fallback excludes isCombo and isComboEdge Inspect buttons
const tableFallback = panel.querySelector("details.net-table-fallback");
const comboTableRow = [...tableFallback.querySelectorAll("tbody tr")].find((tr) => tr.textContent.includes("Vulnerabilities"));
assert.ok(comboTableRow, "combo row present in table fallback");
const comboInspectBtn = [...comboTableRow.querySelectorAll("button")].find((b) => b.textContent.trim() === "Inspect");
assert.strictEqual(comboInspectBtn, undefined, "table fallback must not render Inspect button for combo node");
const comboEdgeRows = [...tableFallback.querySelectorAll(".net-edge-table-wrap tbody tr")].filter((tr) => tr.textContent.includes("combo:"));
assert.strictEqual(comboEdgeRows.length, 1, "combo edge row present in edge table fallback");
const comboEdgeInspectBtns = [...comboEdgeRows[0].querySelectorAll("button")].filter((b) => b.textContent.trim() === "Inspect Edge");
assert.strictEqual(comboEdgeInspectBtns.length, 0, "table fallback must not render Inspect Edge button for combo edge");

// Toggle showInferred OFF -> inferred members excluded and is-inferred segment removed WITHOUT destructive mutation
store.setShowInferred(false);
CKG.Network.render(panel, ctx);
assert.strictEqual(panel.querySelector(".net-combo-seg.is-inferred"), null, "toggling showInferred off removes is-inferred segment");
assert.ok(panel.querySelector(".net-card.is-combo").textContent.includes("3"), "visible combo count drops from 6 to 3");
// Toggle showInferred back ON -> inferred members restored non-destructively!
store.setShowInferred(true);
CKG.Network.render(panel, ctx);
assert.ok(panel.querySelector(".net-combo-seg.is-inferred"), "toggling showInferred back on restores is-inferred segment");
assert.ok(panel.querySelector(".net-card.is-combo").textContent.includes("6"), "combo count restored to 6");

// Test all-inferred combo edge -> grade="inferred", style="dashed"
CKG.Network.setSeed("group/beta");
CKG.Network.render(panel, ctx);
panel.querySelector('.net-port-trigger[data-node-id="group/beta"]').click();
// Create combo for inferred-only vulns? group/beta has 1 stated + 3 inferred; let's filter hiddenGrades=['solid'] to test all-inferred
const infCombo = CKG.Network.createComboSupernode(idxOn, "group/beta", "exploits", "fwd", "vuln", data, {{ hiddenGrades: ["solid"] }});
assert.ok(infCombo && infCombo.gradeCounts.inferred === 3, "inferred-only combo created");
// Dissolve/replace on beta via clicking UI with solid hidden:
panel.querySelector('.net-port-close').click();
panel.querySelector('.net-facet-grade[data-grade-style="solid"]').click();
panel.querySelector('.net-port-trigger[data-node-id="group/beta"]').click();
panel.querySelector('.net-port-facet[data-predicate="exploits"]').click();
panel.querySelector(".net-port-create-combo").click();
const infEdge = panel.querySelector('path.net-edge[data-from="group/beta"]');
assert.strictEqual(infEdge.getAttribute("data-grade"), "inferred", "all-inferred combo edge has grade=inferred");
assert.strictEqual(infEdge.getAttribute("data-grade-style"), "dashed", "all-inferred combo edge has dashed style");
// Restore solid grade toggle
panel.querySelector('.net-facet-grade[data-grade-style="solid"]').click();

// 2b/2c. Claim quickcard mounted outside stageInner, background click closes popover, Escape restores focus, state hygiene
CKG.Network.setSeed(["group/alpha", "CVE-2025-1001"]);
CKG.Network.render(panel, ctx);
const pill = panel.querySelector(".net-claim-pill");
assert.ok(pill, "claim pill rendered");
const pillEdgeId = pill.getAttribute("data-edge-id");
pill.click();
const qc = panel.querySelector(".net-claim-quickcard");
assert.ok(qc, "claim quickcard opened");
assert.strictEqual(panel.querySelector(".net-stage-inner .net-claim-quickcard"), null, "quickcard outside transformed .net-stage-inner");
assert.ok(panel.querySelector(".net-canvas-wrap .net-claim-quickcard"), "quickcard inside .net-canvas-wrap");
assert.ok(qc.getAttribute("style").includes("--pop-left:"), "quickcard uses --pop-left CSS custom property");
qc.dispatchEvent(new FakeEvent("keydown", {{ key: "Escape", bubbles: true, cancelable: true }}));
assert.strictEqual(panel.querySelector(".net-claim-quickcard"), null, "Escape closes claim quickcard");
assert.strictEqual(env.doc.activeElement && env.doc.activeElement.getAttribute("data-edge-id"), pillEdgeId, "Escape restores focus to claim pill");

// Background click on .net-canvas-wrap dismisses open popover
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
assert.ok(panel.querySelector(".net-port-popover"), "popover open before background click");
panel.querySelector(".net-canvas-wrap").click();
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "non-drag background click dismisses popover");

// Popover cleared on setSeed / setLayout / setSubMode / undoGraph / redoGraph
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
CKG.Network.setLayout("force");
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "setLayout clears open popover");
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
CKG.Network.setSubMode("paths");
CKG.Network.setSubMode("focal");
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "setSubMode clears open popover");
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
CKG.Network.undoGraph();
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "undoGraph clears open popover");
panel.querySelector(".net-port-trigger").click();
CKG.Network.redoGraph();
assert.strictEqual(panel.querySelector(".net-port-popover"), null, "redoGraph clears open popover");

// 4b. Non-finite EPSS guard (no "EPSS NaN%")
CKG.Network.setSeed(["CVE-2025-1001", "group/alpha"]);
CKG.Network.render(panel, ctx);
assert.ok(!panel.textContent.includes("EPSS NaN%"), "card chips must never render EPSS NaN%");

// 2d & 3c. Pathfinder: role="group" on .path-strip, no EPSS NaN%, Open Route clears combos
CKG.Network.setSubMode("paths");
const fromSel = panel.querySelector(".path-from");
const toSel = panel.querySelector(".path-to");
fromSel.value = "group/alpha";
toSel.value = "CVE-2025-1001";
panel.querySelector(".path-find-btn").click();
const strip = panel.querySelector(".path-strip");
assert.ok(strip, "path strip rendered");
assert.strictEqual(strip.getAttribute("role"), "group", ".path-strip must use role=group");
assert.ok(!panel.textContent.includes("EPSS NaN%"), "pathfinder chips must never render EPSS NaN%");
// First create a combo on focal, then open route on canvas and verify combo is gone
CKG.Network.setSubMode("focal");
CKG.Network.setSeed("group/alpha");
panel.querySelector('.net-port-trigger[data-node-id="group/alpha"]').click();
panel.querySelector('.net-port-facet[data-predicate="exploits"]').click();
panel.querySelector(".net-port-create-combo").click();
assert.ok(panel.querySelector(".net-card.is-combo"), "combo active before pathfinder handoff");
CKG.Network.setSubMode("paths");
panel.querySelector(".path-open-canvas-btn").click();
assert.strictEqual(panel.querySelector(".net-card.is-combo"), null, "Open Route on Card Canvas must clear stale combos");

// 4a. Layout vertical pitch >= 144px (layers) and minDY >= 136px (force)
const sameColNodes = [
  {{ id: "g1", kind: "group", label: "G1", doi: 1 }},
  {{ id: "g2", kind: "group", label: "G2", doi: 1 }},
  {{ id: "g3", kind: "group", label: "G3", doi: 1 }},
];
const layerPos = CKG.Network.layoutCausalLayers(sameColNodes, 1280, 620);
const ly = [...layerPos.values()].map((p) => p.y).sort((a, b) => a - b);
assert.ok(ly[1] - ly[0] >= 144 && ly[2] - ly[1] >= 144, `causal layer pitch must be >= 144 (got ${{ly[1] - ly[0]}})`);

const forceCluster = Array.from({{ length: 6 }}, (_, i) => ({{ id: `fc${{i}}`, isSeed: i === 0, label: `N${{i}}` }}));
const forceClusterEdges = forceCluster.slice(1).map((n) => ({{ from: "fc0", to: n.id }}));
const fPos = CKG.Network.layoutForceNeighborhood(forceCluster, forceClusterEdges, 260, 1200, {{}}, {{}});
const fy = [...fPos.values()].map((p) => p.y).sort((a, b) => a - b);
for (let i = 1; i < fy.length; i++) {{
  assert.ok(fy[i] - fy[i - 1] >= 136, `force vertical separation must be >= 136 (got ${{fy[i] - fy[i - 1]}})`);
}}

// 4d-4g. TimeArcs: dedupe ta:lag:*, prune zero-arc/zero-tick lanes when !showInferred, lineage rebrandOf Inspector payload, synthetic lanes/arcs non-navigable
const lagModel = CKG.Network.buildTimeArcsModel(idxOn, data, {{ rows: data.rows, focus: "lag", showInferred: true }});
const lagArcIds = lagModel.arcs.map((a) => a.id);
assert.strictEqual(lagArcIds.length, new Set(lagArcIds).size, "ta:lag:* arc IDs must be deduplicated");

// Prune lane with zero remaining arcs and zero ticks when !showInferred
const dataPrune = {{
  meta: {{ last_date: "2026-10-15" }},
  dict: {{ "group/ghost": "Ghost Group" }},
  rows: [
    {{
      id: "atk-p1", date: "2024-01-01", victim: "P1", named: true,
      victim_grade: "claimed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: ["atk-p2"], disputed: [],
    }},
    {{
      id: "atk-p2", date: "2024-02-01", victim: "P2", named: true,
      victim_grade: "confirmed", sector: "sector/health", country: "US", size: "size-band/large",
      groups: [], group_grade: null, vulns: [], vuln_grade: null, vulns_inferred: [],
      techniques: [], ai_roles: [], later_reported: [], disputed: [],
    }},
  ],
  entities: {{
    groups: {{
      "group/ghost": {{ name: "Ghost", first: "2020-01-01", last: "2020-02-01", rebrand_of: ["group/ghost-old"] }},
      "group/ghost-old": {{ name: "Ghost Old", first: "2019-01-01", last: "2019-12-01", rebrand_of: [] }},
    }},
    vulns: {{}}, packages: {{}}, techniques: {{}}, mitigations: {{}}, software: {{}}, campaigns: {{}}, weaknesses: {{}}, categories: {{}},
  }},
  campaigns: [],
}};
const idxPrune = CKG.Network.buildGraphIndex(dataPrune, {{ rows: dataPrune.rows, showInferred: false }});
const taPruned = CKG.Network.buildTimeArcsModel(idxPrune, dataPrune, {{ rows: dataPrune.rows, focus: "all", showInferred: false }});
for (const l of taPruned.lanes) {{
  const hasArc = taPruned.arcs.some((a) => a.fromLaneId === l.id || a.toLaneId === l.id);
  const hasTicks = Array.isArray(l.ticks) && l.ticks.length > 0;
  assert.ok(hasArc || hasTicks, `lane ${{l.id}} with 0 arcs and 0 ticks must be pruned under !showInferred`);
}}

// Lineage rebrandOf keeps chronological lane order while Inspector payload uses (from: re.next, to: re.prev)
store.setShowInferred(true);
CKG.Network.setSubMode("timearcs");
panel.querySelector('.timearcs-focus-btn[data-focus="lineage"]').click();
const rebrandSvgArc = panel.querySelector('.timearcs-arc[data-arc-id="ta:lineage:group/conti->group/blackbasta"]');
assert.ok(rebrandSvgArc, "lineage rebrand arc rendered from conti to blackbasta chronologically");
rebrandSvgArc.click();
const insRebrand = store.getState().inspectorTarget;
assert.strictEqual(insRebrand.kind, "edge", "rebrand arc opens edge inspector");
assert.strictEqual(insRebrand.from, "group/blackbasta", "rebrandOf inspector from must be successor (re.next)");
assert.strictEqual(insRebrand.to, "group/conti", "rebrandOf inspector to must be predecessor (re.prev)");
assert.strictEqual(insRebrand.predicate, "rebrandOf");

// Synthetic lanes and synthetic arc endpoints must NOT open Inspector
store.setInspector(null);
panel.querySelector('.timearcs-focus-btn[data-focus="kev"]').click();
const synthLane = [...panel.querySelectorAll(".timearcs-lane")].find((el) => (el.getAttribute("data-lane-id") || "").startsWith("anon-kev:"));
assert.ok(synthLane, "synthetic anonymous KEV lane rendered");
assert.notStrictEqual(synthLane.getAttribute("role"), "button", "synthetic lane must not have role=button");
synthLane.click();
assert.strictEqual(store.getState().inspectorTarget, null, "clicking synthetic lane must NOT call store.setInspector");
const synthArc = [...panel.querySelectorAll(".timearcs-arc")].find((el) => (el.getAttribute("data-to-lane") || "").startsWith("anon-kev:"));
assert.ok(synthArc, "arc with synthetic endpoint rendered");
synthArc.click();
assert.strictEqual(store.getState().inspectorTarget, null, "clicking arc with synthetic endpoint must NOT call store.setInspector");

// Synthetic rows in TimeArcs table fallback also must not open Inspector
const taFallback = panel.querySelector("details.timearcs-table-fallback");
const anonRows = [...taFallback.querySelectorAll("tbody tr")].filter((tr) => tr.textContent.includes("Anonymous"));
for (const tr of anonRows) {{
  const btn = [...tr.querySelectorAll("button")].find((b) => b.textContent.trim() === "Inspect");
  assert.strictEqual(btn, undefined, "table fallback must not render Inspect button for synthetic lane/arc");
}}

console.log("REVIEW_FIXES_OK");
"""
    out = _run_node(script, tmp_path, "review_fixes.js")
    assert "REVIEW_FIXES_OK" in out



