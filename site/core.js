// Core runtime for the clean-slate Cyberattacks KG investigative workbench.
// Zero build step, zero external dependencies, pure DOM node construction (never HTML string injection).
// Exposes window.CKG as the single shared namespace for mode and inspector modules.
(function (root) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const GRADES = Object.freeze(["confirmed", "attributed", "claimed", "speculative", "inferred"]);
  const FLOOR_OPTIONS = Object.freeze(["confirmed", "attributed", "claimed", "all"]);
  const DEFAULT_FLOOR = "claimed";
  const DEFAULT_CLAIM_SHARDS = 64;
  const MAX_PINS = 12;
  const MAX_UNDO = 30;
  const FACET_KEYS = Object.freeze([
    "region",
    "country",
    "sector",
    "group",
    "type",
    "entry",
    "vuln",
    "ai_role",
    "source_kind",
  ]);
  const FLAG_KEYS = Object.freeze(["namedOnly", "disputedOnly", "confirmedLeakOnly"]);

  // UN M49 regional groupings aligned with site/methods.html (Europe includes CY, TR, GE, AM, AZ;
  // Iran is grouped with Middle East and Africa).
  const REGION_NAMES = Object.freeze({
    europe: "Europe",
    "north-america": "North America",
    "latin-america": "Latin America",
    "asia-pacific": "Asia-Pacific",
    "middle-east-africa": "Middle East and Africa",
  });

  const TAXONOMY_REGIONS = Object.freeze({
    europe: "AD AL AM AT AX AZ BA BE BG BY CH CY CZ DE DK EE ES FI FO FR GB GE GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM TR UA VA XK".split(" "),
    "north-america": "BM CA GL PM US".split(" "),
    "latin-america": "AG AI AR AW BB BL BO BQ BR BS BZ CL CO CR CU CW DM DO EC FK GD GF GP GT GY HN HT JM KN KY LC MF MQ MS MX NI PA PE PR PY SR SV SX TC TT UY VC VE VG VI".split(" "),
    "asia-pacific": "AF AS AU BD BN BT CC CK CN CX FJ FM GU HK ID IN IO JP KG KH KI KP KR KZ LA LK MH MM MN MO MP MV MY NC NF NP NR NU NZ PF PG PH PK PN PW SB SG TH TJ TK TL TM TO TV TW UM UZ VN VU WF WS".split(" "),
    "middle-east-africa": "AE AO BF BH BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW IL IQ IR JO KE KM KW LB LR LS LY MA MG ML MR MU MW MZ NA NE NG OM PS QA RE RW SA SC SD SH SL SN SO SS ST SY SZ TD TG TN TZ UG YE YT ZA ZM ZW".split(" "),
  });

  const _COUNTRY_TO_REGION = new Map();
  for (const [region, codes] of Object.entries(TAXONOMY_REGIONS)) {
    for (const code of codes) _COUNTRY_TO_REGION.set(code, region);
  }

  const ACRONYMS = new Set([
    "AI", "API", "CI", "CD", "CVE", "CWE", "DNS", "EPSS", "HHS", "HTTP",
    "HTTPS", "IT", "KEV", "LLM", "MCP", "ML", "OS", "OSV", "RDP", "SQL",
    "SSH", "TLS", "US", "UK", "EU", "VPN",
  ]);

  const fmt = new Intl.NumberFormat("en");
  const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
  const _countryNames = (() => {
    try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch { return null; }
  })();

  // ------------------------------------------------------------------ Safe DOM & text helpers

  function escText(value) {
    return value == null ? "" : String(value);
  }

  function _applyAttrs(node, attrs) {
    if (!attrs) return;
    for (const [key, val] of Object.entries(attrs)) {
      if (val == null || val === false) continue;
      if (key === "text") {
        node.textContent = escText(val);
      } else if (key === "class" || key === "className") {
        node.setAttribute("class", String(val));
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv != null && dv !== false) node.dataset[dk] = String(dv);
        }
      } else if (key === "style" && typeof val === "object") {
        for (const [sk, sv] of Object.entries(val)) {
          if (sv != null) node.style.setProperty(sk, String(sv));
        }
      } else if (key === "hidden" || key === "disabled" || key === "checked" || key === "selected") {
        if (val) node.setAttribute(key, "");
        if (key in node) node[key] = Boolean(val);
      } else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else {
        node.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }

  function _appendChildren(node, children) {
    for (const child of children) {
      if (child == null || child === false || child === true) continue;
      if (Array.isArray(child)) {
        _appendChildren(node, child);
      } else if (typeof Node !== "undefined" && child instanceof Node) {
        node.appendChild(child);
      } else {
        node.appendChild(document.createTextNode(escText(child)));
      }
    }
  }

  function svgEl(tag, attrs, ...children) {
    const cleanTag = tag.startsWith("svg:") ? tag.slice(4) : tag;
    const node = document.createElementNS(SVG_NS, cleanTag);
    _applyAttrs(node, attrs);
    _appendChildren(node, children);
    return node;
  }

  function el(tag, attrs, ...children) {
    if (tag.startsWith("svg:")) return svgEl(tag.slice(4), attrs, ...children);
    const node = document.createElement(tag);
    _applyAttrs(node, attrs);
    _appendChildren(node, children);
    return node;
  }

  // Strict http:/https: external link allowlist; rejects .onion, .i2p, javascript:, data:, etc.
  function safeUrl(raw) {
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
      const host = (parsed.hostname || "").toLowerCase().replace(/\.+$/, "");
      if (!host) return null;
      if (host === "onion" || host.endsWith(".onion") || host.includes(".onion.")) return null;
      if (host === "i2p" || host.endsWith(".i2p") || host.includes(".i2p.")) return null;
      return parsed.href;
    } catch {
      return null;
    }
  }

  // Endpoint allowlist: single-slash relative path or safeUrl(); rejects //, .onion, .i2p, javascript:, data:.
  function safeEndpointUrl(raw) {
    if (typeof raw !== "string") return null;
    const str = raw.trim();
    if (!str) return null;
    if (str.startsWith("/")) {
      if (str.startsWith("//")) return null;
      if (/\.(onion|i2p)(\/|$|\?|#)/i.test(str)) return null;
      return str;
    }
    return safeUrl(str);
  }

  function safeLogoUrl(path, cfg) {
    if (typeof path !== "string") return null;
    if (!/^logos\/(?:[0-9a-f]{2}\/)?[\w.-]+$/.test(path)) return null;
    const base = (cfg && cfg.logos) || "";
    return base + path;
  }

  // ------------------------------------------------------------------ Codecs, hash & CSV

  // Decodes attacks.json Format 2 (src/cyberkg/views.py:encode) preserving all 33 columns and `dict`.
  function decodeAttacks(payload) {
    if (!payload || typeof payload !== "object") {
      throw new Error("Invalid attacks payload");
    }
    const n = Number(payload.n || 0);
    const dict = payload.dict && typeof payload.dict === "object" ? payload.dict : {};
    if (payload.format === 2 && payload.columns && typeof payload.columns === "object") {
      const entries = Object.entries(payload.columns);
      const decoders = entries.map(([col, spec]) => {
        if ("c" in spec) return [col, () => spec.c];
        if ("v" in spec) return [col, (k) => spec.v[spec.i[k]]];
        if (spec.prefix) return [col, (k) => spec.prefix + spec.a[k]];
        return [col, (k) => spec.a[k]];
      });
      const rows = new Array(n);
      for (let k = 0; k < n; k++) {
        const row = {};
        for (let j = 0; j < decoders.length; j++) {
          row[decoders[j][0]] = decoders[j][1](k);
        }
        rows[k] = row;
      }
      return { format: 2, n, rows, dict };
    }
    if (Array.isArray(payload.rows)) {
      return { format: payload.format || 1, n: payload.rows.length, rows: payload.rows, dict };
    }
    throw new Error("Unsupported attacks payload format");
  }

  // Deterministic 2-hex shard key (FNV-1a 32-bit mod shardCount), matching src/cyberkg/views.py:claim_shard.
  function claimShard(shortId, shardCount = DEFAULT_CLAIM_SHARDS) {
    const bytes = new TextEncoder().encode(String(shortId));
    let h = 2166136261 >>> 0;
    for (let i = 0; i < bytes.length; i++) {
      h = Math.imul(h ^ bytes[i], 16777619) >>> 0;
    }
    return (h % shardCount).toString(16).padStart(2, "0");
  }

  const _CSV_FORMULA_RE = /^\s*[=+\-@\t\r]/;

  function _csvCell(value) {
    let text = value == null ? "" : String(value);
    if (_CSV_FORMULA_RE.test(text)) {
      text = "'" + text;
    }
    if (/[",\n\r]/.test(text)) {
      return '"' + text.replace(/"/g, '""') + '"';
    }
    return text;
  }

  // RFC 4180 CSV serializer with spreadsheet formula-injection neutralization.
  function toCsv(headers, rows) {
    const lines = [headers.map(_csvCell).join(",")];
    for (const row of rows) {
      lines.push(row.map(_csvCell).join(","));
    }
    return lines.join("\r\n");
  }

  // Unpadded RFC 4648 §5 base64url JSON codec (UTF-8 safe).
  function encodeFragmentObj(obj) {
    const json = JSON.stringify(obj);
    const bytes = new TextEncoder().encode(json);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    const b64 = typeof btoa === "function"
      ? btoa(binary)
      : Buffer.from(bytes).toString("base64");
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeFragmentObj(str) {
    if (typeof str !== "string" || !str.length) return null;
    if (!/^[A-Za-z0-9\-_]+$/.test(str)) return null;
    try {
      const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
      let bytes;
      if (typeof atob === "function") {
        const binary = atob(padded);
        bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      } else {
        bytes = new Uint8Array(Buffer.from(padded, "base64"));
      }
      return JSON.parse(new TextDecoder("utf-8").decode(bytes));
    } catch {
      return null;
    }
  }

  // ------------------------------------------------------------------ Taxonomy & labels

  function gradeRank(grade) {
    const idx = GRADES.indexOf(grade);
    return idx >= 0 ? idx : Infinity;
  }

  function regionOf(countryCode) {
    if (!countryCode || typeof countryCode !== "string") return null;
    return _COUNTRY_TO_REGION.get(countryCode.trim().toUpperCase()) || null;
  }

  function countryName(code) {
    if (!code) return "Unknown";
    const upper = String(code).trim().toUpperCase();
    if (_countryNames && /^[A-Z]{2}$/.test(upper)) {
      try { return _countryNames.of(upper) || upper; } catch { return upper; }
    }
    return upper;
  }

  function labelOf(key, dict) {
    if (key == null || key === "") return "Unknown";
    const k = String(key);
    if (dict && Object.prototype.hasOwnProperty.call(dict, k) && dict[k] != null) {
      const entry = dict[k];
      if (typeof entry === "object") {
        if (entry.name) return String(entry.name);
      } else if (entry) {
        return String(entry);
      }
    }
    if (Object.prototype.hasOwnProperty.call(REGION_NAMES, k)) return REGION_NAMES[k];
    const stripped = k.includes("/") ? k.slice(k.indexOf("/") + 1) : k;
    return stripped
      .replace(/[-_]+/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .split(" ")
      .map((word) => {
        const up = word.toUpperCase();
        if (ACRONYMS.has(up)) return up;
        return word ? word[0].toUpperCase() + word.slice(1) : "";
      })
      .join(" ");
  }

  const _GRADE_GLYPHS = Object.freeze({
    confirmed: "●",
    attributed: "◐",
    claimed: "○",
    speculative: "?",
    inferred: "◇",
  });

  function gradeGlyph(grade) {
    const k = String(grade || "").toLowerCase();
    return Object.prototype.hasOwnProperty.call(_GRADE_GLYPHS, k) ? _GRADE_GLYPHS[k] : "○";
  }

  function monthEndDate(ym) {
    const m = /^(\d{4})-(\d{2})$/.exec(String(ym || "").trim());
    if (!m) return null;
    const year = Number(m[1]);
    const month = Number(m[2]);
    if (month < 1 || month > 12) return null;
    const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
    return `${m[1]}-${m[2]}-${String(lastDay).padStart(2, "0")}`;
  }

  function victimDisplay(row, dict) {
    if (row && row.named && row.victim) return String(row.victim);
    const parts = [
      row && row.sector ? labelOf(row.sector, dict) : "Unknown sector",
      row && row.country ? countryName(row.country) : "Unknown country",
      row && row.size ? labelOf(row.size, dict) : "Unknown size",
    ];
    return `Anonymous victim · ${parts.join(" · ")}`;
  }

  function pct(part, total) {
    return total ? Math.round((100 * part) / total) + "%" : "–";
  }

  function median(values) {
    const nums = values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
    if (!nums.length) return null;
    const mid = nums.length >> 1;
    return nums.length % 2 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
  }

  function daysBetween(startIso, endIso) {
    const a = Date.parse(startIso);
    const b = Date.parse(endIso);
    if (Number.isNaN(a) || Number.isNaN(b)) return null;
    return Math.round((b - a) / 86400000);
  }

  // ------------------------------------------------------------------ Data & claim loaders

  const _claimShardCache = new Map();
  let _entityClaimsPromise = null;
  let _lastConfig = null;
  let _lastMeta = null;

  function _dataBase(cfg) {
    const raw = (cfg && cfg.data) || "data/";
    return raw.endsWith("/") ? raw : raw + "/";
  }

  function _unpackClaim(c, sources) {
    const src = (sources && sources[c.s]) || {};
    return {
      p: c.p,
      o: c.o,
      oname: c.oname || null,
      grade: c.g,
      speaker: c.sp || null,
      srcname: src.name || c.s,
      sourceKind: src.kind || null,
      url: safeUrl(c.r || src.url || ""),
      quote: c.q || null,
      date: c.d || null,
      rule: c.rule || null,
    };
  }

  async function _fetchJson(url, optional = false) {
    const res = await fetch(url);
    if (!res.ok) {
      if (optional) return null;
      throw new Error(`Failed to fetch ${url} (${res.status})`);
    }
    return res.json();
  }

  async function loadData(cfg) {
    const effective = Object.assign(
      { data: "data/", logos: "", sparql: "/sparql", ask: "/api/ask", me: "/api/me", login: "/login" },
      root.CYBERKG || {},
      cfg || {}
    );
    effective.sparql = safeEndpointUrl(effective.sparql) || "/sparql";
    effective.login = safeEndpointUrl(effective.login) || "/login";
    _lastConfig = effective;
    const base = _dataBase(effective);
    const [meta, attacksPayload, entities, campaigns, world] = await Promise.all([
      _fetchJson(base + "meta.json"),
      _fetchJson(base + "attacks.json"),
      _fetchJson(base + "entities.json", true),
      _fetchJson(base + "campaigns.json", true),
      _fetchJson("world.json", true),
    ]);
    _lastMeta = meta;
    const decoded = decodeAttacks(attacksPayload);
    return {
      cfg: effective,
      meta,
      rows: decoded.rows,
      dict: decoded.dict,
      entities: entities || {},
      campaigns: campaigns || [],
      world: world || null,
    };
  }

  async function loadAttackClaims(shortId, cfg, meta) {
    const effectiveCfg = cfg || _lastConfig || root.CYBERKG || {};
    const effectiveMeta = meta || _lastMeta || {};
    const shardCount = effectiveMeta.claim_shards || DEFAULT_CLAIM_SHARDS;
    const shardKey = claimShard(shortId, shardCount);
    if (!_claimShardCache.has(shardKey)) {
      const url = `${_dataBase(effectiveCfg)}claims/${shardKey}.json`;
      _claimShardCache.set(shardKey, _fetchJson(url, true));
    }
    const shard = await _claimShardCache.get(shardKey);
    if (!shard) return [];
    const items = (shard.attacks && shard.attacks[shortId]) || [];
    return items.map((c) => _unpackClaim(c, shard.sources));
  }

  async function loadEntityClaims(cfg) {
    if (!_entityClaimsPromise) {
      const effectiveCfg = cfg || _lastConfig || root.CYBERKG || {};
      _entityClaimsPromise = _fetchJson(`${_dataBase(effectiveCfg)}claims/entities.json`, true);
    }
    return _entityClaimsPromise;
  }

  function resetCaches() {
    _claimShardCache.clear();
    _entityClaimsPromise = null;
  }

  // ------------------------------------------------------------------ Live announcer & Theme

  function announce(message, doc = document) {
    const node = doc.getElementById("status-live");
    if (node) node.textContent = escText(message);
  }

  const THEME_STORAGE_KEY = "ckg-theme";

  function _readStoredTheme() {
    try {
      const v = localStorage.getItem(THEME_STORAGE_KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch {
      return null;
    }
  }

  function _saveStoredTheme(theme) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Storage unavailable (private browsing / sandbox).
    }
  }

  function initTheme(doc = document) {
    const btn = doc.getElementById("theme-toggle");
    const apply = (theme, persist = false) => {
      const next = theme === "light" ? "light" : "dark";
      doc.documentElement.setAttribute("data-theme", next);
      if (btn) {
        const isLight = next === "light";
        btn.setAttribute("aria-pressed", String(isLight));
        btn.setAttribute("aria-label", isLight ? "Switch to dark theme" : "Switch to light theme");
        btn.textContent = isLight ? "Dark" : "Light";
      }
      if (persist) _saveStoredTheme(next);
    };
    const initial = _readStoredTheme() || "dark";
    apply(initial, false);
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = doc.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
        apply(cur === "light" ? "dark" : "light", true);
      });
    }
    return {
      get: () => (doc.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark"),
      set: (theme) => apply(theme, true),
    };
  }

  // ------------------------------------------------------------------ Manual-activation APG Tabs

  function initTabs(doc = document, onActivate = null) {
    const tabs = [...doc.querySelectorAll('[role="tab"][data-mode]')];
    const panels = new Map();
    for (const tab of tabs) {
      const ctrl = tab.getAttribute("aria-controls");
      if (ctrl) panels.set(tab.dataset.mode, doc.getElementById(ctrl));
    }

    const activate = (mode, { notify = true, focus = false } = {}) => {
      let targetTab = tabs.find((t) => t.dataset.mode === mode) || tabs[0];
      if (!targetTab) return;
      const activeMode = targetTab.dataset.mode;
      for (const tab of tabs) {
        const selected = tab === targetTab;
        tab.setAttribute("aria-selected", String(selected));
        tab.setAttribute("tabindex", selected ? "0" : "-1");
        const panel = panels.get(tab.dataset.mode);
        if (panel) panel.hidden = !selected;
      }
      if (focus) targetTab.focus();
      if (notify && typeof onActivate === "function") onActivate(activeMode);
    };

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activate(tab.dataset.mode, { notify: true }));
      tab.addEventListener("keydown", (evt) => {
        if (evt.key === "ArrowRight") {
          evt.preventDefault();
          tabs[(idx + 1) % tabs.length].focus();
        } else if (evt.key === "ArrowLeft") {
          evt.preventDefault();
          tabs[(idx - 1 + tabs.length) % tabs.length].focus();
        } else if (evt.key === "Home") {
          evt.preventDefault();
          tabs[0].focus();
        } else if (evt.key === "End") {
          evt.preventDefault();
          tabs[tabs.length - 1].focus();
        } else if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          activate(tab.dataset.mode, { notify: true });
        }
      });
    });

    return { activate, tabs };
  }

  // ------------------------------------------------------------------ Reactive WorkbenchStore

  const VALID_MODES = Object.freeze(["pulse", "defend", "graph", "query"]);

  function _emptyFacets() {
    const out = {};
    for (const k of FACET_KEYS) out[k] = [];
    return out;
  }

  function _emptyFlags() {
    return { namedOnly: false, disputedOnly: false, confirmedLeakOnly: false };
  }

  function _cloneScope(state) {
    const facets = {};
    for (const k of FACET_KEYS) facets[k] = [...(state.facets[k] || [])];
    return {
      floor: state.floor,
      showInferred: state.showInferred,
      from: state.from,
      to: state.to,
      facets,
      flags: Object.assign({}, state.flags),
    };
  }

  function _dateKey(val) {
    return typeof val === "string" ? val.trim() : "";
  }

  function _matchesFloor(row, floor) {
    if (floor === "all") return true;
    const rank = gradeRank(row && row.victim_grade);
    if (floor === "confirmed") return rank <= 0;
    if (floor === "attributed") return rank <= 1;
    return rank <= 2; // claimed default
  }

  function _rowFacetValues(row, key, showInferred) {
    switch (key) {
      case "region": {
        const reg = regionOf(row.country);
        return reg ? [reg] : [];
      }
      case "country":
        return row.country ? [row.country] : [];
      case "sector":
        return row.sector ? [row.sector] : [];
      case "group":
        return Array.isArray(row.groups) ? row.groups : [];
      case "type":
        return Array.isArray(row.types) ? row.types : [];
      case "entry":
        return Array.isArray(row.entry) ? row.entry : [];
      case "vuln": {
        const stated = Array.isArray(row.vulns) ? row.vulns : [];
        if (showInferred && Array.isArray(row.vulns_inferred) && row.vulns_inferred.length) {
          return stated.concat(row.vulns_inferred);
        }
        return stated;
      }
      case "ai_role":
        return Array.isArray(row.ai_roles) ? row.ai_roles : [];
      case "source_kind":
        return Array.isArray(row.source_kinds) ? row.source_kinds : [];
      default:
        return [];
    }
  }

  function _matchesNonFloor(row, state) {
    const d = _dateKey(row.date);
    if (state.from) {
      const lo = state.from.length === 7 ? state.from + "-01" : state.from;
      if (!d || d < lo) return false;
    }
    if (state.to) {
      const hi = state.to.length === 7 ? state.to + "-31" : state.to;
      if (!d || d > hi) return false;
    }
    if (state.flags.namedOnly && !row.named) return false;
    if (state.flags.disputedOnly && !(Array.isArray(row.disputed) && row.disputed.length > 0)) return false;
    if (state.flags.confirmedLeakOnly && !(Array.isArray(row.later_reported) && row.later_reported.length > 0)) return false;

    for (const key of FACET_KEYS) {
      const wanted = state.facets[key];
      if (!wanted || !wanted.length) continue;
      const vals = _rowFacetValues(row, key, state.showInferred);
      let matched = false;
      for (let i = 0; i < wanted.length; i++) {
        if (vals.includes(wanted[i])) { matched = true; break; }
      }
      if (!matched) return false;
    }
    return true;
  }

  function createStore(initialRows = []) {
    let rows = Array.isArray(initialRows) ? initialRows : [];
    const listeners = new Set();
    let undoStack = [];

    const state = {
      mode: "pulse",
      subview: null,
      floor: DEFAULT_FLOOR,
      showInferred: false,
      from: null,
      to: null,
      facets: _emptyFacets(),
      flags: _emptyFlags(),
      inspectorTarget: null,
      pins: [],
      extra: {},
    };

    const emit = (reason = "change") => {
      const snap = getState();
      for (const fn of [...listeners]) fn(snap, { reason, undoDepth: undoStack.length });
    };

    const pushUndo = () => {
      undoStack.push(_cloneScope(state));
      if (undoStack.length > MAX_UNDO) undoStack = undoStack.slice(undoStack.length - MAX_UNDO);
    };

    const getState = () => ({
      mode: state.mode,
      subview: state.subview,
      floor: state.floor,
      showInferred: state.showInferred,
      from: state.from,
      to: state.to,
      facets: Object.fromEntries(FACET_KEYS.map((k) => [k, [...state.facets[k]]])),
      flags: Object.assign({}, state.flags),
      inspectorTarget: state.inspectorTarget ? Object.assign({}, state.inspectorTarget) : null,
      pins: state.pins.map((p) => Object.assign({}, p)),
      extra: Object.assign({}, state.extra),
    });

    const setRows = (nextRows) => {
      rows = Array.isArray(nextRows) ? nextRows : [];
      emit("rows");
    };

    const getRows = () => rows;

    const filterRows = () => rows.filter((r) => _matchesNonFloor(r, state) && _matchesFloor(r, state.floor));

    const countsByFloor = () => {
      const counts = { confirmed: 0, attributed: 0, claimed: 0, all: 0 };
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        if (!_matchesNonFloor(row, state)) continue;
        counts.all++;
        const rank = gradeRank(row.victim_grade);
        if (rank <= 2) counts.claimed++;
        if (rank <= 1) counts.attributed++;
        if (rank <= 0) counts.confirmed++;
      }
      return counts;
    };

    const setMode = (mode, subview = null) => {
      const next = VALID_MODES.includes(mode) ? mode : "pulse";
      state.mode = next;
      state.subview = subview || null;
      emit("mode");
    };

    const setFloor = (floor) => {
      const next = FLOOR_OPTIONS.includes(floor) ? floor : DEFAULT_FLOOR;
      if (state.floor === next) return;
      pushUndo();
      state.floor = next;
      emit("floor");
    };

    const setShowInferred = (flag) => {
      const next = Boolean(flag);
      if (state.showInferred === next) return;
      pushUndo();
      state.showInferred = next;
      emit("inferred");
    };

    const setDateRange = (from, to) => {
      const nf = from ? String(from).trim() : null;
      const nt = to ? String(to).trim() : null;
      if (state.from === nf && state.to === nt) return;
      pushUndo();
      state.from = nf;
      state.to = nt;
      emit("date");
    };

    const setFacet = (key, values) => {
      if (!FACET_KEYS.includes(key)) return;
      pushUndo();
      state.facets[key] = Array.isArray(values)
        ? [...new Set(values.filter((v) => v != null && v !== "").map(String))]
        : [];
      emit("facet");
    };

    const toggleFacet = (key, value) => {
      if (!FACET_KEYS.includes(key) || value == null || value === "") return;
      const val = String(value);
      pushUndo();
      const list = state.facets[key];
      const idx = list.indexOf(val);
      if (idx >= 0) list.splice(idx, 1);
      else list.push(val);
      emit("facet");
    };

    const removeFacet = (key, value) => {
      if (!FACET_KEYS.includes(key)) return;
      const val = String(value);
      const list = state.facets[key];
      const idx = list.indexOf(val);
      if (idx < 0) return;
      pushUndo();
      list.splice(idx, 1);
      emit("facet");
    };

    const setFacetsBatch = (patch) => {
      if (!patch || typeof patch !== "object" || Array.isArray(patch)) return;
      const updates = [];
      for (const [key, raw] of Object.entries(patch)) {
        if (!FACET_KEYS.includes(key)) continue;
        const next = raw == null || raw === ""
          ? []
          : Array.isArray(raw)
            ? [...new Set(raw.filter((v) => v != null && v !== "").map(String))]
            : [String(raw)];
        const prev = state.facets[key];
        const changed = next.length !== prev.length || next.some((v, i) => v !== prev[i]);
        if (changed) updates.push([key, next]);
      }
      if (!updates.length) return;
      pushUndo();
      for (const [key, next] of updates) {
        state.facets[key] = next;
      }
      emit("facet");
    };

    const setFlag = (flag, value) => {
      if (!FLAG_KEYS.includes(flag)) return;
      const next = Boolean(value);
      if (state.flags[flag] === next) return;
      pushUndo();
      state.flags[flag] = next;
      emit("flag");
    };

    const setInspector = (target) => {
      state.inspectorTarget = target ? Object.assign({}, target) : null;
      emit("inspector");
    };

    const addPin = (pin) => {
      if (!pin || typeof pin !== "object") return false;
      if (state.pins.length >= MAX_PINS) return false;
      state.pins.push(Object.assign({}, pin));
      emit("pin");
      return true;
    };

    const removePin = (id) => {
      const idx = state.pins.findIndex((p) => p.id === id);
      if (idx < 0) return false;
      state.pins.splice(idx, 1);
      emit("pin");
      return true;
    };

    const updatePin = (id, patch) => {
      if (!patch || typeof patch !== "object" || Array.isArray(patch)) return false;
      const idx = state.pins.findIndex((p) => p.id === id);
      if (idx < 0) return false;
      const safePatch = {};
      for (const [k, v] of Object.entries(patch)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype" || k === "id") continue;
        safePatch[k] = v;
      }
      state.pins[idx] = Object.assign({}, state.pins[idx], safePatch);
      emit("pin");
      return true;
    };

    const clearPins = () => {
      if (!state.pins.length) return false;
      state.pins = [];
      emit("pin");
      return true;
    };

    const setExtra = (key, val) => {
      if (val == null || val === "") delete state.extra[key];
      else state.extra[key] = val;
      emit("extra");
    };

    const undo = () => {
      if (!undoStack.length) return false;
      const prev = undoStack.pop();
      state.floor = prev.floor;
      state.showInferred = prev.showInferred;
      state.from = prev.from;
      state.to = prev.to;
      state.facets = Object.fromEntries(FACET_KEYS.map((k) => [k, [...prev.facets[k]]]));
      state.flags = Object.assign({}, prev.flags);
      emit("undo");
      return true;
    };

    const _isDefaultScope = () => (
      state.floor === DEFAULT_FLOOR
      && !state.showInferred
      && !state.from
      && !state.to
      && FACET_KEYS.every((k) => state.facets[k].length === 0)
      && FLAG_KEYS.every((k) => !state.flags[k])
    );

    const reset = () => {
      if (_isDefaultScope()) return;
      pushUndo();
      state.floor = DEFAULT_FLOOR;
      state.showInferred = false;
      state.from = null;
      state.to = null;
      state.facets = _emptyFacets();
      state.flags = _emptyFlags();
      emit("reset");
    };

    const toFragment = () => {
      const params = new URLSearchParams();
      if (state.mode !== "pulse") params.set("mode", state.mode);
      if (state.subview) params.set("sub", state.subview);
      if (state.floor !== DEFAULT_FLOOR) params.set("floor", state.floor);
      if (state.showInferred) params.set("inf", "1");
      if (state.from) params.set("from", state.from);
      if (state.to) params.set("to", state.to);
      for (const k of FACET_KEYS) {
        for (const v of state.facets[k]) params.append(k, v);
      }
      if (state.flags.namedOnly) params.set("named", "1");
      if (state.flags.disputedOnly) params.set("disputed", "1");
      if (state.flags.confirmedLeakOnly) params.set("confirmed_leak", "1");
      if (state.inspectorTarget) params.set("ins", encodeFragmentObj(state.inspectorTarget));
      if (state.pins.length) params.set("pins", encodeFragmentObj(state.pins));
      if (Object.keys(state.extra).length) params.set("x", encodeFragmentObj(state.extra));
      const str = params.toString();
      return str ? "#" + str : "";
    };

    const fromFragment = (hash) => {
      const raw = String(hash || "").replace(/^#/, "");
      if (!raw) return;
      if (raw === "ask") {
        state.mode = "query";
        state.subview = "ask";
        emit("fragment");
        return;
      }
      if (raw === "pins") {
        state.mode = "query";
        state.subview = "pinboard";
        emit("fragment");
        return;
      }
      const params = new URLSearchParams(raw);
      const modeParam = params.get("mode");
      if (modeParam && VALID_MODES.includes(modeParam)) state.mode = modeParam;
      state.subview = params.get("sub") || params.get("subview") || null;

      const floorParam = params.get("floor");
      state.floor = FLOOR_OPTIONS.includes(floorParam) ? floorParam : DEFAULT_FLOOR;
      state.showInferred = params.get("inf") === "1" || params.get("inferred") === "1";
      state.from = params.get("from") || null;
      state.to = params.get("to") || null;

      state.facets = _emptyFacets();
      for (const k of FACET_KEYS) {
        const vals = params.getAll(k).filter(Boolean);
        state.facets[k] = [...new Set(vals)];
      }

      state.flags = {
        namedOnly: params.get("named") === "1",
        disputedOnly: params.get("disputed") === "1",
        confirmedLeakOnly: params.get("confirmed_leak") === "1",
      };

      const ins = params.get("ins");
      state.inspectorTarget = ins ? decodeFragmentObj(ins) : null;

      const stripUnsafeKeys = (value) => {
        if (Array.isArray(value)) return value.map(stripUnsafeKeys);
        if (!value || typeof value !== "object") return value;
        const clean = {};
        for (const [k, v] of Object.entries(value)) {
          if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
          clean[k] = stripUnsafeKeys(v);
        }
        return clean;
      };

      const pins = params.get("pins");
      const decodedPins = pins ? decodeFragmentObj(pins) : null;
      state.pins = Array.isArray(decodedPins)
        ? decodedPins
            .filter((p) => p && typeof p === "object" && !Array.isArray(p) && typeof p.id === "string" && p.id.length > 0)
            .slice(0, MAX_PINS)
            .map((p) => stripUnsafeKeys(p))
        : [];

      const extra = params.get("x");
      const decodedExtra = extra ? decodeFragmentObj(extra) : null;
      state.extra = decodedExtra && typeof decodedExtra === "object" && !Array.isArray(decodedExtra)
        ? stripUnsafeKeys(decodedExtra)
        : {};
      emit("fragment");
    };

    const subscribe = (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    };

    const getUndoDepth = () => undoStack.length;

    return {
      getState,
      setRows,
      getRows,
      filterRows,
      countsByFloor,
      setMode,
      setFloor,
      setShowInferred,
      setDateRange,
      setFacet,
      setFacetsBatch,
      toggleFacet,
      removeFacet,
      setFlag,
      setInspector,
      addPin,
      removePin,
      updatePin,
      clearPins,
      setExtra,
      undo,
      reset,
      toFragment,
      fromFragment,
      subscribe,
      getUndoDepth,
    };
  }

  // ------------------------------------------------------------------ Epistemic Scope Bar UI

  function _isoDaysAgo(anchorIso, days) {
    const base = anchorIso ? Date.parse(anchorIso) : Date.now();
    const d = new Date((Number.isNaN(base) ? Date.now() : base) - days * 86400000);
    return d.toISOString().slice(0, 10);
  }

  function initScopeBar(doc, store, { dict = {}, meta = null, syncUrl = false } = {}) {
    let currentDict = dict || {};
    let currentMeta = meta || null;
    const floorGroup = doc.getElementById("evidence-floor");
    const inferredBtn = doc.getElementById("toggle-inferred");
    const fromInput = doc.getElementById("scope-from");
    const toInput = doc.getElementById("scope-to");
    const chipsBox = doc.getElementById("scope-chips");
    const undoBtn = doc.getElementById("scope-undo");
    const resetBtn = doc.getElementById("scope-reset");
    const presetBtns = [...doc.querySelectorAll("[data-preset]")];
    const floorBtns = floorGroup ? [...floorGroup.querySelectorAll('[role="radio"][data-floor]')] : [];

    const render = (st, info) => {
      const counts = store.countsByFloor();
      for (const btn of floorBtns) {
        const fl = btn.dataset.floor;
        const checked = st.floor === fl;
        btn.setAttribute("aria-checked", String(checked));
        btn.setAttribute("tabindex", checked ? "0" : "-1");
        const countEl = btn.querySelector(`[data-floor-count="${fl}"]`);
        if (countEl) countEl.textContent = fmt.format(counts[fl] || 0);
      }
      if (inferredBtn) inferredBtn.setAttribute("aria-pressed", String(st.showInferred));
      if (fromInput && fromInput.value !== (st.from || "")) fromInput.value = st.from || "";
      if (toInput && toInput.value !== (st.to || "")) toInput.value = st.to || "";
      if (undoBtn) undoBtn.disabled = store.getUndoDepth() === 0;

      if (chipsBox) {
        const chips = [];
        for (const k of FACET_KEYS) {
          for (const val of st.facets[k]) {
            const label = k === "country" ? countryName(val) : labelOf(val, currentDict);
            chips.push(
              el("span", { class: "chip", "data-facet": k, "data-value": val },
                el("span", { class: "chip-facet", text: labelOf(k) }),
                el("span", { text: label }),
                el("button", {
                  type: "button",
                  class: "chip-remove",
                  "aria-label": `Remove ${labelOf(k)} filter ${label}`,
                  text: "×",
                  onclick: () => store.removeFacet(k, val),
                })
              )
            );
          }
        }
        for (const [fk, label] of [
          ["namedOnly", "Named victims"],
          ["disputedOnly", "Disputed claims"],
          ["confirmedLeakOnly", "Confirmed leaks"],
        ]) {
          if (st.flags[fk]) {
            chips.push(
              el("span", { class: "chip" },
                el("span", { text: label }),
                el("button", {
                  type: "button",
                  class: "chip-remove",
                  "aria-label": `Remove ${label} filter`,
                  text: "×",
                  onclick: () => store.setFlag(fk, false),
                })
              )
            );
          }
        }
        chipsBox.replaceChildren(...chips);
      }

      const activeCount = counts[st.floor] ?? 0;
      const inferredNote = st.showInferred ? " · inferred leads shown" : "";
      announce(`${fmt.format(activeCount)} attacks match (${st.floor} floor${inferredNote})`, doc);

      if (syncUrl && typeof history !== "undefined" && history.replaceState && (!info || info.reason !== "fragment")) {
        const nextHash = store.toFragment() || "#";
        if (location.hash !== nextHash) {
          history.replaceState(null, "", nextHash === "#" ? location.pathname + location.search : nextHash);
        }
      }
    };

    floorBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => store.setFloor(btn.dataset.floor));
      btn.addEventListener("keydown", (evt) => {
        if (!floorBtns.length) return;
        let nextIdx = -1;
        if (evt.key === "ArrowRight" || evt.key === "ArrowDown") {
          nextIdx = (idx + 1) % floorBtns.length;
        } else if (evt.key === "ArrowLeft" || evt.key === "ArrowUp") {
          nextIdx = (idx - 1 + floorBtns.length) % floorBtns.length;
        } else if (evt.key === "Home") {
          nextIdx = 0;
        } else if (evt.key === "End") {
          nextIdx = floorBtns.length - 1;
        }
        if (nextIdx >= 0) {
          evt.preventDefault();
          const targetBtn = floorBtns[nextIdx];
          store.setFloor(targetBtn.dataset.floor);
          targetBtn.focus();
        }
      });
    });
    if (inferredBtn) {
      inferredBtn.addEventListener("click", () => store.setShowInferred(!store.getState().showInferred));
    }
    if (fromInput) {
      fromInput.addEventListener("change", () => store.setDateRange(fromInput.value || null, store.getState().to));
    }
    if (toInput) {
      toInput.addEventListener("change", () => store.setDateRange(store.getState().from, toInput.value || null));
    }
    presetBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.preset;
        const anchor = (currentMeta && currentMeta.last_date) || null;
        if (preset === "all") store.setDateRange(null, null);
        else if (preset === "90d") store.setDateRange(_isoDaysAgo(anchor, 90), anchor);
        else if (preset === "1y") store.setDateRange(_isoDaysAgo(anchor, 365), anchor);
      });
    });
    if (undoBtn) undoBtn.addEventListener("click", () => store.undo());
    if (resetBtn) resetBtn.addEventListener("click", () => store.reset());

    const unsub = store.subscribe(render);
    render(store.getState(), { reason: "init" });
    return {
      render: () => render(store.getState(), { reason: "manual" }),
      updateContext: (next = {}) => {
        if (next && Object.prototype.hasOwnProperty.call(next, "dict") && next.dict) currentDict = next.dict;
        if (next && Object.prototype.hasOwnProperty.call(next, "meta")) currentMeta = next.meta || null;
        render(store.getState(), { reason: "context" });
      },
      unsubscribe: unsub,
    };
  }

  // ------------------------------------------------------------------ Global Omnibox

  const COMPETENCY_QUESTIONS = Object.freeze([
    { id: "CQ1", title: "CVEs exploited by ransomware or state groups", subview: "patch" },
    { id: "CQ2", title: "Disclosure-to-exploitation speed & patch deadlines", subview: "patch" },
    { id: "CQ3", title: "Most exploited product categories (VPN, firewall, file transfer)", subview: "patch" },
    { id: "CQ4", title: "High-EPSS CVEs not yet in CISA KEV", subview: "patch" },
    { id: "CQ5", title: "Single-CVE impact: groups, campaigns, sectors, countries", subview: "patch" },
    { id: "CQ6", title: "Top & surging attacker groups for sector and region", subview: "actors" },
    { id: "CQ7", title: "Group techniques, software & ATT&CK mitigations", subview: "actors" },
    { id: "CQ8", title: "Group aliases, merges & rebrand lineage", subview: "actors" },
    { id: "CQ9", title: "Supplier & product campaign waves", subview: "actors" },
    { id: "CQ10", title: "Compromised open-source packages & CI/CD components", subview: "patch" },
    { id: "CQ11", title: "Stolen credentials vs. vulnerability entry points", subview: "actors" },
    { id: "CQ12", title: "Records affected & disclosure lag per group and sector", subview: "impact" },
    { id: "CQ13", title: "Leak-site claims later confirmed by regulators", subview: "impact" },
    { id: "CQ14", title: "AI, LLM & agent involvement across weapon, unsanctioned, target, surface", subview: "ai" },
  ]);

  function _normalizeText(s) {
    return String(s || "").toLowerCase();
  }

  function buildSearchIndex(data) {
    const items = [];
    const dict = (data && data.dict) || {};
    const rows = (data && data.rows) || [];
    const entities = (data && data.entities) || {};
    const proposedCampaigns = (data && data.campaigns) || [];

    // 1. Named attacks ONLY — anonymous victims are strictly never indexed (ADR 0021, ADR 0035).
    const seenSectors = new Set();
    const seenCountries = new Set();
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      if (r.sector) seenSectors.add(r.sector);
      if (r.country) seenCountries.add(r.country);
      if (!r.named || !r.victim) continue;
      const secLabel = r.sector ? labelOf(r.sector, dict) : "";
      const cLabel = r.country ? countryName(r.country) : "";
      items.push({
        kind: "attack",
        id: r.id,
        label: String(r.victim),
        sub: [r.date, secLabel, cLabel, r.victim_grade].filter(Boolean).join(" · "),
        grade: r.victim_grade || null,
        haystack: _normalizeText([r.victim, r.id, secLabel, cLabel, r.date].join(" ")),
      });
    }

    // 2. Attacker groups (canonical name + aliases)
    for (const [gid, g] of Object.entries(entities.groups || {})) {
      const name = g.name || labelOf(gid, dict);
      const aliases = Array.isArray(g.aliases) ? g.aliases : [];
      items.push({
        kind: "group",
        id: gid,
        label: name,
        sub: aliases.length ? `Aliases: ${aliases.slice(0, 4).join(", ")}` : (g.state ? `Suspected state: ${g.state}` : "Attacker group"),
        haystack: _normalizeText([gid, name, g.state, ...aliases].join(" ")),
      });
    }

    // 3. Vulnerabilities (CVE, name, vendor, product)
    for (const [vid, v] of Object.entries(entities.vulns || {})) {
      const cve = v.cve || vid;
      const title = v.name || v.product || "";
      items.push({
        kind: "vuln",
        id: vid,
        label: cve,
        sub: [v.vendor, v.product, title].filter(Boolean).join(" · "),
        haystack: _normalizeText([vid, cve, v.name, v.vendor, v.product, v.category].join(" ")),
      });
    }

    // 4. Open-source packages (name, purl, ecosystem, advisories)
    for (const [pid, p] of Object.entries(entities.packages || {})) {
      const name = p.name || labelOf(pid, dict);
      const advisories = Array.isArray(p.advisories) ? p.advisories.join(" ") : (p.advisory_id || "");
      items.push({
        kind: "package",
        id: pid,
        label: name,
        sub: [p.ecosystem, p.purl].filter(Boolean).join(" · "),
        haystack: _normalizeText([pid, name, p.purl, p.ecosystem, advisories].join(" ")),
      });
    }

    // 5. Techniques
    for (const [tid, t] of Object.entries(entities.techniques || {})) {
      const id = t.id || tid;
      items.push({
        kind: "technique",
        id: tid,
        label: `${id} · ${t.name || ""}`.trim(),
        sub: Array.isArray(t.tactics) ? t.tactics.join(", ") : "ATT&CK Technique",
        haystack: _normalizeText([tid, id, t.name, ...(Array.isArray(t.tactics) ? t.tactics : [])].join(" ")),
      });
    }

    // 6. Mitigations
    for (const [mid, m] of Object.entries(entities.mitigations || {})) {
      const id = m.id || mid;
      items.push({
        kind: "mitigation",
        id: mid,
        label: `${id} · ${m.name || ""}`.trim(),
        sub: "ATT&CK Mitigation",
        haystack: _normalizeText([mid, id, m.name].join(" ")),
      });
    }

    // 7. Software / Malware
    for (const [sid, s] of Object.entries(entities.software || {})) {
      const id = s.id || sid;
      items.push({
        kind: "software",
        id: sid,
        label: s.name || id,
        sub: s.kind || "Malware / Tool",
        haystack: _normalizeText([sid, id, s.name, s.kind].join(" ")),
      });
    }

    // 8. Campaigns (MITRE + proposed inferred waves)
    for (const [cid, c] of Object.entries(entities.campaigns || {})) {
      const name = c.name || labelOf(cid, dict);
      items.push({
        kind: "campaign",
        id: cid,
        label: name,
        sub: "Reference campaign",
        inferred: false,
        haystack: _normalizeText([cid, name, c.id].join(" ")),
      });
    }
    if (Array.isArray(proposedCampaigns)) {
      for (const c of proposedCampaigns) {
        const cid = c.id || c.campaign || "";
        const name = c.name || labelOf(cid, dict);
        items.push({
          kind: "campaign",
          id: cid,
          label: name,
          sub: "Proposed campaign wave (inferred)",
          inferred: true,
          haystack: _normalizeText([cid, name, c.rule].join(" ")),
        });
      }
    }

    // 9. Sectors & Countries
    for (const sec of seenSectors) {
      const label = labelOf(sec, dict);
      items.push({
        kind: "sector",
        id: sec,
        label,
        sub: "Sector facet",
        haystack: _normalizeText([sec, label].join(" ")),
      });
    }
    for (const code of seenCountries) {
      const label = countryName(code);
      items.push({
        kind: "country",
        id: code,
        label,
        sub: `Country · ${code}`,
        haystack: _normalizeText([code, label, regionOf(code)].join(" ")),
      });
    }

    // 10. Competency questions CQ1-CQ14
    for (const cq of COMPETENCY_QUESTIONS) {
      items.push({
        kind: "cq",
        id: cq.id,
        label: `${cq.id}: ${cq.title}`,
        sub: `Defend · ${labelOf(cq.subview)}`,
        subview: cq.subview,
        haystack: _normalizeText(`${cq.id} ${cq.title} ${cq.subview}`),
      });
    }

    return items;
  }

  function searchIndex(index, query, limit = 24) {
    const q = _normalizeText(query).trim();
    if (!q) return index.filter((x) => x.kind === "cq").slice(0, limit);
    const terms = q.split(/\s+/).filter(Boolean);
    const scored = [];
    for (let i = 0; i < index.length; i++) {
      const item = index[i];
      let ok = true;
      for (let t = 0; t < terms.length; t++) {
        if (!item.haystack.includes(terms[t])) { ok = false; break; }
      }
      if (!ok) continue;
      const lowerLabel = _normalizeText(item.label);
      const lowerId = _normalizeText(item.id);
      let score = 0;
      if (lowerId === q || lowerLabel === q) score += 100;
      else if (lowerId.startsWith(q) || lowerLabel.startsWith(q)) score += 60;
      else if (lowerLabel.includes(q)) score += 30;
      else score += 10;
      if (item.kind === "cq") score += 5;
      scored.push({ item, score });
    }
    scored.sort((a, b) => b.score - a.score || a.item.label.localeCompare(b.item.label));
    return scored.slice(0, limit).map((s) => s.item);
  }

  function _isEditableTarget(target) {
    if (!target) return false;
    const tag = String(target.tagName || target.localName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
    if (target.isContentEditable) return true;
    if (typeof target.getAttribute === "function") {
      const ce = target.getAttribute("contenteditable");
      if (ce && ce !== "false") return true;
    }
    if (typeof target.closest === "function") {
      if (target.closest("input, textarea, select, [contenteditable]")) {
        const ceHost = target.closest("[contenteditable]");
        if (!ceHost || ceHost.getAttribute("contenteditable") !== "false") return true;
      }
    }
    return false;
  }

  function initOmnibox(doc, index, onSelect) {
    const dialog = doc.getElementById("omnibox-dialog");
    const openBtn = doc.getElementById("omnibox-open");
    const closeBtn = doc.getElementById("omnibox-close");
    const input = doc.getElementById("omnibox-input");
    const listbox = doc.getElementById("omnibox-results");
    if (!dialog || !input || !listbox) return { open() {}, close() {}, setIndex() {} };

    let currentIndex = Array.isArray(index) ? index : [];
    let matches = [];
    let activeIdx = -1;
    let lastInvoker = null;

    const updateActive = (nextIdx) => {
      const options = [...listbox.querySelectorAll('[role="option"]')];
      if (!options.length) {
        activeIdx = -1;
        input.removeAttribute("aria-activedescendant");
        return;
      }
      activeIdx = ((nextIdx % options.length) + options.length) % options.length;
      options.forEach((opt, i) => {
        const selected = i === activeIdx;
        opt.setAttribute("aria-selected", String(selected));
        if (selected) input.setAttribute("aria-activedescendant", opt.id);
      });
    };

    const renderMatches = () => {
      matches = searchIndex(currentIndex, input.value, 24);
      activeIdx = -1;
      input.removeAttribute("aria-activedescendant");
      if (!matches.length) {
        listbox.replaceChildren(el("li", { class: "omnibox-empty", text: "No matching entities, attacks, or questions." }));
        return;
      }
      const nodes = matches.map((item, idx) =>
        el("li", {
          id: `omnibox-opt-${idx}`,
          class: "omnibox-option",
          role: "option",
          "aria-selected": "false",
          onclick: () => choose(idx),
        },
          el("div", { class: "omnibox-opt-main" },
            el("span", { class: "omnibox-opt-label", text: item.label }),
            item.sub ? el("span", { class: "omnibox-opt-sub", text: item.sub }) : null
          ),
          el("span", { class: "omnibox-opt-kind", text: item.inferred ? `${item.kind} · inferred` : item.kind })
        )
      );
      listbox.replaceChildren(...nodes);
    };

    const open = (invoker = null) => {
      if (!dialog.hidden) return;
      lastInvoker = invoker || doc.activeElement || openBtn || null;
      dialog.hidden = false;
      input.setAttribute("aria-expanded", "true");
      input.value = "";
      renderMatches();
      input.focus();
    };

    const close = ({ restoreFocus = true } = {}) => {
      if (dialog.hidden) return;
      dialog.hidden = true;
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
      if (restoreFocus && lastInvoker && typeof lastInvoker.focus === "function") {
        lastInvoker.focus();
      }
      lastInvoker = null;
    };

    const choose = (idx) => {
      const target = matches[idx >= 0 ? idx : 0];
      if (!target) return;
      close({ restoreFocus: false });
      if (typeof onSelect === "function") onSelect(target);
    };

    if (openBtn) openBtn.addEventListener("click", () => open(openBtn));
    if (closeBtn) closeBtn.addEventListener("click", () => close({ restoreFocus: true }));
    dialog.addEventListener("click", (evt) => {
      if (evt.target === dialog) close({ restoreFocus: true });
    });

    input.addEventListener("input", () => {
      renderMatches();
      announce(`${matches.length} search results`, doc);
    });

    input.addEventListener("keydown", (evt) => {
      if (evt.key === "ArrowDown") {
        evt.preventDefault();
        updateActive(activeIdx + 1);
      } else if (evt.key === "ArrowUp") {
        evt.preventDefault();
        updateActive(activeIdx <= 0 ? matches.length - 1 : activeIdx - 1);
      } else if (evt.key === "Enter") {
        evt.preventDefault();
        choose(activeIdx);
      } else if (evt.key === "Escape") {
        evt.preventDefault();
        evt.stopPropagation();
        close({ restoreFocus: true });
      }
    });

    const trapTab = (evt) => {
      if (evt.key !== "Tab" || dialog.hidden) return;
      const focusables = [...dialog.querySelectorAll("a[href], button, input, select, textarea, [tabindex]")].filter((node) => {
        if (node.disabled || node.hidden) return false;
        if (node.getAttribute && node.getAttribute("tabindex") === "-1") return false;
        return true;
      });
      if (!focusables.length) {
        evt.preventDefault();
        return;
      }
      const curIdx = focusables.indexOf(doc.activeElement);
      if (evt.shiftKey) {
        if (curIdx <= 0) {
          evt.preventDefault();
          focusables[focusables.length - 1].focus();
        }
      } else if (curIdx === -1 || curIdx >= focusables.length - 1) {
        evt.preventDefault();
        focusables[0].focus();
      }
    };

    dialog.addEventListener("keydown", trapTab);

    doc.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape" && !dialog.hidden) {
        evt.preventDefault();
        close({ restoreFocus: true });
        return;
      }
      if (evt.key === "Tab" && !dialog.hidden && !evt.defaultPrevented) {
        trapTab(evt);
        return;
      }
      const target = evt.target || doc.activeElement;
      const isSlash = evt.key === "/" && !evt.ctrlKey && !evt.metaKey && !evt.altKey;
      const isCmdK = (evt.key === "k" || evt.key === "K") && (evt.metaKey || evt.ctrlKey) && !evt.altKey;
      if (!isSlash && !isCmdK) return;
      if (_isEditableTarget(target)) return;
      evt.preventDefault();
      open(target || doc.activeElement);
    });

    return {
      open,
      close,
      setIndex: (next) => {
        currentIndex = Array.isArray(next) ? next : [];
        if (!dialog.hidden) renderMatches();
      },
    };
  }

  // ------------------------------------------------------------------ Extension registry & Inspector

  const _modeRenderers = new Map();
  let _inspectorRenderer = null;

  function registerMode(mode, renderer) {
    if (typeof renderer === "function") _modeRenderers.set(mode, renderer);
  }

  function registerInspector(renderer) {
    if (typeof renderer === "function") _inspectorRenderer = renderer;
  }

  function _renderPlaceholderMode(container, mode, ctx) {
    const titles = {
      pulse: ["Pulse", "Situational overview, coordinated cross-filtering, world map, timeline, and incident stream."],
      defend: ["Defend", "Competency-question views covering CVEs, packages, actors, mitigations, AI roles, and disclosure lag."],
      graph: ["Graph", "Causal Layers, Force Neighborhood, and Adjacency Matrix over one shared Selection Scope."],
      query: ["Query & AI", "Visual SPARQL pattern compiler, Hugging Face Space / MCP onboarding, and stateless Pinboard."],
    };
    const [title, subtitle] = titles[mode] || [labelOf(mode), ""];
    const st = ctx.store.getState();
    const counts = ctx.store.countsByFloor();
    const matching = counts[st.floor] ?? 0;

    container.replaceChildren(
      el("div", { class: "section-header" },
        el("h2", { text: title }),
        el("p", { class: "section-sub", text: subtitle })
      ),
      el("div", { class: "kpi-grid" },
        el("div", { class: "kpi-card" },
          el("span", { class: "kpi-label", text: "Matching attacks" }),
          el("span", { class: "kpi-value", text: fmt.format(matching) }),
          el("span", { class: "kpi-meta", text: `Evidence floor: ${st.floor}` })
        ),
        el("div", { class: "kpi-card" },
          el("span", { class: "kpi-label", text: "Confirmed" }),
          el("span", { class: "kpi-value", text: fmt.format(counts.confirmed) }),
          el("span", { class: "kpi-meta", text: "Victim confirmed by authoritative source" })
        ),
        el("div", { class: "kpi-card" },
          el("span", { class: "kpi-label", text: "Attributed+" }),
          el("span", { class: "kpi-value", text: fmt.format(counts.attributed) }),
          el("span", { class: "kpi-meta", text: "Confirmed or reasoned attribution" })
        ),
        el("div", { class: "kpi-card" },
          el("span", { class: "kpi-label", text: "Inferred Leads" }),
          el("span", { class: "kpi-value", text: st.showInferred ? "Shown" : "Hidden" }),
          el("span", { class: "kpi-meta", text: "Orthogonal to evidence floor" })
        )
      ),
      el("div", { class: "card" },
        el("div", { class: "empty-state", text: `${title} workbench module ready to mount. Use the Omnibox (⌘K / /) or Epistemic Scope Bar above to explore.` })
      )
    );
  }

  function _openInspectorEl(doc, target, ctx) {
    const aside = doc.getElementById("inspector");
    const body = doc.getElementById("inspector-body");
    const shell = doc.getElementById("workbench-shell");
    if (!aside || !body) return;
    if (!target) {
      aside.hidden = true;
      if (shell) shell.classList.remove("has-inspector");
      body.replaceChildren();
      return;
    }
    aside.hidden = false;
    if (shell) shell.classList.add("has-inspector");
    if (_inspectorRenderer) {
      _inspectorRenderer(body, target, ctx);
    } else {
      body.replaceChildren(
        el("p", { class: "kpi-label", text: labelOf(target.kind || "Entity") }),
        el("h3", { text: target.label || target.id || "Selected item" }),
        el("p", { class: "card-note", text: "Inspector Dossier module ready to mount." })
      );
    }
  }

  // ------------------------------------------------------------------ Boot initializer

  async function boot(doc = document) {
    initTheme(doc);
    const cfg = Object.assign(
      { data: "data/", logos: "", sparql: "/sparql", ask: "/api/ask", me: "/api/me", login: "/login" },
      root.CYBERKG || {}
    );
    const sparqlLink = doc.getElementById("sparql-link");
    const safeSparql = safeEndpointUrl(cfg.sparql);
    if (sparqlLink && safeSparql) {
      sparqlLink.setAttribute("href", safeSparql);
    }

    const store = createStore([]);
    if (typeof location !== "undefined" && location.hash) {
      store.fromFragment(location.hash);
    }

    let data = { cfg, meta: null, rows: [], dict: {}, entities: {}, campaigns: [], world: null };
    const heartbeat = doc.getElementById("meta-heartbeat");
    const ctx = { store, getData: () => data, cfg };

    const tabsCtrl = initTabs(doc, (mode) => {
      store.setMode(mode, store.getState().mode === mode ? store.getState().subview : null);
    });
    tabsCtrl.activate(store.getState().mode, { notify: false });

    const inspectorClose = doc.getElementById("inspector-close");
    if (inspectorClose) {
      inspectorClose.addEventListener("click", () => store.setInspector(null));
    }

    const renderActiveMode = () => {
      const st = store.getState();
      const panel = doc.getElementById(`panel-${st.mode}`);
      if (!panel) return;
      const renderer = _modeRenderers.get(st.mode);
      if (renderer) renderer(panel, ctx);
      else _renderPlaceholderMode(panel, st.mode, ctx);
      _openInspectorEl(doc, st.inspectorTarget, ctx);
    };

    const omnibox = initOmnibox(doc, [], (item) => {
      if (item.kind === "cq") {
        store.setMode("defend", item.subview);
        tabsCtrl.activate("defend", { notify: false });
      } else if (item.kind === "sector" || item.kind === "country") {
        store.toggleFacet(item.kind, item.id);
      } else {
        store.setInspector({ kind: item.kind, id: item.id, label: item.label });
      }
    });

    const scopeBar = initScopeBar(doc, store, { syncUrl: true });
    store.subscribe((st, info) => {
      if (info && (info.reason === "mode" || info.reason === "fragment")) {
        tabsCtrl.activate(st.mode, { notify: false });
      }
      renderActiveMode();
    });

    CKG.store = store;
    CKG.omnibox = omnibox;
    CKG.tabs = tabsCtrl;

    try {
      data = await loadData(cfg);
      store.setRows(data.rows);
      omnibox.setIndex(buildSearchIndex(data));
      if (heartbeat) {
        const gen = data.meta && data.meta.generated ? String(data.meta.generated).slice(0, 10) : "loaded";
        heartbeat.textContent = `${fmt.format(data.rows.length)} attacks · updated ${gen}`;
      }
      scopeBar.updateContext({ meta: data.meta, dict: data.dict });
      renderActiveMode();
    } catch (err) {
      if (heartbeat) heartbeat.textContent = "Dataset unavailable";
      announce(`Dataset failed to load: ${err && err.message ? err.message : "unknown error"}`, doc);
      renderActiveMode();
    }
    return ctx;
  }

  // ------------------------------------------------------------------ Public API

  const CKG = {
    GRADES,
    FLOOR_OPTIONS,
    DEFAULT_FLOOR,
    FACET_KEYS,
    FLAG_KEYS,
    REGION_NAMES,
    TAXONOMY_REGIONS,
    COMPETENCY_QUESTIONS,
    MAX_PINS,
    MAX_UNDO,
    fmt,
    compact,
    escText,
    el,
    svgEl,
    safeUrl,
    safeEndpointUrl,
    safeLogoUrl,
    decodeAttacks,
    claimShard,
    toCsv,
    encodeFragmentObj,
    decodeFragmentObj,
    gradeRank,
    gradeGlyph,
    monthEndDate,
    victimDisplay,
    regionOf,
    countryName,
    labelOf,
    pct,
    median,
    daysBetween,
    loadData,
    loadAttackClaims,
    loadEntityClaims,
    resetCaches,
    announce,
    initTheme,
    initTabs,
    createStore,
    initScopeBar,
    buildSearchIndex,
    searchIndex,
    initOmnibox,
    registerMode,
    registerInspector,
    boot,
  };

  root.CKG = CKG;

  if (typeof document !== "undefined" && document.getElementById && document.getElementById("workbench-shell")) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", () => { boot(document); });
    } else {
      boot(document);
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
