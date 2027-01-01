// Shared client-side SVG charting module and Graph-to-Visualization Lenses (ADR 0049).
// Reused by both index.html (app.js) and explore.html (explore.js, workspace.js).
// Depends on common.js; uses textContent / el(...) exclusively, never innerHTML.
"use strict";

function monthName(key) {
  return new Date(key + "-01T00:00:00Z").toLocaleDateString("en", { month: "long", year: "numeric", timeZone: "UTC" });
}

// Line + subtle area chart over time; open endpoint marks the current month in progress
function lineSeries(body, items) {
  if (!items.length) return empty(body);
  const W = Math.max(body.clientWidth || 560, 320), H = 230, top = 14, bottom = 26, left = 42, right = 14;
  const plotW = W - left - right, plotH = H - top - bottom;
  const { max, step } = axis(Math.max(...items.map((d) => d.value), 1));
  const sx = (i) => (items.length > 1 ? left + (plotW * i) / (items.length - 1) : left + plotW / 2);
  const sy = (v) => top + plotH * (1 - v / max);
  const base = sy(0);
  const svg = el("svg:svg", { class: "ts", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "Monthly attacks trend line" });

  for (let v = 0; v <= max; v += step) {
    const y = sy(v);
    svg.append(
      el("svg:line", { class: v ? "gridline" : "axis", x1: left, x2: W - right, y1: y, y2: y }),
      el("svg:text", { x: left - 6, y: y + 4, "text-anchor": "end", text: compact.format(v) }));
  }

  if (items.length >= 2) {
    const pts = items.map((d, i) => `${sx(i).toFixed(1)},${sy(d.value).toFixed(1)}`);
    const areaD = `M${sx(0).toFixed(1)},${base.toFixed(1)}L${pts.join("L")}L${sx(items.length - 1).toFixed(1)},${base.toFixed(1)}Z`;
    svg.append(
      el("svg:path", { class: "area", d: areaD }),
      el("svg:path", { class: "line", d: `M${pts.join("L")}` }));
  }

  const hitW = items.length > 1 ? plotW / (items.length - 1) : plotW;
  items.forEach((d, i) => {
    const x = sx(i), y = sy(d.value), g = el("svg:g", { class: "mark" });
    g.append(
      el("svg:rect", { class: "hit", x: Math.max(left, x - hitW / 2), y: top, width: hitW, height: plotH }),
      el("svg:line", { class: "vline", x1: x, x2: x, y1: top, y2: base }),
      el("svg:circle", { class: "pt" + (d.partial || items.length === 1 ? " partial" : ""), cx: x, cy: y, r: d.partial ? 4 : 3.5 }));
    hover(g, fmt.format(d.value) + " attacks", d.label, d.partial ? "Current month still in progress" : null);
    svg.append(g);
    if (d.tick) svg.append(el("svg:text", { x, y: H - 6, "text-anchor": "middle", text: d.tick }));
  });
  body.append(svg);
}

function worldMap(body, counts, onClick, region, worldOverride) {
  const world = worldOverride || (typeof Charts !== "undefined" ? Charts.getWorld() : null) || (typeof WORLD !== "undefined" ? WORLD : null);
  if (!world) return empty(body, "The map could not be loaded.");
  const max = Math.max(0, ...counts.values());
  const edges = [1, 2, 3, 4, 5, 6, 7].map((k) => Math.max(k, Math.ceil(max ** ((k - 1) / 7))));
  const step = (v) => { let s = 0; for (let k = 0; k < 7; k++) if (v >= edges[k]) s = k + 1; return s; };
  const svg = el("svg:svg", { viewBox: world.viewBox, width: "100%", role: "img", "aria-label": "Attacks by country of the victim; the table view lists them" });
  for (const d of world.other) svg.append(el("svg:path", { class: "land none", d }));
  for (const [code, d] of Object.entries(world.countries)) {
    const v = counts.get(code) || 0, g = el("svg:g", { class: "mark" });
    const outside = region && REGION[code] !== region;
    g.append(el("svg:path", { class: "land" + (v ? "" : " none") + (outside ? " outside" : ""), d, style: v ? `fill: var(--seq-${step(v)})` : null, "data-code": code }));
    hover(g, v ? fmt.format(v) + " attacks" : "no attacks", country(code));
    if (v && onClick) { g.style.cursor = "pointer"; g.addEventListener("click", () => onClick(code)); g.addEventListener("keydown", (e) => { if (e.key === "Enter") onClick(code); }); }
    else g.removeAttribute("tabindex");
    svg.append(g);
  }
  const used = edges.filter((e, i) => i === 0 || (e > edges[i - 1] && e <= max));
  body.append(svg);
  if (region) {  // zoom to the region; shapes that wrap round the map (Russia, Pacific islands) are left out of the frame
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    const probe = el("svg:path", {});
    svg.append(probe);
    for (const p of svg.querySelectorAll("path[data-code]")) {
      if (REGION[p.dataset.code] !== region) continue;
      if (typeof probe.getBBox !== "function") continue;
      let b = null;
      for (const ring of p.getAttribute("d").split(/(?=M)/)) {
        probe.setAttribute("d", ring);
        const r = probe.getBBox();
        if (!b || r.width * r.height > b.width * b.height) b = r;
      }
      if (!b || !b.width || b.width > 300) continue;
      x0 = Math.min(x0, b.x); y0 = Math.min(y0, b.y); x1 = Math.max(x1, b.x + b.width); y1 = Math.max(y1, b.y + b.height);
    }
    probe.remove();
    if (x1 > x0) {
      const [, , VW, VH] = world.viewBox.split(" ").map(Number), ratio = VH / VW, pad = 12;
      let w = x1 - x0 + 2 * pad, h = y1 - y0 + 2 * pad;
      const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
      if (h / w > ratio) w = h / ratio; else h = w * ratio;
      svg.setAttribute("viewBox", `${cx - w / 2} ${cy - h / 2} ${w} ${h}`);
    }
  }
  if (max) body.append(el("div", { class: "scale" }, el("span", { class: "sw", style: "background: var(--grid)" }), "none",
    ...used.map((e, i) => [el("span", { class: "sw", style: `background: var(--seq-${step(e)})` }), (i === used.length - 1 && e < max ? `${fmt.format(e)}–${fmt.format(max)}` : fmt.format(e))]).flat(),
    el("span", { text: "attacks (log scale)" })));
}

const Charts = (() => {
  let _world = null;

  function setWorld(w) {
    _world = w || null;
  }

  function getWorld() {
    return _world;
  }

  const BRIDGE_LABELS = {
    package: "Package → Vulnerability (CVE) → Attack",
    weakness: "Weakness (CWE) → Vulnerability (CVE) → Attack",
    category: "Product category → Vulnerability (CVE) → Attack",
    vendor: "Vendor → Vulnerability (CVE) → Attack",
    software: "Malware/Tool → Attacker group → Attack",
    technique: "Technique (ATT&CK) → Attack / Attacker group → Attack",
    mitigation: "Mitigation (ATT&CK) → Technique → Attacker group → Attack",
    mcampaign: "MITRE Campaign → CVE / Group / Victim → Attack",
  };

  function _entDict() {
    if (typeof KG !== "undefined" && KG && KG.ent) return KG.ent;
    if (typeof D !== "undefined" && D && D.ent) return D.ent;
    return { groups: {}, vulns: {}, techniques: {}, mitigations: {}, campaigns: {}, weaknesses: {}, categories: {}, software: {}, packages: {} };
  }

  function _dictMap() {
    if (typeof DATA !== "undefined" && DATA && DATA.dict) return DATA.dict;
    if (typeof D !== "undefined" && D && D.dict) return D.dict;
    return {};
  }

  function _entityLabel(kind, key) {
    if (kind === "region") return key === "global" ? "Whole world" : (REGION_NAMES[key] || key);
    if (kind === "country") return country(key);
    if (kind === "attack") return key.split("/").pop();
    if (kind === "entry" || kind === "type" || kind === "campaign") {
      const d = _dictMap();
      return (d[key] && d[key].name) || key.split("/").pop();
    }
    if (typeof KG !== "undefined" && KG && KG.name) return KG.name(kind, key);
    return key.split("/").pop();
  }

  function _rowMatchesEntity(r, kind, key) {
    const E = _entDict();
    const I = (typeof KG !== "undefined" && KG && KG.idx) ? KG.idx : null;
    const allVulns = (row) => [...(row.vulns || []), ...(row.vulns_inferred || [])];

    switch (kind) {
      case "attack": return r.id === key;
      case "group": return (r.groups || []).includes(key);
      case "victim": return Boolean(r.named && r.victim === key);
      case "vuln": return (r.vulns || []).includes(key);
      case "ai_role": return (r.ai_roles || []).includes(key);
      case "sector": return r.sector === key;
      case "country": return r.country === key;
      case "region": return key === "global" || REGION[r.country] === key;
      case "entry": return (r.entry || []).includes(key);
      case "type": return (r.types || []).includes(key);
      case "campaign": return (r.campaigns || []).includes(key);

      // Indirect reference kinds bridged via KG
      case "package": {
        const pkgVulns = I && I.pkgVulns && I.pkgVulns.get(key);
        const directVulns = new Set(((E.packages && E.packages[key]) || {}).vulns || []);
        return allVulns(r).some((v) => (pkgVulns && pkgVulns.has(v)) || directVulns.has(v) || (((E.vulns && E.vulns[v]) || {}).packages || []).includes(key));
      }
      case "weakness": {
        const wVulns = I && I.weakVulns && I.weakVulns.get(key);
        return allVulns(r).some((v) => (wVulns && wVulns.has(v)) || (((E.vulns && E.vulns[v]) || {}).cwe || []).includes(key));
      }
      case "category": {
        const cVulns = I && I.catVulns && I.catVulns.get(key);
        return allVulns(r).some((v) => (cVulns && cVulns.has(v)) || ((E.vulns && E.vulns[v]) || {}).category === key);
      }
      case "vendor": {
        const vVulns = I && I.vendorVulns && I.vendorVulns.get(key);
        return allVulns(r).some((v) => (vVulns && vVulns.has(v)) || ((E.vulns && E.vulns[v]) || {}).vendor === key);
      }
      case "software": {
        const sGroups = I && I.softBy && I.softBy.get(key);
        return (r.groups || []).some((g) => (sGroups && sGroups.has(g)) || (((E.groups && E.groups[g]) || {}).software || []).includes(key));
      }
      case "technique": {
        if ((r.techniques || []).includes(key)) return true;
        const tGroups = I && I.techBy && I.techBy.get(key);
        return (r.groups || []).some((g) => (tGroups && tGroups.has(g)) || (((E.groups && E.groups[g]) || {}).techniques || []).includes(key));
      }
      case "mitigation": {
        const techs = I && I.mitTechs && I.mitTechs.get(key) ? [...I.mitTechs.get(key).keys()] : Object.entries(E.techniques || {}).filter(([, t]) => (t.mitigations || []).includes(key)).map(([tk]) => tk);
        const techSet = new Set(techs);
        if ((r.techniques || []).some((t) => techSet.has(t))) return true;
        const grpSet = new Set();
        for (const t of techs) {
          if (I && I.techBy && I.techBy.get(t)) for (const g of I.techBy.get(t).keys()) grpSet.add(g);
        }
        return (r.groups || []).some((g) => grpSet.has(g));
      }
      case "mcampaign": {
        const c = (E.campaigns && E.campaigns[key]) || {};
        const cves = new Set(Object.keys(c.cves || {}));
        const grps = new Set(c.groups || []);
        const mv = I && I.mcampVictims ? I.mcampVictims.get(key) : null;
        const lo = (c.first || c.last) ? Date.parse(c.first || c.last) - 60 * 864e5 : null;
        const hi = (c.last || c.first) ? Date.parse(c.last || c.first) + 60 * 864e5 : null;
        const inCve = allVulns(r).some((v) => cves.has(v)) && (!grps.size || (r.groups || []).some((g) => grps.has(g)));
        const inVictim = mv && r.named && mv.has(r.victim) && (!r.date || lo == null || hi == null || (Date.parse(r.date) >= lo && Date.parse(r.date) <= hi));
        return Boolean(inCve || inVictim);
      }
      default:
        return false;
    }
  }

  function _projectEntities(entities, rows) {
    const clean = (entities || []).filter((e) => e && e.kind && e.key != null && e.key !== "");
    if (!clean.length) {
      return { rows: (rows || []).slice(), indirect: false, via: "", label: "All filtered attacks" };
    }
    // Conjunct-of-disjuncts: OR within the same kind, AND across distinct kinds (Shneiderman 1996 §4)
    const byKind = new Map();
    const viaList = [];
    for (const ent of clean) {
      if (!byKind.has(ent.kind)) byKind.set(ent.kind, []);
      byKind.get(ent.kind).push(ent.key);
      if (BRIDGE_LABELS[ent.kind] && !viaList.includes(BRIDGE_LABELS[ent.kind])) viaList.push(BRIDGE_LABELS[ent.kind]);
    }
    const groups = [...byKind.entries()];
    let matched = (rows || []).filter((r) => groups.every(([kind, keys]) => keys.some((key) => _rowMatchesEntity(r, kind, key))));
    // Fallback for mcampaign with no CVE/victim matches: include attributed group rows
    if (!matched.length && byKind.size === 1 && byKind.has("mcampaign")) {
      const E = _entDict();
      const grps = new Set(byKind.get("mcampaign").flatMap((ck) => ((E.campaigns && E.campaigns[ck]) || {}).groups || []));
      if (grps.size) matched = (rows || []).filter((r) => (r.groups || []).some((g) => grps.has(g)));
    }
    const label = groups.map(([kind, keys]) => keys.map((k) => _entityLabel(kind, k)).join(" or ")).join(" AND ");
    return { rows: matched, indirect: viaList.length > 0, via: viaList.join("; "), label };
  }

  function projectScope(scope, rows, meta) {
    const srcRows = rows || [];
    if (!scope || scope.mode === "entities") {
      return _projectEntities(scope ? scope.entities : [], srcRows);
    }
    if (scope.mode === "qb" && scope.qb) {
      if (typeof WS === "undefined" || !WS.evaluateQuery) {
        return { rows: [], indirect: false, via: "", label: "Visual query" };
      }
      const res = WS.evaluateQuery(scope.qb);
      const matchedRoots = (res && res.rows) || [];
      if (!matchedRoots.length) {
        return { rows: [], indirect: Boolean(BRIDGE_LABELS[scope.qb.rootKind]), via: BRIDGE_LABELS[scope.qb.rootKind] || "", label: "Visual query (0 matches)" };
      }
      if (scope.qb.rootKind === "attack") {
        const ids = new Set(matchedRoots.map((x) => x.root && x.root.key).filter(Boolean));
        return { rows: srcRows.filter((r) => ids.has(r.id)), indirect: false, via: "", label: "Visual query (Attacks)" };
      }
      const uniqEnts = [];
      const seen = new Set();
      for (const x of matchedRoots) {
        if (!x.root || !x.root.kind || !x.root.key) continue;
        const id = `${x.root.kind}|${x.root.key}`;
        if (!seen.has(id)) { seen.add(id); uniqEnts.push({ kind: x.root.kind, key: x.root.key }); }
      }
      const proj = _projectEntities(uniqEnts, srcRows);
      return { rows: proj.rows, indirect: proj.indirect, via: proj.via, label: `Visual query (${uniqEnts.length} ${scope.qb.rootKind}${uniqEnts.length === 1 ? "" : "s"})` };
    }
    return { rows: srcRows.slice(), indirect: false, via: "", label: "All filtered attacks" };
  }

  const LENS_ORDER = ["map", "trend", "bars", "matrix", "table"];
  const LENS_LABELS = {
    map: "World Map",
    trend: "Monthly Trend",
    bars: "Top Breakdown",
    matrix: "Coverage Matrix",
    table: "Attack Table",
  };

  const DIM_ORDER = ["group", "sector", "country", "type", "entry", "vuln", "ai_role", "technique"];
  const DIM_DEFS = {
    group:     { label: "Attacker group",    of: (r) => r.groups || [],     name: (k) => _entityLabel("group", k) },
    sector:    { label: "Sector",            of: (r) => (r.sector ? [r.sector] : []), name: (k) => _entityLabel("sector", k) },
    country:   { label: "Country",           of: (r) => (r.country ? [r.country] : []), name: (k) => country(k) },
    type:      { label: "Attack type",       of: (r) => r.types || [],      name: (k) => _entityLabel("type", k) },
    entry:     { label: "Entry point",       of: (r) => r.entry || [],      name: (k) => _entityLabel("entry", k) },
    vuln:      { label: "Vulnerability",     of: (r) => r.vulns || [],       name: (k) => _entityLabel("vuln", k) },
    ai_role:   { label: "AI role",           of: (r) => r.ai_roles || [],   name: (k) => _entityLabel("ai_role", k) },
    technique: { label: "Technique",         of: (r) => r.techniques || [], name: (k) => _entityLabel("technique", k) },
  };

  function _hasWorld(opts) {
    return Boolean((opts && opts.world) || _world || (typeof WORLD !== "undefined" && WORLD));
  }

  function _distinctValues(rows, dimKey) {
    const def = DIM_DEFS[dimKey];
    if (!def) return new Set();
    const s = new Set();
    for (const r of rows) for (const v of def.of(r)) if (v != null && v !== "") s.add(v);
    return s;
  }

  function _pinnedSingleKinds(scope) {
    const pinned = new Set();
    if (!scope || scope.mode !== "entities" || !Array.isArray(scope.entities)) return pinned;
    const byKind = new Map();
    for (const e of scope.entities) {
      if (!e || !e.kind) continue;
      if (!byKind.has(e.kind)) byKind.set(e.kind, new Set());
      byKind.get(e.kind).add(e.key);
    }
    for (const [k, set] of byKind.entries()) {
      if (set.size === 1) pinned.add(k);
    }
    return pinned;
  }

  function _countDim(rows, dimKey) {
    const def = DIM_DEFS[dimKey];
    const m = new Map();
    if (!def) return [];
    for (const r of rows) {
      for (const v of new Set(def.of(r))) {
        if (v != null && v !== "") m.set(v, (m.get(v) || 0) + 1);
      }
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1] || String(def.name(a[0])).localeCompare(String(def.name(b[0]))));
  }

  function _pickDefaultDim(rows, scope) {
    const pinned = _pinnedSingleKinds(scope);
    const candidates = DIM_ORDER.filter((d) => !pinned.has(d));
    const multi = candidates.find((d) => _distinctValues(rows, d).size >= 2);
    if (multi) return multi;
    const anyMulti = DIM_ORDER.find((d) => _distinctValues(rows, d).size >= 2);
    if (anyMulti) return anyMulti;
    return candidates.find((d) => _distinctValues(rows, d).size >= 1) || candidates[0] || "sector";
  }

  function _pickDefaultMatrixDims(rows, scope) {
    const pinned = _pinnedSingleKinds(scope);
    const multiUnpinned = DIM_ORDER.filter((d) => !pinned.has(d) && _distinctValues(rows, d).size >= 2);
    const multiAll = DIM_ORDER.filter((d) => _distinctValues(rows, d).size >= 2);
    const pool = multiUnpinned.length >= 2 ? multiUnpinned : multiAll;
    return [pool[0] || "group", pool[1] || "sector"];
  }

  function availableLenses(proj, opts = {}) {
    const rows = (proj && proj.rows) || [];
    const lenses = [];
    if (rows.some((r) => r.country) && _hasWorld(opts)) lenses.push("map");
    if (rows.some((r) => r.date && /^\d{4}-\d{2}/.test(r.date))) lenses.push("trend");
    if (rows.length > 0) lenses.push("bars");
    const multiDims = DIM_ORDER.filter((d) => _distinctValues(rows, d).size >= 2);
    if (multiDims.length >= 2) lenses.push("matrix");
    lenses.push("table");
    return lenses;
  }

  function _buildMonthSeries(rows, meta, fromYear, toYear) {
    const counts = new Map();
    const years = [];
    for (const r of rows) {
      if (!r.date || !/^\d{4}-\d{2}/.test(r.date)) continue;
      const m = r.date.slice(0, 7);
      counts.set(m, (counts.get(m) || 0) + 1);
      years.push(+r.date.slice(0, 4));
    }
    if (!years.length) return [];
    const curMonth = currentMonthKey(meta);
    const curYear = /^\d{4}/.test(curMonth) ? +curMonth.slice(0, 4) : Math.max(...years);
    const lo = fromYear || Math.min(...years);
    const hi = toYear || Math.max(...years);
    const span = hi - lo + 1;
    const series = [];
    outer: for (let y = lo; y <= hi; y++) {
      for (let m = 1; m <= 12; m++) {
        const key = `${y}-${String(m).padStart(2, "0")}`;
        if (key > curMonth) break outer;
        const partial = key === curMonth;
        const tick = (span <= 2 ? (m % 2 === 1 || m === 1) : m === 1) ? (span <= 2 ? key : String(y)) : null;
        series.push({ label: monthName(key) + (partial ? ", so far" : ""), value: counts.get(key) || 0, tick, key, partial });
      }
    }
    return series;
  }

  function _safeVictimLabel(r) {
    if (r.named && r.victim) return r.victim;
    const d = _dictMap();
    const sec = r.sector ? ((d[r.sector] && d[r.sector].name) || r.sector.split("/").pop()).toLowerCase() : "unknown-sector";
    return `${sec} organisation, ${country(r.country)}`;
  }

  function _csvEsc(v) {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  function _matrixData(rows, rDim, cDim) {
    const rTop = _countDim(rows, rDim).slice(0, 12).map(([k]) => k);
    const cTop = _countDim(rows, cDim).slice(0, 10).map(([k]) => k);
    const cellCounts = new Map();
    for (const r of rows) {
      const rVals = new Set(DIM_DEFS[rDim].of(r));
      const cVals = new Set(DIM_DEFS[cDim].of(r));
      for (const rv of rVals) {
        for (const cv of cVals) {
          const pk = `${rv}\u0000${cv}`;
          cellCounts.set(pk, (cellCounts.get(pk) || 0) + 1);
        }
      }
    }
    const val = (rv, cv) => cellCounts.get(`${rv}\u0000${cv}`) || 0;
    return { rTop, cTop, val };
  }

  function toCsv(proj, { lens = "table", dim = null, matrixDims = null, meta = null, fromYear = null, toYear = null } = {}) {
    const rows = (proj && proj.rows) || [];
    let lines;
    if (lens === "map") {
      const byCountry = countBy(rows, "country");
      lines = [["Country", "Attacks"], ...byCountry.map(([c, v]) => [country(c), v])];
    } else if (lens === "trend") {
      const series = _buildMonthSeries(rows, meta, fromYear, toYear);
      lines = [["Month", "Attacks"], ...series.map((d) => [d.partial ? `${d.key} (so far)` : d.key, d.value])];
    } else if (lens === "bars") {
      const dk = dim && DIM_DEFS[dim] ? dim : "sector";
      const def = DIM_DEFS[dk];
      const ranked = _countDim(rows, dk).slice(0, 15);
      lines = [[def.label, "Attacks"], ...ranked.map(([k, v]) => [def.name(k), v])];
    } else if (lens === "matrix") {
      const [rDim, cDim] = (Array.isArray(matrixDims) && matrixDims.length === 2 && DIM_DEFS[matrixDims[0]] && DIM_DEFS[matrixDims[1]])
        ? matrixDims
        : ["group", "sector"];
      const { rTop, cTop, val } = _matrixData(rows, rDim, cDim);
      lines = [
        [`${DIM_DEFS[rDim].label} \\ ${DIM_DEFS[cDim].label}`, ...cTop.map((ck) => DIM_DEFS[cDim].name(ck))],
        ...rTop.map((rk) => [DIM_DEFS[rDim].name(rk), ...cTop.map((ck) => val(rk, ck))]),
      ];
    } else {
      const sorted = [...rows].sort((a, b) => (b.date || "").localeCompare(a.date || "")).slice(0, 100);
      lines = [
        ["Date", "Victim", "Group", "Sector", "Country", "Evidence"],
        ...sorted.map((r) => [
          r.date || "",
          _safeVictimLabel(r),
          (r.groups || []).map((g) => _entityLabel("group", g)).join("; "),
          r.sector ? _entityLabel("sector", r.sector) : "",
          r.country ? country(r.country) : "",
          r.victim_grade || "",
        ]),
      ];
    }
    return lines.map((line) => line.map(_csvEsc).join(",")).join("\n");
  }

  function _downloadCsv(csvText, filename) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") return;
    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: filename });
    if (document.body && typeof document.body.append === "function") document.body.append(a);
    if (typeof a.click === "function") a.click();
    if (typeof a.remove === "function") a.remove();
    if (typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
  }

  function renderLensCard(host, opts = {}) {
    if (!host) return null;
    const {
      scope = { mode: "entities", entities: [] },
      rows = [],
      meta = null,
      region = "",
      fromYear = null,
      toYear = null,
      world = null,
      onOpenAttack = null,
      onPin = null,
      onLensChange = null,
      onDimChange = null,
      onMatrixChange = null,
      onCountryClick = null,
      onBarClick = null,
      onCellClick = null,
      onRemoveEntity = null,
      onClearScope = null,
      headerActions = null,
      title = null,
    } = opts;

    const proj = projectScope(scope, rows, meta);
    const avail = availableLenses(proj, { scope, world });
    let activeLens = opts.lens && avail.includes(opts.lens) ? opts.lens : (avail[0] || "table");
    let activeDim = opts.dim && DIM_DEFS[opts.dim] ? opts.dim : _pickDefaultDim(proj.rows, scope);
    let activeMatrix = (Array.isArray(opts.matrixDims) && opts.matrixDims.length === 2 && DIM_DEFS[opts.matrixDims[0]] && DIM_DEFS[opts.matrixDims[1]])
      ? opts.matrixDims.slice()
      : _pickDefaultMatrixDims(proj.rows, scope);
    let showTable = false;

    const bodyEl = el("div", { class: "lens-body" });
    const controlsEl = el("div", { class: "lens-controls" });
    const lensBar = el("div", { class: "lens-bar", role: "tablist", "aria-label": "Visualization lens" });

    const renderBody = () => {
      bodyEl.replaceChildren();
      controlsEl.replaceChildren();

      // Update active state on lens pills
      for (const btn of lensBar.querySelectorAll(".lens-pill")) {
        const on = btn.dataset.lens === activeLens;
        btn.classList.toggle("on", on);
        btn.setAttribute("aria-selected", String(on));
      }

      const spec = { scope, lens: activeLens, dim: activeDim, matrixDims: activeMatrix.slice(), title: title || proj.label };

      if (activeLens === "bars") {
        const dimSel = el("select", { class: "ws-select lens-dim-sel", "aria-label": "Breakdown dimension" },
          DIM_ORDER.map((dk) => {
            const o = el("option", { value: dk, text: DIM_DEFS[dk].label });
            if (dk === activeDim) o.selected = true;
            return o;
          }));
        dimSel.value = activeDim;
        dimSel.addEventListener("change", () => {
          activeDim = dimSel.value;
          showTable = false;
          if (onDimChange) onDimChange(activeDim);
          renderBody();
        });
        controlsEl.append(el("label", { class: "lens-ctrl-lbl" }, "By ", dimSel));
      } else if (activeLens === "matrix") {
        const makeSel = (idx, aria) => {
          const s = el("select", { class: "ws-select lens-dim-sel", "aria-label": aria },
            DIM_ORDER.map((dk) => {
              const o = el("option", { value: dk, text: DIM_DEFS[dk].label });
              if (dk === activeMatrix[idx]) o.selected = true;
              return o;
            }));
          s.value = activeMatrix[idx];
          s.addEventListener("change", () => {
            activeMatrix[idx] = s.value;
            showTable = false;
            if (onMatrixChange) onMatrixChange(activeMatrix.slice());
            renderBody();
          });
          return s;
        };
        controlsEl.append(
          el("label", { class: "lens-ctrl-lbl" }, "Rows ", makeSel(0, "Matrix rows dimension")),
          el("label", { class: "lens-ctrl-lbl" }, "Cols ", makeSel(1, "Matrix columns dimension")));
      }

      if (activeLens !== "table") {
        const tblBtn = el("button", {
          type: "button",
          class: "toggle lens-tbl-toggle",
          "aria-pressed": String(showTable),
          text: showTable ? "Chart" : "Table",
        });
        tblBtn.addEventListener("click", () => {
          showTable = !showTable;
          renderBody();
        });
        controlsEl.append(tblBtn);
      }

      if (proj.rows.length > 0) {
        const csvBtn = el("button", {
          type: "button",
          class: "toggle lens-csv-btn",
          title: "Download active lens as CSV",
          "aria-label": "Export CSV",
          text: "CSV",
          onclick: () => {
            const csv = toCsv(proj, { lens: activeLens, dim: activeDim, matrixDims: activeMatrix, meta, fromYear, toYear });
            _downloadCsv(csv, `cyberattacks-${activeLens}.csv`);
          },
        });
        controlsEl.append(csvBtn);
      }

      if (onPin) {
        controlsEl.append(el("button", {
          type: "button",
          class: "ws-btn ws-btn-sm lens-pin-btn",
          text: "Pin to My Dashboard",
          onclick: () => onPin(spec),
        }));
      }

      if (headerActions) {
        const items = Array.isArray(headerActions) ? headerActions : [headerActions];
        for (const it of items) if (it) controlsEl.append(it);
      }

      if (!proj.rows.length) {
        empty(bodyEl, "No attacks match the current selection scope and filters.");
        return;
      }

      if (activeLens === "map") {
        const byCountry = new Map(countBy(proj.rows, "country"));
        if (showTable) {
          bodyEl.append(tableView({
            head: ["Country", "Attacks"],
            rows: [...byCountry.entries()].map(([c, v]) => [country(c), v]),
            numeric: [1],
          }));
        } else {
          worldMap(bodyEl, byCountry, onCountryClick || null, region, world);
        }
      } else if (activeLens === "trend") {
        const series = _buildMonthSeries(proj.rows, meta, fromYear, toYear);
        if (showTable) {
          bodyEl.append(tableView({
            head: ["Month", "Attacks"],
            rows: [...series].reverse().map((d) => [d.partial ? `${d.key} (so far)` : d.key, d.value]),
            numeric: [1],
          }));
        } else {
          lineSeries(bodyEl, series);
        }
      } else if (activeLens === "bars") {
        const ranked = _countDim(proj.rows, activeDim).slice(0, 15);
        const def = DIM_DEFS[activeDim];
        if (showTable) {
          bodyEl.append(tableView({
            head: [def.label, "Attacks"],
            rows: ranked.map(([k, v]) => [def.name(k), v]),
            numeric: [1],
          }));
        } else {
          bars(
            bodyEl,
            ranked.map(([k, v]) => ({ label: def.name(k), value: v, unit: "attacks", key: k })),
            onBarClick ? { onClick: (d) => onBarClick(activeDim, d.key) } : undefined,
          );
        }
      } else if (activeLens === "matrix") {
        const [rDim, cDim] = activeMatrix;
        const { rTop, cTop, val } = _matrixData(proj.rows, rDim, cDim);
        if (showTable) {
          bodyEl.append(tableView({
            head: [`${DIM_DEFS[rDim].label} \\ ${DIM_DEFS[cDim].label}`, ...cTop.map((ck) => DIM_DEFS[cDim].name(ck))],
            rows: rTop.map((rk) => [DIM_DEFS[rDim].name(rk), ...cTop.map((ck) => val(rk, ck))]),
            numeric: cTop.map((_, i) => i + 1),
          }));
        } else {
          heatmap(
            bodyEl, rTop, cTop, val, DIM_DEFS[rDim].name, DIM_DEFS[cDim].name,
            onCellClick ? (rk, ck) => onCellClick(rDim, rk, cDim, ck) : null,
            `Attacks by ${DIM_DEFS[rDim].label.toLowerCase()} and ${DIM_DEFS[cDim].label.toLowerCase()}`,
          );
        }
      } else {
        const sorted = [...proj.rows].sort((a, b) => (b.date || "").localeCompare(a.date || "")).slice(0, 100);
        const tbody = el("tbody", {}, sorted.map((r) => {
          const tr = el("tr", { class: onOpenAttack ? "click" : null, tabindex: onOpenAttack ? "0" : null },
            el("td", { class: "n", text: r.date || "–" }),
            el("td", {}, el("span", { class: "victim" },
              el("span", { class: r.named ? null : "anon", text: _safeVictimLabel(r) }),
              claimedMark(r))),
            el("td", { text: (r.groups || []).map((g) => _entityLabel("group", g)).join(", ") || "–" }),
            el("td", { text: r.sector ? _entityLabel("sector", r.sector) : "–" }),
            el("td", { text: r.country ? country(r.country) : "–" }),
            el("td", {}, r.victim_grade ? el("span", { class: "grade " + r.victim_grade, text: r.victim_grade }) : "–"));
          if (onOpenAttack) {
            tr.addEventListener("click", () => onOpenAttack(r));
            tr.addEventListener("keydown", (e) => { if (e.key === "Enter") onOpenAttack(r); });
          }
          return tr;
        }));
        bodyEl.append(el("div", { class: "tablewrap" }, el("table", { class: "data" },
          el("thead", {}, el("tr", {}, ["Date", "Victim", "Group", "Sector", "Country", "Evidence"].map((h, i) => el("th", { class: i === 0 ? "n" : null, text: h })))),
          tbody)));
      }
    };

    for (const l of avail) {
      const btn = el("button", {
        type: "button",
        role: "tab",
        class: "lens-pill" + (l === activeLens ? " on" : ""),
        "data-lens": l,
        "aria-selected": String(l === activeLens),
        text: LENS_LABELS[l] || l,
      });
      btn.addEventListener("click", () => {
        activeLens = l;
        showTable = false;
        renderBody();
        if (onLensChange) onLensChange(l);
      });
      lensBar.append(btn);
    }

    const scopeChips = [];
    const hasEntities = scope && scope.mode === "entities" && Array.isArray(scope.entities) && scope.entities.length > 0;
    if (hasEntities) {
      scope.entities.slice(0, 8).forEach((e, idx) => {
        const lbl = _entityLabel(e.kind, e.key);
        const rm = onRemoveEntity ? el("button", {
          type: "button",
          class: "lens-chip-rm",
          "aria-label": `Remove ${lbl}`,
          text: "×",
          onclick: () => onRemoveEntity(idx),
        }) : null;
        scopeChips.push(el("span", { class: "lens-chip" }, lbl, rm));
      });
      if (scope.entities.length > 8) scopeChips.push(el("span", { class: "lens-chip", text: `+${scope.entities.length - 8} more` }));
    } else if (scope && scope.mode === "qb") {
      scopeChips.push(el("span", { class: "lens-chip", text: proj.label }));
    } else {
      scopeChips.push(el("span", { class: "lens-chip", text: "All filtered attacks" }));
    }

    const clearScopeBtn = hasEntities && onClearScope ? el("button", {
      type: "button",
      class: "ws-btn ws-btn-sm lens-clear-btn",
      text: "Clear scope",
      onclick: () => onClearScope(),
    }) : null;

    const metaRow = el("div", { class: "lens-meta" },
      el("div", { class: "lens-chips" }, scopeChips),
      clearScopeBtn,
      el("span", { class: "note", text: `${fmt.format(proj.rows.length)} attack${proj.rows.length === 1 ? "" : "s"}` }),
      proj.indirect ? el("span", { class: "lens-indirect-note", text: `Indirect projection via: ${proj.via}` }) : null);

    const head = el("div", { class: "lens-head" },
      el("div", { class: "lens-head-copy" },
        el("h3", { text: title || proj.label }),
        metaRow),
      controlsEl);

    host.replaceChildren(el("div", { class: "lens-card" }, head, lensBar, bodyEl));
    renderBody();
    return { proj, available: avail, getLens: () => activeLens, getDim: () => activeDim, getMatrixDims: () => activeMatrix.slice() };
  }

  const MAX_WIDGETS = 12;
  const MAX_TITLE_LEN = 120;
  const MAX_ENTITIES_PER_SCOPE = 24;
  const MAX_KEY_LEN = 300;
  const MAX_QB_CLAUSES = 12;
  const MAX_QB_DEPTH = 4;
  const VALID_QB_MODES = new Set(["must", "optional", "not"]);
  const VALID_QB_DIRS = new Set(["in", "out"]);
  const VALID_QB_GRADES = new Set(["speculative", "inferred", "claimed", "attributed", "confirmed"]);
  const VALID_QB_SPARQL_MODES = new Set(["named-graphs", "union"]);
  const VALID_QB_AGG_MODES = new Set(["rows", "count"]);

  function _cleanStr(val, maxLen) {
    if (typeof val !== "string") return "";
    return val.trim().slice(0, maxLen);
  }

  function _sanitizeQbClause(cl, depth) {
    if (!cl || typeof cl !== "object" || Array.isArray(cl) || depth > MAX_QB_DEPTH) return null;
    const p = _cleanStr(cl.p, 64);
    const targetKind = _cleanStr(cl.targetKind, 40);
    if (!p || !/^[A-Za-z][A-Za-z0-9_]*$/.test(p) || !targetKind || !/^[a-z_]+$/.test(targetKind)) return null;
    const mode = VALID_QB_MODES.has(cl.mode) ? cl.mode : "must";
    const dir = VALID_QB_DIRS.has(cl.dir) ? cl.dir : "out";
    const id = _cleanStr(cl.id, 40) || "c_0";
    const filterId = cl.filterId === null || cl.filterId === undefined || cl.filterId === ""
      ? null
      : _cleanStr(cl.filterId, MAX_KEY_LEN) || null;
    const showCol = Boolean(cl.showCol);
    const rawChildren = Array.isArray(cl.children) ? cl.children : [];
    const children = [];
    for (const ch of rawChildren) {
      if (children.length >= MAX_QB_CLAUSES) break;
      const norm = _sanitizeQbClause(ch, depth + 1);
      if (norm) children.push(norm);
    }
    return { id, mode, p, dir, targetKind, filterId, showCol, children };
  }

  function _normalizeScope(s) {
    if (!s || typeof s !== "object" || Array.isArray(s)) return null;
    if (s.mode === "entities") {
      if (!Array.isArray(s.entities)) return null;
      const entities = [];
      for (const e of s.entities) {
        if (entities.length >= MAX_ENTITIES_PER_SCOPE) break;
        if (!e || typeof e !== "object" || Array.isArray(e)) continue;
        const kind = _cleanStr(e.kind, 40);
        const key = _cleanStr(e.key, MAX_KEY_LEN);
        if (!kind || !/^[a-z_]+$/.test(kind) || !key) continue;
        entities.push({ kind, key });
      }
      return { mode: "entities", entities };
    }
    if (s.mode === "qb") {
      const q = s.qb;
      if (!q || typeof q !== "object" || Array.isArray(q)) return null;
      const rootKind = _cleanStr(q.rootKind, 40);
      if (!rootKind || !/^[a-z_]+$/.test(rootKind)) return null;
      const clauses = [];
      if (Array.isArray(q.clauses)) {
        for (const cl of q.clauses) {
          if (clauses.length >= MAX_QB_CLAUSES) break;
          const norm = _sanitizeQbClause(cl, 0);
          if (norm) clauses.push(norm);
        }
      }
      const qb = {
        rootKind,
        minGrade: VALID_QB_GRADES.has(q.minGrade) ? q.minGrade : "claimed",
        sparqlMode: VALID_QB_SPARQL_MODES.has(q.sparqlMode) ? q.sparqlMode : "named-graphs",
        aggMode: VALID_QB_AGG_MODES.has(q.aggMode) ? q.aggMode : "rows",
        clauses,
      };
      return { mode: "qb", qb };
    }
    return null;
  }

  function _normalizeWidget(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const lensVal = Object.prototype.hasOwnProperty.call(raw, "l") ? raw.l : raw.lens;
    if (typeof lensVal !== "string" || !LENS_ORDER.includes(lensVal)) return null;
    const scopeVal = Object.prototype.hasOwnProperty.call(raw, "s") ? raw.s : raw.scope;
    const scope = _normalizeScope(scopeVal);
    if (!scope) return null;
    const titleVal = Object.prototype.hasOwnProperty.call(raw, "t") ? raw.t : raw.title;
    const title = _cleanStr(titleVal, MAX_TITLE_LEN);
    const dimVal = Object.prototype.hasOwnProperty.call(raw, "d") ? raw.d : raw.dim;
    const dim = (typeof dimVal === "string" && Object.prototype.hasOwnProperty.call(DIM_DEFS, dimVal)) ? dimVal : undefined;
    const mdVal = Object.prototype.hasOwnProperty.call(raw, "md") ? raw.md : raw.matrixDims;
    const matrixDims = (Array.isArray(mdVal) && mdVal.length === 2
      && typeof mdVal[0] === "string" && typeof mdVal[1] === "string"
      && Object.prototype.hasOwnProperty.call(DIM_DEFS, mdVal[0])
      && Object.prototype.hasOwnProperty.call(DIM_DEFS, mdVal[1]))
      ? [mdVal[0], mdVal[1]]
      : undefined;
    const wdVal = Object.prototype.hasOwnProperty.call(raw, "wd") ? raw.wd : (raw.wide ? 2 : 1);
    const wd = wdVal === 2 ? 2 : 1;
    const out = { scope, lens: lensVal, wd };
    if (title) out.title = title;
    if (dim) out.dim = dim;
    if (matrixDims) out.matrixDims = matrixDims;
    return out;
  }

  function _utf8ToBase64url(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function _base64urlToUtf8(param) {
    if (typeof param !== "string" || !param.length) return null;
    if (!/^[A-Za-z0-9\-_]+$/.test(param)) return null;
    if (param.length % 4 === 1) return null;
    const b64 = param.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (param.length % 4)) % 4);
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  }

  function encodeWidgets(widgets) {
    if (!Array.isArray(widgets)) return _utf8ToBase64url(JSON.stringify({ v: 1, w: [] }));
    const w = [];
    for (const raw of widgets) {
      if (w.length >= MAX_WIDGETS) break;
      const n = _normalizeWidget(raw);
      if (!n) continue;
      const item = { s: n.scope, l: n.lens, wd: n.wd };
      if (n.title) item.t = n.title;
      if (n.dim) item.d = n.dim;
      if (n.matrixDims) item.md = n.matrixDims.slice();
      w.push(item);
    }
    return _utf8ToBase64url(JSON.stringify({ v: 1, w }));
  }

  function decodeWidgets(param) {
    try {
      const json = _base64urlToUtf8(param);
      if (json === null) return [];
      const parsed = JSON.parse(json);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
      if (parsed.v !== 1 || !Array.isArray(parsed.w)) return [];
      const out = [];
      for (const raw of parsed.w) {
        if (out.length >= MAX_WIDGETS) break;
        const n = _normalizeWidget(raw);
        if (n) out.push(n);
      }
      return out;
    } catch {
      return [];
    }
  }

  return {
    MAX_WIDGETS,
    setWorld, getWorld, projectScope, availableLenses, renderLensCard, toCsv,
    encodeWidgets, decodeWidgets, normalizeWidget: _normalizeWidget,
  };
})();

