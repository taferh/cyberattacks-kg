// The dashboard: loads the prepared views (src/cyberkg/views.py), filters in the browser, draws plain SVG,
// and organises the experience into 5 decision-driven tabs mapped to DevSecOps competency questions (CQ1–CQ14).
// Shared helpers (including static claim loaders and Hugging Face Space wake-up) are in common.js.
// Every name comes from data: it is inserted with textContent, never as HTML.
"use strict";

let DATA = null;      // {rows: [object], dict, campaigns, meta}
let WORLD = null;     // {viewBox, countries: {alpha-2: svg path}, other: [path]}, from site/world.json
let VIEW = [];        // filtered rows
let VIEW_ALL = [];    // the same filters at any evidence grade: the question sections compare grades themselves

const TAB_IDS = ["graph", "threats", "ai", "attacks", "ask"];
let ACTIVE_TAB = "graph";
const DIRTY_TABS = new Set(TAB_IDS);
let HIGHLIGHT_STORY = 0;
let AI_ROLE_FILTER = "";

// ------------------------------------------------------------------ helpers

const name = (key) => (key && DATA.dict[key] && DATA.dict[key].name) || (key ? key.split("/").pop() : "unknown");
function techLabel(k) { const d = DATA.dict[k]; return d ? (d.extra ? d.extra + " " : "") + (d.name || "") : k.split("/").pop(); }
function victimLabel(r) {
  if (r.named) return r.victim;
  const size = r.size ? name(r.size).toLowerCase() + " " : "";
  return `${size}${r.sector ? name(r.sector).toLowerCase() : "unknown-sector"} organisation, ${country(r.country)}`;
}
const kgLink = (kind, key, text) => el("a", { class: "kg", href: "explore.html#e=" + encodeURIComponent(kind + ":" + key), text: text || KG.name(kind, key) });
const kgPathUrl = (a, b) => "explore.html#path=" + encodeURIComponent(`${a.kind}:${a.key}~${b.kind}:${b.key}`);
const linkList = (kind, keys, n = 3) => keys.length ? el("span", {}, ...keys.slice(0, n).flatMap((k, i) => [i ? ", " : "", kgLink(kind, k)]), keys.length > n ? ` +${keys.length - n}` : "") : "–";
const gradeNote = "This section counts attacks at every evidence grade, whatever the evidence filter says: it is about how the evidence compares.";
const INITIAL = "initial-access";
const toExplorer = (kind, key) => { location.href = "explore.html#e=" + encodeURIComponent(kind + ":" + key); };
const clip = (t, n) => (t.length > n ? t.slice(0, n - 1) + "…" : t);
const clickable = (g, go) => { g.style.cursor = "pointer"; g.addEventListener("click", go); g.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); }); };
function bucketise(values, edges) { return edges.map(([label, test]) => ({ label, value: values.filter(test).length })); }

// 90-day period-over-period window helpers for executive KPIs and rising-group signals
function window90Bounds(R) {
  const f = readFilters();
  const metaLast = DATA && DATA.meta && DATA.meta.last_date ? DATA.meta.last_date : null;
  let anchorIso = null;
  if (metaLast && f.to >= +metaLast.slice(0, 4)) {
    anchorIso = metaLast.slice(0, 10);
  } else {
    let maxD = "";
    for (const r of R) if (r.date && r.date > maxD) maxD = r.date;
    anchorIso = maxD || `${f.to}-12-31`;
  }
  const endMs = Date.parse(anchorIso);
  return { anchorIso, endMs, curStartMs: endMs - 90 * 864e5, prevStartMs: endMs - 180 * 864e5 };
}

function split90(rows, bounds) {
  let cur = 0, prev = 0;
  for (const r of rows) {
    if (!r.date) continue;
    const t = Date.parse(r.date);
    if (t > bounds.curStartMs && t <= bounds.endMs) cur++;
    else if (t > bounds.prevStartMs && t <= bounds.curStartMs) prev++;
  }
  return { cur, prev };
}

function formatDelta90(cur, prev) {
  if (prev > 0) {
    const d = Math.round(((cur - prev) / prev) * 100);
    if (d > 0) return { short: `▲ +${d}%`, full: `▲ +${d}% vs prior 90d`, cls: "up", pct: d };
    if (d < 0) return { short: `▼ ${d}%`, full: `▼ ${d}% vs prior 90d`, cls: "down", pct: d };
    return { short: "• 0%", full: "• 0% vs prior 90d", cls: "flat", pct: 0 };
  }
  if (cur > 0) return { short: `▲ ${fmt.format(cur)} new`, full: `▲ ${fmt.format(cur)} in last 90d (0 prior)`, cls: "up", pct: null };
  return { short: "• 0 (90d)", full: "• 0 in last 90d", cls: "flat", pct: 0 };
}

// ------------------------------------------------------------------ tabs (ARIA tablist, URL hash synced)

function parseHash() {
  const h = location.hash.slice(1);
  if (!h) return { tab: null, attack: null };
  if (h === "ask") return { tab: "ask", attack: null };
  if (TAB_IDS.includes(h)) return { tab: h, attack: null };
  const p = new URLSearchParams(h);
  const tab = p.get("tab"), attack = p.get("attack");
  return { tab: TAB_IDS.includes(tab) ? tab : null, attack: attack || null };
}

function setHash(h) {
  try { history.replaceState(null, "", location.pathname + location.search + (h ? "#" + h : "")); } catch { /* sandboxed viewers */ }
}

function activateTab(id, { syncHash = true } = {}) {
  if (!TAB_IDS.includes(id)) id = "graph";
  ACTIVE_TAB = id;
  for (const tid of TAB_IDS) {
    const btn = $("tab-" + tid), panel = $("panel-" + tid);
    const on = tid === id;
    if (btn) {
      btn.setAttribute("aria-selected", String(on));
      btn.setAttribute("tabindex", on ? "0" : "-1");
    }
    if (panel) panel.hidden = !on;
  }
  if (syncHash && $("detail").hidden) {
    setHash(id === "ask" ? "ask" : id === "graph" ? "" : "tab=" + id);
  }
  if (DATA && DIRTY_TABS.has(id)) renderTab(id);
}

function setupTabs() {
  const tablist = document.querySelector('[role="tablist"]');
  const tabs = TAB_IDS.map((id) => $("tab-" + id)).filter(Boolean);
  for (const btn of tabs) {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  }
  if (tablist) {
    tablist.addEventListener("keydown", (e) => {
      const idx = tabs.indexOf(document.activeElement);
      if (idx < 0) return;
      let next = idx;
      if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = tabs.length - 1;
      else return;
      e.preventDefault();
      tabs[next].focus();
      activateTab(tabs[next].dataset.tab);
    });
  }
  const askNav = $("ask-nav-link");
  if (askNav) askNav.addEventListener("click", (e) => { e.preventDefault(); activateTab("ask"); $("ask").scrollIntoView({ behavior: "smooth", block: "start" }); });
  addEventListener("hashchange", () => {
    const { tab, attack } = parseHash();
    if (tab && tab !== ACTIVE_TAB) activateTab(tab, { syncHash: false });
    if (attack && DATA) {
      const row = DATA.rows.find((r) => r.id === attack);
      if (row) detail(row);
    }
  });
}

function setupMoreViews() {
  for (const det of document.querySelectorAll("details.more-views")) {
    det.addEventListener("toggle", () => {
      if (det.open && DATA) renderTab(ACTIVE_TAB);
    });
  }
}

// ------------------------------------------------------------------ charts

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

// Horizontal bars with 90-day trend badges on the right (CQ6)
function groupTrendBars(body, items, { onClick } = {}) {
  if (!items.length) return empty(body);
  const W = Math.max(body.clientWidth || 540, 340), rowH = 27, H = items.length * rowH + 22;
  const labelWidth = 152, trendWidth = 86;
  const { max, step } = axis(Math.max(...items.map((d) => d.value), 1));
  const x0 = labelWidth, x1 = W - trendWidth - 46, sx = (v) => x0 + ((x1 - x0) * v) / max;
  const svg = el("svg:svg", { class: "trend-bars", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": items.map((d) => `${d.label} ${d.value} ${d.delta.short}`).join("; ") });
  for (let v = 0; v <= max; v += step) {
    const x = sx(v);
    svg.append(el("svg:line", { class: "gridline", x1: x, x2: x, y1: 0, y2: H - 18 }), el("svg:text", { x, y: H - 4, "text-anchor": "middle", text: compact.format(v) }));
  }
  items.forEach((d, i) => {
    const y = i * rowH, w = Math.max(sx(d.value) - x0, 1), h = Math.min(16, rowH - 9);
    const g = el("svg:g", { class: "mark" });
    g.append(
      el("svg:rect", { class: "hit", x: 0, y, width: W, height: rowH }),
      el("svg:text", { class: "lab", x: x0 - 8, y: y + rowH / 2 + 4, "text-anchor": "end", text: clip(d.label, 21) }),
      el("svg:path", { class: "bar", d: roundRight(x0, y + (rowH - h) / 2, w, h, 4) }),
      el("svg:text", { class: "val", x: x0 + w + 6, y: y + rowH / 2 + 4, text: fmt.format(d.value) }),
      el("svg:text", { class: "trend-tag " + d.delta.cls, x: W - 4, y: y + rowH / 2 + 4, "text-anchor": "end", text: d.delta.short }));
    hover(g, `${fmt.format(d.value)} attacks`, d.label, `${d.delta.full} (${fmt.format(d.cur)} vs ${fmt.format(d.prev)}). Click to filter.`);
    if (onClick) clickable(g, () => onClick(d));
    svg.append(g);
  });
  svg.append(el("svg:line", { class: "axis", x1: x0, x2: x0, y1: 0, y2: H - 18 }));
  body.append(svg);
}

// High-EPSS non-KEV watchlist chart (CQ4) with 50% watch yardstick
function epssBars(body, items) {
  if (!items.length) return empty(body, "No non-KEV vulnerabilities with EPSS scores in the current reference data.");
  const W = Math.max(body.clientWidth || 860, 360), rowH = 27, top = 18, H = top + items.length * rowH + 22;
  const x0 = Math.min(270, Math.round(W * 0.36)), rightPad = 148, x1 = Math.max(x0 + 120, W - rightPad);
  const sx = (p) => x0 + (x1 - x0) * Math.max(0, Math.min(1, p));
  const svg = el("svg:svg", { class: "epss-bars", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "High-EPSS vulnerabilities not yet in CISA KEV" });

  for (const tick of [0, 0.25, 0.5, 0.75, 1]) {
    const x = sx(tick);
    const isThresh = tick === 0.5;
    svg.append(
      el("svg:line", { class: isThresh ? "threshline" : tick ? "gridline" : "axis", x1: x, x2: x, y1: top, y2: H - 18 }),
      el("svg:text", { x, y: H - 4, "text-anchor": "middle", text: `${Math.round(tick * 100)}%` }));
  }
  svg.append(el("svg:text", { class: "thresh-lab", x: sx(0.5), y: 11, "text-anchor": "middle", text: "50% EPSS watch line" }));

  items.forEach((d, i) => {
    const y = top + i * rowH, w = Math.max(sx(d.v.epss) - x0, 2), h = Math.min(16, rowH - 9);
    const g = el("svg:g", { class: "mark" });
    const leftText = d.prod ? `${d.cve} · ${d.prod}` : d.cve;
    const room = Math.floor((x0 - 12) / 6.6);
    const metaText = [`${(100 * d.v.epss).toFixed(0)}%`, d.v.cvss != null ? `CVSS ${d.v.cvss}` : null, d.by.length ? `${d.by.length} grp` : null].filter(Boolean).join(" · ");
    g.append(
      el("svg:rect", { class: "hit", x: 0, y, width: W, height: rowH }),
      el("svg:text", { class: "lab", x: x0 - 8, y: y + rowH / 2 + 4, "text-anchor": "end", text: clip(leftText, room) }),
      el("svg:path", { class: d.v.epss >= 0.5 ? "bar" : "bar partial", d: roundRight(x0, y + (rowH - h) / 2, w, h, 4) }),
      el("svg:text", { class: "val", x: x0 + w + 6, y: y + rowH / 2 + 4, text: metaText }));
    hover(g, `EPSS ${(100 * d.v.epss).toFixed(1)}%${d.v.cvss != null ? ` · CVSS ${d.v.cvss}` : ""}`,
      `${d.cve}${d.prod ? " — " + d.prod : ""}`,
      `${d.by.length ? "Linked groups: " + d.by.slice(0, 3).map((gk) => KG.name("group", gk)).join(", ") : "Not yet in CISA KEV"}. Click to open in graph.`);
    clickable(g, () => toExplorer("vuln", d.k));
    svg.append(g);
  });
  body.append(svg);
}

function worldMap(body, counts, onClick, region) {
  if (!WORLD) return empty(body, "The map could not be loaded.");
  const max = Math.max(0, ...counts.values());
  const edges = [1, 2, 3, 4, 5, 6, 7].map((k) => Math.max(k, Math.ceil(max ** ((k - 1) / 7))));
  const step = (v) => { let s = 0; for (let k = 0; k < 7; k++) if (v >= edges[k]) s = k + 1; return s; };
  const svg = el("svg:svg", { viewBox: WORLD.viewBox, width: "100%", role: "img", "aria-label": "Attacks by country of the victim; the table view lists them" });
  for (const d of WORLD.other) svg.append(el("svg:path", { class: "land none", d }));
  for (const [code, d] of Object.entries(WORLD.countries)) {
    const v = counts.get(code) || 0, g = el("svg:g", { class: "mark" });
    const outside = region && REGION[code] !== region;
    g.append(el("svg:path", { class: "land" + (v ? "" : " none") + (outside ? " outside" : ""), d, style: v ? `fill: var(--seq-${step(v)})` : null, "data-code": code }));
    hover(g, v ? fmt.format(v) + " attacks" : "no attacks", country(code));
    if (v && onClick) { g.style.cursor = "pointer"; g.addEventListener("click", () => onClick(code)); g.addEventListener("keydown", (e) => { if (e.key === "Enter") onClick(code); }); }
    else g.removeAttribute("tabindex");
    svg.append(g);
  }
  const used = edges.filter((e, i) => i === 0 || e > edges[i - 1] && e <= max);
  body.append(svg);
  if (region) {  // zoom to the region; shapes that wrap round the map (Russia, Pacific islands) are left out of the frame
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    const probe = el("svg:path", {});
    svg.append(probe);
    for (const p of svg.querySelectorAll("path[data-code]")) {
      if (REGION[p.dataset.code] !== region) continue;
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
      const [, , VW, VH] = WORLD.viewBox.split(" ").map(Number), ratio = VH / VW, pad = 12;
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

function meters(body, items) {
  if (!items.length) return empty(body);
  body.append(el("div", { class: "meter" }, items.flatMap((d) => [
    el("span", { text: d.label }),
    el("span", { class: "track", role: "img", "aria-label": `${d.label}: ${d.value} of ${d.total}` }, el("span", { class: "fill", style: `width:${d.total ? (100 * d.value) / d.total : 0}%` })),
    el("span", { class: "n", text: pct(d.value, d.total) })])));
}

// ------------------------------------------------------------------ filters

function readFilters() {
  return { from: +$("f-from").value, to: +$("f-to").value, sector: $("f-sector").value, country: $("f-country").value,
    type: $("f-type").value, group: $("f-group").value.trim().toLowerCase(), grade: $("f-grade").value, named: $("f-named").checked,
    region: ($("filters").querySelector("input[name=region]:checked") || {}).value || "" };
}

function updateMoreFiltersBadge(f) {
  const count = (f.country ? 1 : 0) + (f.type ? 1 : 0) + (f.group ? 1 : 0) + (f.named ? 1 : 0);
  const badge = $("f-more-badge"), btn = $("f-more-btn");
  if (badge) {
    badge.textContent = String(count);
    badge.hidden = count === 0;
  }
  if (btn) btn.classList.toggle("has-active", count > 0);
}

function apply() {
  const f = readFilters();
  updateMoreFiltersBadge(f);
  const gradeMax = f.grade ? GRADES.indexOf(f.grade) : 9;
  const groupKeys = f.group ? new Set(Object.entries(DATA.dict).filter(([k, v]) => k.startsWith("group/") && (v.name || "").toLowerCase().includes(f.group)).map(([k]) => k)) : null;
  const keep = (r, anyGrade) => {
    const y = r.date ? +r.date.slice(0, 4) : null;
    if (y != null && (y < f.from || y > f.to)) return false;
    if (f.sector && r.sector !== f.sector) return false;
    if (f.country && r.country !== f.country) return false;
    if (f.type && !r.types.includes(f.type)) return false;
    if (groupKeys && !r.groups.some((g) => groupKeys.has(g))) return false;
    if (!anyGrade && f.grade && !(r.victim_grade && GRADES.indexOf(r.victim_grade) <= gradeMax)) return false;
    if (f.named && !r.named) return false;
    return true;
  };
  const inSelection = DATA.rows.filter((r) => keep(r));
  VIEW = f.region ? inSelection.filter((r) => REGION[r.country] === f.region) : inSelection;
  VIEW_ALL = DATA.rows.filter((r) => keep(r, true) && (!f.region || REGION[r.country] === f.region));
  const perRegion = new Map(countBy(inSelection.filter((r) => REGION[r.country]).map((r) => ({ region: REGION[r.country] })), "region"));
  for (const lab of $("f-region").querySelectorAll("label")) {
    const v = lab.querySelector("input").value, n = v ? perRegion.get(v) || 0 : inSelection.length;
    lab.querySelector(".n").textContent = compact.format(n);
  }
  const q = new URLSearchParams(Object.entries(f).filter(([k, v]) => v && v !== true && k !== "grade").map(([k, v]) => [k, String(v)]));
  if (f.grade !== DEFAULT_GRADE) q.set("grade", f.grade);
  if (f.named) q.set("named", "1");
  try { history.replaceState(null, "", (q.toString() ? "?" + q : location.pathname) + location.hash); } catch { /* sandboxed viewers */ }
  renderAll();
}

function fillSelect(sel, entries) { for (const [v, t] of entries) sel.append(el("option", { value: v, text: t })); }

function setupFilters() {
  const years = [...new Set(DATA.rows.map((r) => r.date && +r.date.slice(0, 4)).filter(Boolean))].sort();
  const lo = Math.min(2020, ...years), hi = Math.max(...years, new Date().getFullYear());
  for (let y = lo; y <= hi; y++) { $("f-from").append(el("option", { value: y, text: y })); $("f-to").append(el("option", { value: y, text: y })); }
  $("f-from").value = lo; $("f-to").value = hi;
  fillSelect($("f-sector"), countBy(DATA.rows, "sector").map(([k]) => [k, name(k)]).sort((a, b) => a[1].localeCompare(b[1])));
  fillSelect($("f-country"), countBy(DATA.rows, "country").map(([k]) => [k, country(k)]).sort((a, b) => a[1].localeCompare(b[1])));
  fillSelect($("f-type"), countBy(DATA.rows, "types", true).map(([k]) => [k, name(k)]));
  for (const [k] of countBy(DATA.rows, "groups", true).slice(0, 500)) $("groups").append(el("option", { value: name(k) }));
  const q = new URLSearchParams(location.search);
  for (const k of ["from", "to", "sector", "country", "type", "group", "grade"]) if (q.get(k)) $("f-" + k).value = q.get(k);
  for (const [v, t] of [["", "World"], ...Object.entries(REGION_NAMES)]) {
    $("f-region").append(el("label", {}, el("input", { type: "radio", name: "region", value: v, checked: (q.get("region") || "") === v ? "" : null }),
      el("span", { class: "t", text: t }), el("span", { class: "n" })));
  }
  $("f-region").addEventListener("change", (e) => {
    const c = $("f-country").value;
    if (e.target.value && c && REGION[c] !== e.target.value) $("f-country").value = "";
  });
  // ADR 0038: claimed or better by default, claims marked; readers narrow to confirmed themselves
  $("f-grade").value = q.has("grade") ? q.get("grade") : DEFAULT_GRADE;
  $("f-named").checked = q.get("named") === "1";

  const moreBtn = $("f-more-btn"), morePanel = $("f-more-panel");
  if (moreBtn && morePanel) {
    moreBtn.addEventListener("click", () => {
      const open = morePanel.hidden;
      morePanel.hidden = !open;
      moreBtn.setAttribute("aria-expanded", String(open));
    });
  }

  $("filters").addEventListener("change", apply);
  $("f-group").addEventListener("input", debounce(apply, 250));
  $("filters").addEventListener("reset", () => setTimeout(() => {
    $("f-from").value = lo; $("f-to").value = hi; $("f-grade").value = DEFAULT_GRADE;
    $("f-region").querySelector("input[value='']").checked = true; apply();
  }));
  $("filters").addEventListener("submit", (e) => e.preventDefault());
}

// ------------------------------------------------------------------ rendering pipeline

function renderAll() {
  for (const id of TAB_IDS) DIRTY_TABS.add(id);
  renderKpis();
  renderTab(ACTIVE_TAB);
}

function renderTab(id) {
  DIRTY_TABS.delete(id);
  if (id === "graph") renderGraphTab();
  else if (id === "threats") renderPatchTab();
  else if (id === "ai") renderThreatsTab();
  else if (id === "attacks") renderImpactTab();
  else if (id === "ask") renderAskTab();
}

function kpiTile({ label, value, title, badge, badgeCls, sub, hero = false, onClick = null }) {
  const attrs = { class: "tile" + (hero ? " hero" : "") + (onClick ? " is-link" : "") };
  if (onClick) { attrs.role = "button"; attrs.tabindex = "0"; }
  const cardEl = el("div", attrs,
    el("div", { class: "label" }, label, onClick ? el("span", { class: "kpi-go", "aria-hidden": "true", text: "→" }) : null),
    el("div", { class: "kpi-val-row" },
      el("div", { class: "value", title: title || null, text: value }),
      badge ? el("span", { class: "kpi-delta " + (badgeCls || "flat"), text: badge }) : null),
    el("div", { class: "sub", text: sub }));
  if (onClick) clickable(cardEl, onClick);
  return cardEl;
}

function renderKpis() {
  const R = VIEW, n = R.length, Rall = VIEW_ALL, E = KG.ent || {}, f = readFilters();
  const bounds = window90Bounds(R);
  const { cur: cur90, prev: prev90 } = split90(R, bounds);
  const deltaAll = formatDelta90(cur90, prev90);
  const strong = R.filter((r) => r.victim_grade === "confirmed" || r.victim_grade === "attributed").length;
  const named = R.filter((r) => r.named).length;

  // KPI 2: Patch first (CQ1 / CQ4)
  const vulnsMap = E.vulns || {};
  const activeGroups = new Set(Rall.flatMap((r) => r.groups));
  const linkedVulns = new Set();
  for (const r of Rall) {
    for (const v of r.vulns) linkedVulns.add(v);
    for (const v of r.vulns_inferred) linkedVulns.add(v);
  }
  for (const g of activeGroups) for (const v of Object.keys(((E.groups || {})[g] || {}).cves || {})) linkedVulns.add(v);
  const kevLinked = [...linkedVulns].filter((v) => vulnsMap[v] && vulnsMap[v].kev).length;
  const highEpssWatch = Object.values(vulnsMap).filter((v) => v.epss != null && v.epss >= 0.5 && !v.kev).length;

  // KPI 3: Patch window (CQ2)
  const kevWithPub = Object.values(vulnsMap).filter((v) => v.kev && v.published && +v.kev.slice(0, 4) >= f.from && +v.kev.slice(0, 4) <= f.to);
  const gaps = kevWithPub.map((v) => days(v.published, v.kev));
  const posGaps = gaps.filter((d) => d >= 0);
  const medPatchDays = posGaps.length ? median(posGaps) : median(gaps);
  const within30 = gaps.filter((d) => d <= 30).length;
  const within7 = gaps.filter((d) => d <= 7).length;

  // KPI 4: Leading threat group (CQ6)
  const topG = countBy(R, "groups", true)[0] || null;
  let gDelta = { short: "• —", full: "", cls: "flat" }, gCur = 0, gPrev = 0;
  if (topG) {
    const gKey = topG[0];
    const gRows = R.filter((r) => r.groups.includes(gKey));
    const sp = split90(gRows, bounds);
    gCur = sp.cur; gPrev = sp.prev;
    gDelta = formatDelta90(gCur, gPrev);
  }

  // KPI 5: AI-driven attacks (CQ14)
  const aiRows = R.filter((r) => r.ai_roles.length || r.ai_agents || r.swarm.length);
  const aiWeapon = aiRows.filter((r) => r.ai_roles.includes("ai-role/weapon")).length;
  const aiUnsanc = aiRows.filter((r) => r.ai_roles.includes("ai-role/unsanctioned-agent")).length;
  const aiTarget = aiRows.filter((r) => r.ai_roles.includes("ai-role/target")).length;
  const aiSurface = aiRows.filter((r) => r.ai_roles.includes("ai-role/surface")).length;

  $("kpis").replaceChildren(
    kpiTile({
      label: "Attacks in view",
      value: fmt.format(n),
      badge: deltaAll.full,
      badgeCls: deltaAll.cls,
      sub: `${pct(strong, n)} confirmed or attributed · ${pct(named, n)} named · ${fmt.format(cur90)} in last 90d`,
      hero: true,
    }),
    kpiTile({
      label: "Patch first · CQ1 / CQ4",
      value: fmt.format(kevLinked),
      badge: highEpssWatch ? `▲ ${fmt.format(highEpssWatch)} high-EPSS` : "0 high-EPSS",
      badgeCls: highEpssWatch ? "warn" : "flat",
      sub: `KEV CVEs linked to active groups · ${fmt.format(highEpssWatch)} non-KEV with EPSS ≥ 50%`,
      onClick: () => activateTab("threats"),
    }),
    kpiTile({
      label: "Patch window · CQ2",
      value: medPatchDays != null ? `${fmt.format(Math.round(medPatchDays))}d` : "–",
      badge: gaps.length ? `${pct(within30, gaps.length)} ≤ 30d` : "No KEV",
      badgeCls: gaps.length && within30 / gaps.length >= 0.25 ? "warn" : "flat",
      sub: gaps.length ? `Median CVE publication → KEV · ${pct(within7, gaps.length)} within 7 days` : "No CISA KEV dates in selected years",
      onClick: () => activateTab("threats"),
    }),
    kpiTile({
      label: "Leading threat group · CQ6",
      value: topG ? clip(name(topG[0]), 16) : "–",
      title: topG ? name(topG[0]) : null,
      badge: topG ? `${gDelta.short} (90d)` : "No data",
      badgeCls: topG ? gDelta.cls : "flat",
      sub: topG ? `${fmt.format(topG[1])} attacks (${pct(topG[1], n)} of view) · ${fmt.format(gCur)} in last 90d` : "No attacker group recorded in this filter",
      onClick: () => activateTab("ai"),
    }),
    kpiTile({
      label: "AI-driven attacks · CQ14",
      value: fmt.format(aiRows.length),
      badge: `${pct(aiRows.length, n)} of view`,
      badgeCls: aiRows.length ? "info" : "flat",
      sub: `${aiWeapon} weapon · ${aiUnsanc} unsanctioned · ${aiTarget} target · ${aiSurface} surface`,
      onClick: () => activateTab("attacks"),
    }));

  const badgeAi = $("badge-ai");
  if (badgeAi) { badgeAi.textContent = fmt.format(aiRows.length); badgeAi.hidden = !aiRows.length; }
  const badgeAtt = $("badge-attacks");
  if (badgeAtt) { badgeAtt.textContent = compact.format(n); badgeAtt.hidden = !n; }
}

// ------------------------------------------------------------------ Tab 1: 5-Second Brief & Graph

function buildHighlightStories(R, Rall) {
  const E = KG.ent || {}, I = KG.idx;
  const stories = [];

  const mitForGroup = (g) => {
    const score = new Map();
    for (const t of (E.groups && E.groups[g] && E.groups[g].techniques) || []) {
      for (const m of (E.techniques && E.techniques[t] && E.techniques[t].mitigations) || []) score.set(m, (score.get(m) || 0) + 1);
    }
    return [...score].sort((a, b) => b[1] - a[1])[0]?.[0] || null;
  };
  const initTechForGroup = (g) => ((E.groups && E.groups[g] && E.groups[g].techniques) || [])
    .find((t) => ((E.techniques && E.techniques[t] && E.techniques[t].tactics) || []).includes(INITIAL)) || ((E.groups && E.groups[g] && E.groups[g].techniques) || [])[0] || null;

  // Story 1: What to patch first? (CQ1/CQ3/CQ5)
  if (E.vulns && Object.keys(E.vulns).length && I) {
    const vulnCounts = new Map();
    for (const r of Rall) {
      for (const v of r.vulns) vulnCounts.set(v, (vulnCounts.get(v) || 0) + 2);
      for (const v of r.vulns_inferred) vulnCounts.set(v, (vulnCounts.get(v) || 0) + 1);
    }
    const bestVuln = [...vulnCounts].sort((a, b) => b[1] - a[1]).map(([v]) => v).find((v) => {
      const x = E.vulns[v];
      const by = [...(I.vulnBy.get(v) || new Map()).keys()].filter((k) => k.startsWith("group/"));
      return x && x.category && by.length;
    });
    if (bestVuln) {
      const vObj = E.vulns[bestVuln];
      const by = [...(I.vulnBy.get(bestVuln) || new Map()).entries()].filter(([k]) => k.startsWith("group/"))
        .sort((a, b) => (I.groupAttacks.get(b[0]) || []).length - (I.groupAttacks.get(a[0]) || []).length);
      const [gKey, gGrade] = by[0];
      const catKey = vObj.category;
      const mitKey = mitForGroup(gKey);
      const statedN = Rall.filter((r) => r.vulns.includes(bestVuln)).length;
      const possN = Rall.filter((r) => r.vulns_inferred.includes(bestVuln)).length;
      const nodes = [
        { kind: "group", key: gKey, label: KG.name("group", gKey), sub: `${fmt.format((I.groupAttacks.get(gKey) || []).length)} attacks` },
        { kind: "vuln", key: bestVuln, label: KG.name("vuln", bestVuln), rel: "exploits", grade: gGrade || "attributed",
          sub: [vObj.cvss != null ? `CVSS ${vObj.cvss}` : null, vObj.epss != null ? `EPSS ${(100 * vObj.epss).toFixed(0)}%` : null].filter(Boolean).join(" · ") || `${statedN + possN} linked` },
        { kind: "category", key: catKey, label: KG.name("category", catKey), rel: "product category", grade: "inferred",
          sub: [vObj.vendor, vObj.product].filter(Boolean).join(" ") || "inferred category" },
      ];
      if (mitKey) nodes.push({ kind: "mitigation", key: mitKey, label: KG.name("mitigation", mitKey).replace(/^M\d+ /, ""), rel: "countered by", grade: "attributed", sub: (E.mitigations[mitKey] || {}).id || "ATT&CK" });
      stories.push({
        id: "patch",
        tag: "What to patch first? (CQ1/CQ3/CQ5)",
        title: `${KG.name("group", gKey)} → ${KG.name("vuln", bestVuln)} → ${KG.name("category", catKey)}`,
        summary: `${fmt.format(statedN)} stated and ${fmt.format(possN)} possible attacks connect ${KG.name("group", gKey)} to ${KG.name("vuln", bestVuln)} (${vObj.product || "affected product"}) in ${KG.name("category", catKey)}.`,
        nodes,
        ctaLabel: "Open Vulnerability Blast Radius",
        ctaHref: "explore.html#playbook=vuln&cve=" + encodeURIComponent(bestVuln),
        tabLabel: "Open Patch First",
        onTab: () => activateTab("threats"),
      });
    }
  }

  // Story 2: Who threatens our sector? (CQ6/CQ7)
  const topSector = countBy(Rall, "sector")[0]?.[0];
  if (topSector && E.groups && E.techniques && I) {
    const sectorGroups = countBy(Rall.filter((r) => r.sector === topSector), "groups", true);
    const chosenGroup = sectorGroups.find(([g]) => initTechForGroup(g))?.[0] || sectorGroups[0]?.[0];
    if (chosenGroup) {
      const techKey = initTechForGroup(chosenGroup);
      const mitKey = techKey ? ((E.techniques[techKey] || {}).mitigations || [])[0] : mitForGroup(chosenGroup);
      const hits = sectorGroups.find(([g]) => g === chosenGroup)?.[1] || 0;
      const nodes = [
        { kind: "sector", key: topSector, label: KG.name("sector", topSector), sub: `${fmt.format(Rall.filter((r) => r.sector === topSector).length)} attacks` },
        { kind: "group", key: chosenGroup, label: KG.name("group", chosenGroup), rel: "targeted by", grade: "claimed", sub: `${fmt.format(hits)} in sector` },
      ];
      if (techKey) nodes.push({ kind: "technique", key: techKey, label: KG.name("technique", techKey).replace(/^T[\d.]+ /, ""), rel: "gets in via", grade: "attributed", sub: (E.techniques[techKey] || {}).id || "ATT&CK" });
      if (mitKey) nodes.push({ kind: "mitigation", key: mitKey, label: KG.name("mitigation", mitKey).replace(/^M\d+ /, ""), rel: "mitigated by", grade: "attributed", sub: (E.mitigations[mitKey] || {}).id || "ATT&CK" });
      stories.push({
        id: "sector",
        tag: "Who threatens our sector? (CQ6/CQ7)",
        title: `${KG.name("sector", topSector)} → ${KG.name("group", chosenGroup)}${mitKey ? " → " + KG.name("mitigation", mitKey).replace(/^M\d+ /, "") : ""}`,
        summary: `Most targeted sector in view (${KG.name("sector", topSector)}) linked through ${KG.name("group", chosenGroup)} to its ATT&CK initial-access technique and mapped mitigation.`,
        nodes,
        ctaLabel: "Open Exposure Brief",
        ctaHref: "explore.html#playbook=exposure&sector=" + encodeURIComponent(topSector),
        tabLabel: "Open Threats & Defences",
        onTab: () => activateTab("ai"),
      });
    }
  }

  // Story 3: Where is AI involved? (CQ14)
  const aiAttacks = R.filter((r) => r.ai_roles.length || r.ai_agents || r.swarm.length)
    .sort((a, b) => (GRADES.indexOf(a.ai_grade || "speculative") - GRADES.indexOf(b.ai_grade || "speculative")) || (b.named - a.named) || (b.date || "").localeCompare(a.date || ""));
  if (aiAttacks.length) {
    const sample = aiAttacks[0];
    const roleKey = sample.ai_roles[0] || null;
    const nodes = [];
    if (roleKey) nodes.push({ kind: "ai_role", key: roleKey, label: name(roleKey), sub: `${fmt.format(R.filter((r) => r.ai_roles.includes(roleKey)).length)} attacks` });
    nodes.push({ kind: "attack", key: sample.id, attackRow: sample, label: clip(victimLabel(sample), 26), rel: roleKey ? "seen in" : "AI attack", grade: sample.ai_grade || sample.victim_grade || "attributed", sub: sample.date || "date unknown" });
    if (sample.sector) nodes.push({ kind: "sector", key: sample.sector, label: KG.name("sector", sample.sector), rel: "victim sector", grade: sample.victim_grade || "attributed", sub: country(sample.country) });
    if (sample.groups[0]) nodes.push({ kind: "group", key: sample.groups[0], label: KG.name("group", sample.groups[0]), rel: "attributed to", grade: sample.group_grade || "claimed", sub: sample.human_role ? name(sample.human_role) : "group" });
    stories.push({
      id: "ai",
      tag: "Where is AI involved? (CQ14)",
      title: `${roleKey ? name(roleKey) + " · " : ""}${clip(victimLabel(sample), 34)}`,
      summary: `${fmt.format(aiAttacks.length)} AI-involved attacks in view — click the highlighted attack node to inspect its static claim provenance.`,
      nodes,
      sampleAttack: sample,
      ctaLabel: "Open AI Attack Surface",
      ctaHref: "explore.html#playbook=ai",
      tabLabel: "Open AI & Impact",
      onTab: () => activateTab("attacks"),
    });
  }

  return stories;
}

function drawHighlightSvg(story) {
  const nodes = story.nodes;
  const W = 960, H = 160, padX = 115;
  const span = nodes.length > 1 ? (W - 2 * padX) / (nodes.length - 1) : 0;
  const y = 76;
  const svg = el("svg:svg", { class: "hl-svg", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": story.title });
  svg.append(el("svg:defs", {}, el("svg:marker", { id: "hl-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto" },
    el("svg:path", { d: "M0,1L9,5L0,9z", class: "gv-arrow on" }))));

  nodes.forEach((nd, i) => {
    const x = nodes.length === 1 ? W / 2 : padX + i * span;
    nd._x = x;
    if (i > 0) {
      const prev = nodes[i - 1];
      const x1 = prev._x + 30, x2 = x - 34;
      const lcls = "hl-edge" + (nd.grade ? " " + nd.grade : "");
      svg.append(
        el("svg:line", { class: lcls, x1, y1: y, x2, y2: y, "marker-end": "url(#hl-arrow)" }),
        el("svg:text", { class: "hl-rel", x: (x1 + x2) / 2, y: y - 10, "text-anchor": "middle", text: nd.rel || "" }),
        nd.grade ? el("svg:text", { class: "hl-grade", x: (x1 + x2) / 2, y: y + 18, "text-anchor": "middle", text: nd.grade }) : null);
    }
  });

  nodes.forEach((nd) => {
    const fam = nd.kind === "attack" ? "event" : (KG.FAMILY[nd.kind] || "behaviour");
    const glyph = nd.kind === "attack" ? "A" : KG.glyph(nd.kind, nd.key);
    const kindLabel = nd.kind === "attack" ? "Attack" : (KG.KINDS[nd.kind]?.label || nd.kind);
    const g = el("svg:g", { class: `hl-node fam-${fam}`, transform: `translate(${nd._x},${y})`, role: "button", tabindex: "0",
      "aria-label": `${kindLabel}: ${nd.label}` });
    g.append(
      el("svg:circle", { class: "shape", r: 22 }),
      el("svg:text", { class: "glyph", "text-anchor": "middle", dy: "0.35em", "font-size": glyph.length > 2 ? 9 : 11, text: glyph }),
      el("svg:text", { class: "hl-kind", y: -32, "text-anchor": "middle", text: kindLabel }),
      el("svg:text", { class: "hl-label", y: 40, "text-anchor": "middle", text: clip(nd.label, 24) }),
      nd.sub ? el("svg:text", { class: "hl-sub", y: 56, "text-anchor": "middle", text: clip(nd.sub, 26) }) : null);
    const go = () => {
      hideTip();
      if (nd.attackRow) detail(nd.attackRow);
      else toExplorer(nd.kind, nd.key);
    };
    hover(g, nd.sub || kindLabel, `${kindLabel}: ${nd.label}`, nd.attackRow ? "Click to open static claim provenance" : "Click to explore in the knowledge graph");
    clickable(g, go);
    svg.append(g);
  });
  return svg;
}

function renderHighlights() {
  const fig = $("c-highlights");
  const stories = buildHighlightStories(VIEW, VIEW_ALL);
  if (!stories.length) {
    fig.replaceChildren(el("p", { class: "empty", text: "No connected graph paths match the current filter selection. Widen your filters or open the full interactive graph." }));
    return;
  }
  if (HIGHLIGHT_STORY >= stories.length) HIGHLIGHT_STORY = 0;
  const current = stories[HIGHLIGHT_STORY];

  const switcher = el("div", { class: "hl-switcher", role: "group", "aria-label": "Choose a decision path" },
    stories.map((st, idx) => el("button", {
      type: "button",
      class: "hl-pill" + (idx === HIGHLIGHT_STORY ? " on" : ""),
      "aria-pressed": String(idx === HIGHLIGHT_STORY),
      text: st.tag,
      onclick: () => { HIGHLIGHT_STORY = idx; renderHighlights(); },
    })));

  const stage = el("div", { class: "hl-stage" },
    drawHighlightSvg(current),
    el("div", { class: "hl-caption" },
      el("p", { class: "hl-summary", text: current.summary }),
      el("div", { class: "hl-actions" },
        current.sampleAttack ? el("button", { type: "button", class: "toggle", text: "Inspect claim provenance", onclick: () => detail(current.sampleAttack) }) : null,
        current.ctaHref ? el("a", { class: "toggle", href: current.ctaHref, text: current.ctaLabel + " →" }) : null,
        current.onTab ? el("button", { type: "button", class: "toggle", text: current.tabLabel, onclick: current.onTab }) : null)));

  fig.replaceChildren(switcher, stage);
}

function renderGraphTab() {
  renderHighlights();
  const R = VIEW, n = R.length, f = readFilters();
  const months = new Map();
  for (const r of R) if (r.date) { const m = r.date.slice(0, 7); months.set(m, (months.get(m) || 0) + 1); }
  const curMonth = currentMonthKey(DATA.meta);
  const series = [];
  outer: for (let y = f.from; y <= f.to; y++) for (let m = 1; m <= 12; m++) {
    const key = `${y}-${String(m).padStart(2, "0")}`;
    if (key > curMonth) break outer;
    const partial = key === curMonth;
    series.push({ label: monthName(key) + (partial ? ", so far" : ""), value: months.get(key) || 0, tick: m === 1 ? String(y) : null, key, partial });
  }
  const byCountry = new Map(countBy(R, "country"));

  card("c-month", "Monthly attack trend", "By date of attack; if unknown, by leak-site listing or disclosure date.",
    (b) => lineSeries(b, series), () => ({ head: ["Month", "Attacks"], rows: [...series].reverse().map((d) => [d.partial ? `${d.key} (so far)` : d.key, d.value]), numeric: [1] }),
    `${pct(R.filter((r) => r.date_kind === "attack").length, n)} carry a reported attack date. Open endpoint marks the current month in progress.`);

  card("c-map", "Global victim footprint", "Attacks by victim country. Click any shaded country to filter.",
    (b) => worldMap(b, byCountry, (code) => { $("f-country").value = code; apply(); }, f.region),
    () => ({ head: ["Country", "Attacks"], rows: [...byCountry].map(([k, v]) => [country(k), v]), numeric: [1] }),
    R.some((r) => !r.country) ? `${fmt.format(R.filter((r) => !r.country).length)} attacks (${pct(R.filter((r) => !r.country).length, n)}) have no known country.` : "Every attack in this selection has a known country.");
}

// ------------------------------------------------------------------ Tab 2: Patch First · CQ1–5 (panel-threats)

function parallelSets(body, triples, axes) {
  if (!triples.length) return empty(body);
  const tot = axes.map((_, i) => { const m = new Map(); for (const t of triples) m.set(t[i], (m.get(t[i]) || 0) + t[3]); return m; });
  const keep = axes.map(([, , n], i) => new Set([...tot[i]].sort((a, b) => b[1] - a[1]).slice(0, tot[i].size > n ? n - 1 : n).map(([k]) => k)));
  const merged = new Map();
  for (const t of triples) {
    const k = t.slice(0, 3).map((x, i) => (keep[i].has(x) ? x : "other")).join("|");
    merged.set(k, (merged.get(k) || 0) + t[3]);
  }
  const P = [...merged].map(([k, n]) => [...k.split("|"), n]), T = P.reduce((a, p) => a + p[3], 0);
  const order = axes.map((_, i) => { const m = new Map(); for (const p of P) m.set(p[i], (m.get(p[i]) || 0) + p[3]);
    return new Map([...m].sort((a, b) => (a[0] === "other") - (b[0] === "other") || b[1] - a[1]).map(([k, n], j) => [k, { n, j }])); });
  const W = Math.max(body.clientWidth || 860, 600), top = 30, H = 460, gap = 8, bw = 10;
  const ax = [170, Math.round(W / 2) - 40, W - 200];
  const k = Math.min(...order.map((o) => (H - top - 10 - gap * (o.size - 1)) / T));
  order.forEach((o) => { let y = top; for (const v of o.values()) { v.y = y; v.h = v.n * k; v.in = y; v.out = y; y += v.h + gap; } });
  const rank = (i, p) => order[i].get(p[i]).j;
  const by = (...ix) => (a, b) => { for (const i of ix) { const d = rank(i, a) - rank(i, b); if (d) return d; } return 0; };
  const slot = (i, cmp, field) => { const s = new Map(); for (const p of [...P].sort(cmp)) { const v = order[i].get(p[i]); s.set(p, v[field]); v[field] += p[3] * k; } return s; };
  const s0 = slot(0, by(1, 2), "out"), s1in = slot(1, by(0, 2), "in"), s1out = slot(1, by(2, 0), "out"), s2 = slot(2, by(1, 0), "in");
  const band = (x0, y0, x1, y1, h) => { const xm = (x0 + x1) / 2; return `M${x0},${y0}C${xm},${y0} ${xm},${y1} ${x1},${y1}L${x1},${y1 + h}C${xm},${y1 + h} ${xm},${y0 + h} ${x0},${y0 + h}Z`; };
  const label = (i, key) => (key === "other" ? "Other" : KG.name(axes[i][0], key));
  const svg = el("svg:svg", { class: "ps", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": axes.map((a) => a[1]).join(" → ") });
  axes.forEach(([, title], i) => svg.append(el("svg:text", { class: "ps-axis", x: i === 0 ? ax[0] + bw : ax[i], y: 14, "text-anchor": i === 0 ? "end" : "start", text: title })));
  const bands = el("svg:g", { class: "ps-bands" }), nodes = el("svg:g");
  const focus = (i, key) => { svg.classList.toggle("focus", key != null); for (const b of bands.children) b.classList.toggle("on", key != null && b.dataset["a" + i] === key); };
  for (const p of [...P].sort((a, b) => b[3] - a[3])) {
    const h = p[3] * k, g = el("svg:g", { class: "ps-band", "data-a0": p[0], "data-a1": p[1], "data-a2": p[2] });
    g.append(el("svg:path", { d: band(ax[0] + bw, s0.get(p), ax[1], s1in.get(p), h) }), el("svg:path", { d: band(ax[1] + bw, s1out.get(p), ax[2], s2.get(p), h) }));
    g.addEventListener("pointermove", (e) => showTip(e, `${fmt.format(p[3])} attack paths`, p.slice(0, 3).map((x, i) => label(i, x)).join(" → ")));
    g.addEventListener("pointerleave", hideTip);
    bands.append(g);
  }
  order.forEach((o, i) => {
    const fam = KG.FAMILY[axes[i][0]];
    for (const [key, v] of o) {
      const g = el("svg:g", { class: `ps-node fam-${key === "other" ? "other" : fam}` });
      const tx = i === 0 ? ax[0] - 6 : ax[i] + bw + 6, room = i === 0 ? 24 : i === 1 ? 22 : 28;
      g.append(el("svg:rect", { class: "hit", x: i === 0 ? 0 : ax[i], y: v.y - 2, width: i === 0 ? ax[0] + bw : i === 1 ? 190 : W - ax[i], height: Math.max(v.h, 6) + 4 }),
        el("svg:rect", { class: "dot", x: ax[i], y: v.y, width: bw, height: Math.max(v.h, 1.5), rx: 2 }));
      if (v.h >= 11) g.append(el("svg:text", { class: "lab", x: tx, y: v.y + Math.min(v.h / 2, 9) + 4, "text-anchor": i === 0 ? "end" : "start", text: clip(label(i, key), room) }));
      hover(g, `${fmt.format(v.n)} attack paths`, label(i, key), key === "other" ? "folded together" : "click to open it in the graph");
      g.addEventListener("pointerenter", () => focus(i, key)); g.addEventListener("focus", () => focus(i, key));
      g.addEventListener("pointerleave", () => focus(i, null)); g.addEventListener("blur", () => focus(i, null));
      if (key !== "other") clickable(g, () => toExplorer(axes[i][0], key));
      nodes.append(g);
    }
  });
  svg.append(bands, nodes);
  body.append(svg);
}

function renderInlineProofChain(hops, { links = [], claimLookupArgs = null } = {}) {
  const rank = { speculative: 0, inferred: 1, claimed: 2, attributed: 3, confirmed: 4 };
  let weakIdx = -1, minSc = Infinity;
  hops.forEach((h, i) => { const sc = rank[h.evGrade] ?? 2; if (sc < minSc) { minSc = sc; weakIdx = i; } });
  const showWeak = hops.length > 1 && weakIdx >= 0 && minSc < 4;
  const quoteEls = [];

  const chain = el("div", { class: "ws-chain" }, hops.map((h, i) => {
    const isLast = i === hops.length - 1;
    const isWeak = showWeak && i === weakIdx;
    const gr = h.evGrade && h.evGrade in rank ? h.evGrade : "claimed";
    const srcEl = el("p", { class: "ws-step-src" },
      el("strong", { text: `${h.src || "Knowledge graph"}: ` }),
      el("span", { text: h.note || "" }));
    quoteEls.push(srcEl);
    return el("div", { class: "ws-step-row" },
      el("div", { class: "ws-step-rail" },
        el("span", { class: "ws-hop-badge" + (isWeak ? " weak" : ""), text: `Hop ${i + 1}` }),
        !isLast ? el("div", { class: `ws-step-line ${gr}` }) : null),
      el("div", { class: "ws-step-body" },
        el("div", { class: "ws-step-card" + (isWeak ? " weak" : "") },
          el("div", { class: "ws-step-top" },
            el("span", { class: "ws-chip", text: h.from }),
            el("span", { class: "ws-verb-pill", text: `${h.verb} →` }),
            el("span", { class: "ws-chip", text: h.to }),
            el("span", { class: "ws-step-right" },
              isWeak ? el("span", { class: "ws-weakest", text: "Weakest link" }) : null,
              el("span", { class: `ws-grade g-${gr}` }, el("span", { class: "ws-grade-dot", "aria-hidden": "true" }), gr))),
          srcEl,
          h.rdf ? el("div", { class: "ws-step-rdf", text: h.rdf }) : null)));
  }));

  if (claimLookupArgs && typeof loadStaticEntityClaims === "function") {
    const { hopIdx, subjectKey, objectKey, verb } = claimLookupArgs;
    loadStaticEntityClaims(subjectKey, objectKey, verb).then((hits) => {
      const hit = hits && hits.find((c) => c.quote);
      if (hit && quoteEls[hopIdx]) {
        quoteEls[hopIdx].replaceChildren(
          el("strong", { text: `${hit.srcname || "Claim source"}: ` }),
          el("span", { text: `“${hit.quote}”` }));
      }
    }).catch(() => {});
  }

  return el("div", {}, chain, links.length ? el("div", { class: "why-actions" }, links) : null);
}

function expandableProofTable({ head, rows, numeric = [], buildProof }) {
  if (!rows.length) return el("p", { class: "empty", text: "Nothing in the current selection." });
  const tbody = el("tbody");
  const colCount = head.length + 1;
  rows.forEach((r, idx) => {
    const btn = el("button", { type: "button", class: "why-btn", "aria-expanded": "false", text: "Why? (3 hops)" });
    let proofTr = null;
    btn.addEventListener("click", () => {
      const open = btn.getAttribute("aria-expanded") === "true";
      if (open) {
        if (proofTr) proofTr.remove();
        proofTr = null;
        btn.setAttribute("aria-expanded", "false");
        btn.textContent = "Why? (3 hops)";
      } else {
        proofTr = el("tr", { class: "why-proof-row" }, el("td", { colspan: String(colCount) }, buildProof(idx)));
        tr.after(proofTr);
        btn.setAttribute("aria-expanded", "true");
        btn.textContent = "Hide proof";
      }
    });
    const tr = el("tr", {},
      r.map((c, i) => c instanceof Node ? el("td", { class: numeric.includes(i) ? "n" : null }, c)
        : el("td", { class: numeric.includes(i) ? "n" : null, text: c ?? "–" })),
      el("td", { class: "n" }, btn));
    tbody.append(tr);
  });
  return el("div", { class: "tablewrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: numeric.includes(i) ? "n" : null, text: h })), el("th", { class: "n", text: "Graph proof" }))),
    tbody));
}

function renderPatchTab() {
  const Rall = VIEW_ALL, E = KG.ent, I = KG.idx, f = readFilters();

  if (!E || !Object.keys(E.vulns).length) {
    for (const id of ["c-patch", "c-epss-watch", "c-category", "c-speed", "c-kevcat", "c-speed-year", "c-flow"])
      $(id).replaceChildren(el("p", { class: "empty", text: "The reference data (entities.json) could not be loaded." }));
    return;
  }

  // CQ1, CQ5
  $("p-patch").replaceChildren(pathLine(["Attack", "attacked by", "Group", "exploits", "CVE", "affects", "Product", "category", "Product category"]),
    el("p", { class: "note", text: "A CVE is linked to an attack when a source says so (stated), or when the attack is by a group known to exploit it within two years of CVE publication (possibly; rule group-exploits-cve, graded inferred). " + gradeNote }));
  const stated = new Map(), possible = new Map();
  for (const r of Rall) {
    for (const v of r.vulns) stated.set(v, (stated.get(v) || 0) + 1);
    for (const v of r.vulns_inferred) possible.set(v, (possible.get(v) || 0) + 1);
  }
  const vrows = [...new Set([...stated.keys(), ...possible.keys()])].map((k) => {
    const v = E.vulns[k] || {}, by = [...(I.vulnBy.get(k) || new Map()).keys()].filter((x) => x.startsWith("group/"));
    by.sort((a, b) => (I.groupAttacks.get(b) || []).length - (I.groupAttacks.get(a) || []).length);
    return { k, v, by, s: stated.get(k) || 0, p: possible.get(k) || 0 };
  }).sort((a, b) => b.s + b.p - (a.s + a.p)).slice(0, 20);
  card("c-patch", "Which vulnerabilities to patch first? (CQ1, CQ5)", "Ranked by attacks linked to each CVE; expand Why? for the 3-hop causal proof or trace it in the Path Finder.",
    (b) => b.append(expandableProofTable({
      head: ["CVE", "Product", "Category", "CVSS", "EPSS", "Ransomware (KEV)", "Exploited by", "Attacks: stated", "possibly"],
      rows: vrows.map((d) => [kgLink("vuln", d.k), [d.v.vendor, d.v.product].filter(Boolean).join(" ") || null,
        d.v.category ? kgLink("category", d.v.category) : null, d.v.cvss, d.v.epss != null ? (100 * d.v.epss).toFixed(0) + "%" : null,
        d.v.ransomware ? "yes" : d.v.kev ? "not known" : "not in KEV", linkList("group", d.by), d.s, d.p]),
      numeric: [3, 4, 7, 8],
      buildProof: (idx) => {
        const d = vrows[idx];
        const cve = KG.name("vuln", d.k);
        const topG = d.by[0] || null;
        const gLabel = topG ? KG.name("group", topG) : "Active groups";
        const gGrade = topG ? ((I.vulnBy.get(d.k) || new Map()).get(topG) || "claimed") : "claimed";
        const prod = [d.v.vendor, d.v.product].filter(Boolean).join(" ") || "Affected product";
        const links = [
          el("a", { class: "ws-btn ws-btn-sm", href: `explore.html#ws=dossiers&e=${encodeURIComponent("vuln:" + d.k)}`, text: "360° Dossier →" }),
          topG ? el("a", { class: "ws-btn ws-btn-sm primary", href: `explore.html#ws=paths&from=${encodeURIComponent("group:" + topG)}&to=${encodeURIComponent("vuln:" + d.k)}`, text: "Trace in Path Finder →" }) : null,
        ].filter(Boolean);
        return renderInlineProofChain([
          { from: `${fmt.format(Rall.length)} attacks in lens`, verb: "includes attacks linked to", to: gLabel, evGrade: readFilters().grade || "claimed", src: "Current filter aggregate", note: `${fmt.format(d.s)} stated + ${fmt.format(d.p)} inferred links to ${cve}.` },
          { from: gLabel, verb: "exploits vulnerability", to: cve, evGrade: gGrade, src: "Group profile / ATT&CK", note: `Links ${gLabel} to ${cve}.`, rdf: `RDF: ${gLabel} ──cy:exploits──▶ ${cve}` },
          { from: cve, verb: "affects product", to: prod, evGrade: "confirmed", src: "CVE List V5 / CISA KEV", note: `Published ${d.v.published || "unknown"}${d.v.kev ? `; added to KEV ${d.v.kev}` : ""}.`, rdf: `RDF: ${cve} ──cy:affectsProduct──▶ ${prod}` },
        ], { links, claimLookupArgs: topG ? { hopIdx: 1, subjectKey: topG, objectKey: d.k, verb: "exploits" } : null });
      },
    })),
    null, `${pct(Rall.filter((r) => r.vulns.length || r.vulns_inferred.length).length, Rall.length)} of attacks here are linked to a CVE; ${pct(Rall.filter((r) => r.vulns.length).length, Rall.length)} by a source's statement. EPSS: estimated chance of exploitation in the next 30 days.`);

  // CQ4: High EPSS, not yet in CISA KEV
  const allWatch = Object.entries(E.vulns)
    .filter(([, v]) => v.epss != null && !v.kev)
    .sort((a, b) => (b[1].epss - a[1].epss) || ((b[1].cvss || 0) - (a[1].cvss || 0)) || a[0].localeCompare(b[0]));
  const highWatchCount = allWatch.filter(([, v]) => v.epss >= 0.5).length;
  const watchTop = allWatch.slice(0, 15).map(([k, v]) => {
    const by = [...(I.vulnBy.get(k) || new Map()).keys()].filter((x) => x.startsWith("group/"));
    by.sort((a, b) => (I.groupAttacks.get(b) || []).length - (I.groupAttacks.get(a) || []).length);
    return { k, v, cve: KG.name("vuln", k), prod: [v.vendor, v.product].filter(Boolean).join(" "), by };
  });
  card("c-epss-watch", "Likely to be exploited soon: high EPSS, not yet in KEV (CQ4)", "Top 15 vulnerabilities with FIRST EPSS scores not yet listed in CISA KEV. Click any bar to inspect the CVE in the graph.",
    (b) => epssBars(b, watchTop),
    () => ({
      head: ["CVE", "EPSS (30d)", "CVSS", "Vendor / Product", "Category", "Linked groups"],
      rows: watchTop.map((d) => [kgLink("vuln", d.k), (100 * d.v.epss).toFixed(1) + "%", d.v.cvss, d.prod || null,
        d.v.category ? kgLink("category", d.v.category) : null, linkList("group", d.by)]),
      numeric: [1, 2],
    }),
    `${fmt.format(highWatchCount)} non-KEV vulnerabilities in this graph have EPSS ≥ 50% (out of ${fmt.format(allWatch.length)} scored). Patch ahead of CISA KEV addition.`);

  // CQ3: Product categories
  const byCat = new Map();
  for (const r of Rall) {
    const cats = new Set([...r.vulns, ...r.vulns_inferred].map((v) => (E.vulns[v] || {}).category).filter(Boolean));
    for (const c of cats) byCat.set(c, (byCat.get(c) || 0) + 1);
  }
  const catRows = [...byCat].sort((a, b) => b[1] - a[1]).slice(0, 12);
  card("c-category", "Most exploited product categories (CQ3)", "Attacks linked (stated or possibly) to a CVE in each product category.",
    (b) => bars(b, catRows.map(([k, v]) => ({ label: KG.name("category", k), value: v, key: k, extra: `${(I.catVulns.get(k) || new Map()).size} CVEs in this category` })), { labelWidth: 205, onClick: (d) => { location.href = "explore.html#e=" + encodeURIComponent("category:" + d.key); } }),
    () => ({ head: ["Product category", "Attacks"], rows: catRows.map(([k, v]) => [KG.name("category", k), v]), numeric: [1] }),
    "Product categories are inferred by keyword rule on vendor and product names (graded inferred).");

  // CQ2: Days from CVE publication to KEV
  $("p-speed").replaceChildren(pathLine(["CVE", "published", "date", "known exploited since", "date", "← exploits", "Group", "← attacked by", "Attack"]),
    el("p", { class: "note", text: "Publication dates come from the CVE List and exploitation dates from CISA KEV. This yardstick sets realistic patch deadlines." }));
  const kev = Object.entries(E.vulns).filter(([, v]) => v.kev && +v.kev.slice(0, 4) >= f.from && +v.kev.slice(0, 4) <= f.to);
  const gaps = kev.filter(([, v]) => v.published).map(([, v]) => days(v.published, v.kev));
  const speed = bucketise(gaps, [["Exploited before publication", (d) => d < 0], ["The same day", (d) => d === 0], ["1–7 days", (d) => d >= 1 && d <= 7],
    ["8–30 days", (d) => d >= 8 && d <= 30], ["31–90 days", (d) => d >= 31 && d <= 90], ["91–365 days", (d) => d >= 91 && d <= 365], ["Over a year", (d) => d > 365]]);
  card("c-speed", "Days from CVE publication to KEV (CQ2)", `CVEs added to CISA KEV (${f.from}–${f.to}), by days from publication to known exploitation.`,
    (b) => bars(b, speed.map((d) => ({ ...d, extra: pct(d.value, gaps.length) + " of these CVEs" })), { labelWidth: 195 }),
    () => ({ head: ["Days from publication to KEV", "CVEs"], rows: speed.map((d) => [d.label, d.value]), numeric: [1] }),
    gaps.length ? `Median ${median(gaps.filter((d) => d >= 0))} days after publication; ${pct(gaps.filter((d) => d <= 7).length, gaps.length)} within a week, ${pct(gaps.filter((d) => d <= 30).length, gaps.length)} within 30 days.` : null);

  // Secondary exposure views (inside <details class="more-views">)
  const kevCat = new Map();
  for (const [, v] of kev) { const c = v.category || "product-category/other"; const x = kevCat.get(c) || kevCat.set(c, { n: 0, rw: 0 }).get(c); x.n++; if (v.ransomware) x.rw++; }
  const kevRows = [...kevCat].sort((a, b) => b[1].n - a[1].n).slice(0, 12);
  card("c-kevcat", "CISA KEV vulnerabilities by product category", `CVEs CISA added to its Known Exploited Vulnerabilities catalogue, ${f.from}–${f.to}.`,
    (b) => bars(b, kevRows.map(([k, x]) => ({ label: KG.name("category", k), value: x.n, key: k, extra: `${x.rw} known to be used by ransomware` })), { labelWidth: 205, onClick: (d) => { location.href = "explore.html#e=" + encodeURIComponent("category:" + d.key); } }),
    () => ({ head: ["Product category", "CVEs", "Used by ransomware"], rows: kevRows.map(([k, x]) => [KG.name("category", k), x.n, x.rw]), numeric: [1, 2] }),
    `${fmt.format(kev.length)} CVEs; ${pct(kev.filter(([, v]) => v.ransomware).length, kev.length)} known to be used in ransomware campaigns.`);

  const firstAttack = new Map();
  for (const r of Rall) for (const v of r.vulns_inferred.concat(r.vulns)) if (r.date && (!firstAttack.has(v) || r.date < firstAttack.get(v))) firstAttack.set(v, r.date);
  const years = new Map();
  for (const [k, v] of Object.entries(E.vulns)) {
    if (!v.published) continue;
    const y = +v.published.slice(0, 4);
    if (y < f.from || y > f.to) continue;
    const x = years.get(y) || years.set(y, { kev: [], att: [] }).get(y);
    if (v.kev) x.kev.push(days(v.published, v.kev));
    if (firstAttack.has(k)) x.att.push(days(v.published, firstAttack.get(k)));
  }
  const yrows = [...years].sort((a, b) => a[0] - b[0]).map(([y, x]) => [String(y), x.kev.length, x.kev.length ? median(x.kev) : null, x.att.length, x.att.length ? median(x.att) : null]);
  card("c-speed-year", "Exploitation speed by publication year", "Median days to CISA KEV and to the first attack here possibly through the CVE.",
    (b) => b.append(tableView({ head: ["Published", "In KEV", "Median days to KEV", "With an attack here", "Median days to first attack"], rows: yrows, numeric: [1, 2, 3, 4] })), null,
    "Recent years look faster partly because late KEV additions have not happened yet.");

  const paths = new Map();
  for (const r of Rall) {
    if (!r.sector) continue;
    const cats = new Set([...r.vulns, ...r.vulns_inferred].map((v) => (E.vulns[v] || {}).category).filter(Boolean));
    for (const g of r.groups) for (const c of cats) { const k = [r.sector, g, c].join("|"); paths.set(k, (paths.get(k) || 0) + 1); }
  }
  const triples = [...paths].map(([k, n]) => [...k.split("|"), n]);
  card("c-flow", "Sector → Attacker group → Product category flow", "Each band is an attack path in the graph. Hover or focus any node to trace its paths.",
    (b) => parallelSets(b, triples, [["sector", "Victim sector", 7], ["group", "Attacker group", 9], ["category", "Product category", 7]]),
    () => ({ head: ["Victim sector", "Attacker group", "Product category", "Attack paths"],
      rows: triples.sort((a, b) => b[3] - a[3]).slice(0, 60).map(([s, g, c, n]) => [name(s), name(g), KG.name("category", c), n]), numeric: [3] }),
    "Unit: attack paths. CVE links are stated or possibly (graded inferred). Smaller sectors, groups and categories are folded into “Other”.");
}

// ------------------------------------------------------------------ Tab 3: Threats, Defences & Campaigns · CQ6–11 (panel-ai)

function matrix(body, rows, cols, rowN, colN, mapped) {
  if (!rows.length || !cols.length) return empty(body);
  const W = Math.max(body.clientWidth || 860, 600), labelW = 230, barW = 130, gx = labelW + barW + 12;
  const cell = Math.max(22, Math.min(44, (W - gx - 24) / cols.length)), rowH = 30, headH = 150, H = headH + rows.length * rowH + 30;
  const max = Math.max(...rows.map(([, n]) => n));
  const svg = el("svg:svg", { class: "mx", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": "Techniques by mitigations" });
  svg.append(el("svg:text", { class: "mx-k", x: labelW + 4, y: headH - 8, text: "Attacks" }));
  cols.forEach((m, j) => {
    const x = gx + j * cell + cell / 2, g = el("svg:g", { class: "mx-col" });
    g.append(el("svg:text", { class: "lab", transform: `translate(${x + 4},${headH - 8}) rotate(-42)`, text: clip(KG.name("mitigation", m).replace(/^M\d+ /, ""), 26) }),
      el("svg:text", { class: "mx-k", x, y: H - 10, "text-anchor": "middle", text: compact.format(colN.get(m) || 0) }));
    hover(g, `${fmt.format(colN.get(m) || 0)} attacks`, KG.name("mitigation", m), "mapped to at least one of these ways in; open it in the graph");
    clickable(g, () => toExplorer("mitigation", m));
    svg.append(g);
  });
  svg.append(el("svg:text", { class: "mx-k", x: gx - 8, y: H - 10, "text-anchor": "end", text: "Attacks it is mapped to" }));
  rows.forEach(([t, n], i) => {
    const y = headH + i * rowH, g = el("svg:g", { class: "mx-row" }), w = Math.max(((barW - 40) * n) / max, 1);
    const lab = el("svg:g", { class: "mark" });
    lab.append(el("svg:rect", { class: "hit", x: 0, y, width: labelW + barW, height: rowH }),
      el("svg:text", { class: "lab", x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end", text: clip(KG.name("technique", t), 34) }),
      el("svg:path", { class: "bar", d: roundRight(labelW, y + 8, w, rowH - 16, 4) }),
      el("svg:text", { class: "val", x: labelW + w + 5, y: y + rowH / 2 + 4, text: compact.format(n) }));
    hover(lab, `${fmt.format(n)} attacks`, KG.name("technique", t), "whose group is known for this way in; open it in the graph");
    clickable(lab, () => toExplorer("technique", t));
    g.append(lab);
    cols.forEach((m, j) => {
      const on = mapped(m, t), c = el("svg:rect", { class: "mx-cell" + (on ? " on" : ""), x: gx + j * cell + 3, y: y + 3, width: cell - 6, height: rowH - 6, rx: 3 });
      hover(c, on ? "mapped by ATT&CK" : "not mapped", `${KG.name("mitigation", m)} × ${KG.name("technique", t)}`);
      g.append(c);
    });
    svg.append(g);
  });
  body.append(svg);
}

function renderThreatsTab() {
  const R = VIEW, n = R.length, Rall = VIEW_ALL, E = KG.ent;

  // CQ6: Active groups + 90-day trend
  $("p-who").replaceChildren(pathLine(["Attack", "attacked by", "Group", "attacked", "Sector"]));
  const bounds = window90Bounds(R);
  const gCurMap = new Map(), gPrevMap = new Map();
  for (const r of R) {
    if (!r.date || !r.groups.length) continue;
    const t = Date.parse(r.date);
    if (t > bounds.curStartMs && t <= bounds.endMs) for (const g of r.groups) gCurMap.set(g, (gCurMap.get(g) || 0) + 1);
    else if (t > bounds.prevStartMs && t <= bounds.curStartMs) for (const g of r.groups) gPrevMap.set(g, (gPrevMap.get(g) || 0) + 1);
  }
  const topGroups = countBy(R, "groups", true).slice(0, 12).map(([k, v]) => {
    const cur = gCurMap.get(k) || 0, prev = gPrevMap.get(k) || 0;
    return { key: k, label: name(k), value: v, cur, prev, delta: formatDelta90(cur, prev) };
  });
  card("c-groups", "Most active groups & 90-day trend (CQ6)", "Ranked by total attacks in view; right-hand badge compares the last 90 days against the prior 90 days.",
    (b) => groupTrendBars(b, topGroups, { onClick: (d) => { $("f-group").value = d.label; apply(); } }),
    () => ({ head: ["Group", "Attacks", "Last 90d", "Prior 90d", "90d trend"],
      rows: topGroups.map((d) => [d.label, d.value, d.cur, d.prev, d.delta.short]), numeric: [1, 2, 3] }),
    `${pct(R.filter((r) => r.groups.length).length, n)} of attacks name an attacker group. Click any group to filter.`);

  // CQ11: How attackers get in (entryPoint comparison)
  const knownEntryRows = R.filter((r) => (r.entry || []).some((e) => e !== "entry-point/unknown"));
  const entryCounts = countBy(R, "entry", true).filter(([k]) => k !== "entry-point/unknown");
  card("c-entry", "How attackers get in: credentials vs vulnerabilities vs phishing (CQ11)", "Reported initial entry points across attacks in view (excluding unknown).",
    (b) => bars(b, entryCounts.map(([k, v]) => ({
      label: name(k), value: v, unit: "attacks",
      extra: `${pct(v, knownEntryRows.length)} of attacks with a known entry point`,
    })), { labelWidth: 215 }),
    () => ({ head: ["Entry point", "Attacks", "Share of known"],
      rows: entryCounts.map(([k, v]) => [name(k), v, pct(v, knownEntryRows.length)]), numeric: [1, 2] }),
    `${pct(knownEntryRows.length, n)} of attacks in view report a known entry point (${fmt.format(knownEntryRows.length)} of ${fmt.format(n)}). ${fmt.format(R.filter((r) => r.vulns.length).length)} also name a specific CVE.`);

  // CQ7: Top mitigations stopping active groups
  $("p-groups").replaceChildren(pathLine(["Attack", "attacked by", "Group", "uses", "Technique", "← mitigates", "Mitigation"]),
    el("p", { class: "note", text: "Group techniques come from MITRE ATT&CK and ransomware.live profiles; mitigations come from ATT&CK. " + gradeNote }));

  if (E && Object.keys(E.techniques || {}).length) {
    const ways = (g) => ((E.groups[g] || {}).techniques || []).filter((t) => ((E.techniques[t] || {}).tactics || []).includes(INITIAL));
    const viaTech = new Map();
    for (const r of Rall) {
      const techs = new Set(r.techniques);
      for (const g of r.groups) for (const t of ways(g)) techs.add(t);
      for (const t of techs) if (((E.techniques[t] || {}).tactics || []).includes(INITIAL)) viaTech.set(t, (viaTech.get(t) || 0) + 1);
    }
    const trows = [...viaTech].sort((a, b) => b[1] - a[1]).slice(0, 8);
    const rowSet = new Set(trows.map(([t]) => t)), colAtt = new Map();
    for (const r of Rall) {
      const techs = new Set(r.techniques.filter((t) => rowSet.has(t)));
      for (const g of r.groups) for (const t of ways(g)) if (rowSet.has(t)) techs.add(t);
      for (const m of new Set([...techs].flatMap((t) => (E.techniques[t] || {}).mitigations || []))) colAtt.set(m, (colAtt.get(m) || 0) + 1);
    }
    const mcols = [...colAtt].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([m]) => m);
    card("c-mitigations", "Top mitigations stopping active groups (CQ7)", "Rows: initial-access techniques used by active groups. Columns: MITRE ATT&CK mitigations ordered by coverage.",
      (b) => matrix(b, trows, mcols, viaTech, colAtt, (m, t) => ((E.techniques[t] || {}).mitigations || []).includes(m)),
      () => ({ head: ["Technique", "Attacks", ...mcols.map((m) => KG.name("mitigation", m))],
        rows: trows.map(([t, cnt]) => [KG.name("technique", t), cnt, ...mcols.map((m) => (((E.techniques[t] || {}).mitigations || []).includes(m) ? "mapped" : ""))]), numeric: [1] }),
      "A filled cell means ATT&CK maps the mitigation to that initial-access technique. Click any technique or mitigation to inspect it in the graph.");

    // Secondary: group entry methods table
    const topG = countBy(Rall, "groups", true).slice(0, 12);
    const mitScore = (g) => {
      const s = new Map();
      for (const t of (E.groups[g] || {}).techniques || []) for (const m of (E.techniques[t] || {}).mitigations || []) s.set(m, (s.get(m) || 0) + 1);
      return [...s].sort((a, b) => b[1] - a[1]).map(([m]) => m);
    };
    card("c-groups-in", "How active groups get in: techniques, CVEs, tools and mitigations", "Initial-access techniques, CVEs and tools linked to each active group, plus top covering mitigations. Expand Why? for the 3-hop causal proof.",
      (b) => b.append(expandableProofTable({
        head: ["Group", "Attacks", "Ways in (ATT&CK)", "CVEs", "Tools", "Top mitigations"],
        rows: topG.map(([g, cnt]) => {
          const e = E.groups[g] || {}, cves = Object.keys(e.cves || {}), soft = e.software || [];
          return [kgLink("group", g, name(g)), cnt, linkList("technique", ways(g), 3), cves.length ? linkList("vuln", cves, 2) : "–", soft.length ? linkList("software", soft, 3) : "–", linkList("mitigation", mitScore(g), 3)];
        }),
        numeric: [1],
        buildProof: (idx) => {
          const [g, cnt] = topG[idx];
          const gLabel = name(g);
          const gWays = ways(g);
          const topT = gWays[0] || ((E.groups[g] || {}).techniques || [])[0] || null;
          const tLabel = topT ? KG.name("technique", topT) : "Known ATT&CK techniques";
          const tMits = topT ? ((E.techniques[topT] || {}).mitigations || []) : [];
          const topM = tMits[0] || mitScore(g)[0] || null;
          const mLabel = topM ? KG.name("mitigation", topM) : "Covering ATT&CK mitigation";
          const links = [
            el("a", { class: "ws-btn ws-btn-sm", href: `explore.html#ws=dossiers&e=${encodeURIComponent("group:" + g)}`, text: "360° Dossier →" }),
            topM ? el("a", { class: "ws-btn ws-btn-sm primary", href: `explore.html#ws=paths&from=${encodeURIComponent("group:" + g)}&to=${encodeURIComponent("mitigation:" + topM)}`, text: "Trace in Path Finder →" }) : null,
          ].filter(Boolean);
          return renderInlineProofChain([
            { from: `${fmt.format(Rall.length)} attacks in lens`, verb: "includes attacks linked to", to: gLabel, evGrade: readFilters().grade || "claimed", src: "Current filter aggregate", note: `${fmt.format(cnt)} attack${cnt === 1 ? "" : "s"} in the current selection attribute activity to ${gLabel}.` },
            { from: gLabel, verb: "uses initial-access technique", to: tLabel, evGrade: "attributed", src: "MITRE ATT&CK / ransomware.live", note: gWays.length ? `${gLabel} maps to ${gWays.length} initial-access technique${gWays.length === 1 ? "" : "s"} in ATT&CK.` : "No initial-access technique mapped yet for this group.", rdf: `RDF: ${gLabel} ──cy:usesTechnique──▶ ${tLabel}` },
            { from: tLabel, verb: "is mitigated by", to: mLabel, evGrade: topM ? "attributed" : "speculative", src: "MITRE ATT&CK mitigation mapping", note: topM ? `${mLabel} disrupts ${tLabel} across ATT&CK coverage.` : "No mitigation mapping recorded in ATT&CK for this technique.", rdf: `RDF: ${mLabel} ──cy:mitigates──▶ ${tLabel}` },
          ], { links, claimLookupArgs: topT ? { hopIdx: 1, subjectKey: g, objectKey: topT, verb: "usesTechnique" } : null });
        },
      })), null,
      "A blank means no source here describes it for that group, not that the group does not use it.");
  } else {
    for (const id of ["c-mitigations", "c-groups-in"])
      $(id).replaceChildren(el("p", { class: "empty", text: "The reference data (entities.json) could not be loaded." }));
  }

  // CQ9: Proposed campaigns
  $("p-campaigns").replaceChildren(pathLine(["Campaign", "exploits", "CVE", "affects", "Product"]), pathLine(["Campaign", "attributed to", "Group", "← attacked by", "Attack"]));
  const inView = new Set(R.map((r) => r.id));
  const camps = DATA.campaigns.map((c) => ({ ...c, here: c.attacks.filter((a) => inView.has(a)).length })).filter((c) => c.here).slice(0, 50);
  card("c-campaigns", "Proposed campaigns & attack waves (CQ9)", "Attacks grouped by rule (shared vulnerability and group within 30 days, or shared supplier). Proposals for review, graded inferred.",
    (b) => camps.length ? b.append(tableView({ head: ["Campaign", "Attacks here", "All attacks", "Rule", "Evidence"],
      rows: camps.map((c) => [c.name || c.id, c.here, c.attacks.length, c.rules.join(", "), el("span", { class: "grade " + (c.grade || "inferred"), text: c.grade || "inferred" })]), numeric: [1, 2] })) : empty(b, "No proposed campaign in this selection."),
    null);

  // Secondary threat views (inside <details class="more-views">)
  const hg = topGroups.slice(0, 10).map((d) => d.key), hs = countBy(R, "sector").slice(0, 12).map(([k]) => k);
  const cell = new Map();
  for (const r of R) for (const g of r.groups) if (r.sector) cell.set(g + "|" + r.sector, (cell.get(g + "|" + r.sector) || 0) + 1);
  card("c-heat", "Which groups hit which sectors", "The ten most active groups in view, by victim sector.",
    (b) => heatmap(b, hg, hs, (g, s) => cell.get(g + "|" + s) || 0, name, name),
    () => ({ head: ["Group", ...hs.map(name)], rows: hg.map((g) => [name(g), ...hs.map((s) => cell.get(g + "|" + s) || 0)]), numeric: hs.map((_, i) => i + 1) }));

  const topCountries = countBy(R, "country").slice(0, 12);
  card("c-countries", "Most affected countries", "Country of the victim. Click a country to filter.",
    (b) => bars(b, topCountries.map(([k, v]) => ({ label: country(k), value: v, key: k })), { onClick: (d) => { $("f-country").value = d.key; apply(); } }),
    () => ({ head: ["Country", "Attacks"], rows: topCountries.map(([k, v]) => [country(k), v]), numeric: [1] }));

  if (E && E.campaigns) {
    const mc = Object.entries(E.campaigns).filter(([, c]) => Object.keys(c.cves || {}).length).sort((a, b) => (b[1].last || "").localeCompare(a[1].last || "")).slice(0, 20);
    card("c-mcampaigns", "MITRE ATT&CK campaigns exploiting known CVEs", "Reference campaigns with the CVEs they exploited, affected products and attributed groups.",
      (b) => b.append(tableView({ head: ["Campaign", "Seen", "CVEs", "Products", "Attributed to"],
        rows: mc.map(([k, c]) => { const cves = Object.keys(c.cves); return [kgLink("mcampaign", k), [c.first, c.last].filter(Boolean).map((d) => d.slice(0, 7)).join(" to "), linkList("vuln", cves, 3),
          [...new Set(cves.map((v) => (E.vulns[v] || {}).product).filter(Boolean))].slice(0, 2).join(", ") || null, (c.groups || []).length ? linkList("group", c.groups, 2) : "–"]; }) })), null);
  } else {
    $("c-mcampaigns").replaceChildren(el("p", { class: "empty", text: "The reference data (entities.json) could not be loaded." }));
  }
}

// ------------------------------------------------------------------ Tab 4: AI & Impact · CQ12–14 (panel-attacks)

const AI_ROLE_META = [
  ["ai-role/weapon", "Weapon", "Attackers used AI, an LLM or agents to carry out the attack."],
  ["ai-role/unsanctioned-agent", "Unsanctioned agent", "Agents acted beyond operator intent (e.g. sandbox escape)."],
  ["ai-role/target", "Target", "An AI model, API key or ML platform was targeted."],
  ["ai-role/surface", "Attack surface", "An AI agent or LLM wired to tools or data was exploited."],
];

function renderAiSpotlight() {
  const R = VIEW;
  const allAi = R.filter((r) => r.ai_roles.length || r.ai_agents || r.swarm.length);
  const filteredAi = AI_ROLE_FILTER ? allAi.filter((r) => r.ai_roles.includes(AI_ROLE_FILTER)) : allAi;
  const atlasOf = (r) => r.techniques.filter((t) => {
    const lbl = techLabel(t);
    return /^AML\./i.test(lbl) || t.includes("atlas");
  });

  card("c-ai", "AI-driven attacks spotlight (CQ14)", "Filter by AI role (ADR 0044), inspect MITRE ATLAS techniques, agent counts, human role and evidence strength. Click any row for static claim provenance.",
    (b) => {
      const strip = el("div", { class: "ai-roles-strip" },
        el("button", {
          type: "button",
          class: "ai-role-tile" + (AI_ROLE_FILTER === "" ? " on" : ""),
          onclick: () => { AI_ROLE_FILTER = ""; renderAiSpotlight(); },
        }, el("span", { class: "ai-role-n", text: fmt.format(allAi.length) }), el("strong", { text: "All AI-involved" }), el("span", { class: "ai-role-d", text: "Every attack with a reported AI role, agent count or swarm sign." })),
        ...AI_ROLE_META.map(([key, title, desc]) => {
          const cnt = allAi.filter((r) => r.ai_roles.includes(key)).length;
          return el("button", {
            type: "button",
            class: "ai-role-tile" + (AI_ROLE_FILTER === key ? " on" : ""),
            onclick: () => { AI_ROLE_FILTER = AI_ROLE_FILTER === key ? "" : key; renderAiSpotlight(); },
          }, el("span", { class: "ai-role-n", text: fmt.format(cnt) }), el("strong", { text: title }), el("span", { class: "ai-role-d", text: desc }));
        }));
      b.append(strip);
      if (!filteredAi.length) {
        b.append(el("p", { class: "empty", text: "No attack with AI involvement in this selection." }));
        return;
      }
      const tbody = el("tbody");
      for (const r of filteredAi.slice(0, 120)) {
        const atlas = atlasOf(r);
        const tr = el("tr", { class: "click", tabindex: "0" },
          el("td", { class: "n", text: r.date || "–" }),
          el("td", {}, el("span", { class: "victim" }, el("span", { class: r.named ? null : "anon", text: victimLabel(r) }), claimedMark(r))),
          el("td", {}, r.ai_roles.length ? el("span", { class: "tags" }, r.ai_roles.map((ar) => el("span", { class: "tag", text: name(ar) }))) : "–"),
          el("td", { text: [r.ai_agents ? name(r.ai_agents) : null, r.human_role ? name(r.human_role) : null].filter(Boolean).join(" · ") || "–" }),
          el("td", { text: r.directed_by ? name(r.directed_by) : "–" }),
          el("td", { text: atlas.length ? atlas.map(techLabel).slice(0, 2).join(", ") : (r.techniques.length ? r.techniques.map(techLabel).slice(0, 2).join(", ") : "–") }),
          el("td", {}, r.ai_grade ? el("span", { class: "grade " + r.ai_grade, text: r.ai_grade }) : "–"));
        tr.addEventListener("click", () => detail(r));
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter") detail(r); });
        tbody.append(tr);
      }
      b.append(el("div", { class: "tablewrap" }, el("table", { class: "data" },
        el("thead", {}, el("tr", {}, ["Date", "Victim", "AI role", "Agents · Human role", "Directed by", "ATLAS / Techniques", "Evidence"].map((h, i) => el("th", { class: i === 0 ? "n" : null, text: h })))),
        tbody)));
    },
    null,
    "AI roles keep attacker-side tools, unsanctioned agent escapes, attacks targeting AI systems and AI attack-surface compromises apart; secondary dataset records stay graded attributed until checked against primary reports.");
}

function renderImpactTab() {
  const R = VIEW, n = R.length, Rall = VIEW_ALL;

  // CQ14
  $("p-ai").replaceChildren(pathLine(["Attack", "AI role", "AI role", "← AI role", "Group"]),
    el("p", { class: "note", text: "AI roles keep distinct phenomena separate (ADR 0044). Click any attack row below to open its static claim provenance." }));
  renderAiSpotlight();

  // CQ12: Reported impact & records exposed
  const bySector = countBy(R, "sector").slice(0, 12).map(([s, v]) => {
    const rs = R.filter((r) => r.sector === s), nums = (k) => rs.map((r) => r[k]).filter((x) => x != null);
    return [name(s), v, nums("records").length ? compact.format(nums("records").reduce((a, b) => a + b, 0)) : null,
      nums("downtime_days").length ? median(nums("downtime_days")) : null, nums("ransom_usd").length ? "$" + compact.format(median(nums("ransom_usd"))) : null,
      `${nums("records").length}/${nums("downtime_days").length}/${nums("ransom_usd").length}`];
  });
  card("c-impact", "Reported impact & records exposed (CQ12)", "By victim sector where reported. Known for: records / downtime / ransom.",
    (b) => b.append(tableView({ head: ["Sector", "Attacks", "Records leaked", "Median downtime (days)", "Median ransom", "Known for"], rows: bySector, numeric: [1, 2, 3, 4] })), null,
    "Impact figures are sparsely reported in public sources; totals reflect only attacks with a published number.");

  // CQ12, CQ13: Leak-site claims confirmed by regulators + delay
  $("p-confirm").replaceChildren(pathLine(["Attack", "victim", "Organisation", "← victim", "Attack", "reported by", "Regulator notice"]),
    el("p", { class: "note", text: "A leak-site claim and a victim report to the US health regulator (HHS) are joined when they name the same organisation: within 60 days as one attack (merge rule), up to a year later as a probable later report (rule claim-later-reported, graded inferred). " + gradeNote }));
  const byId = new Map(DATA.rows.map((r) => [r.id, r]));
  const isLeak = (r) => r.source_kinds.includes("source-kind/leak-site-tracker"), isReg = (r) => r.source_kinds.includes("source-kind/regulator-notice");
  const confirmed = [];
  for (const r of Rall) {
    if (!isLeak(r)) continue;
    if (isReg(r) && r.disclosed) confirmed.push({ r, days: r.date_kind === "listed" ? days(r.date, r.disclosed) : null, people: r.records, groups: r.groups });
    for (const id of r.later_reported) { const rep = byId.get(id); if (rep) confirmed.push({ r, days: rep.disclosed && r.date ? days(r.date, rep.disclosed) : null, people: rep.records, groups: r.groups }); }
  }
  const confirmedIds = new Set(confirmed.map((c) => c.r.id));
  const usHealthLeak = Rall.filter((r) => isLeak(r) && ((r.country === "US" && r.sector === "sector/healthcare") || confirmedIds.has(r.id)));
  const regs = Rall.filter((r) => isReg(r)), regClaimed = new Set();
  for (const c of confirmed) { if (isReg(c.r)) regClaimed.add(c.r.id); for (const id of c.r.later_reported) regClaimed.add(id); }

  card("c-confirm", "Leak-site claims confirmed by regulators (CQ13)", "US healthcare leak-site claims later reported to HHS, and HHS reports first claimed on a leak site.",
    (b) => meters(b, [{ label: "US healthcare leak-site claims later reported to HHS", value: confirmedIds.size, total: usHealthLeak.length },
      { label: "HHS hacking reports that a leak site claimed first", value: regs.filter((r) => regClaimed.has(r.id)).length, total: regs.length }]),
    null, `${fmt.format(confirmed.length)} claims confirmed in this selection. HHS covers US healthcare only; an unmatched claim is not necessarily false.`);

  const dl = confirmed.map((c) => c.days).filter((d) => d != null);
  const dbuckets = bucketise(dl, [["Reported before the listing", (d) => d < 0], ["0–30 days after", (d) => d >= 0 && d <= 30], ["31–60", (d) => d > 30 && d <= 60],
    ["61–90", (d) => d > 60 && d <= 90], ["91–180", (d) => d > 90 && d <= 180], ["181–365", (d) => d > 180]]);
  card("c-confirm-delay", "Days from leak-site claim to victim report (CQ12, CQ13)", "Days from the leak-site listing to the HHS regulator report, for confirmed claims.",
    (b) => bars(b, dbuckets, { labelWidth: 195 }), () => ({ head: ["Days", "Claims"], rows: dbuckets.map((d) => [d.label, d.value]), numeric: [1] }),
    dl.length ? `Median ${median(dl)} days. HIPAA asks for a report within 60 days of discovery.` : null);

  // Secondary impact & behaviour views (inside <details class="more-views">)
  const perG = new Map();
  for (const r of usHealthLeak) for (const g of r.groups) { const x = perG.get(g) || perG.set(g, { claims: 0, conf: 0, days: [], people: 0 }).get(g); x.claims++; }
  const counted = new Set();
  for (const c of confirmed) for (const g of c.groups) {
    const x = perG.get(g) || perG.set(g, { claims: 0, conf: 0, days: [], people: 0 }).get(g);
    if (!counted.has(g + "|" + c.r.id)) { counted.add(g + "|" + c.r.id); x.conf++; } if (c.days != null) x.days.push(c.days); x.people += c.people || 0;
  }
  const grows = [...perG].filter(([, x]) => x.conf).sort((a, b) => b[1].people - a[1].people).slice(0, 15);
  card("c-confirm-groups", "People affected, by group (confirmed US healthcare)", "Leak-site claims confirmed by the victim's HHS report, ranked by people affected.",
    (b) => b.append(tableView({ head: ["Group", "Claims against US healthcare", "Confirmed by the victim", "Share", "Median days to report", "People affected"],
      rows: grows.map(([g, x]) => [kgLink("group", g, name(g)), x.claims, x.conf, pct(x.conf, x.claims), x.days.length ? median(x.days) : null, fmt.format(x.people)]), numeric: [1, 2, 4, 5] })),
    null, "Only regulator notices report affected individuals; leak sites supply the attacker group.");

  const delays = new Map();
  for (const r of R) if (r.date_kind === "attack" && r.date && r.disclosed && r.country) {
    const d = days(r.date, r.disclosed);
    if (d >= 0) (delays.get(r.country) || delays.set(r.country, []).get(r.country)).push(d);
  }
  const delayRows = [...delays.entries()].filter(([, v]) => v.length >= 3).map(([c, v]) => ({ label: country(c), value: median(v), unit: "days (median)", extra: `${v.length} attacks`, n: v.length }))
    .sort((a, b) => b.value - a.value).slice(0, 20);
  card("c-delay", "Disclosure lag by country", "Median days from attack date to public disclosure (countries with at least 3 such attacks).",
    (b) => bars(b, delayRows), () => ({ head: ["Country", "Median days", "Attacks"], rows: delayRows.map((d) => [d.label, d.value, d.n]), numeric: [1, 2] }),
    `Both dates are known for ${pct([...delays.values()].reduce((a, v) => a + v.length, 0), n)} of attacks.`);

  const techs = countBy(R, "techniques", true).slice(0, 15);
  const tf = $("f-type").value;
  card("c-techniques", "Most common techniques", tf ? `MITRE ATT&CK techniques in ${name(tf).toLowerCase()} attacks.` : "MITRE ATT&CK techniques reported directly on attacks.",
    (b) => bars(b, techs.map(([k, v]) => ({ label: techLabel(k), value: v })), { labelWidth: 225 }),
    () => ({ head: ["Technique", "Attacks"], rows: techs.map(([k, v]) => [techLabel(k), v]), numeric: [1] }),
    `${pct(R.filter((r) => r.techniques.length).length, n)} of attacks report a technique directly.`);

  const types = countBy(R, "types", true);
  card("c-types", "Attack types", "What the attack did to the victim; an attack can have several types (ADR 0010).",
    (b) => bars(b, types.map(([k, v]) => ({ label: name(k), value: v, key: k })), { onClick: (d) => { $("f-type").value = d.key; apply(); } }),
    () => ({ head: ["Type", "Attacks"], rows: types.map(([k, v]) => [name(k), v]), numeric: [1] }));
}

// ------------------------------------------------------------------ Tab 5: Attacks, Evidence & Ask (panel-ask)

let page = 0, search = "";
function explorer() {
  const fig = $("c-explorer");
  const q = search.toLowerCase();
  const rows = q ? VIEW.filter((r) => [victimLabel(r), ...r.groups.map(name), ...r.vulns.map(name)].join(" ").toLowerCase().includes(q)) : VIEW;
  const per = 50, pages = Math.max(1, Math.ceil(rows.length / per));
  page = Math.min(page, pages - 1);
  const input = el("input", { type: "search", placeholder: "Search victim, group or CVE", value: search, "aria-label": "Search attacks" });
  input.addEventListener("input", debounce(() => { search = input.value; page = 0; explorer(); const i = fig.querySelector("input"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }, 250));
  const tbody = el("tbody");
  for (const r of rows.slice(page * per, page * per + per)) {
    const tr = el("tr", { class: "click", tabindex: "0" },
      el("td", { class: "n", text: r.date || "–" }),
      el("td", {}, el("span", { class: "victim" }, r.logo ? el("img", { src: logoUrl(r.logo), alt: "", loading: "lazy" }) : el("span", { class: "glyph", "aria-hidden": "true", text: (name(r.sector) || "?").slice(0, 2) }),
        el("span", { class: r.named ? null : "anon", text: victimLabel(r) }), claimedMark(r))),
      el("td", { text: r.types.map(name).join(", ") || "–" }),
      el("td", { text: r.groups.map(name).join(", ") || "–" }),
      el("td", {}, r.victim_grade ? el("span", { class: "grade " + r.victim_grade, text: r.victim_grade }) : "–"),
      el("td", { class: "n", text: r.sources }));
    tr.addEventListener("click", () => detail(r));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") detail(r); });
    tbody.append(tr);
  }
  const prev = el("button", { type: "button", class: "toggle", text: "Previous", disabled: page === 0 ? "" : null, onclick: () => { page--; explorer(); } });
  const next = el("button", { type: "button", class: "toggle", text: "Next", disabled: page >= pages - 1 ? "" : null, onclick: () => { page++; explorer(); } });
  fig.replaceChildren(el("div", { class: "head" }, el("div", {}, el("h3", { text: "Attack explorer" }), el("p", { class: "sub", text: "Click an attack for its facts, sources and static claim provenance." }))),
    el("div", { class: "explorer-tools" }, input, el("span", { class: "note", text: `${fmt.format(rows.length)} attacks` })),
    rows.length ? el("div", { class: "tablewrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Date", "Victim", "Type", "Group", "Evidence for the victim", "Sources"].map((h, i) => el("th", { class: i === 0 || i === 5 ? "n" : null, text: h })))), tbody)) : el("p", { class: "empty", text: "No attack matches." }),
    el("div", { class: "pager" }, prev, `Page ${page + 1} of ${pages}`, next));
}

function renderAskTab() {
  const R = VIEW, n = R.length;
  explorer();

  const fields = [["groups", "Attacker group"], ["entry", "Entry point"], ["vulns", "Stated CVE"], ["disclosed", "Disclosure date"],
    ["techniques", "Technique"], ["records", "Records leaked"], ["downtime_days", "Downtime"], ["ransom_usd", "Ransom demanded"], ["ransom_paid_usd", "Ransom paid"]];
  const known = fields.map(([k, label]) => ({
    label,
    value: R.filter((r) => k === "entry" ? (r.entry || []).some((e) => e !== "entry-point/unknown") : Array.isArray(r[k]) ? r[k].length : r[k] != null).length,
    total: n,
  }));
  card("c-known", "Data completeness & evidence coverage", "Share of attacks in view where each field is known — a yardstick for interpreting every chart above.",
    (b) => meters(b, known), () => ({ head: ["Field", "Known", "Of"], rows: known.map((d) => [d.label, d.value, d.total]), numeric: [1, 2] }),
    "Unknown is not “none”: public reports rarely disclose impact, downtime or ransom figures.");

  const sp = SpaceWake.info();
  const statusHost = $("space-status-ask");
  if (statusHost) {
    if (sp) {
      const pill = SpaceWake.statusPill({ compact: false });
      const wakeBtn = SpaceWake.wakeButton({
        label: "Wake live query engine",
        onReady: () => {},
      });
      const openAsk = el("a", { class: "btn-primary", href: sp.askPage, target: "_blank", rel: "noopener", text: "Open Ask agent on Space →" });
      const openSparql = el("a", { class: "toggle", href: sp.sparql, target: "_blank", rel: "noopener", text: "Open SPARQL endpoint →" });
      const stageNote = el("p", { class: "note", text: "The static dashboard, graph explorer and claim provenance run immediately from published JSON views. Only live SPARQL queries and the Ask agent need the Hugging Face Space container to be awake." });
      const banner = el("div", { class: "space-banner" },
        el("div", { class: "space-banner-top" }, el("strong", { text: "Live query engine status" }), pill),
        stageNote,
        el("div", { class: "space-banner-actions" }, wakeBtn, openAsk, openSparql));
      SpaceWake.subscribe((snap) => {
        openAsk.classList.toggle("is-disabled", snap.state !== "running");
        openSparql.classList.toggle("is-disabled", snap.state !== "running");
        if (snap.state === "running") stageNote.textContent = "The Hugging Face Space is awake. Live SPARQL queries and the graph agent are ready.";
        else if (snap.state === "waking") stageNote.textContent = `Starting ${sp.repo} (${snap.stage || "waking"}${snap.elapsed ? `, ${snap.elapsed}s elapsed` : ""}). Links will activate automatically once RUNNING.`;
      }, banner);
      statusHost.replaceChildren(banner);
      SpaceWake.check();
    } else {
      statusHost.replaceChildren(el("div", { class: "space-banner is-local" },
        el("div", { class: "space-banner-top" }, el("strong", { text: "Live query engine" }),
          el("span", { class: "space-pill is-running" }, el("span", { class: "space-dot", "aria-hidden": "true" }), el("span", { class: "space-label", text: "Awake (local endpoint)" }))),
        el("p", { class: "note", text: "Connected directly to this server's QLever SPARQL endpoint and graph agent." })));
    }
  }

  // SPARQL starter card
  const sparqlCard = $("sparql-card");
  if (sparqlCard) {
    const ns = (DATA.meta.id_base || "https://example.org/id/").replace(/id\/$/, "ns#");
    const examples = [
      {
        title: "AI-involved attacks with evidence grades",
        q: `PREFIX cy: <${ns}>\nPREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\nSELECT ?attack ?role ?grade ?date WHERE {\n  ?attack a cy:Attack .\n  GRAPH ?c { ?attack cy:aiRole ?role }\n  ?c cy:evidenceGrade ?grade .\n  OPTIONAL { ?attack cy:attackDate ?date }\n}\nORDER BY DESC(?date) LIMIT 50`,
      },
      {
        title: "Top exploited CVEs and attacker groups",
        q: `PREFIX cy: <${ns}>\nSELECT ?group ?cve (COUNT(DISTINCT ?a) AS ?attacks) WHERE {\n  ?a a cy:Attack ; cy:attackedBy ?group ; cy:exploits ?cve .\n}\nGROUP BY ?group ?cve\nORDER BY DESC(?attacks) LIMIT 30`,
      },
    ];
    const items = examples.map((ex) => {
      const copy = el("button", { type: "button", class: "toggle", text: "Copy query" });
      copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(ex.q); copy.textContent = "Copied"; } catch { copy.textContent = "Copy manually"; } });
      const runUrl = CFG.sparql ? `${CFG.sparql}?${new URLSearchParams({ query: ex.q })}` : null;
      const runBtn = runUrl ? el("button", {
        type: "button", class: "toggle", text: "Run on SPARQL endpoint",
        onclick: () => {
          if (sp) SpaceWake.wake({ onReady: () => window.open(runUrl, "_blank", "noopener") });
          else window.open(runUrl, "_blank", "noopener");
        },
      }) : null;
      return el("div", { class: "sparql-example" },
        el("div", { class: "sparql-ex-head" }, el("strong", { text: ex.title }), el("div", { class: "sparql-ex-actions" }, copy, runBtn)),
        el("pre", { text: ex.q }));
    });
    sparqlCard.replaceChildren(
      el("div", { class: "head" },
        el("div", {}, el("h3", { text: "Query directly with SPARQL" }),
          el("p", { class: "sub", text: "Every fact is stored as an RDF 1.2 claim (one named graph per claim in QLever) with source, evidence grade, speaker and quote." })),
        el("a", { class: "ws-btn ws-btn-sm primary", href: "explore.html#ws=builder", text: "Open Visual Query Builder →" })),
      ...items);
  }
}

// ------------------------------------------------------------------ date helper

function monthName(key) { return new Date(key + "-01T00:00:00Z").toLocaleDateString("en", { month: "long", year: "numeric", timeZone: "UTC" }); }

// ------------------------------------------------------------------ attack claim provenance drawer

function closeDetail() {
  $("detail").hidden = true;
  setHash(ACTIVE_TAB === "ask" ? "ask" : ACTIVE_TAB === "graph" ? "" : "tab=" + ACTIVE_TAB);
}

async function detail(r) {
  const box = $("detail"), body = $("detail-body");
  setHash("attack=" + encodeURIComponent(r.id));
  const copy = el("button", { type: "button", class: "toggle", text: "Copy link" });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(location.href); copy.textContent = "Link copied"; } catch { copy.textContent = location.href; }
  });
  const caveat = r.victim_grade === "claimed" || r.victim_grade === "speculative"
    ? el("p", { class: "caveat", text: r.victim_grade === "claimed" ? "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated." : "Not confirmed: the sources only suspect it." }) : null;
  const claimsHost = el("div", { class: "claims-host" });
  const graphLinks = [
    ...r.groups.slice(0, 2).map((g) => kgLink("group", g, name(g))),
    ...r.vulns.slice(0, 2).map((v) => kgLink("vuln", v, name(v))),
    ...(r.ai_roles || []).slice(0, 2).map((ar) => kgLink("ai_role", ar, name(ar))),
  ];
  body.replaceChildren(...[
    el("h3", { class: "victim" }, r.logo ? el("img", { src: logoUrl(r.logo), alt: "", class: "logo-big" }) : null, el("span", { text: victimLabel(r) }), claimedMark(r)),
    el("p", { class: "sub", text: [r.date, r.types.map(name).join(", "), r.groups.map(name).join(", ")].filter(Boolean).join(" · ") }),
    caveat,
    el("p", { class: "actions" }, copy, ...(graphLinks.length ? [el("span", { class: "note", text: "In graph: " }), ...graphLinks.flatMap((a, i) => [i ? " · " : "", a])] : [])),
    claimsHost,
  ].filter(Boolean));
  box.hidden = false;
  $("detail-close").focus();
  await renderAttackClaims(claimsHost, r, { dict: DATA.dict, meta: DATA.meta });
}

// ------------------------------------------------------------------ ask

async function setupAsk() {
  if (!CFG.ask) {
    const box = $("ask").querySelector(".ask");
    const sp = SpaceWake.info();
    const wakeBtn = sp ? SpaceWake.wakeButton({
      label: "Wake Space and open Ask agent",
      onReady: () => window.open(CFG.askPage || sp.askPage, "_blank", "noopener"),
    }) : null;
    box.replaceChildren(...[
      el("div", { class: "head" }, el("div", {}, el("h3", { text: "Ask the graph agent" }),
        el("p", { class: "sub", text: "The interactive graph agent runs on the project's Hugging Face Space so it can query QLever live and cite exact claims." }))),
      CFG.askPage ? el("p", {}, "Wake the Space above (or below), then ", el("a", { href: CFG.askPage, target: "_blank", rel: "noopener", text: "ask the graph agent on the Space" }), ".")
        : el("p", { class: "note", text: "The graph agent is not available in this preview." }),
      wakeBtn ? el("p", {}, wakeBtn) : null,
    ].filter(Boolean));
    return;
  }
  $("login").href = CFG.login;
  try {
    const me = await (await fetch(CFG.me, { credentials: "include" })).json();
    if (me.user) $("ask-who").textContent = me.invited ? `Signed in as ${me.user}; ${me.left_today} questions left today.` : `Signed in as ${me.user}, who is not on the invite list: use your own Hugging Face token.`;
  } catch { /* served without agent */ }
  $("ask-go").addEventListener("click", async () => {
    const out = $("ask-out"), key = $("ask-key").value.trim(), question = $("ask-q").value.trim();
    if (!question) return;
    out.textContent = "Searching the graph… (this can take a minute)";
    try {
      const r = await fetch(CFG.ask, { method: "POST", credentials: "include", headers: Object.assign({ "Content-Type": "application/json" }, key ? { "X-HF-Token": key } : {}), body: JSON.stringify({ question }) });
      const d = await r.json();
      if (!r.ok) { out.textContent = d.error || `Error ${r.status}`; return; }
      out.replaceChildren(...[el("p", { text: d.answer || "(no answer)" }),
        el("p", { class: "note" }, "Evidence: ", d.grade ? el("span", { class: "grade " + d.grade, text: d.grade }) : "not stated", ` · ${d.steps} steps, ${d.seconds} s`),
        d.citations && d.citations.length ? el("details", {}, el("summary", { text: `${d.citations.length} citations` }), el("ul", {}, d.citations.map((c) => el("li", { text: c })))) : null,
        d.error ? el("p", { class: "note", text: d.error }) : null].filter(Boolean));
    } catch { out.textContent = "The agent is not reachable from this page."; }
  });
}

// ------------------------------------------------------------------ start

async function main() {
  document.body.classList.add("loading");
  setupTabs();
  setupMoreViews();
  const initial = parseHash();
  if (initial.tab) activateTab(initial.tab, { syncHash: false });
  try {
    const get = async (f) => { const r = await fetch(CFG.data + f); if (!r.ok) throw new Error(`${f}: ${r.status}`); return r.json(); };
    const [attacks, campaigns, meta, ent] = await Promise.all([get("attacks.json"), get("campaigns.json"), get("meta.json"),
      get("entities.json").catch(() => null)]);
    WORLD = await fetch("world.json").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    DATA = { rows: decodeRows(attacks), dict: attacks.dict, campaigns, meta };
    for (const r of DATA.rows) for (const c of ["vulns_inferred", "later_reported", "source_kinds", "ai_roles", "entry"]) r[c] = r[c] || [];
    KG.build(ent, DATA.rows);
  } catch (e) {
    $("meta").textContent = "The data could not be loaded: " + e.message;
    document.body.classList.remove("loading");
    return;
  }
  const m = DATA.meta;
  if (CFG.notice) $("meta").before(el("p", { class: "notice", text: CFG.notice }));
  $("meta").textContent = `${fmt.format(m.attacks)} attacks (${m.first_date || "?"} to ${m.last_date || "?"}) · ${fmt.format(m.named_victims)} named · Updated ${m.generated.slice(0, 10)}`;
  if (CFG.sparql) {
    $("sparql-link").href = CFG.sparql;
    SpaceWake.initNav("sparql-link");
  } else {
    $("sparql-link").remove();
  }
  setupFilters();
  setupAsk();
  apply();
  $("detail-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("detail").hidden) closeDetail(); });
  if (initial.attack) {
    const row = DATA.rows.find((r) => r.id === initial.attack);
    if (row) detail(row);
  }
  let w = innerWidth;
  addEventListener("resize", debounce(() => { if (Math.abs(innerWidth - w) > 40) { w = innerWidth; DIRTY_TABS.add(ACTIVE_TAB); renderTab(ACTIVE_TAB); } }, 200));
  document.body.classList.remove("loading");
}
main();
