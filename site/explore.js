// The explorer: the data model drawn as a map you click to build tables, without writing queries.
// Reads the same prepared views as the dashboard (attacks.json) plus entities.json (the reference part of the
// knowledge graph: groups, CVEs, techniques, malware, mitigations, MITRE campaigns, weaknesses, product
// categories). Shared helpers are in common.js, the knowledge graph module in graph.js. Names are inserted
// with textContent, never as HTML.
"use strict";

let D = null;  // {rows, dict, ent: {groups, techniques, vulns}, meta}
const S = { row: "group", cols: ["sector", "country"], narrow: [], from: 0, to: 0, grade: DEFAULT_GRADE, region: "",
  layout: "table", sort: "attacks", desc: true, shown: 50, search: "" };
const history_ = [];  // the details panel's trail, for "back"

// ------------------------------------------------------------------ what can be a row or a column

const lab = (k) => (k && D.dict[k] && D.dict[k].name) || (k ? k.split("/").pop() : "unknown");
const uniq = (xs) => [...new Set(xs)];
const DIMS = {
  attack: { label: "Attack", plural: "attacks", of: (r) => [r.id] },
  victim: { label: "Victim organisation", plural: "named victims", one: "named victim", of: (r) => (r.named ? [r.victim] : []), name: (k) => k,
    note: "Names marked \"claimed\" come from the attackers (mostly their leak sites) and are not confirmed. Victims that are only suspected, or whose name may be a person's, are not named: they count in every total but get no row here." },
  sector: { label: "Sector", plural: "sectors", of: (r) => (r.sector ? [r.sector] : []) },
  size: { label: "Size", plural: "size bands", of: (r) => (r.size ? [r.size] : []) },
  country: { label: "Country", plural: "countries", of: (r) => (r.country ? [r.country] : []), name: country },
  region: { label: "Region", plural: "regions", of: (r) => (REGION[r.country] ? [REGION[r.country]] : []), name: (k) => REGION_NAMES[k] || k },
  group: { label: "Attacker group", plural: "groups", of: (r) => r.groups },
  technique: { label: "Technique", plural: "techniques", of: (r) => r.techniques, name: techName },
  vuln: { label: "Vulnerability", plural: "vulnerabilities", one: "vulnerability", of: (r) => r.vulns, name: (k) => (D.ent.vulns[k] || {}).cve || lab(k),
    note: "Vulnerabilities a source states the attack exploited." },
  possible: { label: "Possible vulnerability (inferred)", plural: "possible vulnerabilities", one: "possible vulnerability", of: (r) => r.vulns_inferred,
    name: (k) => (D.ent.vulns[k] || {}).cve || lab(k),
    note: "Inferred, not reported: the attacker group is known to exploit this CVE, and the attack came within two years of its publication. A lead to check, never a finding (rule group-exploits-cve)." },
  vendor: { label: "Vendor", plural: "vendors", of: (r) => uniq(r.vulns.map((v) => (D.ent.vulns[v] || {}).vendor).filter(Boolean)), name: (k) => k },
  category: { label: "Product category", plural: "product categories", one: "product category",
    of: (r) => uniq([...r.vulns, ...r.vulns_inferred].map((v) => (D.ent.vulns[v] || {}).category).filter(Boolean)), name: (k) => KG.name("category", k),
    note: "The kind of product behind the exploited CVE, stated or inferred. The category itself is inferred from the vendor and product name (rule product-category)." },
  type: { label: "Attack type", plural: "attack types", of: (r) => r.types },
  campaign: { label: "Campaign (proposed)", plural: "campaigns", of: (r) => r.campaigns },
  entry: { label: "Entry point", plural: "entry points", of: (r) => r.entry },
  ai_role: { label: "AI role", plural: "AI roles", one: "AI role", of: (r) => r.ai_roles || [],
    note: "How AI, an LLM or an ML system was involved: weapon, unsanctioned agent, target or attack surface (ADR 0044)." },
  ai: { label: "AI agents", plural: "AI agent counts", one: "AI agent count", of: (r) => (r.ai_agents ? [r.ai_agents] : []) },
  year: { label: "Year", plural: "years", of: (r) => (r.date ? [r.date.slice(0, 4)] : []), name: (k) => k, order: "key" },
  month: { label: "Month", plural: "months", of: (r) => (r.date ? [r.date.slice(0, 7)] : []), name: (k) => k, order: "key" },
  grade: { label: "Evidence for the victim", plural: "grades", one: "grade", of: (r) => (r.victim_grade ? [r.victim_grade] : []), name: (k) => k, order: "grade" },
  disputed: { label: "Disputed claim", plural: "disputed fields", one: "disputed field", of: (r) => r.disputed || [], name: (k) => k,
    note: "Attack properties where two or more sources record conflicting values (e.g. different dates, record counts, ransom figures, or attacker groups)." },
  package: { label: "Package or CI/CD", plural: "packages", one: "package",
    of: (r) => uniq([...(r.vulns || []), ...(r.vulns_inferred || [])].flatMap((v) => ((D.ent.vulns[v] || {}).packages) || [])),
    name: (k) => KG.name("package", k),
    note: "Open-source packages or GitHub Actions linked via OSV advisories to vulnerabilities cited on the attack (stated or inferred)." },
  source: { label: "Kind of source", plural: "kinds of source", one: "kind of source", of: (r) => r.source_kinds || [] },
};
function techName(k) {
  const t = D.ent.techniques[k] || {}, d = D.dict[k] || {};
  const id = t.id || d.extra, nm = t.name || d.name;
  return [id, nm].filter(Boolean).join(" ") || k.split("/").pop();
}
const dimName = (dim, k) => (DIMS[dim].name || lab)(k);
const count = (n, dim) => `${fmt.format(n)} ${n === 1 ? (DIMS[dim].one || DIMS[dim].label.replace(" (proposed)", "").toLowerCase()) : DIMS[dim].plural}`;

// ------------------------------------------------------------------ the map of the data model

// one box per kind of thing; `dims` are what clicking it can make a row or a column of
// the data model as a map; the same vocabulary as the knowledge graph (ADR 0037): family colour + glyph, line style = evidence
const NODES = [
  { id: "attack", x: 580, y: 290, dims: ["attack"], main: true, fam: "event", g: "A", about: "A reported attack: one row per attack in the data." },
  { id: "victim", x: 330, y: 290, dims: ["victim"], fam: "context", g: "Or", about: "The organisation attacked. Named only with non-leak-site confirmation." },
  { id: "sector", x: 105, y: 150, dims: ["sector"], fam: "context", g: "Se", about: "The victim's sector." },
  { id: "size", x: 105, y: 245, dims: ["size"], fam: "context", g: "Sz", about: "The victim's size band (staff)." },
  { id: "country", x: 105, y: 340, dims: ["country"], fam: "context", g: "Co", about: "The victim's country." },
  { id: "region", x: 105, y: 440, dims: ["region"], fam: "context", g: "Re", about: "World region of the victim's country." },
  { id: "group", x: 820, y: 185, dims: ["group"], fam: "threat", g: "G", about: "Who did it or claimed it: ransomware and state groups, aliases merged." },
  { id: "technique", x: 985, y: 255, dims: ["technique"], fam: "behaviour", g: "T", about: "MITRE ATT&CK techniques: used in the attack, or known for the group." },
  { id: "vuln", x: 750, y: 405, dims: ["vuln", "possible"], fam: "exposure", g: "CVE", about: "The CVE exploited to get in: stated by a source, or inferred from the group's known CVEs." },
  { id: "category", x: 985, y: 355, dims: ["category"], fam: "exposure", g: "Pr", about: "The kind of product the CVE is in: VPN, email server, file transfer… (inferred from vendor and product)." },
  { id: "vendor", x: 985, y: 460, dims: ["vendor"], fam: "exposure", g: "Ve", about: "The vendor of the vulnerable product (CISA KEV)." },
  { id: "type", x: 300, y: 75, dims: ["type"], fam: "behaviour", g: "Ty", about: "What kind of attack: ransomware, data theft, DDoS…" },
  { id: "campaign", x: 460, y: 75, dims: ["campaign"], fam: "threat", g: "C", about: "Attacks the pipeline proposes as one campaign: inferred, never reported as fact." },
  { id: "ai", x: 620, y: 75, dims: ["ai_role", "ai"], fam: "behaviour", g: "AI", about: "How AI, an LLM or agents were involved: weapon, unsanctioned agent, target or attack surface, and agent count." },
  { id: "entry", x: 780, y: 75, dims: ["entry"], fam: "behaviour", g: "En", about: "How the attackers got in, when it is not a specific CVE." },
  { id: "date", x: 290, y: 505, dims: ["year", "month"], fam: "record", g: "D", about: "When: the attack date, else the leak-site listing, disclosure or discovery date." },
  { id: "grade", x: 680, y: 520, dims: ["grade"], fam: "record", g: "Ev", about: "How strong the evidence for the victim is: confirmed, attributed, claimed, speculative." },
  { id: "source", x: 470, y: 520, dims: ["source"], fam: "record", g: "So", about: "What kind of source reports the facts: news, regulator, leak-site tracker…" },
];
const EDGES = [  // [from, to, label, style]: "" stated by a source, "inferred" set by a rule, "record" about the record itself
  ["attack", "victim", "victim"], ["victim", "sector", "sector"], ["victim", "size", "size"], ["victim", "country", "country"],
  ["country", "region", "in region"], ["attack", "group", "attacked by"], ["attack", "technique", "used"],
  ["group", "technique", "known to use"], ["attack", "vuln", "exploits"], ["vuln", "vendor", "product of"], ["vuln", "category", "category", "inferred"],
  ["attack", "type", "type"], ["attack", "campaign", "part of", "inferred"], ["attack", "ai", "AI agents"], ["attack", "entry", "entry point"],
  ["attack", "date", "when", "record"], ["attack", "grade", "evidence", "record"], ["attack", "source", "reported by", "record"],
];
const NODE = Object.fromEntries(NODES.map((n) => [n.id, n]));
const nodeOf = (dim) => NODES.find((n) => n.dims.includes(dim));
const MW = 150, MH = 44;  // a box; the attack box is larger
const mSize = (nd) => [nd.w || MW, nd.main ? 54 : MH];
function mClip(p, q) {  // where the line from p's centre to q's centre leaves p's box
  const [w, h] = mSize(p), dx = q.x - p.x, dy = q.y - p.y;
  const t = Math.min(Math.abs(dx) ? (w / 2 + 3) / Math.abs(dx) : Infinity, Math.abs(dy) ? (h / 2 + 3) / Math.abs(dy) : Infinity);
  return [p.x + dx * t, p.y + dy * t];
}

function drawModel(sel) {
  const fig = $("model"), W = 1100, H = 550;
  const svg = el("svg:svg", { class: "mm", viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": "The data model: click a box" });
  svg.append(el("svg:defs", {}, ...[["mm-arrow", "mm-arrowhead"], ["mm-arrow-on", "mm-arrowhead on"]].map(([id, cls]) =>
    el("svg:marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, el("svg:path", { class: cls, d: "M0,1L10,5L0,9z" })))));
  const narrowed = new Set(S.narrow.map((n) => nodeOf(n.dim).id));
  const n = sel.length, gw = (nd) => Math.max(10 + 6.4 * nd.g.length, 18);
  for (const nd of NODES) {  // size each box to its text, so labels never spill
    const dim = nd.dims[0];
    nd.distinct = nd.id === "attack" ? n : new Set(sel.flatMap(DIMS[dim].of)).size;
    nd.what = count(nd.distinct, nd.id === "attack" ? "attack" : dim);
    if (nd.dims.includes("possible")) {  // stated and possible CVEs share the box: count both, say how many are stated
      nd.distinct = new Set(sel.flatMap((r) => [...r.vulns, ...r.vulns_inferred])).size;
      nd.what = `${fmt.format(nd.distinct)} CVEs, ${fmt.format(new Set(sel.flatMap((r) => r.vulns)).size)} stated`;
    }
    nd.label = DIMS[dim].label.replace(" (proposed)", "");
    nd.w = Math.max(nd.main ? 170 : 130, Math.round(30 + gw(nd) + Math.max(nd.label.length * 7.6, nd.what.length * 6.3)));
  }
  const picked = (id) => id === "attack" || id === nodeOf(S.row).id || S.cols.some((c) => nodeOf(c).id === id);
  const edges = el("svg:g"), labels = el("svg:g");
  for (const [a, b, text, style = ""] of EDGES) {
    const p = NODE[a], q = NODE[b], on = picked(a) && picked(b);
    const [x1, y1] = mClip(p, q), [x2, y2] = mClip(q, p);
    edges.append(el("svg:line", { class: `mm-edge ${style}${on ? " on" : ""}`, x1, y1, x2, y2, "marker-end": `url(#mm-arrow${on ? "-on" : ""})` }));
    labels.append(el("svg:text", { class: "edge-label" + (on ? " on" : ""), x: (x1 + x2) / 2, y: (y1 + y2) / 2 + 4, "text-anchor": "middle", text }));
  }
  svg.append(edges, labels);
  for (const nd of NODES) {
    const dim = nd.dims[0], distinct = nd.distinct, what = nd.what;
    const isRow = nd.dims.includes(S.row), isCol = !isRow && S.cols.some((c) => nd.dims.includes(c));
    const [w, h] = mSize(nd), gl = gw(nd);
    const g = el("svg:g", { class: `mm-node fam-${nd.fam}` + (nd.main ? " main" : "") + (isRow ? " row" : "") + (isCol ? " col" : "") + (distinct ? "" : " none") + (narrowed.has(nd.id) ? " narrowed" : ""),
      transform: `translate(${nd.x - w / 2},${nd.y - h / 2})`, role: "button" });
    g.append(el("svg:rect", { class: "box", width: w, height: h, rx: h / 2 }),
      el("svg:rect", { class: "gl", x: 10, y: h / 2 - 9, width: gl, height: 18, rx: 9 }),
      el("svg:text", { class: "glyph", x: 10 + gl / 2, y: h / 2 + 3.5, "text-anchor": "middle", text: nd.g }),
      el("svg:text", { class: "t", x: 18 + gl, y: h / 2 - 3, text: nd.label }),
      el("svg:text", { class: "c", x: 18 + gl, y: h / 2 + 12, text: what }));
    if (isRow || isCol) g.append(el("svg:text", { class: "tag", x: w / 2, y: -7, "text-anchor": "middle", text: isRow ? "rows" : "column" }));
    if (narrowed.has(nd.id)) g.append(el("svg:circle", { class: "badge", cx: w - 10, cy: 10, r: 4.5 }));
    hover(g, what + " in the selection", DIMS[dim].label, nd.about);
    const open = (e) => { hideTip(); popover(nd, e.currentTarget); };
    g.addEventListener("click", open);
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(e); } });
    svg.append(g);
  }
  const fam = (f, text) => el("span", { class: "lg fam-" + f }, el("span", { class: "glyph dot", "aria-hidden": "true", text: "" }), text);
  const line = (cls, text) => el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "mm-lg " + cls }, el("svg:line", { class: "mm-edge " + cls, x1: 0, y1: 4, x2: 28, y2: 4 })), text);
  fig.replaceChildren(svg, el("div", { class: "gv-legend mm-legend" },
    fam("threat", "attackers"), fam("exposure", "weak points"), fam("behaviour", "how they operate"), fam("context", "victims"), fam("record", "about the record"),
    line("", "stated by a source"), line("inferred", "set by a rule"), line("record", "about the record"),
    el("span", { class: "lg" }, el("span", { class: "sw mm-row" }), "rows of your table"), el("span", { class: "lg" }, el("span", { class: "sw mm-col" }), "its columns"),
    el("span", { class: "lg" }, el("span", { class: "sw mm-dot" }), "narrowed")));
}

// the small menu a box opens
function popover(nd, anchor) {
  const pop = $("pop"), r = anchor.getBoundingClientRect();
  const items = [];
  for (const dim of nd.dims) {
    const d = DIMS[dim];
    if (S.row !== dim) items.push(el("button", { type: "button", text: `One row per ${d.label.toLowerCase()}`, onclick: () => { setRow(dim); closePop(); } }));
    if (dim !== "attack" && S.row !== dim) {
      const has = S.cols.includes(dim);
      items.push(el("button", { type: "button", text: has ? `Remove the ${d.label.toLowerCase()} column` : `Add ${d.label.toLowerCase()} as a column`,
        onclick: () => { S.cols = has ? S.cols.filter((c) => c !== dim) : [...S.cols, dim]; closePop(); update(); } }));
      if (S.row !== "attack") items.push(el("button", { type: "button", text: `Cross-table: rows × ${d.label.toLowerCase()}`,
        onclick: () => { S.cols = [dim, ...S.cols.filter((c) => c !== dim)]; S.layout = "cross"; closePop(); update(); } }));
    }
  }
  const dim = nd.dims[0];
  if (dim !== "attack") {  // narrow down to one value, picked from the most frequent ones
    const top = countBy(selection().map((r) => ({ k: DIMS[dim].of(r) })), "k", true).slice(0, 300);
    if (top.length) {
      const pick = el("select", { "aria-label": "Narrow down to" }, el("option", { value: "", text: `Narrow down to one ${DIMS[dim].label.toLowerCase()}…` }),
        top.map(([k, v]) => el("option", { value: k, text: `${dimName(dim, k)} (${fmt.format(v)})` })));
      pick.addEventListener("change", () => { if (pick.value) { narrow(dim, pick.value); closePop(); } });
      items.push(pick);
    }
  }
  pop.replaceChildren(el("p", { class: "about", text: nd.about }), ...items);
  pop.hidden = false;
  const top = r.bottom + 6 + scrollY, left = Math.min(r.left + scrollX, scrollX + innerWidth - 300);
  pop.style.top = top + "px"; pop.style.left = Math.max(8, left) + "px";
  (pop.querySelector("button, select") || pop).focus();
}
function closePop() { $("pop").hidden = true; }

// ------------------------------------------------------------------ state

function setRow(dim) {
  S.row = dim; S.cols = S.cols.filter((c) => c !== dim); S.sort = DIMS[dim].order ? "label" : "attacks";
  S.desc = !DIMS[dim].order; S.shown = 50; S.search = "";
  if (dim === "attack") S.layout = "table";
  update();
}
function narrow(dim, key) {
  S.narrow = [...S.narrow.filter((n) => !(n.dim === dim && n.key === key)), { dim, key }];
  S.shown = 50;
  update();
}
function topSelection() {
  const gmax = S.grade ? GRADES.indexOf(S.grade) : 9;
  return D.rows.filter((r) => {
    const y = r.date ? +r.date.slice(0, 4) : null;
    if (y != null && (y < S.from || y > S.to)) return false;
    if (S.region && REGION[r.country] !== S.region) return false;
    if (S.grade && !(r.victim_grade && GRADES.indexOf(r.victim_grade) <= gmax)) return false;
    return true;
  });
}
function selection() {
  return topSelection().filter((r) => S.narrow.every((n) => DIMS[n.dim].of(r).includes(n.key)));
}
function saveUrl() {
  const q = new URLSearchParams({ row: S.row });
  if (S.cols.length) q.set("cols", S.cols.join(","));
  for (const n of S.narrow) q.append("n", `${n.dim}:${n.key}`);
  if (S.from !== D.lo) q.set("from", S.from);
  if (S.to !== D.hi) q.set("to", S.to);
  if (S.region) q.set("region", S.region);
  if (S.grade !== DEFAULT_GRADE) q.set("grade", S.grade);
  if (S.layout !== "table") q.set("layout", S.layout);
  if (S.sort !== "attacks" || !S.desc) q.set("sort", (S.desc ? "-" : "") + S.sort);
  try { history.replaceState(null, "", "?" + q + location.hash); } catch { /* sandboxed viewers */ }
}
function loadUrl() {
  const q = new URLSearchParams(location.search);
  if (DIMS[q.get("row")]) S.row = q.get("row");
  if (q.has("cols")) S.cols = q.get("cols").split(",").filter((c) => DIMS[c] && c !== "attack");
  S.cols = S.cols.filter((c) => c !== S.row);
  S.narrow = q.getAll("n").map((s) => { const i = s.indexOf(":"); return { dim: s.slice(0, i), key: s.slice(i + 1) }; }).filter((n) => DIMS[n.dim] && n.key);
  for (const k of ["from", "to"]) if (q.get(k)) S[k] = +q.get(k);
  if (REGION_NAMES[q.get("region")]) S.region = q.get("region");
  if (q.has("grade")) S.grade = q.get("grade");
  if (["table", "cross", "chart"].includes(q.get("layout"))) S.layout = q.get("layout");
  if (q.get("sort")) { const s = q.get("sort"); S.desc = s.startsWith("-"); S.sort = s.replace(/^-/, ""); }
}

// ------------------------------------------------------------------ aggregation

function aggregate(sel) {
  const groups = new Map(), of = DIMS[S.row].of, cols = S.cols.map((c) => DIMS[c].of);
  if (S.row === "month" && sel.length) {
    const curMonth = currentMonthKey(D.meta);
    outer: for (let y = S.from; y <= S.to; y++) for (let m = 1; m <= 12; m++) {
      const k = `${y}-${String(m).padStart(2, "0")}`;
      if (k > curMonth) break outer;
      groups.set(k, { key: k, attacks: 0, named: 0, first: null, last: null, records: 0, cols: cols.map(() => new Map()) });
    }
  }
  for (const r of sel) {
    for (const k of of(r)) {
      let g = groups.get(k);
      if (!g) groups.set(k, g = { key: k, attacks: 0, named: 0, first: null, last: null, records: 0, cols: cols.map(() => new Map()) });
      g.attacks++;
      if (r.named) g.named++;
      if (r.date) { if (!g.first || r.date < g.first) g.first = r.date; if (!g.last || r.date > g.last) g.last = r.date; }
      g.records += r.records || 0;
      cols.forEach((f, j) => { for (const v of f(r)) g.cols[j].set(v, (g.cols[j].get(v) || 0) + 1); });
    }
  }
  return [...groups.values()];
}
function sortRows(rows) {
  const dim = S.row, key = S.sort, dir = S.desc ? -1 : 1;
  const val = (g) => key === "label" ? (DIMS[dim].order === "grade" ? GRADES.indexOf(g.key) : DIMS[dim].order ? g.key : dimName(dim, g.key).toLowerCase())
    : key.startsWith("c") && /^c\d+$/.test(key) ? (g.cols[+key.slice(1)] || new Map()).size : g[key] ?? "";
  return rows.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * dir || b.attacks - a.attacks; });
}
const top3 = (m, dim) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${dimName(dim, k)} ${fmt.format(v)}`).join(" · ");

// ------------------------------------------------------------------ the view

function update() {
  saveUrl();
  const sel = selection();
  drawModel(sel);
  drawBuilder(sel);
  drawView(sel);
  drawQuery();
}

function chip(text, onRemove, cls = "") {
  return el("span", { class: "chip " + cls }, text, el("button", { type: "button", "aria-label": "Remove " + text, text: "×", onclick: onRemove }));
}
function drawBuilder(sel) {
  const rowSel = el("select", { "aria-label": "One row per" }, Object.entries(DIMS).map(([k, d]) => el("option", { value: k, text: d.label, selected: k === S.row ? "" : null })));
  rowSel.addEventListener("change", () => setRow(rowSel.value));
  const add = el("select", { "aria-label": "Add a column" }, el("option", { value: "", text: "+ add a column" }),
    Object.entries(DIMS).filter(([k]) => k !== "attack" && k !== S.row && !S.cols.includes(k)).map(([k, d]) => el("option", { value: k, text: d.label })));
  add.addEventListener("change", () => { if (add.value) { S.cols = [...S.cols, add.value]; update(); } });
  const layouts = [["table", "Table"], ["cross", "Cross-table"], ["chart", "Chart"]].filter(([k]) => S.row !== "attack" || k === "table");
  const seg = el("span", { class: "seg", role: "radiogroup", "aria-label": "Layout" }, layouts.map(([k, t]) =>
    el("button", { type: "button", role: "radio", "aria-checked": String(S.layout === k), class: S.layout === k ? "on" : null, text: t,
      onclick: () => { S.layout = k; update(); } })));
  const copy = el("button", { type: "button", class: "toggle", text: "Copy link" });
  copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(location.href); copy.textContent = "Link copied"; } catch { copy.textContent = "Copy the address bar"; } });
  const csv = el("button", { type: "button", class: "toggle", text: "Download CSV", onclick: () => downloadCsv(sel) });
  $("builder").replaceChildren(
    el("div", { class: "line" }, el("span", { class: "k", text: "One row per" }), rowSel,
      S.row !== "attack" ? [el("span", { class: "k", text: "columns" }), ...S.cols.map((c) => chip(DIMS[c].label, () => { S.cols = S.cols.filter((x) => x !== c); update(); }, "col")), add] : []),
    el("div", { class: "line" }, el("span", { class: "k", text: "narrowed to" }),
      S.narrow.length ? S.narrow.map((n) => chip(`${DIMS[n.dim].label}: ${dimName(n.dim, n.key)}`, () => { S.narrow = S.narrow.filter((x) => x !== n); update(); }, "narrow"))
        : el("span", { class: "none", text: "everything (click a row, or a box in the map, to narrow down)" })),
    el("div", { class: "line tools" }, seg, el("span", { class: "note", text: `${fmt.format(sel.length)} attacks in the selection` }), copy, csv));
}

function drawView(sel) {
  const box = $("view");
  if (!sel.length) return box.replaceChildren(el("p", { class: "empty", text: "No attack matches: remove a filter above." }));
  if (S.row === "attack") return attackTable(box, sel);
  const rows = sortRows(aggregate(sel));
  const note = DIMS[S.row].note ? el("p", { class: "note", text: DIMS[S.row].note }) : null;
  const missing = sel.filter((r) => !DIMS[S.row].of(r).length).length;
  const gap = missing ? el("p", { class: "note", text: `${fmt.format(missing)} of these attacks have no ${DIMS[S.row].label.toLowerCase()} in the data and are not in any row.` }) : null;
  if (!rows.length) {
    const widen = S.grade && S.grade !== "claimed" ? el("button", { type: "button", class: "toggle", text: "Include claimed evidence",
      onclick: () => { S.grade = "claimed"; $("f-grade").value = "claimed"; update(); } }) : null;
    return box.replaceChildren(el("p", { class: "empty" }, `None of these ${fmt.format(sel.length)} attacks has a ${DIMS[S.row].label.toLowerCase()} in the data` +
      (widen ? ` at the evidence level "${S.grade}${S.grade === "confirmed" ? " only" : " or better"}". Attacker groups, for instance, mostly come from leak-site claims, which are graded "claimed". ` : ". "), widen));
  }
  if (S.layout === "cross" && S.cols.length) return box.replaceChildren(crossTable(sel, rows), ...[note, gap].filter(Boolean));
  if (S.layout === "chart") {
    const body = el("div");
    box.replaceChildren(body, ...[note, gap].filter(Boolean));
    const ordered = DIMS[S.row].order === "key";  // years and months stay in time order
    const curMonth = currentMonthKey(D.meta);
    const top = ordered ? [...rows].sort((a, b) => (a.key < b.key ? -1 : 1)) : [...rows].sort((a, b) => b.attacks - a.attacks).slice(0, 30);
    bars(body, top.map((g) => {
      const isCur = S.row === "month" && g.key === curMonth;
      return { label: dimName(S.row, g.key) + (isCur ? " (so far)" : ""), value: g.attacks, unit: "attacks", key: g.key,
        extra: isCur ? "Current month still in progress" : null };
    }), { labelWidth: 220, onClick: (d) => entity(S.row, d.key) });
    if (rows.length > top.length) body.append(el("p", { class: "note", text: ordered ? `The last ${top.length} of ${fmt.format(rows.length)}.` : `The 30 with most attacks, of ${fmt.format(rows.length)}.` }));
    return;
  }
  // the table: one row per value, sortable; click a row for its neighbourhood
  const search = el("input", { type: "search", placeholder: `Search ${DIMS[S.row].plural}`, value: S.search, "aria-label": "Search rows" });
  search.addEventListener("input", debounce(() => { S.search = search.value; S.shown = 50; drawView(sel); const i = $("view").querySelector("input"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }, 250));
  const q = S.search.toLowerCase();
  const shown = q ? rows.filter((g) => dimName(S.row, g.key).toLowerCase().includes(q)) : rows;
  const anyRecords = rows.some((g) => g.records);
  const head = [["label", DIMS[S.row].label], ["attacks", "Attacks", true], ...(S.row === "victim" ? [] : [["named", "Named victims", true]]),
    ["first", "First"], ["last", "Last"], ...(anyRecords ? [["records", "Records leaked", true]] : []),
    ...S.cols.flatMap((c, j) => [[null, "Most frequent " + DIMS[c].plural], ["c" + j, DIMS[c].plural[0].toUpperCase() + DIMS[c].plural.slice(1), true]])];
  const th = head.map(([k, t, num]) => {
    const h = el("th", { class: num ? "n" : null, scope: "col" });
    if (!k) { h.textContent = t; return h; }
    const b = el("button", { type: "button", class: "sort", text: t + (S.sort === k ? (S.desc ? " ↓" : " ↑") : "") });
    b.addEventListener("click", () => { if (S.sort === k) S.desc = !S.desc; else { S.sort = k; S.desc = k !== "label"; } update(); });
    h.setAttribute("aria-sort", S.sort === k ? (S.desc ? "descending" : "ascending") : "none");
    h.append(b);
    return h;
  });
  const limit = DIMS[S.row].order === "key" ? Math.max(S.shown, shown.length) : S.shown;
  const tbody = el("tbody");
  for (const g of shown.slice(0, limit)) {
    const tr = el("tr", { class: "click", tabindex: "0" },
      el("td", {}, labelCell(S.row, g.key)), el("td", { class: "n", text: fmt.format(g.attacks) }),
      S.row === "victim" ? null : el("td", { class: "n", text: fmt.format(g.named) }),
      el("td", { class: "n", text: g.first || "–" }), el("td", { class: "n", text: g.last || "–" }),
      anyRecords ? el("td", { class: "n", text: g.records ? compact.format(g.records) : "–" }) : null,
      S.cols.flatMap((c, j) => [el("td", { class: "top", text: top3(g.cols[j], c) || "–" }), el("td", { class: "n", text: fmt.format(g.cols[j].size) })]));
    tr.addEventListener("click", () => entity(S.row, g.key));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") entity(S.row, g.key); });
    tbody.append(tr);
  }
  const more = shown.length > limit ? el("button", { type: "button", class: "toggle", text: `Show ${Math.min(50, shown.length - limit)} more of ${fmt.format(shown.length - limit)}`,
    onclick: () => { S.shown += 50; drawView(sel); } }) : null;
  box.replaceChildren(el("div", { class: "explorer-tools" }, search, el("span", { class: "note", text: `${fmt.format(shown.length)} ${DIMS[S.row].plural}` })),
    el("div", { class: "tablewrap tall" }, el("table", { class: "data" }, el("thead", {}, el("tr", {}, th)), tbody)),
    ...[more, note, gap].filter(Boolean));
}

// rows × the first column's most frequent values; click a cell to see those attacks
function crossTable(sel, rows) {
  const c = S.cols[0], counts = new Map();
  for (const g of rows) for (const [k, v] of g.cols[0]) counts.set(k, (counts.get(k) || 0) + v);
  const curMonth = currentMonthKey(D.meta);
  let keys;
  if (c === "month") {
    const all = new Set(counts.keys());
    outer: for (let y = S.from; y <= S.to; y++) for (let m = 1; m <= 12; m++) {
      const k = `${y}-${String(m).padStart(2, "0")}`;
      if (k > curMonth) break outer;
      all.add(k);
    }
    keys = [...all].sort().slice(-12);
  } else if (DIMS[c].order === "key") {
    keys = [...counts.keys()].sort().slice(-12);
  } else {
    keys = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => k);
  }
  const shown = DIMS[S.row].order === "key" ? rows : rows.slice(0, 40);
  const colLabel = (k) => dimName(c, k) + (c === "month" && k === curMonth ? " (so far)" : "");
  const rowLabel = (k) => dimName(S.row, k) + (S.row === "month" && k === curMonth ? " (so far)" : "");
  let max = 0;
  for (const g of shown) for (const k of keys) max = Math.max(max, g.cols[0].get(k) || 0);
  const step = (v) => Math.min(7, 1 + Math.floor((6 * Math.sqrt(v)) / Math.sqrt(Math.max(max, 1))));  // square root: a few pairs dominate
  const table = el("table", { class: "data cross" },
    el("thead", {}, el("tr", {}, el("th", { text: `${DIMS[S.row].label} \\ ${DIMS[c].label}` }), keys.map((k) => el("th", { class: "n", text: colLabel(k) })))),
    el("tbody", {}, shown.map((g) => el("tr", {}, el("th", { scope: "row", class: "rowhead", text: rowLabel(g.key), onclick: () => entity(S.row, g.key) }),
      keys.map((k) => {
        const v = g.cols[0].get(k) || 0;
        const td = el("td", { class: "n" + (v ? " cell" : ""), text: v ? fmt.format(v) : "", style: v ? `background: var(--seq-${step(v)}); color: ${step(v) >= 6 ? "#000" : "#fff"}` : null,
          title: v ? `${fmt.format(v)} attacks: ${rowLabel(g.key)} · ${colLabel(k)}` : null });
        if (v) td.addEventListener("click", () => { S.narrow = [...S.narrow, { dim: S.row, key: g.key }, { dim: c, key: k }]; setRow("attack"); });
        return td;
      })))));
  const colSummary = DIMS[c].order === "key" ? `the latest ${keys.length} ${DIMS[c].plural}` : `the ${keys.length} most frequent ${DIMS[c].plural}`;
  return el("div", {}, el("div", { class: "tablewrap tall" }, table),
    el("p", { class: "note", text: `Attacks per pair; ${colSummary} and the first ${shown.length} rows in the current order. Click a number to list those attacks.` }));
}

// victims: their logo and, when no source confirms them, the "claimed" mark (ADR 0035)
function labelCell(dim, key) {
  if (dim === "month" && key === currentMonthKey(D.meta)) return `${dimName(dim, key)} (so far)`;
  if (dim !== "victim") return dimName(dim, key);
  const v = D.victims.get(key) || {};
  return el("span", { class: "victim" }, v.logo ? el("img", { src: logoUrl(v.logo), alt: "", loading: "lazy" }) : el("span", { class: "glyph", "aria-hidden": "true", text: key.slice(0, 2) }),
    el("span", { text: key }), claimedMark({ named: true, victim_grade: v.grade }));
}
function victimText(r) {
  if (r.named) return r.victim;
  return `${r.size ? lab(r.size).toLowerCase() + " " : ""}${r.sector ? lab(r.sector).toLowerCase() : "unknown-sector"} organisation, ${country(r.country)}`;
}
function attackTable(box, sel) {
  const rows = sel.slice(0, S.shown);
  const tbody = el("tbody", {}, rows.map((r) => {
    const tr = el("tr", { class: "click", tabindex: "0" },
      el("td", { class: "n", text: r.date || "–" }),
      el("td", {}, el("span", { class: "victim" }, r.logo ? el("img", { src: logoUrl(r.logo), alt: "", loading: "lazy" }) : el("span", { class: "glyph", "aria-hidden": "true", text: (lab(r.sector) || "?").slice(0, 2) }),
        el("span", { class: r.named ? null : "anon", text: victimText(r) }), claimedMark(r))),
      el("td", { text: r.groups.map(lab).join(", ") || "–" }), el("td", { text: r.types.map(lab).join(", ") || "–" }),
      el("td", {}, r.victim_grade ? el("span", { class: "grade " + r.victim_grade, text: r.victim_grade }) : "–"));
    const go = () => openAttackDetail(r);
    tr.addEventListener("click", go);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    return tr;
  }));
  const more = sel.length > S.shown ? el("button", { type: "button", class: "toggle", text: `Show 50 more of ${fmt.format(sel.length - S.shown)}`, onclick: () => { S.shown += 50; update(); } }) : null;
  box.replaceChildren(el("div", { class: "tablewrap tall" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, ["Date", "Victim", "Group", "Type", "Evidence for the victim"].map((h, i) => el("th", { class: i === 0 ? "n" : null, text: h })))), tbody)),
    ...[more, el("p", { class: "note", text: "Newest first. Click an attack to open its static claim provenance." })].filter(Boolean));
}

function downloadCsv(sel) {
  const esc = (v) => { const s = v == null ? "" : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  let lines;
  if (S.row === "attack") {
    lines = [["date", "victim", "named", "sector", "country", "groups", "types", "evidence_for_victim", "sources"],
      ...sel.map((r) => [r.date, victimText(r), r.named, lab(r.sector), r.country, r.groups.map(lab).join("; "), r.types.map(lab).join("; "), r.victim_grade, r.sources])];
  } else {
    const rows = sortRows(aggregate(sel));
    lines = [[DIMS[S.row].label, "attacks", "named_victims", "first", "last", "records_leaked", ...S.cols.flatMap((c) => ["top_" + c, c + "_count"])],
      ...rows.map((g) => [dimName(S.row, g.key), g.attacks, g.named, g.first, g.last, g.records || "",
        ...S.cols.flatMap((c, j) => [top3(g.cols[j], c), g.cols[j].size])])];
  }
  const blob = new Blob([lines.map((l) => l.map(esc).join(",")).join("\n")], { type: "text/csv" });
  const a = el("a", { href: URL.createObjectURL(blob), download: `cyberattacks-by-${S.row}.csv` });
  document.body.append(a); a.click(); a.remove();
}

// ------------------------------------------------------------------ one thing and its neighbourhood

const NEIGHBOURS = ["group", "victim", "sector", "country", "type", "technique", "vuln", "year"];
const KG_KIND = { victim: "victim", group: "group", technique: "technique", vuln: "vuln", possible: "vuln", vendor: "vendor", category: "category", ai_role: "ai_role" };

// Find attacks in the current selection associated with a graph entity, ranked with named & strongest evidence first
function attacksForEntity(kind, key) {
  const rows = topSelection();
  let matched = [];
  if (kind === "group") matched = rows.filter((r) => r.groups.includes(key));
  else if (kind === "victim") matched = rows.filter((r) => r.named && r.victim === key);
  else if (kind === "vuln") matched = rows.filter((r) => r.vulns.includes(key) || r.vulns_inferred.includes(key));
  else if (kind === "ai_role") matched = rows.filter((r) => (r.ai_roles || []).includes(key));
  else if (kind === "technique") matched = rows.filter((r) => r.techniques.includes(key));
  else if (kind === "sector") matched = rows.filter((r) => r.sector === key);
  else if (kind === "country") matched = rows.filter((r) => r.country === key);
  else if (kind === "campaign") matched = rows.filter((r) => (r.campaigns || []).includes(key));
  else if (kind === "category") matched = rows.filter((r) => [...r.vulns, ...r.vulns_inferred].some((v) => (D.ent.vulns[v] || {}).category === key));
  else if (kind === "vendor") matched = rows.filter((r) => [...r.vulns, ...r.vulns_inferred].some((v) => (D.ent.vulns[v] || {}).vendor === key));
  else if (kind === "entry") matched = rows.filter((r) => (r.entry || []).includes(key));
  else if (kind === "type") matched = rows.filter((r) => (r.types || []).includes(key));
  else if (kind === "region") matched = key === "global" ? rows : rows.filter((r) => REGION[r.country] === key);
  else if (kind === "mitigation") {
    const techs = [...(KG.idx.mitTechs.get(key) || new Map()).keys()];
    const grps = new Set(techs.flatMap((t) => [...(KG.idx.techBy.get(t) || new Map()).keys()]));
    matched = rows.filter((r) => r.groups.some((g) => grps.has(g)) || r.techniques.some((t) => techs.includes(t)));
  }
  else if (kind === "mcampaign") {
    const c = (D.ent.campaigns || {})[key] || {}, cves = new Set(Object.keys(c.cves || {})), grps = new Set(c.groups || []);
    const mv = KG.idx && KG.idx.mcampVictims ? KG.idx.mcampVictims.get(key) : null;
    const lo = (c.first || c.last) ? Date.parse(c.first || c.last) - 60 * 864e5 : null;
    const hi = (c.last || c.first) ? Date.parse(c.last || c.first) + 60 * 864e5 : null;
    matched = rows.filter((r) => {
      const inCve = (r.vulns.some((v) => cves.has(v)) || r.vulns_inferred.some((v) => cves.has(v))) && (!grps.size || r.groups.some((g) => grps.has(g)));
      const inVictim = mv && r.named && mv.has(r.victim) && (!r.date || lo == null || hi == null || (Date.parse(r.date) >= lo && Date.parse(r.date) <= hi));
      return inCve || inVictim;
    });
    if (!matched.length && grps.size) matched = rows.filter((r) => r.groups.some((g) => grps.has(g)));
  }
  const rank = (r) => (r.named ? 0 : 10) + (r.victim_grade ? GRADES.indexOf(r.victim_grade) : 9);
  return matched.sort((a, b) => rank(a) - rank(b) || (b.date || "").localeCompare(a.date || ""));
}

function notableAttacksBlock(rows, { limit = 6, title = "Notable attacks" } = {}) {
  if (!rows.length) return null;
  const shown = rows.slice(0, limit);
  return el("div", { class: "notable-attacks" },
    el("h4", { text: `${title}: ${fmt.format(rows.length)}` }),
    el("p", { class: "note", text: "Click an attack to inspect its static claim provenance." }),
    el("ul", { class: "attack-mini-list" }, shown.map((r) => el("li", {},
      el("button", { type: "button", class: "attack-mini", onclick: () => openAttackDetail(r) },
        el("span", { class: "attack-mini-top" },
          el("span", { class: "attack-mini-name" + (r.named ? "" : " anon"), text: victimText(r) }),
          claimedMark(r),
          r.victim_grade ? el("span", { class: "grade " + r.victim_grade, text: r.victim_grade }) : null),
        el("span", { class: "attack-mini-meta", text: [r.date, r.groups.map(lab).slice(0, 2).join(", "), (r.ai_roles || []).map(lab).join(", ")].filter(Boolean).join(" · ") }))))));
}

async function openAttackDetail(r, back = false) {
  if (!back) history_.push(["attack", r.id]);
  const copy = el("button", { type: "button", class: "toggle", text: "Copy dashboard link" });
  const dashHref = "index.html#attack=" + encodeURIComponent(r.id);
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(new URL(dashHref, location.href).href); copy.textContent = "Link copied"; } catch { copy.textContent = dashHref; }
  });
  const caveat = r.victim_grade === "claimed" || r.victim_grade === "speculative"
    ? el("p", { class: "caveat", text: r.victim_grade === "claimed" ? "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated." : "Not confirmed: the sources only suspect it." }) : null;
  const claimsHost = el("div", { class: "claims-host" });
  showDetail([
    el("p", { class: "sub", text: "Attack · static claim provenance" }),
    el("h3", { class: "victim" }, r.logo ? el("img", { src: logoUrl(r.logo), alt: "", class: "logo-big" }) : null, el("span", { text: victimText(r) }), claimedMark(r)),
    el("p", { class: "sub", text: [r.date, r.types.map(lab).join(", "), r.groups.map(lab).join(", ")].filter(Boolean).join(" · ") }),
    caveat,
    el("p", { class: "actions" }, copy, el("a", { class: "toggle", href: dashHref, text: "Open on the dashboard" }), backButton()),
    claimsHost,
  ]);
  await renderAttackClaims(claimsHost, r, { dict: D.dict, meta: D.meta });
}

// open anything: an attack, a kind of the table (with its attacks), or a reference-only kind of the knowledge graph
function openThing(kind, key, back = false) {
  if (kind === "attack") {
    const r = D.rows.find((x) => x.id === key);
    if (r) openAttackDetail(r, back);
    return;
  }
  if (DIMS[kind] && kind !== "attack") entity(kind, key, back); else if (KG.KINDS[kind]) kgEntity(kind, key, back);
}
function backButton() {
  return history_.length > 1 ? el("button", { type: "button", class: "toggle", text: "Back", onclick: () => { history_.pop(); const [d, k] = history_[history_.length - 1]; openThing(d, k, true); } }) : null;
}
function showDetail(parts) {
  $("detail-body").replaceChildren(...parts.filter(Boolean));
  $("detail").hidden = false;
  $("detail-body").scrollTop = 0;
  $("detail-close").focus();
}
// a thing that exists only in the reference part of the graph (malware, mitigation, MITRE campaign, weakness)
function kgEntity(kind, key, back = false) {
  if (!back) history_.push([kind, key]);
  const parts = [el("p", { class: "sub", text: KG.KINDS[kind].label }), el("h3", { text: KG.name(kind, key) }), ...reference(kind, key)];
  parts.push(el("p", { class: "actions" }, backButton()));
  showDetail(parts);
  setHash(kind, key);
}
function setHash(kind, key) { history.replaceState(null, "", location.search + "#e=" + encodeURIComponent(kind + ":" + key)); }
function entity(dim, key, back = false) {
  if (!back) history_.push([dim, key]);
  const sel = selection().filter((r) => DIMS[dim].of(r).includes(key));
  const named = sel.filter((r) => r.named).length, dates = sel.map((r) => r.date).filter(Boolean).sort();
  const v = dim === "victim" ? D.victims.get(key) || {} : null;
  const parts = [el("p", { class: "sub", text: DIMS[dim].label }), v ? el("h3", { class: "victim" }, v.logo ? el("img", { src: logoUrl(v.logo), alt: "", class: "logo-big" }) : null,
      el("span", { text: key }), claimedMark({ named: true, victim_grade: v.grade })) : el("h3", { text: dimName(dim, key) }),
    v && v.grade !== "confirmed" && v.grade !== "attributed" ? el("p", { class: "caveat", text: "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated." }) : null,
    el("p", { class: "sub", text: !sel.length && KG_KIND[dim] ? "No attack in the current selection is linked to it; below is what the reference sources say."
      : `${fmt.format(sel.length)} attacks in the selection${dim === "victim" ? "" : `, ${fmt.format(named)} with a named victim`}${dates.length ? `, ${dates[0]} to ${dates[dates.length - 1]}` : ""}` })];
  parts.push(...reference(KG_KIND[dim] || dim, key));
  const notable = notableAttacksBlock(sel, { limit: 6, title: "Notable attacks in selection" });
  if (notable) parts.push(notable);
  const svg = egoGraph(dim, key, sel);
  if (svg) parts.push(el("h4", { text: "Linked through the attacks" }), svg, el("p", { class: "note", text: "The most frequent neighbours of each kind, by attacks in common in the selection. Click one to move to it." }));
  const actions = el("p", { class: "actions" },
    el("button", { type: "button", class: "toggle", text: "Narrow down to this", onclick: () => { closeDetail(); narrow(dim, key); } }),
    dim !== "attack" ? el("button", { type: "button", class: "toggle", text: "List its attacks", onclick: () => { closeDetail(); S.narrow = [...S.narrow, { dim, key }]; setRow("attack"); } }) : null,
    dashLink(dim, key), backButton());
  showDetail([...parts, actions]);
  if (KG_KIND[dim]) setHash(KG_KIND[dim] === "vuln" ? "vuln" : dim, key);
}
function closeDetail() { $("detail").hidden = true; history_.length = 0; history.replaceState(null, "", location.search); }
function dashLink(dim, key) {
  const p = { group: ["group", dimName(dim, key)], sector: ["sector", key], country: ["country", key], type: ["type", key], region: ["region", key] }[dim];
  return p ? el("a", { class: "toggle", href: `index.html?${new URLSearchParams([p, ["grade", S.grade]])}`, text: "Open on the dashboard" }) : null;
}
// what the reference part of the knowledge graph says about a thing (entities.json, through graph.js):
// its facts, its links with the grade of each, and a picture of them
function reference(kind, key) {
  if (!KG.KINDS[kind]) return [];
  const out = [];
  const pairs = KG.facts(kind, key).filter(([, v]) => v != null && v !== "");
  if (pairs.length) out.push(el("dl", { class: "facts" }, pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])));
  const blocks = KG.links(kind, key);
  if (blocks.length) out.push(el("p", {}, el("button", { type: "button", class: "toggle", text: "Show it in the knowledge graph", onclick: () => { closeDetail(); showInGraph(kind, key); } })));
  out.push(linkLists(blocks, (b, k) => openThing(b.kind, k)));
  return out;
}
// an entity's links as lists, grouped by kind of link, each item with its grade when it is not plain
function linkLists(blocks, onPick, limit = 40) {
  const box = el("div", { class: "links" });
  for (const b of blocks) {
    box.append(el("h4", { text: `${b.title}: ${fmt.format(b.items.length)}` }),
      el("p", { class: "tags" }, b.items.slice(0, limit).map(([k, g]) => el("button", { type: "button", class: `tag fam-${KG.FAMILY[b.kind]}`, onclick: () => onPick(b, k, g) },
        el("span", { class: "glyph", text: KG.glyph(b.kind, k) }), KG.name(b.kind, k), gradeMark(g === "attributed" || g == null ? null : g))),
        b.items.length > limit ? el("span", { class: "note", text: ` and ${fmt.format(b.items.length - limit)} more` }) : null));
  }
  return box;
}
// the thing in the middle, its most frequent neighbours of each kind around it
function egoGraph(dim, key, sel) {
  const kinds = NEIGHBOURS.filter((d) => d !== dim).map((d) => ({ d, top: countBy(sel.map((r) => ({ k: DIMS[d].of(r) })), "k", true).slice(0, 4) }))
    .filter((x) => x.top.length).slice(0, 6);
  if (!kinds.length) return null;
  const W = 520, H = 440, cx = W / 2, cy = H / 2, R = 140;
  const max = Math.max(...kinds.flatMap((x) => x.top.map(([, v]) => v)));
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": "Neighbourhood" });
  const centre = el("svg:g", { class: "ego centre" });
  kinds.forEach((x, i) => {
    const a0 = (2 * Math.PI * i) / kinds.length - Math.PI / 2, span = (2 * Math.PI) / kinds.length * 0.7;
    const ky = Math.max(14, Math.min(H - 6, cy + (R + 62) * Math.sin(a0) + 4));
    svg.append(el("svg:text", { class: "kind", x: cx + (R + 62) * Math.cos(a0), y: ky, "text-anchor": "middle", text: DIMS[x.d].label }));
    x.top.forEach(([k, v], j) => {
      const a = a0 + (x.top.length > 1 ? -span / 2 + (span * j) / (x.top.length - 1) : 0);
      const px = cx + R * Math.cos(a), py = cy + R * Math.sin(a);
      svg.append(el("svg:line", { class: "ego-edge", x1: cx, y1: cy, x2: px, y2: py, "stroke-width": 1 + 5 * Math.sqrt(v / max) }));
      const g = el("svg:g", { class: "ego" });
      const label = dimName(x.d, k), short = label.length > 20 ? label.slice(0, 19) + "…" : label;
      g.append(el("svg:circle", { cx: px, cy: py, r: 5 + 7 * Math.sqrt(v / max) }),
        el("svg:text", { x: px, y: py + (Math.sin(a) > 0.2 ? 24 : -14), "text-anchor": "middle", text: short }));
      hover(g, `${fmt.format(v)} attacks in common`, `${DIMS[x.d].label}: ${label}`);
      g.style.cursor = "pointer";
      g.addEventListener("click", () => { hideTip(); entity(x.d, k); });
      g.addEventListener("keydown", (e) => { if (e.key === "Enter") entity(x.d, k); });
      svg.append(g);
    });
  });
  const nm = dimName(dim, key);
  centre.append(el("svg:circle", { cx, cy, r: 16 }), el("svg:text", { x: cx, y: cy + 34, "text-anchor": "middle", text: nm.length > 28 ? nm.slice(0, 27) + "…" : nm }));
  svg.append(centre);
  return svg;
}

// ------------------------------------------------------------------ the knowledge graph: Actionable Flow (default, ADR 0046) + Free Graph (ADR 0037)

let GVIEW = null;
let AGVIEW = null;
let GV_ACTION_HOST = null;
let GV_FREE_HOST = null;
let CURRENT_PB = null;  // last built playbook payload { columns, edges, summary, brief }

const PATH = { from: null, to: null };
const KG_UI = {
  mode: "action",          // "action" (default) | "free"
  playbook: "exposure",    // "exposure" | "vuln" | "ai" | "connect"
  sector: "",              // "" => auto default (Healthcare if present, else top sector); "__all__" => all sectors
  category: "",            // optional product category filter in exposure playbook
  cve: "",                 // selected vuln key in vuln playbook
  aiRole: "",              // "" (All AI) | "ai-role/weapon" | "ai-role/unsanctioned-agent" | "ai-role/target" | "ai-role/surface"
  connectFrom: null,       // { kind, key }
  connectTo: null,         // { kind, key }
};

const PLAYBOOKS = [
  { id: "exposure", label: "Exposure Brief", cq: "CQ1 · CQ3 · CQ6 · CQ7 · CQ11" },
  { id: "vuln", label: "Vulnerability Blast Radius", cq: "CQ1 · CQ2 · CQ5" },
  { id: "ai", label: "AI Attack Surface", cq: "CQ14" },
  { id: "connect", label: "Find Connection", cq: "CQ8 · CQ9" },
];

const AI_ROLE_FILTERS = [
  ["", "All AI"],
  ["ai-role/weapon", "Weapon"],
  ["ai-role/unsanctioned-agent", "Unsanctioned agent"],
  ["ai-role/target", "Target"],
  ["ai-role/surface", "Surface"],
];

const EXPLOIT_TECH_IDS = new Set(["T1190", "T1133", "T1210", "T1203", "T1068", "T1195", "T1199"]);

function bestGrade(grades, fallback = "claimed") {
  let best = null;
  let bestIdx = 99;
  for (const g of grades) {
    if (!g) continue;
    const idx = GRADES.indexOf(g);
    if (idx >= 0 && idx < bestIdx) { bestIdx = idx; best = g; }
  }
  return best || fallback;
}

function groupTrend90(groupKey, rows) {
  let maxD = (D && D.meta && D.meta.last_date ? D.meta.last_date.slice(0, 10) : "") || "";
  if (!maxD) for (const r of rows) if (r.date && r.date > maxD) maxD = r.date;
  if (!maxD) return { cur: 0, prev: 0, short: "", full: "No date history", cls: "flat" };
  const endMs = Date.parse(maxD), curStart = endMs - 90 * 864e5, prevStart = endMs - 180 * 864e5;
  let cur = 0, prev = 0;
  for (const r of rows) {
    if (!r.date || !r.groups.includes(groupKey)) continue;
    const t = Date.parse(r.date);
    if (t > curStart && t <= endMs) cur++;
    else if (t > prevStart && t <= curStart) prev++;
  }
  if (prev > 0) {
    const pctDiff = Math.round(((cur - prev) / prev) * 100);
    if (pctDiff > 0) return { cur, prev, short: `▲ +${pctDiff}%`, full: `▲ +${pctDiff}% vs prior 90d (${cur} vs ${prev})`, cls: "up" };
    if (pctDiff < 0) return { cur, prev, short: `▼ ${pctDiff}%`, full: `▼ ${pctDiff}% vs prior 90d (${cur} vs ${prev})`, cls: "down" };
    return { cur, prev, short: "• 0%", full: `• 0% vs prior 90d (${cur} vs ${prev})`, cls: "flat" };
  }
  if (cur > 0) return { cur, prev, short: `▲ ${cur} new`, full: `▲ ${cur} in last 90d (0 prior)`, cls: "up" };
  return { cur, prev, short: "", full: "0 attacks in last 90d", cls: "flat" };
}

function rankedVulns() {
  const E = KG.ent || {}, I = KG.idx;
  if (!E.vulns || !I) return [];
  return Object.entries(E.vulns).map(([k, v]) => {
    const by = [...(I.vulnBy.get(k) || new Map()).keys()];
    const groups = by.filter((x) => x.startsWith("group/"));
    const camps = by.filter((x) => x.startsWith("campaign/"));
    const stated = (I.stated.get(k) || []).length;
    const possible = (I.possible.get(k) || []).length;
    const score = groups.length * 12 + camps.length * 4 + (v.kev ? 8 : 0) + (v.ransomware ? 4 : 0)
      + (v.epss || 0) * 6 + stated * 3 + Math.min(12, possible * 0.5) + (v.product ? 1 : 0);
    return { key: k, v, groups, camps, stated, possible, score };
  }).sort((a, b) => b.score - a.score || (b.v.cvss || 0) - (a.v.cvss || 0) || a.key.localeCompare(b.key));
}

function defaultSector(rows) {
  const counts = countBy(rows, "sector");
  if (counts.some(([k]) => k === "sector/healthcare")) return "sector/healthcare";
  if (counts.length) return counts[0][0];
  const allS = KG.all("sector");
  if (allS.some(([k]) => k === "sector/healthcare")) return "sector/healthcare";
  return allS[0] ? allS[0][0] : "__all__";
}

function edgeEvidenceSummary(edges) {
  let stated = 0, claimed = 0, inferred = 0, spec = 0;
  for (const e of edges) {
    if (e.grade === "claimed") claimed++;
    else if (e.grade === "inferred") inferred++;
    else if (e.grade === "speculative") spec++;
    else stated++;
  }
  const parts = [];
  if (stated) parts.push(`${fmt.format(stated)} stated`);
  if (claimed) parts.push(`${fmt.format(claimed)} claimed`);
  if (inferred) parts.push(`${fmt.format(inferred)} inferred`);
  if (spec) parts.push(`${fmt.format(spec)} suspected`);
  return parts.join(" · ") || "0 links";
}

// ------------------------------------------------------------------ 4 Guided DevSecOps Playbook Builders

// Playbook 1: Exposure Brief (CQ1 / CQ3 / CQ6 / CQ7 / CQ11)
function buildExposureBrief(rows) {
  const E = KG.ent || {}, I = KG.idx;
  const activeSector = KG_UI.sector || defaultSector(rows);
  const sectorRows = activeSector === "__all__" ? rows : rows.filter((r) => r.sector === activeSector);
  const category = KG_UI.category || "";

  // Count groups hitting this sector/region
  const groupCounts = countBy(sectorRows, "groups", true);
  let rankedGroups = groupCounts;
  let categoryFallback = false;
  if (category) {
    const matching = groupCounts.filter(([g]) => {
      const gCves = Object.keys((E.groups[g] || {}).cves || {});
      if (gCves.some((v) => (E.vulns[v] || {}).category === category)) return true;
      return sectorRows.some((r) => r.groups.includes(g) && [...r.vulns, ...r.vulns_inferred].some((v) => (E.vulns[v] || {}).category === category));
    });
    if (matching.length) rankedGroups = matching;
    else categoryFallback = true;
  }
  const topGroups = rankedGroups.slice(0, 6);
  const topGroupSet = new Set(topGroups.map(([g]) => g));

  // Column 1: Your context (Sector + Region)
  const sectorNode = activeSector === "__all__"
    ? { id: "context|all-sectors", kind: "context", key: "all", label: "All sectors", sub: `${fmt.format(sectorRows.length)} attacks`, family: "context", glyph: "Se" }
    : { id: gvId("sector", activeSector), kind: "sector", key: activeSector, label: KG.name("sector", activeSector), sub: `${fmt.format(sectorRows.length)} attacks` };

  const regionCounts = countBy(sectorRows.filter((r) => REGION[r.country]).map((r) => ({ reg: REGION[r.country] })), "reg");
  const topRegion = regionCounts[0] ? `${REGION_NAMES[regionCounts[0][0]]} (${pct(regionCounts[0][1], sectorRows.length)})` : `${S.from}–${S.to}`;
  const regionNode = S.region
    ? { id: `region|${S.region}`, kind: "region", key: S.region, label: REGION_NAMES[S.region], sub: `${S.from}–${S.to} · ${fmt.format(sectorRows.length)} attacks`, family: "context", glyph: "Re" }
    : { id: "region|global", kind: "region", key: "global", label: "Whole world", sub: `${S.from}–${S.to} · ${topRegion}`, family: "context", glyph: "Re" };

  const col1 = [sectorNode, regionNode];
  if (category) {
    col1.push({ id: gvId("category", category), kind: "category", key: category, label: KG.name("category", category), sub: categoryFallback ? "no direct group match" : "filtered product focus" });
  }

  // Column 2: Active groups (top 6)
  const col2 = [];
  const edges = [];
  for (const [g, hits] of topGroups) {
    const gRows = sectorRows.filter((r) => r.groups.includes(g));
    const grade = bestGrade(gRows.map((r) => r.group_grade || r.victim_grade), "claimed");
    const trend = groupTrend90(g, sectorRows);
    const gid = gvId("group", g);
    col2.push({
      id: gid,
      kind: "group",
      key: g,
      label: KG.name("group", g),
      sub: `${fmt.format(hits)} attacks${trend.short ? " · " + trend.short : ""}`,
      data: { hits, trend, sector: activeSector },
    });
    edges.push({ from: sectorNode.id, to: gid, rel: "targeted by", grade, weight: hits });
    edges.push({ from: regionNode.id, to: gid, rel: "active in", grade, weight: hits });
  }

  // Column 3: Weak points (top 7 CVEs and/or reported entry points linked to Col 2 groups)
  const cveInfo = new Map();  // vulnKey -> { groups: Map<g, grade>, stated: n, inferred: n, score }
  for (const [g] of topGroups) {
    const gObj = E.groups[g] || {};
    for (const [v, gr] of Object.entries(gObj.cves || {})) {
      if (category && (E.vulns[v] || {}).category !== category) continue;
      const rec = cveInfo.get(v) || cveInfo.set(v, { groups: new Map(), stated: 0, inferred: 0 }).get(v);
      rec.groups.set(g, gr || "attributed");
    }
  }
  for (const r of sectorRows) {
    const rGroups = r.groups.filter((g) => topGroupSet.has(g));
    if (!rGroups.length) continue;
    for (const v of r.vulns || []) {
      if (category && (E.vulns[v] || {}).category !== category) continue;
      const rec = cveInfo.get(v) || cveInfo.set(v, { groups: new Map(), stated: 0, inferred: 0 }).get(v);
      rec.stated++;
      for (const g of rGroups) rec.groups.set(g, bestGrade([rec.groups.get(g), r.victim_grade || "attributed"], "attributed"));
    }
    for (const v of r.vulns_inferred || []) {
      if (category && (E.vulns[v] || {}).category !== category) continue;
      const rec = cveInfo.get(v) || cveInfo.set(v, { groups: new Map(), stated: 0, inferred: 0 }).get(v);
      rec.inferred++;
      for (const g of rGroups) if (!rec.groups.has(g)) rec.groups.set(g, "inferred");
    }
  }
  const rankedCves = [...cveInfo.entries()].map(([v, rec]) => {
    const vObj = E.vulns[v] || {};
    const score = rec.groups.size * 5 + rec.stated * 3 + (vObj.kev ? 3 : 0) + (vObj.epss || 0) * 2 + (rec.inferred ? 1 : 0);
    return { kind: "vuln", key: v, rec, vObj, score };
  }).sort((a, b) => b.score - a.score || (b.vObj.cvss || 0) - (a.vObj.cvss || 0));

  // Reported non-unknown entry points across Col 2 groups (CQ11)
  const entryInfo = new Map();
  for (const r of sectorRows) {
    const rGroups = r.groups.filter((g) => topGroupSet.has(g));
    if (!rGroups.length) continue;
    for (const ep of r.entry || []) {
      if (!ep || ep === "entry-point/unknown") continue;
      const rec = entryInfo.get(ep) || entryInfo.set(ep, { groups: new Map(), count: 0 }).get(ep);
      rec.count++;
      for (const g of rGroups) rec.groups.set(g, bestGrade([rec.groups.get(g), r.victim_grade], "attributed"));
    }
  }
  const rankedEntries = [...entryInfo.entries()].map(([ep, rec]) => ({ kind: "entry", key: ep, rec }))
    .sort((a, b) => b.rec.count - a.rec.count || b.rec.groups.size - a.rec.groups.size);

  const col3 = [];
  const cveCap = !category && rankedEntries.length ? Math.min(5, rankedCves.length) : Math.min(7, rankedCves.length);
  const pickedCves = rankedCves.slice(0, cveCap);
  const pickedEntries = category ? [] : rankedEntries.slice(0, Math.min(2, 7 - pickedCves.length));
  const extraCves = rankedCves.slice(cveCap, cveCap + Math.max(0, 7 - pickedCves.length - pickedEntries.length));
  const weakPoints = [...pickedCves, ...extraCves, ...pickedEntries];

  for (const wp of weakPoints) {
    if (wp.kind === "vuln") {
      const vObj = wp.vObj, nid = gvId("vuln", wp.key);
      const bits = [
        vObj.product ? agClip(vObj.product, 16) : null,
        vObj.kev ? "KEV" : null,
        vObj.cvss != null ? `CVSS ${vObj.cvss}` : null,
      ].filter(Boolean);
      col3.push({
        id: nid,
        kind: "vuln",
        key: wp.key,
        label: KG.name("vuln", wp.key),
        sub: bits.join(" · ") || `${wp.rec.groups.size} active group${wp.rec.groups.size === 1 ? "" : "s"}`,
        data: { groups: [...wp.rec.groups.keys()], stated: wp.rec.stated, inferred: wp.rec.inferred },
      });
      for (const [g, gr] of wp.rec.groups.entries()) {
        edges.push({ from: gvId("group", g), to: nid, rel: "exploits", grade: gr || "attributed", weight: 1 + wp.rec.stated });
      }
      if (category) edges.push({ from: gvId("category", category), to: nid, rel: "product category", grade: "inferred", weight: 1 });
    } else {
      const nid = `entry|${wp.key}`;
      col3.push({
        id: nid,
        kind: "entry",
        key: wp.key,
        label: lab(wp.key),
        sub: `${fmt.format(wp.rec.count)} attacks · ${wp.rec.groups.size} groups`,
        family: "exposure",
        glyph: "En",
        data: { groups: [...wp.rec.groups.keys()], count: wp.rec.count },
      });
      for (const [g, gr] of wp.rec.groups.entries()) {
        edges.push({ from: gvId("group", g), to: nid, rel: "enters via", grade: gr || "attributed", weight: wp.rec.count });
      }
    }
  }

  // Column 4: Techniques (top 7, prioritising initial-access first!)
  const techInfo = new Map();
  for (const [g] of topGroups) {
    for (const t of (E.groups[g] || {}).techniques || []) {
      const rec = techInfo.get(t) || techInfo.set(t, { groups: new Set(), attacks: 0 }).get(t);
      rec.groups.add(g);
    }
  }
  for (const r of sectorRows) {
    const rGroups = r.groups.filter((g) => topGroupSet.has(g));
    if (!rGroups.length) continue;
    for (const t of r.techniques || []) {
      const rec = techInfo.get(t) || techInfo.set(t, { groups: new Set(), attacks: 0 }).get(t);
      rec.attacks++;
      for (const g of rGroups) rec.groups.add(g);
    }
  }
  const rankedTechs = [...techInfo.entries()].map(([t, rec]) => {
    const tObj = E.techniques[t] || {};
    const isInitial = (tObj.tactics || []).includes("initial-access");
    return { key: t, tObj, isInitial, groups: rec.groups, attacks: rec.attacks };
  }).sort((a, b) => (b.isInitial - a.isInitial) || (b.groups.size - a.groups.size) || (b.attacks - a.attacks) || a.key.localeCompare(b.key))
    .slice(0, 7);

  const col4 = [];
  for (const tc of rankedTechs) {
    const tid = gvId("technique", tc.key);
    col4.push({
      id: tid,
      kind: "technique",
      key: tc.key,
      label: KG.name("technique", tc.key),
      sub: `${tc.isInitial ? "Initial access · " : ""}${tc.groups.size}/${topGroups.length} groups`,
      data: { isInitial: tc.isInitial, groups: [...tc.groups], totalGroups: topGroups.length },
    });
    for (const g of tc.groups) {
      edges.push({ from: gvId("group", g), to: tid, rel: "uses", grade: "attributed", weight: 1 });
    }
  }

  // Link Weak Points (Col 3) → matching Techniques (Col 4) where causally aligned (graded inferred)
  for (const wp of weakPoints) {
    const wpId = wp.kind === "vuln" ? gvId("vuln", wp.key) : `entry|${wp.key}`;
    const wpGroups = new Set(wp.rec.groups.keys());
    const matched = rankedTechs.filter((tc) => {
      if (![...tc.groups].some((g) => wpGroups.has(g))) return false;
      const code = (tc.tObj.id || "").split(".")[0];
      if (wp.kind === "vuln") return EXPLOIT_TECH_IDS.has(code);
      const k = wp.key.toLowerCase();
      if (k.includes("phish")) return code === "T1566";
      if (k.includes("cred") || k.includes("account")) return code === "T1078" || code === "T1133";
      if (k.includes("supplier") || k.includes("supply")) return code === "T1199" || code === "T1195";
      if (k.includes("vuln") || k.includes("exploit")) return EXPLOIT_TECH_IDS.has(code);
      return false;
    });
    const targets = matched.length ? matched.slice(0, 2) : rankedTechs.filter((tc) => tc.isInitial && [...tc.groups].some((g) => wpGroups.has(g))).slice(0, 1);
    for (const tc of targets) {
      edges.push({ from: wpId, to: gvId("technique", tc.key), rel: wp.kind === "vuln" ? "exploited via" : "maps to", grade: "inferred", weight: 1 });
    }
  }

  // Column 5: Actions · Mitigations (top 6 ranked by how many active groups in Col 2 they interrupt!)
  const mitInfo = new Map();
  for (const tc of rankedTechs) {
    for (const m of (tc.tObj.mitigations || [])) {
      const rec = mitInfo.get(m) || mitInfo.set(m, { groups: new Set(), techs: [] }).get(m);
      rec.techs.push(tc.key);
      for (const g of tc.groups) rec.groups.add(g);
    }
  }
  const rankedMits = [...mitInfo.entries()].map(([m, rec]) => ({ key: m, groups: rec.groups, techs: rec.techs }))
    .sort((a, b) => (b.groups.size - a.groups.size) || (b.techs.length - a.techs.length) || ((I.mitTechs.get(b.key) || new Map()).size - (I.mitTechs.get(a.key) || new Map()).size))
    .slice(0, 6);

  const col5 = [];
  for (const mt of rankedMits) {
    const mid = gvId("mitigation", mt.key);
    col5.push({
      id: mid,
      kind: "mitigation",
      key: mt.key,
      label: KG.name("mitigation", mt.key),
      sub: `blocks ${mt.groups.size}/${topGroups.length} groups`,
      data: { blockedGroups: [...mt.groups], coveredTechs: mt.techs, totalGroups: topGroups.length },
    });
    for (const t of mt.techs) {
      edges.push({ from: gvId("technique", t), to: mid, rel: "mitigated by", grade: "attributed", weight: mt.groups.size });
    }
  }

  const columns = [
    { id: "context", title: "1. Your context", nodes: col1 },
    { id: "groups", title: "2. Active groups", subtitle: `${col2.length} top`, nodes: col2 },
    { id: "weakpoints", title: "3. Weak points", subtitle: `${col3.length} linked`, nodes: col3 },
    { id: "techniques", title: "4. Techniques", subtitle: "initial access first", nodes: col4 },
    { id: "mitigations", title: "5. Actions · Mitigations", subtitle: "by groups blocked", nodes: col5 },
  ];

  const topMit = col5[0] || null;
  const topWp = col3[0] || null;
  const summary = [
    {
      label: "Top action",
      value: topMit ? `${topMit.label} (${topMit.sub})` : "No mapped ATT&CK mitigations in view",
      family: "defence",
      nodeId: topMit ? topMit.id : null,
    },
    {
      label: "Primary weak point",
      value: topWp ? `${topWp.label}${topWp.sub ? " · " + topWp.sub : ""}` : "No CVE or entry point linked to active groups",
      family: "exposure",
      nodeId: topWp ? topWp.id : null,
    },
    {
      label: "Evidence on screen",
      value: edgeEvidenceSummary(edges),
      family: "context",
      nodeId: null,
    },
  ];

  return {
    playbook: "exposure",
    sector: activeSector,
    columns,
    edges,
    summary,
    brief: {
      eyebrow: "Exposure Brief · CQ1 · CQ3 · CQ6 · CQ7 · CQ11",
      title: activeSector === "__all__" ? "Global exposure to defence" : `${KG.name("sector", activeSector)} exposure to defence`,
      text: `${fmt.format(sectorRows.length)} attacks in the current filter, showing the ${col2.length} most active groups, their exploited CVEs and entry points, initial-access techniques, and the mitigations that interrupt the most groups.`,
      highlights: [topMit, topWp, col2[0]].filter(Boolean),
    },
  };
}

// Playbook 2: Vulnerability Blast Radius (CQ1 / CQ2 / CQ5)
function buildVulnBlastRadius(rows) {
  const E = KG.ent || {}, I = KG.idx;
  const ranked = rankedVulns();
  const cveKey = (KG_UI.cve && E.vulns && E.vulns[KG_UI.cve]) ? KG_UI.cve : (ranked[0] ? ranked[0].key : null);
  if (!cveKey) {
    return {
      playbook: "vuln",
      columns: [],
      edges: [],
      summary: [{ label: "Vulnerabilities", value: "No vulnerability reference data loaded", family: "exposure" }],
      brief: { eyebrow: "Vulnerability Blast Radius", title: "No CVE selected", text: "No vulnerabilities are available in the loaded reference data.", highlights: [] },
    };
  }

  const vObj = E.vulns[cveKey] || {};
  const vid = gvId("vuln", cveKey);
  const daysToKev = vObj.published && vObj.kev ? days(vObj.published, vObj.kev) : null;
  const statedN = rows.filter((r) => r.vulns.includes(cveKey)).length;
  const possN = rows.filter((r) => r.vulns_inferred.includes(cveKey)).length;

  // Column 1: Vendor, Product & Product Category (+ CWE)
  const col1 = [];
  const edges = [];
  if (vObj.vendor) {
    const id = gvId("vendor", vObj.vendor);
    col1.push({ id, kind: "vendor", key: vObj.vendor, label: vObj.vendor, sub: "vendor" });
    edges.push({ from: id, to: vid, rel: "vendor of", grade: "attributed", weight: 2 });
  }
  if (vObj.product) {
    const id = `product|${vObj.product}`;
    col1.push({ id, kind: "product", key: vObj.product, label: vObj.product, sub: vObj.vendor || "affected product", family: "exposure", glyph: "Pr" });
    edges.push({ from: id, to: vid, rel: "affected by", grade: "attributed", weight: 2 });
  }
  if (vObj.category) {
    const id = gvId("category", vObj.category);
    col1.push({ id, kind: "category", key: vObj.category, label: KG.name("category", vObj.category), sub: "inferred product category" });
    edges.push({ from: id, to: vid, rel: "product category", grade: "inferred", weight: 2 });
  }
  if (vObj.cwe && vObj.cwe[0]) {
    const w = vObj.cwe[0], id = gvId("weakness", w);
    col1.push({ id, kind: "weakness", key: w, label: KG.name("weakness", w), sub: "weakness (CWE)" });
    edges.push({ from: id, to: vid, rel: "weakness", grade: "attributed", weight: 1 });
  }
  if (!col1.length) {
    col1.push({ id: "product|unknown", kind: "product", key: "unknown", label: "Product not specified", sub: "CVE reference", family: "exposure", glyph: "Pr" });
    edges.push({ from: "product|unknown", to: vid, rel: "affected by", grade: "attributed", weight: 1 });
  }

  // Column 2: Selected CVE
  const cveMetrics = [
    vObj.cvss != null ? `CVSS ${vObj.cvss}` : null,
    vObj.epss != null ? `EPSS ${(100 * vObj.epss).toFixed(0)}%` : null,
    vObj.kev ? (daysToKev != null ? `KEV (${daysToKev}d)` : "CISA KEV") : "not in KEV",
  ].filter(Boolean).join(" · ");
  const cveNode = {
    id: vid,
    kind: "vuln",
    key: cveKey,
    label: KG.name("vuln", cveKey),
    sub: cveMetrics,
    data: { daysToKev, statedN, possN },
  };
  const col2 = [cveNode];

  // Column 3: Groups & Campaigns exploiting this CVE
  const byMap = I.vulnBy.get(cveKey) || new Map();
  const groupHits = new Map();
  for (const r of rows) for (const g of r.groups) groupHits.set(g, (groupHits.get(g) || 0) + 1);

  // Also include any groups from stated/inferred attacks in `rows`
  const exploitingGroups = new Map();
  for (const [k, gr] of byMap.entries()) {
    if (k.startsWith("group/")) exploitingGroups.set(k, gr || "attributed");
  }
  for (const r of rows) {
    if (r.vulns.includes(cveKey)) for (const g of r.groups) exploitingGroups.set(g, bestGrade([exploitingGroups.get(g), r.victim_grade || "attributed"], "attributed"));
    if (r.vulns_inferred.includes(cveKey)) for (const g of r.groups) if (!exploitingGroups.has(g)) exploitingGroups.set(g, "inferred");
  }
  const topGroups = [...exploitingGroups.entries()]
    .sort((a, b) => (groupHits.get(b[0]) || 0) - (groupHits.get(a[0]) || 0) || a[0].localeCompare(b[0]))
    .slice(0, 6);
  const topCampaigns = [...byMap.entries()].filter(([k]) => k.startsWith("campaign/")).slice(0, 3);

  const col3 = [];
  for (const [g, gr] of topGroups) {
    const gid = gvId("group", g);
    const hits = groupHits.get(g) || 0;
    col3.push({
      id: gid,
      kind: "group",
      key: g,
      label: KG.name("group", g),
      sub: `${fmt.format(hits)} attacks · ${gr}`,
      data: { hits, grade: gr },
    });
    edges.push({ from: vid, to: gid, rel: "exploited by", grade: gr, weight: 1 + hits });
  }
  for (const [c, gr] of topCampaigns) {
    const cid = gvId("mcampaign", c), cObj = E.campaigns[c] || {};
    col3.push({
      id: cid,
      kind: "mcampaign",
      key: c,
      label: KG.name("mcampaign", c),
      sub: [cObj.first, cObj.last].filter(Boolean).map((d) => d.slice(0, 7)).join("–") || "ATT&CK campaign",
    });
    edges.push({ from: vid, to: cid, rel: "exploited in", grade: gr || "attributed", weight: 2 });
  }

  // Column 4: Exposed Sectors hit by those groups + Top Mitigations countering those groups
  const sectorMap = new Map();  // sectorKey -> { count, groups: Map<g, grade> }
  const topGroupSet = new Set(topGroups.map(([g]) => g));
  for (const r of rows) {
    if (!r.sector) continue;
    const rg = r.groups.filter((g) => topGroupSet.has(g));
    if (!rg.length) continue;
    const rec = sectorMap.get(r.sector) || sectorMap.set(r.sector, { count: 0, groups: new Map() }).get(r.sector);
    rec.count++;
    for (const g of rg) rec.groups.set(g, bestGrade([rec.groups.get(g), r.victim_grade], "claimed"));
  }
  const topSectors = [...sectorMap.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 5);

  const mitMap = new Map();  // mitKey -> { groups: Set<g>, techs: Set<t> }
  for (const [g] of topGroups) {
    for (const t of (E.groups[g] || {}).techniques || []) {
      for (const m of (E.techniques[t] || {}).mitigations || []) {
        const rec = mitMap.get(m) || mitMap.set(m, { groups: new Set(), techs: new Set() }).get(m);
        rec.groups.add(g);
        rec.techs.add(t);
      }
    }
  }
  const topMits = [...mitMap.entries()]
    .sort((a, b) => (b[1].groups.size - a[1].groups.size) || (b[1].techs.size - a[1].techs.size))
    .slice(0, 4);

  const col4 = [];
  for (const [s, rec] of topSectors) {
    const sid = gvId("sector", s);
    col4.push({
      id: sid,
      kind: "sector",
      key: s,
      label: KG.name("sector", s),
      sub: `${fmt.format(rec.count)} attacks · ${rec.groups.size} groups`,
    });
    for (const [g, gr] of rec.groups.entries()) {
      edges.push({ from: gvId("group", g), to: sid, rel: "targets", grade: gr, weight: rec.count });
    }
  }
  for (const [m, rec] of topMits) {
    const mid = gvId("mitigation", m);
    col4.push({
      id: mid,
      kind: "mitigation",
      key: m,
      label: KG.name("mitigation", m),
      sub: `blocks ${rec.groups.size}/${topGroups.length} groups`,
      data: { blockedGroups: [...rec.groups], coveredTechs: [...rec.techs], totalGroups: topGroups.length },
    });
    for (const g of rec.groups) {
      edges.push({ from: gvId("group", g), to: mid, rel: "countered by", grade: "attributed", weight: rec.techs.size });
    }
  }

  const columns = [
    { id: "product", title: "1. Product & category", nodes: col1 },
    { id: "cve", title: "2. Selected CVE", nodes: col2 },
    { id: "actors", title: "3. Groups & campaigns", subtitle: `${col3.length} linked`, nodes: col3 },
    { id: "impact", title: "4. Sectors & mitigations", subtitle: `${topSectors.length} sectors · ${topMits.length} mitigations`, nodes: col4 },
  ];

  const topMitNode = col4.find((n) => n.kind === "mitigation") || null;
  const urgencyBits = [
    KG.name("vuln", cveKey),
    vObj.cvss != null ? `CVSS ${vObj.cvss}` : null,
    vObj.epss != null ? `EPSS ${(100 * vObj.epss).toFixed(1)}%` : null,
    vObj.kev ? `KEV ${vObj.kev}${daysToKev != null ? ` (${daysToKev}d patch window)` : ""}` : "not yet in KEV",
  ].filter(Boolean).join(" · ");

  return {
    playbook: "vuln",
    cve: cveKey,
    columns,
    edges,
    summary: [
      { label: "Patch urgency", value: urgencyBits, family: "exposure", nodeId: vid },
      { label: "Blast radius", value: `${topGroups.length} groups · ${topCampaigns.length} campaigns · ${topSectors.length} exposed sectors`, family: "threat", nodeId: col3[0] ? col3[0].id : null },
      { label: topMitNode ? "Top mitigation" : "Linked attacks", value: topMitNode ? `${topMitNode.label} (${topMitNode.sub})` : `${fmt.format(statedN)} stated · ${fmt.format(possN)} possible attacks`, family: "defence", nodeId: topMitNode ? topMitNode.id : null },
    ],
    brief: {
      eyebrow: "Vulnerability Blast Radius · CQ1 · CQ2 · CQ5",
      title: `${KG.name("vuln", cveKey)}${vObj.product ? " — " + vObj.product : ""}`,
      text: `${fmt.format(statedN)} stated and ${fmt.format(possN)} inferred attacks in view. Click the CVE card for patch urgency, or any edge to read source quotes.`,
      highlights: [cveNode, topMitNode, col3[0]].filter(Boolean),
    },
  };
}

// Playbook 3: AI Attack Surface (CQ14)
function buildAiAttackSurface(rows) {
  const E = KG.ent || {};
  const allAi = rows.filter((r) => (r.ai_roles || []).length || r.ai_agents || (r.swarm || []).length);
  const aiRows = KG_UI.aiRole ? allAi.filter((r) => (r.ai_roles || []).includes(KG_UI.aiRole)) : allAi;

  if (!aiRows.length) {
    return {
      playbook: "ai",
      allAiCount: allAi.length,
      roleCounts: new Map(),
      columns: [],
      edges: [],
      summary: [{ label: "AI attacks", value: "No AI-involved attacks match the current filter", family: "behaviour" }],
      brief: { eyebrow: "AI Attack Surface · CQ14", title: "No AI incidents in selection", text: "Widen the year, region, evidence or AI-role filter to inspect AI-involved attacks.", highlights: [] },
    };
  }

  // Count per AI role across allAi (for filter pills) and across aiRows (for Col 1)
  const roleCounts = new Map();
  for (const r of allAi) for (const ar of r.ai_roles || []) roleCounts.set(ar, (roleCounts.get(ar) || 0) + 1);

  const rolesOfRow = (r) => {
    const rs = (r.ai_roles || []).filter((ar) => !KG_UI.aiRole || ar === KG_UI.aiRole);
    return rs.length ? rs : ["ai-role/unspecified"];
  };

  // Column 1: AI Roles present
  const col1Counts = new Map();
  for (const r of aiRows) for (const ar of rolesOfRow(r)) col1Counts.set(ar, (col1Counts.get(ar) || 0) + 1);
  const col1 = [...col1Counts.entries()].sort((a, b) => b[1] - a[1]).map(([ar, cnt]) => ({
    id: ar === "ai-role/unspecified" ? "ai_role|unspecified" : gvId("ai_role", ar),
    kind: "ai_role",
    key: ar,
    label: ar === "ai-role/unspecified" ? "AI agents (role unspecified)" : KG.name("ai_role", ar),
    sub: `${fmt.format(cnt)} AI attack${cnt === 1 ? "" : "s"}`,
    family: "behaviour",
    glyph: "AI",
  }));

  // Column 2: Techniques (MITRE ATLAS AML.T… & ATT&CK), Entry Points, or Attack Types
  const mechMap = new Map();  // id -> { id, kind, key, label, isAtlas, priority, count, rows: [] }
  const addMech = (kind, key, label, priority, r) => {
    const id = kind === "technique" ? gvId("technique", key) : `${kind}|${key}`;
    const rec = mechMap.get(id) || mechMap.set(id, { id, kind, key, label, priority, count: 0, rows: [] }).get(id);
    rec.count++;
    rec.rows.push(r);
  };
  for (const r of aiRows) {
    let hadTech = false;
    for (const t of r.techniques || []) {
      const lbl = techName(t);
      const isAtlas = /^AML\./i.test(lbl) || t.includes("atlas");
      addMech("technique", t, lbl, isAtlas ? 4 : 3, r);
      hadTech = true;
    }
    for (const ep of r.entry || []) {
      if (ep && ep !== "entry-point/unknown") addMech("entry", ep, lab(ep), 2, r);
    }
    if (!hadTech) {
      for (const ty of r.types || []) {
        if (ty && ty !== "attack-type/unknown") addMech("type", ty, lab(ty), 1, r);
      }
    }
  }
  const topMechs = [...mechMap.values()]
    .sort((a, b) => (b.priority - a.priority) || (b.count - a.count) || a.label.localeCompare(b.label))
    .slice(0, 7);
  const mechIds = new Set(topMechs.map((m) => m.id));
  const col2 = topMechs.map((m) => ({
    id: m.id,
    kind: m.kind,
    key: m.key,
    label: m.label,
    sub: `${m.priority === 4 ? "ATLAS · " : m.kind === "technique" ? "ATT&CK · " : m.kind === "entry" ? "Entry · " : "Type · "}${fmt.format(m.count)} attacks`,
    family: m.kind === "entry" ? "exposure" : "behaviour",
    glyph: m.priority === 4 ? "AML" : m.kind === "technique" ? "T" : m.kind === "entry" ? "En" : "Ty",
  }));

  // Column 3: Affected Sectors
  const secCounts = countBy(aiRows, "sector").slice(0, 7);
  const secSet = new Set(secCounts.map(([s]) => s));
  const col3 = secCounts.map(([s, cnt]) => ({
    id: gvId("sector", s),
    kind: "sector",
    key: s,
    label: KG.name("sector", s),
    sub: `${fmt.format(cnt)} AI attack${cnt === 1 ? "" : "s"}`,
  }));

  // Column 4: Top 7 Notable Real AI Incidents
  const rankIncident = (r) => {
    const g = GRADES.indexOf(r.ai_grade || r.victim_grade || "speculative");
    return (g < 0 ? 9 : g) * 10 + (r.named ? 0 : 4);
  };
  const topIncidents = [...aiRows].sort((a, b) => rankIncident(a) - rankIncident(b) || (b.date || "").localeCompare(a.date || "")).slice(0, 7);
  const col4 = topIncidents.map((r) => ({
    id: `attack|${r.id}`,
    kind: "attack",
    key: r.id,
    label: victimText(r),
    sub: [r.date || "date unknown", r.ai_grade || r.victim_grade].filter(Boolean).join(" · "),
    family: "event",
    glyph: "A",
    data: { attackRow: r },
  }));

  // Build edges between Col 1 → Col 2 → Col 3 → Col 4
  const edges = [];
  const edgeAcc = new Map();
  const addEdge = (from, to, rel, grade) => {
    const id = `${from}~${to}~${rel}`;
    const rec = edgeAcc.get(id) || edgeAcc.set(id, { from, to, rel, grades: [], weight: 0 }).get(id);
    rec.grades.push(grade);
    rec.weight++;
  };

  const rowMechs = (r) => {
    const out = [];
    for (const t of r.techniques || []) { const id = gvId("technique", t); if (mechIds.has(id)) out.push({ id, rel: "uses" }); }
    for (const ep of r.entry || []) { const id = `entry|${ep}`; if (mechIds.has(id)) out.push({ id, rel: "enters via" }); }
    for (const ty of r.types || []) { const id = `type|${ty}`; if (mechIds.has(id)) out.push({ id, rel: "causes" }); }
    return out;
  };

  for (const r of aiRows) {
    const gr = r.ai_grade || r.victim_grade || "attributed";
    const rRoles = rolesOfRow(r).map((ar) => (ar === "ai-role/unspecified" ? "ai_role|unspecified" : gvId("ai_role", ar)));
    const rMechs = rowMechs(r);
    const sid = r.sector && secSet.has(r.sector) ? gvId("sector", r.sector) : null;
    for (const rid of rRoles) {
      for (const m of rMechs) addEdge(rid, m.id, m.rel, gr);
      if (!rMechs.length && sid) addEdge(rid, sid, "affects", gr);
    }
    if (sid) {
      for (const m of rMechs) addEdge(m.id, sid, "impacts", gr);
    }
  }
  for (const r of topIncidents) {
    const aid = `attack|${r.id}`;
    const gr = r.ai_grade || r.victim_grade || "attributed";
    if (r.sector && secSet.has(r.sector)) {
      addEdge(gvId("sector", r.sector), aid, "incident", gr);
    } else {
      const rMechs = rowMechs(r);
      if (rMechs.length) addEdge(rMechs[0].id, aid, "incident", gr);
      else {
        const ar = rolesOfRow(r)[0];
        addEdge(ar === "ai-role/unspecified" ? "ai_role|unspecified" : gvId("ai_role", ar), aid, "incident", gr);
      }
    }
  }
  for (const rec of edgeAcc.values()) {
    edges.push({ from: rec.from, to: rec.to, rel: rec.rel, grade: bestGrade(rec.grades, "attributed"), weight: rec.weight });
  }

  const columns = [
    { id: "roles", title: "1. AI roles", subtitle: `${col1.length} active`, nodes: col1 },
    { id: "mechanisms", title: "2. Techniques & entry", subtitle: "ATLAS & ATT&CK", nodes: col2 },
    { id: "sectors", title: "3. Affected sectors", subtitle: `${col3.length} top`, nodes: col3 },
    { id: "incidents", title: "4. Notable AI incidents", subtitle: "click for provenance", nodes: col4 },
  ];

  return {
    playbook: "ai",
    allAiCount: allAi.length,
    roleCounts,
    columns,
    edges,
    summary: [
      { label: "AI attacks in view", value: `${fmt.format(aiRows.length)} across ${col1.length} AI role${col1.length === 1 ? "" : "s"}`, family: "behaviour", nodeId: col1[0] ? col1[0].id : null },
      { label: "Top mechanism", value: col2[0] ? `${col2[0].label} (${col2[0].sub})` : "No technique recorded", family: "exposure", nodeId: col2[0] ? col2[0].id : null },
      { label: "Most affected sector", value: col3[0] ? `${col3[0].label} (${col3[0].sub})` : "Sector unknown", family: "context", nodeId: col3[0] ? col3[0].id : null },
    ],
    brief: {
      eyebrow: "AI Attack Surface · CQ14",
      title: KG_UI.aiRole ? `AI role: ${KG.name("ai_role", KG_UI.aiRole)}` : "All AI-involved attacks",
      text: `${fmt.format(aiRows.length)} attacks where AI, an LLM or agents played a documented role (ADR 0044). Click any incident card on the right to read its static claim provenance immediately.`,
      highlights: [col4[0], col2[0], col1[0]].filter(Boolean),
    },
  };
}

// Compute 3 dynamic one-click connection presets from live data so Find Connection is never empty
function computeConnectionPresets(rows) {
  const E = KG.ent || {}, I = KG.idx;
  const presets = [];

  // Preset 1: Top Sector ↔ Top Mitigation
  const topSec = defaultSector(rows);
  if (topSec && topSec !== "__all__") {
    const secGroups = countBy(rows.filter((r) => r.sector === topSec), "groups", true).slice(0, 6).map(([g]) => g);
    const mitCounts = new Map();
    for (const g of secGroups) {
      for (const t of (E.groups[g] || {}).techniques || []) {
        for (const m of (E.techniques[t] || {}).mitigations || []) mitCounts.set(m, (mitCounts.get(m) || 0) + 1);
      }
    }
    const topMit = [...mitCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || KG.all("mitigation")[0]?.[0];
    if (topMit) {
      const a = { kind: "sector", key: topSec }, b = { kind: "mitigation", key: topMit };
      if (KG.paths(a, b, 1, 5).length) {
        presets.push({ label: `${KG.name("sector", topSec)} ↔ ${agClip(KG.name("mitigation", topMit).replace(/^M\d+ /, ""), 24)}`, from: a, to: b });
      }
    }
  }

  // Preset 2: Top Group ↔ Top Product Category
  const topGroups = countBy(rows, "groups", true).map(([g]) => g);
  let p2 = null;
  for (const g of topGroups) {
    const cats = Object.keys((E.groups[g] || {}).cves || {}).map((v) => (E.vulns[v] || {}).category).filter(Boolean);
    if (cats.length) {
      const topCat = countBy(cats.map((c) => ({ c })), "c")[0][0];
      const a = { kind: "group", key: g }, b = { kind: "category", key: topCat };
      if (KG.paths(a, b, 1, 5).length) {
        p2 = { label: `${KG.name("group", g)} ↔ ${KG.name("category", topCat)}`, from: a, to: b };
        break;
      }
    }
  }
  if (p2) presets.push(p2);

  // Preset 3: AI role ↔ Top AI Sector (fallback: Top CVE ↔ Top Sector)
  const aiRoles = KG.all("ai_role");
  const weaponRole = aiRoles.find(([k]) => k === "ai-role/weapon")?.[0] || aiRoles[0]?.[0];
  let p3 = null;
  if (weaponRole && I && I.aiRoleSectors.get(weaponRole)) {
    const topAiSec = [...I.aiRoleSectors.get(weaponRole).entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
    if (topAiSec) {
      const a = { kind: "ai_role", key: weaponRole }, b = { kind: "sector", key: topAiSec };
      if (KG.paths(a, b, 1, 5).length) {
        p3 = { label: `${KG.name("ai_role", weaponRole)} ↔ ${KG.name("sector", topAiSec)}`, from: a, to: b };
      }
    }
  }
  if (!p3) {
    const topV = rankedVulns()[0]?.key;
    if (topV && topSec && topSec !== "__all__") {
      const a = { kind: "vuln", key: topV }, b = { kind: "sector", key: topSec };
      if (KG.paths(a, b, 1, 5).length) p3 = { label: `${KG.name("vuln", topV)} ↔ ${KG.name("sector", topSec)}`, from: a, to: b };
    }
  }
  if (p3) presets.push(p3);

  // Preset 4: Operator ↔ Victim for an unsanctioned AI agent incident when present
  const opVicRow = rows.find((r) => (r.ai_roles || []).includes("ai-role/unsanctioned-agent") && r.named && r.victim && r.groups.length);
  if (opVicRow) {
    const a = { kind: "group", key: opVicRow.groups[0] }, b = { kind: "victim", key: opVicRow.victim };
    if (KG.paths(a, b, 1, 5).length) {
      presets.push({ label: `${KG.name("group", a.key)} ↔ ${b.key}`, from: a, to: b });
    }
  }

  return presets;
}

// Playbook 4: Find Connection (CQ8 / CQ9)
function buildFindConnection(rows) {
  const presets = computeConnectionPresets(rows);
  if ((!KG_UI.connectFrom || !KG_UI.connectTo) && presets.length) {
    KG_UI.connectFrom = presets[0].from;
    KG_UI.connectTo = presets[0].to;
  }
  const from = KG_UI.connectFrom, to = KG_UI.connectTo;
  if (!from || !to) {
    return {
      playbook: "connect",
      presets,
      columns: [],
      edges: [],
      summary: [{ label: "Find connection", value: "Choose a start and target entity above", family: "context" }],
      brief: { eyebrow: "Find Connection · CQ8 · CQ9", title: "Trace shortest paths", text: "Pick two entities above or choose a preset to see the shortest specific paths linking them.", highlights: [] },
    };
  }

  const paths = KG.paths(from, to, 3, 5);
  const fromName = KG.name(from.kind, from.key);
  const toName = KG.name(to.kind, to.key);
  if (!paths.length) {
    return {
      playbook: "connect",
      presets,
      paths: [],
      columns: [],
      edges: [],
      emptyMessage: `No path of five hops or fewer connects ${fromName} and ${toName} in the current filter.`,
      summary: [{ label: "Paths found", value: `0 paths between ${fromName} and ${toName}`, family: "context" }],
      brief: { eyebrow: "Find Connection · CQ8 · CQ9", title: `${fromName} → ${toName}`, text: "No path of five hops or fewer joins these two entities in the current filter.", highlights: [] },
    };
  }

  const maxLen = Math.max(...paths.map((p) => p.length));
  const colBuckets = Array.from({ length: maxLen }, () => new Map());
  const edges = [];
  const bridges = new Set();

  for (const path of paths) {
    const lastIdx = path.length - 1;
    path.forEach((step, idx) => {
      const colIdx = idx === 0 ? 0 : idx === lastIdx ? maxLen - 1 : idx;
      const nid = gvId(step.kind, step.key);
      if (!colBuckets[colIdx].has(nid)) {
        colBuckets[colIdx].set(nid, {
          id: nid,
          kind: step.kind,
          key: step.key,
          label: KG.name(step.kind, step.key),
          sub: KG.KINDS[step.kind].label,
        });
      }
      if (idx > 0 && idx < lastIdx) bridges.add(KG.name(step.kind, step.key));
      if (idx > 0) {
        const prev = path[idx - 1];
        const prevId = gvId(prev.kind, prev.key);
        let rel = step.rel || "linked to";
        if (rel.startsWith("← ")) rel = rel.slice(2);
        edges.push({ from: prevId, to: nid, rel, grade: step.grade || "attributed", weight: 2 });
      }
    });
  }

  const columns = colBuckets.map((m, i) => ({
    id: `hop-${i}`,
    title: i === 0 ? "1. Start" : i === maxLen - 1 ? `${i + 1}. Target` : `${i + 1}. Hop ${i}`,
    nodes: [...m.values()],
  })).filter((c) => c.nodes.length);

  const minHops = Math.min(...paths.map((p) => p.length - 1));
  return {
    playbook: "connect",
    presets,
    paths,
    columns,
    edges,
    summary: [
      { label: "Paths found", value: `${paths.length} path${paths.length === 1 ? "" : "s"} (shortest: ${minHops} hop${minHops === 1 ? "" : "s"})`, family: "defence" },
      { label: "Bridging entities", value: bridges.size ? [...bridges].slice(0, 3).join(", ") : "Directly connected", family: "threat" },
      { label: "Evidence on screen", value: edgeEvidenceSummary(edges), family: "context" },
    ],
    brief: {
      eyebrow: "Find Connection · CQ8 · CQ9",
      title: `${fromName} → ${toName}`,
      text: `${paths.length} ranked path${paths.length === 1 ? "" : "s"} found (specific links preferred over hubs). Click any line to inspect its static claim provenance.`,
      highlights: [columns[0].nodes[0], columns[columns.length - 1].nodes[0]].filter(Boolean),
    },
  };
}

// ------------------------------------------------------------------ Picker, Toolbar, Action Strip & Panels

function kgPicker(placeholder, onPick, { onlyKind = null, suggestions = null, prioritize = null } = {}) {
  const input = el("input", { type: "search", placeholder, autocomplete: "off", role: "combobox", "aria-expanded": "false", "aria-label": placeholder });
  const list = el("ul", { class: "kg-pick", role: "listbox", hidden: "" });
  let items = [], at = -1;
  const close = () => { list.hidden = true; input.setAttribute("aria-expanded", "false"); at = -1; };
  const pick = (x) => { input.value = KG.name(x.kind, x.key); close(); onPick(x); };
  const draw = () => list.replaceChildren(...items.map((x, i) => el("li", {
    role: "option",
    class: (i === at ? "on " : "") + `fam-${KG.FAMILY[x.kind]}`,
    "aria-selected": i === at ? "true" : "false",
    onmousedown: (e) => { e.preventDefault(); pick(x); },
  },
    el("span", { class: "glyph", text: KG.glyph(x.kind, x.key) }),
    el("span", { text: KG.name(x.kind, x.key) }),
    el("span", { class: "k", text: x.meta || KG.KINDS[x.kind].label }))));

  const queryItems = (raw) => {
    const q = (raw || "").trim();
    if (q.length < 2) return suggestions ? suggestions() : [];
    const found = KG.search(q, onlyKind ? 40 : 12);
    const filtered = onlyKind ? found.filter((x) => x.kind === onlyKind).slice(0, 12) : found.slice(0, 12);
    return prioritize ? prioritize(filtered) : filtered;
  };
  const openList = () => {
    items = queryItems(input.value);
    at = items.length ? 0 : -1;
    draw();
    list.hidden = !items.length;
    input.setAttribute("aria-expanded", String(!!items.length));
  };
  input.addEventListener("input", openList);
  input.addEventListener("focus", () => { if (suggestions && input.value.trim().length < 2) openList(); });
  input.addEventListener("keydown", (e) => {
    if (list.hidden) return;
    if (e.key === "ArrowDown") { at = Math.min(items.length - 1, at + 1); draw(); e.preventDefault(); }
    else if (e.key === "ArrowUp") { at = Math.max(0, at - 1); draw(); e.preventDefault(); }
    else if (e.key === "Enter" && items[at]) { pick(items[at]); e.preventDefault(); }
    else if (e.key === "Escape") close();
  });
  input.addEventListener("blur", () => setTimeout(close, 150));
  return { box: el("div", { class: "kg-picker" }, input, list), input };
}

function updateGraphHash() {
  try {
    if (KG_UI.mode === "free") return;
    const p = new URLSearchParams();
    p.set("playbook", KG_UI.playbook);
    if (KG_UI.playbook === "exposure") {
      if (KG_UI.sector && KG_UI.sector !== "__all__") p.set("sector", KG_UI.sector);
      if (KG_UI.category) p.set("category", KG_UI.category);
    } else if (KG_UI.playbook === "vuln" && KG_UI.cve) {
      p.set("cve", KG_UI.cve);
    } else if (KG_UI.playbook === "ai" && KG_UI.aiRole) {
      p.set("role", KG_UI.aiRole);
    } else if (KG_UI.playbook === "connect") {
      if (KG_UI.connectFrom) p.set("from", `${KG_UI.connectFrom.kind}:${KG_UI.connectFrom.key}`);
      if (KG_UI.connectTo) p.set("to", `${KG_UI.connectTo.kind}:${KG_UI.connectTo.key}`);
    }
    history.replaceState(null, "", location.search + "#" + p.toString());
  } catch { /* sandboxed viewers */ }
}

function syncFreeToolbarState() {
  if (!GVIEW || KG_UI.mode !== "free") return;
  const undoBtn = $("gv-undo");
  if (undoBtn) undoBtn.disabled = !GVIEW.history.length;
  const redoBtn = $("gv-redo");
  if (redoBtn) redoBtn.disabled = !GVIEW.redoStack.length;
  const hideBtn = $("gv-hide-sel");
  if (hideBtn) {
    const cnt = GVIEW.selectedSet ? GVIEW.selectedSet.size : 0;
    hideBtn.hidden = cnt <= 1;
    hideBtn.textContent = `Hide selected (${cnt})`;
  }
  const seg = $("gv-layout-seg");
  if (seg) {
    for (const b of seg.querySelectorAll("button")) {
      const on = b.dataset.layout === GVIEW.layout;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", String(on));
    }
  }
  const toolsEl = $("gv-tools");
  const pills = toolsEl && toolsEl.querySelectorAll ? toolsEl.querySelectorAll(".gv-facet-pill") : [];
  for (const b of pills) {
    if (b.dataset.fam) {
      const off = GVIEW.hiddenFamilies.has(b.dataset.fam);
      b.classList.toggle("off", off);
      b.setAttribute("aria-pressed", String(!off));
    } else if (b.dataset.grade) {
      const off = GVIEW.hiddenGrades.has(b.dataset.grade);
      b.classList.toggle("off", off);
      b.setAttribute("aria-pressed", String(!off));
    }
  }
  const rst = $("gv-facet-reset");
  if (rst) rst.hidden = !GVIEW.hiddenFamilies.size && !GVIEW.hiddenGrades.size;
}

function renderGraphTools() {
  const rows = topSelection();
  const modeToggle = el("span", { class: "seg gv-mode-toggle", role: "radiogroup", "aria-label": "Graph view mode" },
    el("button", {
      type: "button",
      role: "radio",
      "aria-checked": String(KG_UI.mode === "action"),
      class: KG_UI.mode === "action" ? "on" : null,
      text: "Actionable Flow",
      onclick: () => setGraphMode("action"),
    }),
    el("button", {
      type: "button",
      role: "radio",
      "aria-checked": String(KG_UI.mode === "free"),
      class: KG_UI.mode === "free" ? "on" : null,
      text: "Free Graph (d3-force)",
      onclick: () => setGraphMode("free"),
    }));

  if (KG_UI.mode === "free") {
    const start = kgPicker("Search to focus or jump to a node on canvas…", (x) => {
      PATH.from = x;
      const id = gvId(x.kind, x.key);
      if (GVIEW && GVIEW.nodes.has(id)) GVIEW.focusNode(id);
      else GVIEW.focus(x.kind, x.key);
    }, {
      suggestions: () => {
        if (!GVIEW) return [];
        return [...GVIEW.nodes.values()]
          .filter((n) => n.kind !== "more")
          .slice(0, 12)
          .map((n) => ({ kind: n.kind, key: n.key, meta: "On canvas · jump" }));
      },
      prioritize: (items) => {
        if (!GVIEW) return items;
        const on = [], off = [];
        for (const x of items) {
          if (GVIEW.nodes.has(gvId(x.kind, x.key))) on.push({ ...x, meta: "On canvas · jump" });
          else off.push(x);
        }
        return on.concat(off);
      },
    });
    const to = kgPicker("…and connect it to (optional)", (x) => { PATH.to = x; connect(); });
    if (PATH.from) start.input.value = KG.name(PATH.from.kind, PATH.from.key);
    if (PATH.to) to.input.value = KG.name(PATH.to.kind, PATH.to.key);
    PATH.inputs = { start: start.input, to: to.input };
    const btn = (text, title, f, extra = {}) => el("button", { type: "button", class: "toggle", text, title, "aria-label": title, onclick: f, ...extra });
    const curLayout = GVIEW ? GVIEW.layout : "force";
    const layoutSeg = el("span", { class: "seg gv-layout-seg", id: "gv-layout-seg", role: "radiogroup", "aria-label": "Graph layout" },
      [["force", "Force"], ["tree", "Tree"], ["circular", "Circular"]].map(([k, lbl]) =>
        el("button", {
          type: "button", role: "radio", "data-layout": k,
          "aria-checked": String(curLayout === k),
          class: curLayout === k ? "on" : null,
          text: lbl,
          onclick: () => { if (GVIEW) GVIEW.setLayout(k); },
        })));
    const famPills = [["threat", "Threats"], ["exposure", "Exposure"], ["defence", "Defence"], ["behaviour", "Behaviour"], ["context", "Context"]].map(([fam, lbl]) => {
      const off = GVIEW ? GVIEW.hiddenFamilies.has(fam) : false;
      return el("button", {
        type: "button", class: `gv-facet-pill fam-${fam}` + (off ? " off" : ""),
        "data-fam": fam, "aria-pressed": String(!off),
        onclick: () => { if (GVIEW) { GVIEW.toggleFamily(fam); drawList(); } },
      }, el("span", { class: "dot", "aria-hidden": "true" }), lbl);
    });
    const gradePills = ["confirmed", "attributed", "claimed", "inferred", "speculative"].map((gr) => {
      const off = GVIEW ? GVIEW.hiddenGrades.has(gr) : false;
      return el("button", {
        type: "button", class: "gv-facet-pill" + (off ? " off" : ""),
        "data-grade": gr, "aria-pressed": String(!off), text: gr,
        onclick: () => { if (GVIEW) { GVIEW.toggleGrade(gr); drawList(); } },
      });
    });
    const facetRow = el("div", { class: "gv-facet-row", "aria-label": "Filter visible nodes and links" },
      el("div", { class: "gv-facet-group" }, el("span", { class: "gv-facet-lbl", text: "Nodes:" }), ...famPills),
      el("div", { class: "gv-facet-group" }, el("span", { class: "gv-facet-lbl", text: "Links:" }), ...gradePills),
      el("button", {
        type: "button", class: "toggle", id: "gv-facet-reset", text: "Reset filters",
        hidden: GVIEW && (GVIEW.hiddenFamilies.size || GVIEW.hiddenGrades.size) ? null : "",
        onclick: () => { if (GVIEW) { GVIEW.resetFacets(); drawList(); } },
      }));
    $("gv-tools").replaceChildren(
      el("div", { class: "gv-tools-row" }, modeToggle, layoutSeg, el("span", { class: "note", text: "Drag to pan, Shift+drag to multi-select, Ctrl/⌘+scroll to zoom (clusters → titles → details), click +/− badge to expand/collapse." })),
      el("div", { class: "gv-tools-row gv-free-controls" }, start.box, to.box,
        el("span", { class: "gv-buttons" },
          btn("Hide selected", "Hide all selected nodes", () => { if (GVIEW) { GVIEW.hideSelected(); drawList(); } }, { id: "gv-hide-sel", hidden: "" }),
          btn("Back", "Undo the last step (Ctrl+Z)", () => { if (GVIEW) { GVIEW.undo(); drawList(); } }, { id: "gv-undo" }),
          btn("Redo", "Redo the undone step (Ctrl+Shift+Z)", () => { if (GVIEW) { GVIEW.redo(); drawList(); } }, { id: "gv-redo" }),
          btn("Reset view", "Fit graph to screen and reset camera", () => { if (GVIEW) GVIEW.resetView(); }),
          btn("+", "Zoom in", () => { if (GVIEW) GVIEW.zoom(1.25); }),
          btn("−", "Zoom out", () => { if (GVIEW) GVIEW.zoom(0.8); }),
          btn("Release", "Let pinned nodes move again", () => { if (GVIEW) GVIEW.release(); }))),
      facetRow);
    syncFreeToolbarState();
    return;
  }

  // Actionable Flow mode: mode toggle + 4-Playbook bar + playbook-specific controls
  const pbBar = el("div", { class: "gv-playbooks", role: "tablist", "aria-label": "DevSecOps investigation playbooks" },
    PLAYBOOKS.map((pb) => el("button", {
      type: "button",
      role: "tab",
      "aria-selected": String(KG_UI.playbook === pb.id),
      class: "gv-pb-btn" + (KG_UI.playbook === pb.id ? " on" : ""),
      "data-playbook": pb.id,
      title: pb.cq,
      text: pb.label,
      onclick: () => {
        KG_UI.playbook = pb.id;
        updateGraphHash();
        renderActionFlow();
      },
    })));

  const controls = el("div", { class: "gv-tools-row gv-pb-controls" });
  if (KG_UI.playbook === "exposure") {
    const activeSector = KG_UI.sector || defaultSector(rows);
    const secEntries = countBy(rows, "sector");
    const secSel = el("select", { id: "ag-sector", "aria-label": "Victim sector" },
      el("option", { value: "__all__", text: `All sectors (${fmt.format(rows.length)})`, selected: activeSector === "__all__" ? "" : null }),
      ...secEntries.map(([k, n]) => el("option", { value: k, text: `${KG.name("sector", k)} (${fmt.format(n)})`, selected: k === activeSector ? "" : null })));
    secSel.addEventListener("change", () => { KG_UI.sector = secSel.value; updateGraphHash(); renderActionFlow(); });

    const cats = KG.all("category");
    const catSel = el("select", { id: "ag-category", "aria-label": "Product category (optional)" },
      el("option", { value: "", text: "All product categories", selected: !KG_UI.category ? "" : null }),
      ...cats.map(([k, n]) => el("option", { value: k, text: `${KG.name("category", k)} (${fmt.format(n)} CVEs)`, selected: k === KG_UI.category ? "" : null })));
    catSel.addEventListener("change", () => { KG_UI.category = catSel.value; updateGraphHash(); renderActionFlow(); });

    controls.append(
      el("label", { class: "ag-ctrl" }, el("span", { text: "Sector" }), secSel),
      el("label", { class: "ag-ctrl" }, el("span", { text: "Product category" }), catSel));
  } else if (KG_UI.playbook === "vuln") {
    const topV = rankedVulns().slice(0, 12);
    const activeCve = (KG_UI.cve && KG.ent.vulns[KG_UI.cve]) ? KG_UI.cve : (topV[0] ? topV[0].key : "");
    const picker = kgPicker("Search CVE, vendor or product…", (x) => {
      KG_UI.cve = x.key;
      updateGraphHash();
      renderActionFlow();
    }, {
      onlyKind: "vuln",
      suggestions: () => topV.map((d) => ({
        kind: "vuln",
        key: d.key,
        meta: [d.v.product ? agClip(d.v.product, 18) : null, d.groups.length ? `${d.groups.length} grp` : null, d.v.kev ? "KEV" : null].filter(Boolean).join(" · "),
      })),
    });
    if (activeCve) picker.input.value = KG.name("vuln", activeCve);
    const quick = el("div", { class: "gv-presets" }, topV.slice(0, 4).map((d) => el("button", {
      type: "button",
      class: "gv-preset-btn" + (d.key === activeCve ? " on" : ""),
      text: KG.name("vuln", d.key),
      title: [d.v.vendor, d.v.product].filter(Boolean).join(" "),
      onclick: () => { KG_UI.cve = d.key; updateGraphHash(); renderActionFlow(); },
    })));
    controls.append(el("label", { class: "ag-ctrl ag-ctrl-wide" }, el("span", { text: "CVE" }), picker.box), quick);
  } else if (KG_UI.playbook === "ai") {
    const allAi = rows.filter((r) => (r.ai_roles || []).length || r.ai_agents || (r.swarm || []).length);
    const pills = el("div", { class: "gv-ai-pills", role: "group", "aria-label": "Filter by AI role" },
      AI_ROLE_FILTERS.map(([roleKey, label]) => {
        const cnt = roleKey ? allAi.filter((r) => (r.ai_roles || []).includes(roleKey)).length : allAi.length;
        return el("button", {
          type: "button",
          class: "gv-preset-btn" + (KG_UI.aiRole === roleKey ? " on" : ""),
          "aria-pressed": String(KG_UI.aiRole === roleKey),
          onclick: () => { KG_UI.aiRole = roleKey; updateGraphHash(); renderActionFlow(); },
        }, label, " ", el("span", { class: "ag-pill-n", text: fmt.format(cnt) }));
      }));
    controls.append(pills);
  } else if (KG_UI.playbook === "connect") {
    const presets = (CURRENT_PB && CURRENT_PB.presets) || computeConnectionPresets(rows);
    const fromP = kgPicker("From entity (group, victim, sector, CVE, AI role…)", (x) => { KG_UI.connectFrom = x; updateGraphHash(); renderActionFlow(); });
    const toP = kgPicker("To entity (victim, campaign, mitigation, category…)", (x) => { KG_UI.connectTo = x; updateGraphHash(); renderActionFlow(); });
    if (KG_UI.connectFrom) fromP.input.value = KG.name(KG_UI.connectFrom.kind, KG_UI.connectFrom.key);
    if (KG_UI.connectTo) toP.input.value = KG.name(KG_UI.connectTo.kind, KG_UI.connectTo.key);
    const presetRow = el("div", { class: "gv-presets" },
      el("span", { class: "note", text: "Presets:" }),
      ...presets.map((pr) => el("button", {
        type: "button",
        class: "gv-preset-btn" + (KG_UI.connectFrom && KG_UI.connectTo && KG_UI.connectFrom.key === pr.from.key && KG_UI.connectTo.key === pr.to.key ? " on" : ""),
        text: pr.label,
        onclick: () => { KG_UI.connectFrom = pr.from; KG_UI.connectTo = pr.to; updateGraphHash(); renderActionFlow(); },
      })));
    controls.append(fromP.box, el("span", { class: "ag-arrow-sep", "aria-hidden": "true", text: "→" }), toP.box, presetRow);
  }

  $("gv-tools").replaceChildren(el("div", { class: "gv-tools-row gv-tools-top" }, modeToggle, pbBar), controls);
}

function renderActionStrip(summary) {
  const host = $("gv-action-strip");
  if (!host) return;
  if (KG_UI.mode !== "action" || !summary || !summary.length) {
    host.hidden = true;
    host.replaceChildren();
    return;
  }
  host.hidden = false;
  host.replaceChildren(...summary.map((item) => {
    const clickableChip = Boolean(item.nodeId && AGVIEW && AGVIEW.nodes.has(item.nodeId));
    const tag = clickableChip ? "button" : "div";
    const attrs = {
      class: `ag-chip fam-${item.family || "context"}` + (clickableChip ? " is-click" : ""),
    };
    if (clickableChip) {
      attrs.type = "button";
      attrs.onclick = () => AGVIEW.selectNode(item.nodeId);
    }
    return el(tag, attrs,
      el("span", { class: "ag-chip-k", text: item.label }),
      el("span", { class: "ag-chip-v", text: item.value }));
  }));
}

function renderPlaybookBrief(pb) {
  const panel = $("gv-panel");
  if (!pb || !pb.brief) return;
  const b = pb.brief;
  const quickBtns = (b.highlights || []).map((nd) => el("button", {
    type: "button",
    class: `tag fam-${agFamily(nd)}`,
    onclick: () => AGVIEW && AGVIEW.selectNode(nd.id),
  }, el("span", { class: "glyph", text: agGlyph(nd) }), nd.label));

  panel.replaceChildren(...[
    el("p", { class: "sub", text: b.eyebrow }),
    el("h3", { text: b.title }),
    el("p", { text: b.text }),
    quickBtns.length ? el("div", { class: "ag-brief-quick" },
      el("h4", { text: "Jump to key items" }),
      el("p", { class: "tags" }, quickBtns)) : null,
    el("p", { class: "note", text: "Hover any card to trace its multi-hop paths across all columns. Click a card for an Action Brief, or click any line for its static claim provenance." }),
  ].filter(Boolean));
}

function inspectInFreeGraph(kind, key) {
  if (!KG.KINDS[kind]) return;
  PATH.from = { kind, key };
  PATH.to = null;
  setGraphMode("free", { focus: { kind, key } });
}

const LENS_STATE = { scope: { mode: "entities", entities: [] }, lens: null, dim: null, matrixDims: null, pinFeedback: "" };
const LENS_SKIP_KINDS = new Set(["more", "context"]);

function _nodesToScope(nodes) {
  const ents = [];
  const seen = new Set();
  for (const nd of nodes || []) {
    if (!nd || !nd.kind || !nd.key || LENS_SKIP_KINDS.has(nd.kind)) continue;
    const id = `${nd.kind}|${nd.key}`;
    if (seen.has(id)) continue;
    seen.add(id);
    ents.push({ kind: nd.kind, key: nd.key });
  }
  return { mode: "entities", entities: ents };
}

function _narrowDockScope(pairs) {
  const cur = (LENS_STATE.scope && LENS_STATE.scope.mode === "entities" && Array.isArray(LENS_STATE.scope.entities))
    ? LENS_STATE.scope.entities.slice()
    : [];
  const replaceKinds = new Set(pairs.map(([k]) => k));
  const next = cur.filter((e) => !replaceKinds.has(e.kind));
  const seen = new Set(next.map((e) => `${e.kind}|${e.key}`));
  for (const [kind, key] of pairs) {
    if (!kind || key == null || key === "") continue;
    const id = `${kind}|${key}`;
    if (!seen.has(id)) {
      seen.add(id);
      next.push({ kind, key });
    }
  }
  renderLensDock({ mode: "entities", entities: next });
}

function renderLensDock(scopeOverride) {
  if (typeof Charts === "undefined") return null;
  const dock = $("gv-lens-dock");
  if (!dock || !D) return null;
  if (scopeOverride !== undefined) {
    LENS_STATE.scope = scopeOverride;
    LENS_STATE.pinFeedback = "";
  }
  const scope = LENS_STATE.scope || { mode: "entities", entities: [] };
  const canPin = typeof WS !== "undefined" && typeof WS.pinWidget === "function";
  const pinNotice = LENS_STATE.pinFeedback === "full"
    ? el("span", { class: "ws-dash-feedback", role: "status", text: "Dashboard full (12 / 12)" })
    : (LENS_STATE.pinFeedback === "pinned"
      ? el("button", {
          type: "button",
          class: "ws-btn ws-btn-sm ws-pin-confirm",
          text: "Pinned ✓ (Open My Dashboard →)",
          onclick: () => { if (typeof WS !== "undefined") WS.setTab("dashboard", { updateHash: true }); },
        })
      : null);
  const res = Charts.renderLensCard(dock, {
    scope,
    lens: LENS_STATE.lens || undefined,
    dim: LENS_STATE.dim || undefined,
    matrixDims: LENS_STATE.matrixDims || undefined,
    rows: topSelection(),
    meta: D.meta,
    region: S.region,
    fromYear: S.from,
    toYear: S.to,
    headerActions: pinNotice ? [pinNotice] : null,
    onLensChange: (l) => { LENS_STATE.lens = l; LENS_STATE.pinFeedback = ""; },
    onDimChange: (d) => { LENS_STATE.dim = d; LENS_STATE.pinFeedback = ""; },
    onMatrixChange: (md) => { LENS_STATE.matrixDims = md; LENS_STATE.pinFeedback = ""; },
    onCountryClick: (code) => _narrowDockScope([["country", code]]),
    onBarClick: (dim, key) => _narrowDockScope([[dim, key]]),
    onCellClick: (rDim, rKey, cDim, cKey) => _narrowDockScope([[rDim, rKey], [cDim, cKey]]),
    onRemoveEntity: (idx) => {
      const cur = (LENS_STATE.scope && LENS_STATE.scope.mode === "entities" && Array.isArray(LENS_STATE.scope.entities))
        ? LENS_STATE.scope.entities.slice()
        : [];
      cur.splice(idx, 1);
      renderLensDock({ mode: "entities", entities: cur });
    },
    onClearScope: () => renderLensDock({ mode: "entities", entities: [] }),
    onPin: canPin ? (spec) => {
      const ok = WS.pinWidget({
        scope: JSON.parse(JSON.stringify(spec.scope || scope)),
        lens: spec.lens,
        dim: spec.dim,
        matrixDims: spec.matrixDims,
        title: spec.title,
        wd: spec.lens === "map" || spec.lens === "matrix" ? 2 : 1,
      });
      LENS_STATE.pinFeedback = ok ? "pinned" : "full";
      renderLensDock();
    } : null,
    onOpenAttack: (r) => openAttackDetail(r),
  });
  return res ? res.proj : null;
}

async function actionNodePanel(node, ctx) {
  drawList();
  renderLensDock(node ? _nodesToScope([node]) : { mode: "entities", entities: [] });
  const panel = $("gv-panel");
  if (!node) {
    renderPlaybookBrief(CURRENT_PB);
    return;
  }

  const rows = topSelection();
  const E = KG.ent || {};
  const fam = agFamily(node);
  const parts = [
    el("p", { class: `sub fam-${fam}` }, el("span", { class: "glyph", text: agGlyph(node) }), agKindLabel(node)),
    el("h3", { text: node.label }),
  ];

  // Tailored Action Brief callout & metrics by node kind
  if (node.kind === "mitigation") {
    const blocked = (node.data && node.data.blockedGroups) || (ctx ? ctx.upstream.filter((u) => u.kind === "group").map((u) => u.key) : []);
    const techs = (node.data && node.data.coveredTechs) || (ctx ? ctx.upstream.filter((u) => u.kind === "technique").map((u) => u.key) : []);
    const total = (node.data && node.data.totalGroups) || blocked.length;
    parts.push(el("div", { class: "ag-brief-callout fam-defence" },
      el("strong", { text: `Action: deploy ${node.label}` }),
      el("p", { text: blocked.length ? `Interrupts ${blocked.length} of ${total} active groups in this view via ${techs.length || 1} ATT&CK technique${techs.length === 1 ? "" : "s"}.` : "Mapped by MITRE ATT&CK to techniques in this graph." })));
    if (blocked.length) {
      parts.push(el("h4", { text: `Active groups countered (${blocked.length})` }),
        el("p", { class: "tags" }, blocked.map((g) => el("button", {
          type: "button", class: "tag fam-threat",
          onclick: () => AGVIEW.nodes.has(gvId("group", g)) ? AGVIEW.selectNode(gvId("group", g)) : inspectInFreeGraph("group", g),
        }, el("span", { class: "glyph", text: "G" }), KG.name("group", g)))));
    }
    if (techs.length) {
      parts.push(el("h4", { text: `Techniques covered (${techs.length})` }),
        el("p", { class: "tags" }, techs.slice(0, 12).map((t) => el("button", {
          type: "button", class: "tag fam-behaviour",
          onclick: () => AGVIEW.nodes.has(gvId("technique", t)) ? AGVIEW.selectNode(gvId("technique", t)) : inspectInFreeGraph("technique", t),
        }, el("span", { class: "glyph", text: "T" }), KG.name("technique", t)))));
    }
  } else if (node.kind === "vuln") {
    const v = E.vulns[node.key] || {};
    const d2k = v.published && v.kev ? days(v.published, v.kev) : null;
    const metric = (k, val) => el("div", { class: "ag-metric" }, el("span", { class: "ag-metric-k", text: k }), el("strong", { text: val || "–" }));
    parts.push(
      el("div", { class: "ag-brief-callout fam-exposure" },
        el("strong", { text: v.kev ? "Patch priority: CISA KEV known exploited" : v.epss >= 0.5 ? "Patch watch: high 30-day EPSS" : "Vulnerability exposure brief" }),
        el("p", { text: [v.vendor, v.product].filter(Boolean).join(" · ") || v.name || "Published CVE" })),
      el("div", { class: "ag-metric-grid" },
        metric("CVSS", v.cvss != null ? `${v.cvss} ${(v.severity || "").toLowerCase()}`.trim() : "–"),
        metric("EPSS (30d)", v.epss != null ? `${(100 * v.epss).toFixed(1)}%` : "–"),
        metric("CISA KEV", v.kev || "Not listed"),
        metric("Days to KEV", d2k != null ? `${d2k} days` : "–")));
    const grpNodes = ctx ? ctx.nodes.filter((x) => x.kind === "group") : [];
    const secNodes = ctx ? ctx.nodes.filter((x) => x.kind === "sector") : [];
    if (grpNodes.length) {
      parts.push(el("h4", { text: `Exploiting groups in view (${grpNodes.length})` }),
        el("p", { class: "tags" }, grpNodes.map((g) => el("button", {
          type: "button", class: "tag fam-threat", onclick: () => AGVIEW.selectNode(g.id),
        }, el("span", { class: "glyph", text: "G" }), g.label))));
    }
    if (secNodes.length) {
      parts.push(el("h4", { text: `Affected sectors (${secNodes.length})` }),
        el("p", { class: "tags" }, secNodes.map((s) => el("button", {
          type: "button", class: "tag fam-context", onclick: () => AGVIEW.selectNode(s.id),
        }, el("span", { class: "glyph", text: "Se" }), s.label))));
    }
  } else if (node.kind === "group") {
    const gObj = E.groups[node.key] || {};
    const trend = groupTrend90(node.key, rows);
    const cves = Object.keys(gObj.cves || {});
    const mitCounts = new Map();
    for (const t of gObj.techniques || []) for (const m of (E.techniques[t] || {}).mitigations || []) mitCounts.set(m, (mitCounts.get(m) || 0) + 1);
    const topMits = [...mitCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    parts.push(el("div", { class: "ag-brief-callout fam-threat" },
      el("strong", { text: `90-day trend: ${trend.full}` }),
      el("p", { text: `${fmt.format(attacksForEntity("group", node.key).length)} attacks in view · ${cves.length} known CVEs · ${(gObj.techniques || []).length} ATT&CK techniques.` })));
    if (cves.length) {
      parts.push(el("h4", { text: `Known exploited CVEs (${cves.length})` }),
        el("p", { class: "tags" }, cves.slice(0, 8).map((v) => el("button", {
          type: "button", class: "tag fam-exposure",
          onclick: () => { KG_UI.playbook = "vuln"; KG_UI.cve = v; updateGraphHash(); renderActionFlow(); },
        }, el("span", { class: "glyph", text: "CVE" }), KG.name("vuln", v)))));
    }
    if (topMits.length) {
      parts.push(el("h4", { text: "Top countering mitigations" }),
        el("p", { class: "tags" }, topMits.map(([m]) => el("button", {
          type: "button", class: "tag fam-defence",
          onclick: () => AGVIEW.nodes.has(gvId("mitigation", m)) ? AGVIEW.selectNode(gvId("mitigation", m)) : inspectInFreeGraph("mitigation", m),
        }, el("span", { class: "glyph", text: "M" }), KG.name("mitigation", m)))));
    }
  } else if (node.kind === "attack" && node.data && node.data.attackRow) {
    const r = node.data.attackRow;
    const caveat = r.victim_grade === "claimed" || r.victim_grade === "speculative"
      ? el("p", { class: "caveat", text: r.victim_grade === "claimed" ? "Not confirmed: claimed by attackers, usually on a leak site." : "Not confirmed: sources only suspect this." }) : null;
    const claimsHost = el("div", { class: "claims-host" });
    parts.push(
      el("p", { class: "sub", text: [r.date, r.types.map(lab).join(", "), r.groups.map(lab).join(", ")].filter(Boolean).join(" · ") }),
      caveat,
      el("p", { class: "actions" },
        el("button", { type: "button", class: "toggle", text: "Open full provenance drawer", onclick: () => openAttackDetail(r) }),
        el("a", { class: "toggle", href: "index.html#attack=" + encodeURIComponent(r.id), text: "Open on dashboard" })),
      claimsHost);
    panel.replaceChildren(...parts.filter(Boolean));
    await renderAttackClaims(claimsHost, r, { dict: D.dict, meta: D.meta });
    return;
  } else if (ctx) {
    parts.push(el("div", { class: `ag-brief-callout fam-${fam}` },
      el("strong", { text: node.sub || agKindLabel(node) }),
      el("p", { text: `Connected to ${ctx.upstream.length} upstream and ${ctx.downstream.length} downstream nodes across this causal graph.` })));
  }

  // Reference facts for known KG entities
  if (KG.KINDS[node.kind]) {
    const pairs = KG.facts(node.kind, node.key).filter(([, v]) => v != null && v !== "");
    if (pairs.length) parts.push(el("dl", { class: "facts" }, pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])));
  }

  // Action buttons (including "Inspect in Free Graph")
  const actionBtns = [];
  if (node.kind === "vuln" && KG_UI.playbook !== "vuln") {
    actionBtns.push(el("button", { type: "button", class: "toggle", text: "Open Blast Radius", onclick: () => { KG_UI.playbook = "vuln"; KG_UI.cve = node.key; updateGraphHash(); renderActionFlow(); } }));
  }
  if (KG.KINDS[node.kind]) {
    actionBtns.push(el("button", { type: "button", class: "toggle", text: "Inspect in Free Graph", onclick: () => inspectInFreeGraph(node.kind, node.key) }));
  }
  if (DIMS[node.kind] && node.kind !== "attack") {
    actionBtns.push(el("button", { type: "button", class: "toggle", text: "Its attacks in a table", onclick: () => { narrow(node.kind, node.key); document.querySelector("#builder").scrollIntoView({ behavior: "smooth" }); } }));
  }
  if (actionBtns.length) parts.push(el("p", { class: "actions" }, ...actionBtns));

  // Notable named attacks with clickable static claim provenance
  const notable = notableAttacksBlock(attacksForEntity(node.kind, node.key), { limit: 6, title: "Notable attacks" });
  if (notable) parts.push(notable);

  panel.replaceChildren(...parts.filter(Boolean));
}

function renderActionFlow({ selectNodeId = null, skipLensDock = false } = {}) {
  const rows = topSelection();
  let pb;
  if (KG_UI.playbook === "vuln") pb = buildVulnBlastRadius(rows);
  else if (KG_UI.playbook === "ai") pb = buildAiAttackSurface(rows);
  else if (KG_UI.playbook === "connect") pb = buildFindConnection(rows);
  else pb = buildExposureBrief(rows);

  CURRENT_PB = pb;
  renderGraphTools();
  AGVIEW.setGraph({ columns: pb.columns, edges: pb.edges, emptyMessage: pb.emptyMessage });
  renderActionStrip(pb.summary);

  if (selectNodeId && AGVIEW.nodes.has(selectNodeId)) {
    AGVIEW.selectNode(selectNodeId);
  } else {
    renderPlaybookBrief(pb);
    drawList();
    if (!skipLensDock) renderLensDock({ mode: "entities", entities: [] });
  }
  renderGraphLegend();
}

function renderGraphLegend() {
  const fam = (f, glyphs) => el("span", { class: `lg fam-${f}` }, ...glyphs.split(" ").map((g) => el("span", { class: "glyph", text: g })), KG.FAMILIES[f]);
  const hint = KG_UI.mode === "action"
    ? "Hover any card to trace multi-hop causal paths · click a card for an Action Brief · click any line for static claim provenance"
    : "Click a node or any link for provenance · double-click a node to open its links · drag to move and pin · ctrl + wheel to zoom";
  $("gv-legend").replaceChildren(
    fam("threat", "G C"), fam("exposure", "CVE Pr"), fam("behaviour", "T Sw AI"), fam("defence", "M"), fam("context", "Se US"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8 }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "stated or attributed"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-claimed" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "claimed"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-speculative" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "only suspected"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-inferred" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "inferred by a rule"),
    el("span", { class: "note", text: hint }));
}

function setGraphMode(mode, { focus = null } = {}) {
  KG_UI.mode = mode === "free" ? "free" : "action";
  if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = KG_UI.mode !== "action";
  if (GV_FREE_HOST) GV_FREE_HOST.hidden = KG_UI.mode !== "free";

  if (KG_UI.mode === "action") {
    renderActionFlow();
    return;
  }

  // Free Graph (d3-force) mode
  renderActionStrip(null);
  renderGraphTools();
  renderGraphLegend();
  if (GVIEW) {
    const w = Math.round(GV_FREE_HOST.clientWidth) || 1000;
    if (w && w !== GVIEW.W) { GVIEW.W = w; GVIEW.svg.setAttribute("viewBox", `0 0 ${GVIEW.W} ${GVIEW.H}`); }
    if (focus) {
      PATH.from = focus;
      PATH.to = null;
      if (PATH.inputs) { PATH.inputs.start.value = KG.name(focus.kind, focus.key); PATH.inputs.to.value = ""; }
      GVIEW.focus(focus.kind, focus.key);
    } else if (!GVIEW.nodes.size) {
      const target = PATH.from || (() => {
        const s = defaultSector(topSelection());
        return s && s !== "__all__" ? { kind: "sector", key: s } : null;
      })();
      if (target) {
        PATH.from = target;
        if (PATH.inputs) PATH.inputs.start.value = KG.name(target.kind, target.key);
        GVIEW.focus(target.kind, target.key);
      } else {
        graphPanel(null, null, null);
      }
    } else {
      const sel = GVIEW.nodes.get(GVIEW.selected);
      graphPanel(sel ? sel.kind : null, sel ? sel.key : null, sel || null);
      GVIEW.fit();
    }
    drawList();
  }
}

function routeToEntity(kind, key, { preferFree = false } = {}) {
  if (!KG.KINDS[kind] || !key) return;
  if (preferFree) {
    setGraphMode("free", { focus: { kind, key } });
    return;
  }
  if (kind === "vuln") {
    KG_UI.mode = "action";
    KG_UI.playbook = "vuln";
    KG_UI.cve = key;
    if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
    if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
    renderActionFlow({ selectNodeId: gvId("vuln", key) });
    return;
  }
  if (kind === "ai_role") {
    KG_UI.mode = "action";
    KG_UI.playbook = "ai";
    KG_UI.aiRole = key;
    if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
    if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
    renderActionFlow({ selectNodeId: gvId("ai_role", key) });
    return;
  }
  if (kind === "sector") {
    KG_UI.mode = "action";
    KG_UI.playbook = "exposure";
    KG_UI.sector = key;
    if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
    if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
    renderActionFlow({ selectNodeId: gvId("sector", key) });
    return;
  }
  if (kind === "category") {
    KG_UI.mode = "action";
    KG_UI.playbook = "exposure";
    KG_UI.category = key;
    if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
    if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
    renderActionFlow({ selectNodeId: gvId("category", key) });
    return;
  }
  if (kind === "group") {
    const gSecs = [...(KG.idx.groupSectors.get(key) || new Map()).entries()].sort((a, b) => b[1] - a[1]);
    if (gSecs.length) {
      KG_UI.mode = "action";
      KG_UI.playbook = "exposure";
      KG_UI.sector = gSecs[0][0];
      KG_UI.category = "";
      if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
      if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
      renderActionFlow({ selectNodeId: gvId("group", key) });
      if (AGVIEW && AGVIEW.nodes.has(gvId("group", key))) return;
    }
  }
  setGraphMode("free", { focus: { kind, key } });
}

function showInGraph(kind, key) {
  routeToEntity(kind, key);
  document.querySelector(".kg-section").scrollIntoView({ behavior: "smooth", block: "start" });
}

function drawGraph() {
  GV_ACTION_HOST = el("div", { class: "gv-action-host" });
  GV_FREE_HOST = el("div", { class: "gv-free-host", hidden: "" });
  $("gv").replaceChildren(GV_ACTION_HOST, GV_FREE_HOST);

  AGVIEW = new ActionGraph(GV_ACTION_HOST, {
    onSelectNode: (node, ctx) => actionNodePanel(node, ctx),
    onSelectEdge: (edge, nodeA, nodeB) => edgePanel(edge, nodeA, nodeB),
  });

  GVIEW = new GraphView(GV_FREE_HOST, {
    onSelect: (kind, key, n) => graphPanel(kind, key, n),
    onSelectEdge: (link, nodeA, nodeB) => edgePanel(link, nodeA, nodeB),
    onStateChange: () => { if (KG_UI.mode === "free") syncFreeToolbarState(); },
    height: 620,
  });

  KG_UI.mode = "action";
  KG_UI.playbook = "exposure";
  renderActionFlow();
}

function syncGraph() {
  const prevScope = LENS_STATE.scope;
  const sel = topSelection();
  KG.build(D.ent, sel, D.entClaims);
  if (typeof WS !== "undefined") WS.sync(sel);
  if (KG_UI.mode === "action") {
    const keepScope = Boolean(prevScope && prevScope.entities && prevScope.entities.length);
    if (AGVIEW) renderActionFlow({ skipLensDock: keepScope });
    if (keepScope) renderLensDock(prevScope);
    return;
  }
  if (!GVIEW) { renderLensDock(prevScope); return; }
  if (GVIEW.selectedSet && GVIEW.selectedSet.size > 1) {
    renderLensDock(prevScope);
    return;
  }
  if (GVIEW.mode === "paths" && PATH.from && PATH.to) { connect(); renderLensDock(prevScope); return; }
  if (PATH.from) { GVIEW.focus(PATH.from.kind, PATH.from.key); renderLensDock(prevScope); return; }
  const sectors = KG.all("sector"), first = sectors.find(([k]) => k === "sector/healthcare") || sectors[0];
  if (first) {
    PATH.from = { kind: "sector", key: first[0] };
    if (PATH.inputs) PATH.inputs.start.value = KG.name("sector", first[0]);
    GVIEW.focus("sector", first[0]);
  } else {
    GVIEW.clear();
    graphPanel(null, null, null);
  }
  renderLensDock(prevScope);
}

function connect() {
  if (!PATH.from || !PATH.to) return;
  const paths = KG.paths(PATH.from, PATH.to, 3);
  const nm = (x) => KG.name(x.kind, x.key);
  if (!paths.length) {
    $("gv-panel").replaceChildren(el("p", { class: "sub", text: "Not connected" }),
      el("p", { text: `No path of five links or fewer joins ${nm(PATH.from)} and ${nm(PATH.to)} in the graph.` }));
    return;
  }
  GVIEW.showPaths(paths);
  $("gv-panel").replaceChildren(el("p", { class: "sub", text: "How they are connected" }), el("h3", { text: `${nm(PATH.from)} → ${nm(PATH.to)}` }),
    el("p", { class: "note", text: "The most specific paths first: a link through something that connects almost everything (a common technique) counts for less." }),
    ...paths.map((path, i) => el("ol", { class: "path-steps", "aria-label": `Path ${i + 1}` }, path.map((s, j) => el("li", { class: `fam-${KG.FAMILY[s.kind]}` },
      j ? el("span", { class: "rel", text: s.rel + (s.grade && s.grade !== "attributed" ? ` (${s.grade})` : "") }) : null,
      el("button", { type: "button", class: "tag", onclick: () => GVIEW.select(gvId(s.kind, s.key)) }, el("span", { class: "glyph", text: KG.glyph(s.kind, s.key) }), nm(s)))))),
    el("p", {}, el("button", { type: "button", class: "toggle", text: "Back to exploring", onclick: () => { PATH.to = null; PATH.inputs.to.value = ""; GVIEW.focus(PATH.from.kind, PATH.from.key); } })));
  drawList();
}

// Supporting provenance for a clicked edge in either Actionable Flow or Free Graph: loads static entity claims
// (views/claims/entities.json) and/or matching attacks (views/claims/<hh>.json), with graceful fallback.
async function edgePanel(link, nodeA, nodeB) {
  drawList();
  const panel = $("gv-panel");
  if (!link || !nodeA || !nodeB) return;

  const selectEndpoint = (nd) => {
    if (KG_UI.mode === "action" && AGVIEW && AGVIEW.nodes.has(nd.id)) AGVIEW.selectNode(nd.id);
    else if (GVIEW && GVIEW.nodes.has(nd.id)) GVIEW.select(nd.id);
  };

  const pill = (nd) => el("button", {
    type: "button",
    class: `tag fam-${agFamily(nd)}`,
    onclick: () => selectEndpoint(nd),
  }, el("span", { class: "glyph", text: agGlyph(nd) }), nd.label);

  const grade = link.grade || "stated";
  const provHost = el("div", { class: "edge-prov-host" }, el("p", { class: "note", text: "Loading supporting claims…" }));

  panel.replaceChildren(
    el("p", { class: "sub", text: "Link provenance" }),
    el("div", { class: "edge-header" }, pill(nodeA), el("span", { class: "edge-rel-pill", text: link.rel || "linked to" }), pill(nodeB)),
    el("p", { class: "edge-grade-row" },
      el("span", { class: "note", text: "Evidence grade: " }),
      el("span", { class: "grade " + (link.grade || "attributed"), text: grade })),
    provHost);

  // If either endpoint is a specific Attack node, render its static attack claims directly
  const attackNode = nodeA.kind === "attack" ? nodeA : nodeB.kind === "attack" ? nodeB : null;
  if (attackNode && attackNode.data && attackNode.data.attackRow) {
    await renderAttackClaims(provHost, attackNode.data.attackRow, { dict: D.dict, meta: D.meta });
    return;
  }

  const staticClaims = await loadStaticEntityClaims(nodeA.key, nodeB.key, link.rel);
  const parts = [];

  if (staticClaims && staticClaims.length) {
    parts.push(el("h4", { text: `Supporting claims (${fmt.format(staticClaims.length)})` }),
      ...staticClaims.slice(0, 20).map((c) => el("div", { class: "claim" }, renderClaimEntry(c))));
  }

  // Check if the edge is backed by attacks in the current selection
  const both = (k1, k2) => (nodeA.kind === k1 && nodeB.kind === k2) ? [nodeA.key, nodeB.key]
    : (nodeA.kind === k2 && nodeB.kind === k1) ? [nodeB.key, nodeA.key] : null;
  let backed = [];
  const gs = both("group", "sector"), gc = both("group", "country"), ga = both("group", "ai_role"), sa = both("sector", "ai_role"), gv = both("group", "vuln");
  const ge = both("group", "entry"), gr = both("group", "region"), at = both("ai_role", "technique"), ae = both("ai_role", "entry"), ay = both("ai_role", "type");
  const ts = both("technique", "sector"), es = both("entry", "sector"), ys = both("type", "sector");
  const gvi = both("group", "victim"), avi = both("ai_role", "victim"), vvi = both("vuln", "victim"), tvi = both("technique", "victim");
  const svi = both("sector", "victim"), cvi = both("country", "victim"), mvi = both("mcampaign", "victim"), ma = both("mcampaign", "ai_role");
  if (gvi) backed = attacksForEntity("victim", gvi[1]).filter((r) => r.groups.includes(gvi[0]));
  else if (avi) backed = attacksForEntity("victim", avi[1]).filter((r) => (r.ai_roles || []).includes(avi[0]));
  else if (vvi) backed = attacksForEntity("victim", vvi[1]).filter((r) => r.vulns.includes(vvi[0]) || r.vulns_inferred.includes(vvi[0]));
  else if (tvi) backed = attacksForEntity("victim", tvi[1]).filter((r) => r.techniques.includes(tvi[0]));
  else if (svi) backed = attacksForEntity("victim", svi[1]).filter((r) => r.sector === svi[0]);
  else if (cvi) backed = attacksForEntity("victim", cvi[1]).filter((r) => r.country === cvi[0]);
  else if (mvi) backed = attacksForEntity("mcampaign", mvi[0]).filter((r) => r.named && r.victim === mvi[1]);
  else if (ma) backed = attacksForEntity("mcampaign", ma[0]).filter((r) => (r.ai_roles || []).includes(ma[1]));
  else if (gs) backed = attacksForEntity("group", gs[0]).filter((r) => r.sector === gs[1]);
  else if (gc) backed = attacksForEntity("group", gc[0]).filter((r) => r.country === gc[1]);
  else if (ga) backed = attacksForEntity("group", ga[0]).filter((r) => (r.ai_roles || []).includes(ga[1]));
  else if (sa) backed = attacksForEntity("sector", sa[0]).filter((r) => (r.ai_roles || []).includes(sa[1]));
  else if (gv) backed = attacksForEntity("group", gv[0]).filter((r) => r.vulns.includes(gv[1]) || r.vulns_inferred.includes(gv[1]));
  else if (ge) backed = attacksForEntity("group", ge[0]).filter((r) => (r.entry || []).includes(ge[1]));
  else if (gr) backed = attacksForEntity("group", gr[0]).filter((r) => gr[1] === "global" || REGION[r.country] === gr[1]);
  else if (at) backed = attacksForEntity("ai_role", at[0]).filter((r) => (r.techniques || []).includes(at[1]));
  else if (ae) backed = attacksForEntity("ai_role", ae[0]).filter((r) => (r.entry || []).includes(ae[1]));
  else if (ay) backed = attacksForEntity("ai_role", ay[0]).filter((r) => (r.types || []).includes(ay[1]));
  else if (ts) backed = attacksForEntity("sector", ts[1]).filter((r) => (r.techniques || []).includes(ts[0]));
  else if (es) backed = attacksForEntity("sector", es[1]).filter((r) => (r.entry || []).includes(es[0]));
  else if (ys) backed = attacksForEntity("sector", ys[1]).filter((r) => (r.types || []).includes(ys[0]));

  if (backed.length) {
    parts.push(notableAttacksBlock(backed, { limit: 6, title: "Attacks supporting this link" }));
  }

  // Graceful fallback when no static claim record matched
  if (!parts.length) {
    const inferredRule = (nodeA.kind === "category" || nodeB.kind === "category")
      ? "product-category"
      : (link.grade === "inferred" ? "causal-alignment (group-technique)" : null);
    const fallbackSource = (nodeA.kind === "mitigation" || nodeB.kind === "mitigation" || nodeA.kind === "technique" || nodeB.kind === "technique" || nodeA.kind === "software" || nodeB.kind === "software" || nodeA.kind === "mcampaign" || nodeB.kind === "mcampaign")
      ? "MITRE ATT&CK / ransomware.live reference data"
      : (nodeA.kind === "vuln" || nodeB.kind === "vuln")
        ? "CISA KEV / CVE List / MITRE ATT&CK reference data"
        : "Prepared knowledge-graph views";
    const metaLines = [
      inferredRule ? ["Rule", inferredRule] : null,
      ["Source", fallbackSource],
      ["Relationship", link.rel || "linked"],
      staticClaims === null ? ["Static claims", "claims/entities.json is not present on this dataset build; showing link metadata."] : null,
    ].filter(Boolean);
    parts.push(
      el("h4", { text: "Provenance summary" }),
      el("dl", { class: "facts" }, metaLines.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])));
  }

  provHost.replaceChildren(...parts);
}

function graphPanel(kind, key, n) {
  drawList();
  const panel = $("gv-panel");
  if (GVIEW && GVIEW.selectedSet && GVIEW.selectedSet.size > 1) {
    const selNodes = [...GVIEW.selectedSet].map((sid) => GVIEW.nodes.get(sid)).filter(Boolean);
    const scope = _nodesToScope(selNodes);
    const proj = renderLensDock(scope);
    const dockEl = $("gv-lens-dock");
    return panel.replaceChildren(...[
      el("p", { class: "sub", text: `Multi-selection (${selNodes.length} nodes)` }),
      el("h3", { text: `${selNodes.length} entities selected` }),
      el("p", { class: "note", text: "Combined with OR within the same kind and AND across distinct kinds." }),
      proj ? el("p", { text: `${fmt.format(proj.rows.length)} matching attack${proj.rows.length === 1 ? "" : "s"} in the current filter window.` }) : null,
      proj && proj.indirect ? el("p", { class: "lens-indirect-note", text: `Indirect projection via: ${proj.via}` }) : null,
      el("p", { class: "tags" }, selNodes.slice(0, 12).map((nd) =>
        el("span", { class: `tag fam-${agFamily(nd)}` }, el("span", { class: "glyph", text: agGlyph(nd) }), nd.label))),
      el("p", { class: "actions" },
        el("button", { type: "button", class: "toggle", text: "Visualize below ↓", onclick: () => { if (dockEl) dockEl.scrollIntoView({ behavior: "smooth", block: "start" }); } }),
        el("button", { type: "button", class: "toggle", text: "Hide selected", onclick: () => { GVIEW.hideSelected(); drawList(); } })),
    ].filter(Boolean));
  }
  if (!kind) {
    renderLensDock({ mode: "entities", entities: [] });
    if (GVIEW && GVIEW.mode === "paths") return;
    return panel.replaceChildren(el("p", { class: "sub", text: "Nothing selected" }),
      el("p", { text: "Click a node to inspect it, or click any edge to read its supporting claims. Double-click a node, or use “Show its links”, to open its neighbours." }),
      el("h4", { text: "Or start from" }), el("div", { class: "kg-kinds" }, Object.entries(KG.KINDS).map(([k, d]) => {
        const top = KG.all(k)[0];
        return top ? el("button", { type: "button", class: `tag fam-${KG.FAMILY[k]}`, onclick: () => GVIEW.focus(k, top[0]) },
          el("span", { class: "glyph", text: KG.glyph(k, top[0]) }), `${d.label}: ${KG.name(k, top[0])}`) : null;
      })));
  }
  renderLensDock(_nodesToScope([{ kind, key }]));
  const id = gvId(kind, key), pairs = KG.facts(kind, key).filter(([, v]) => v != null && v !== "");
  const blocks = KG.links(kind, key);
  const notable = notableAttacksBlock(attacksForEntity(kind, key), { limit: 6, title: "Notable attacks" });
  const act = (text, f, cls = "toggle") => el("button", { type: "button", class: cls, text, onclick: f });
  panel.replaceChildren(...[
    el("p", { class: `sub fam-${KG.FAMILY[kind]}` }, el("span", { class: "glyph", text: KG.glyph(kind, key) }), KG.KINDS[kind].label),
    el("h3", { text: KG.name(kind, key) }),
    pairs.length ? el("dl", { class: "facts" }, pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])) : null,
    el("p", { class: "actions" },
      n && !n.expanded ? act("Show its links", () => GVIEW.expand(id)) : null,
      act("Start from here", () => { PATH.from = { kind, key }; if (PATH.inputs) PATH.inputs.start.value = KG.name(kind, key); GVIEW.focus(kind, key); }),
      PATH.from && gvId(PATH.from.kind, PATH.from.key) !== id ? act(`Connect to ${gvShort(KG.name(PATH.from.kind, PATH.from.key), 18)}`, () => { PATH.to = { kind, key }; if (PATH.inputs) PATH.inputs.to.value = KG.name(kind, key); connect(); }) : null,
      act("Hide", () => GVIEW.hide(id)),
      DIMS[kind] ? act("Its attacks in a table", () => { narrow(kind, key); document.querySelector("#builder").scrollIntoView({ behavior: "smooth" }); }) : null),
    notable,
    blocks.length ? el("p", { class: "note", text: "Its links. Pick one to add it to the picture." }) : null,
    linkLists(blocks, (b, k, g) => GVIEW.reveal(id, b.kind, k, KG.verb(b.title), g), 24)].filter(Boolean));
}

// the picture as a list of links, for keyboards, screen readers and copying
function drawList() {
  const src = KG_UI.mode === "action" ? (AGVIEW ? AGVIEW.outline() : []) : (GVIEW ? GVIEW.outline() : []);
  const rows = src.filter(([a, l, b]) => a && b && !l.more);
  const nm = (n) => n.kind === "more" ? n.label : `${n.label} (${agKindLabel(n).toLowerCase()})`;
  $("gv-list").querySelector("div").replaceChildren(rows.length ? tableView({ head: ["From", "Link", "To", "Evidence"],
    rows: rows.map(([a, l, b]) => { const back = (l.rel || "").startsWith("← ");
      return back ? [nm(b), l.rel.slice(2), nm(a), l.grade || "stated"] : [nm(a), l.rel, nm(b), l.grade || "stated"]; }) }) : el("p", { class: "empty", text: "Nothing on screen." }));
}

// ------------------------------------------------------------------ the query behind the view

const VOCAB_SCHEMES = /^(sector|size-band|attack-type|entry-point|ai-role|agent-count|human-role|directing-party|swarm-sign|source-kind|evidence-grade)\//;
// an IRI as prefix:name where that is valid SPARQL (group:qilin, sector:healthcare), else in full
const PREFIXES = new Map();
function iri(k) {
  const base = VOCAB_SCHEMES.test(k) ? D.meta.vocab_base : D.meta.id_base, i = k.indexOf("/");
  const scheme = k.slice(0, i), local = k.slice(i + 1);
  if (i > 0 && /^[a-z][a-z-]*$/.test(scheme) && /^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?$/.test(local)) {
    const p = scheme.replace(/-(\w)/g, (_, c) => c.toUpperCase());  // attack-type → attackType
    PREFIXES.set(p, base + scheme + "/");
    return `${p}:${local}`;
  }
  return `<${base + k}>`;
}
const str = (s) => JSON.stringify(String(s));
const DATE = (v) => `OPTIONAL { ?a cy:attackDate ?d1${v} } OPTIONAL { ?a cy:listedDate ?d2${v} } OPTIONAL { ?a cy:disclosureDate ?d3${v} } OPTIONAL { ?a cy:discoveryDate ?d4${v} }
  BIND (COALESCE(?d1${v}, ?d2${v}, ?d3${v}, ?d4${v}) AS ?d${v})`;
// each kind of thing as a graph pattern from the attack ?a to X; `v` keeps helper variables apart
const PATTERN = {
  attack: (X) => `BIND (?a AS ${X})`,
  victim: (X, v) => `?a cy:victim ?v${v} . ?v${v} rdfs:label ${X} .`,
  sector: (X) => `?a cy:victim/cy:sector ${X} .`, size: (X) => `?a cy:victim/cy:sizeBand ${X} .`,
  country: (X) => `?a cy:victim/cy:country ${X} .`,
  region: (X, v) => `?a cy:victim/cy:country ?c${v} .\n  VALUES (?c${v} ${X}) { ${Object.entries(REGION).map(([c, r]) => `(${str(c)} ${str(r)})`).join(" ")} }`,
  group: (X) => `?a cy:attackedBy ${X} .`, technique: (X) => `?a cy:usedTechnique ${X} .`,
  vuln: (X, v) => `GRAPH ?x${v} { ?a cy:exploits ${X} } ?x${v} cy:evidenceGrade ?xg${v} FILTER (?xg${v} != ${iri("evidence-grade/inferred")})`,
  possible: (X, v) => `GRAPH ?x${v} { ?a cy:exploits ${X} } ?x${v} cy:evidenceGrade ${iri("evidence-grade/inferred")} .`,
  category: (X) => `?a cy:exploits/cy:affectsProduct/cy:productCategory ${X} .`,
  vendor: (X) => `?a cy:exploits/cy:affectsProduct/cy:vendor ${X} .`, type: (X) => `?a cy:attackType ${X} .`,
  campaign: (X) => `?a cy:partOf ${X} .`, entry: (X) => `?a cy:entryPoint ${X} .`, ai_role: (X) => `?a cy:aiRole ${X} .`, ai: (X) => `?a cy:aiAgentCount ${X} .`,
  year: (X, v) => `${DATE(v)}\n  BIND (STR(YEAR(?d${v})) AS ${X})`, month: (X, v) => `${DATE(v)}\n  BIND (SUBSTR(STR(?d${v}), 1, 7) AS ${X})`,
  grade: (X, v) => `GRAPH ?g${v} { ?a cy:victim ?gv${v} } ?g${v} cy:evidenceGrade ${X} .`,
  disputed: (X, v) => `VALUES ?p${v} { cy:attackDate cy:recordsLeaked cy:ransomDemandedUSD cy:attackedBy cy:directedBy }\n  GRAPH ?c1${v} { ?a ?p${v} ?v1${v} } GRAPH ?c2${v} { ?a ?p${v} ?v2${v} } FILTER (?v1${v} != ?v2${v})\n  BIND (STRAFTER(STR(?p${v}), "#") AS ${X})`,
  package: (X) => `?a cy:exploits/cy:affectsPackage ${X} .`,
  source: (X, v) => `GRAPH ?s${v} { ?a ?sp${v} ?so${v} } ?s${v} cy:source/cy:sourceKind ${X} .`,
};
const LITERAL = new Set(["victim", "country", "region", "vendor", "year", "month", "disputed"]);
const constant = (dim, key) => (LITERAL.has(dim) ? str(key) : dim === "grade" ? iri("evidence-grade/" + key) : iri(key));
function sparqlText() {
  const ns = D.meta.id_base.replace(/id\/$/, "ns#");
  PREFIXES.clear();
  const where = ["?a a cy:Attack ."];
  if (S.row !== "attack") where.push(PATTERN[S.row]("?x", "0"));
  S.narrow.forEach((n, i) => {
    where.push(`# narrowed to ${DIMS[n.dim].label.toLowerCase()}: ${dimName(n.dim, n.key)}`);
    if (n.dim === "attack") where.push(`FILTER (?a = ${iri(n.key)})`);
    else where.push(PATTERN[n.dim](`?n${i}`, `n${i}`), `FILTER (?n${i} = ${constant(n.dim, n.key)})`);
  });
  if (S.region) where.push(`# region: ${REGION_NAMES[S.region]}`, PATTERN.region("?r", "r"), `FILTER (?r = ${str(S.region)})`);
  if (S.from !== D.lo || S.to !== D.hi) where.push(`# years ${S.from} to ${S.to} (attacks without a date are kept)`, DATE("t"), `FILTER (!BOUND(?dt) || (YEAR(?dt) >= ${S.from} && YEAR(?dt) <= ${S.to}))`);
  if (S.grade) {
    const ok = GRADES.slice(0, GRADES.indexOf(S.grade) + 1).map((g) => iri("evidence-grade/" + g)).join(", ");
    where.push(`# the victim is ${S.grade}${S.grade === "confirmed" ? "" : " or better"}`, `FILTER EXISTS { GRAPH ?e { ?a cy:victim ?ev } ?e cy:evidenceGrade ?eg FILTER (?eg IN (${ok})) }`);
  }
  const head = `PREFIX cy: <${ns}>\nPREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\n` +
    [...PREFIXES].map(([p, b]) => `PREFIX ${p}: <${b}>\n`).join("");
  const body = where.map((l) => "  " + l).join("\n");
  if (S.row === "attack") return `${head}SELECT ?a WHERE {\n${body}\n}\nLIMIT 1000`;
  return `${head}SELECT ?x (COUNT(DISTINCT ?a) AS ?attacks) WHERE {\n${body}\n}\nGROUP BY ?x\nORDER BY DESC(?attacks)\nLIMIT 1000`;
}
function drawQuery() {
  const text = sparqlText();
  const copy = el("button", { type: "button", class: "toggle", text: "Copy the query" });
  copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(text); copy.textContent = "Copied"; } catch { /* select it by hand */ } });
  const runUrl = CFG.sparql ? `${CFG.sparql}?${new URLSearchParams({ query: text })}` : null;
  const sp = SpaceWake.info();
  let runEl = null, statusEl = null;
  if (runUrl) {
    runEl = el("a", { class: "toggle", href: runUrl, target: "_blank", rel: "noopener", text: "Run it on the endpoint" });
    if (sp) {
      statusEl = SpaceWake.statusPill({ compact: true, onReady: () => window.open(runUrl, "_blank", "noopener") });
      runEl.addEventListener("click", (e) => {
        if (statusEl.classList.contains("is-running")) return;
        e.preventDefault();
        SpaceWake.wake({ onReady: () => window.open(runUrl, "_blank", "noopener") });
      });
    }
  }
  $("query").querySelector("div").replaceChildren(
    el("p", { class: "note", text: "The first two columns of this view as a SPARQL query over the public graph, where each link is also a claim with its source and grade. The page itself counts in your browser from the prepared views. Counts can differ slightly: where the graph holds two values for one attack (two dates, two countries), the query counts both, the page the first." }),
    el("pre", { text }), el("p", { class: "query-actions" }, copy, runEl, statusEl));
}

// ------------------------------------------------------------------ what each link is made of

function drawClaims() {
  const W = 1000, H = 250, svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img",
    "aria-label": "An example: the link from an attack to its group is a claim with its own source, grade, speaker and record; two sources can make the same claim with different grades." });
  const box = (x, y, w, h, title, lines, cls) => {
    const g = el("svg:g", { class: "cbox " + (cls || "") });
    g.append(el("svg:rect", { x, y, width: w, height: h, rx: 10 }), el("svg:text", { class: "t", x: x + 14, y: y + 24, text: title }));
    lines.forEach((l, i) => g.append(el("svg:text", { class: "l", x: x + 14, y: y + 46 + i * 19, text: l })));
    svg.append(g);
  };
  svg.append(el("svg:line", { class: "edge on", x1: 250, y1: 60, x2: 750, y2: 60 }),
    el("svg:text", { class: "edge-label big", x: 500, y: 50, "text-anchor": "middle", text: "attacked by" }),
    el("svg:line", { class: "edge dashed", x1: 500, y1: 66, x2: 290, y2: 130 }), el("svg:line", { class: "edge dashed", x1: 500, y1: 66, x2: 710, y2: 130 }));
  box(60, 34, 190, 44, "Attack", [], "main");
  box(750, 34, 190, 44, "Attacker group", []);
  box(130, 130, 330, 118, "Claim 1", ["source: leak-site tracker", "grade: claimed", "speaker: the attackers", "record: listing, retrieved 2026-12-20"]);
  box(540, 130, 330, 118, "Claim 2", ["source: news article", "grade: attributed", "speaker: an investigator", "quote: the words that say it"]);
  $("claims").replaceChildren(el("p", { class: "sub", text: "Every link in the map above (every line in the tables) is stored as one or more claims. Each claim records who said it, in which source, and how strong the evidence is. Two sources can say the same thing with different strength; the dashboard and this page count the best grade. Technically: RDF 1.2 triple terms with a reifier, kept as one named graph per claim (ADR 0016, ADR 0019)." }),
    svg);
}

// ------------------------------------------------------------------ start

function setupFilters() {
  const years = [...new Set(D.rows.map((r) => r.date && +r.date.slice(0, 4)).filter(Boolean))].sort();
  D.lo = Math.min(2020, ...years); D.hi = Math.max(...years, new Date().getFullYear());
  S.from = D.lo; S.to = D.hi;
  for (let y = D.lo; y <= D.hi; y++) { $("f-from").append(el("option", { value: y, text: y })); $("f-to").append(el("option", { value: y, text: y })); }
  for (const [k, v] of Object.entries(REGION_NAMES)) $("f-region").append(el("option", { value: k, text: v }));
  loadUrl();
  const show = () => { $("f-from").value = S.from; $("f-to").value = S.to; $("f-region").value = S.region; $("f-grade").value = S.grade; };
  show();
  $("filters").addEventListener("change", () => {
    S.from = +$("f-from").value; S.to = +$("f-to").value; S.region = $("f-region").value; S.grade = $("f-grade").value; S.shown = 50; syncGraph(); update();
  });
  $("filters").addEventListener("reset", (e) => {
    e.preventDefault();
    Object.assign(S, { row: "group", cols: ["sector", "country"], narrow: [], from: D.lo, to: D.hi, grade: DEFAULT_GRADE, region: "", layout: "table", sort: "attacks", desc: true, shown: 50, search: "" });
    show(); syncGraph(); update();
  });
  $("filters").addEventListener("submit", (e) => e.preventDefault());
}

function fromHash() {
  const raw = location.hash.slice(1);
  if (!raw) return;
  const params = new URLSearchParams(raw);
  const preferFree = params.get("mode") === "free";
  const ws = params.get("ws");
  const parseEnt = (s) => {
    if (!s || !s.includes(":")) return null;
    const idx = s.indexOf(":");
    const kind = s.slice(0, idx), key = s.slice(idx + 1);
    return (kind === "attack" || KG.KINDS[kind]) && key ? { kind, key } : null;
  };

  if (ws === "dashboard") {
    if (typeof WS !== "undefined") {
      if (params.has("w") && typeof Charts !== "undefined" && typeof Charts.decodeWidgets === "function") {
        WS.setWidgets(Charts.decodeWidgets(params.get("w")));
      }
      WS.setTab("dashboard", { updateHash: false });
    }
    return;
  }
  if (ws === "builder") {
    if (typeof WS !== "undefined") WS.setTab("builder", { updateHash: false });
    return;
  }
  if (ws === "paths") {
    if (typeof WS !== "undefined") WS.openPaths(parseEnt(params.get("from")), parseEnt(params.get("to")));
    return;
  }
  if (ws === "dossiers") {
    const ent = parseEnt(params.get("e"));
    if (typeof WS !== "undefined") {
      if (ent) WS.openDossier(ent.kind, ent.key);
      else WS.setTab("dossiers", { updateHash: false });
    }
    return;
  }

  const pb = params.get("playbook");
  if (pb && PLAYBOOKS.some((x) => x.id === pb)) {
    if (typeof WS !== "undefined") WS.setTab("canvas", { updateHash: false });
    KG_UI.mode = "action";
    KG_UI.playbook = pb;
    if (params.get("sector")) KG_UI.sector = params.get("sector");
    if (params.get("category")) KG_UI.category = params.get("category");
    if (params.get("cve")) KG_UI.cve = params.get("cve");
    if (params.has("role")) KG_UI.aiRole = params.get("role") || "";
    const fEnt = parseEnt(params.get("from")), tEnt = parseEnt(params.get("to"));
    if (fEnt) KG_UI.connectFrom = fEnt;
    if (tEnt) KG_UI.connectTo = tEnt;
    if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
    if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
    const autoSelect = pb === "vuln" && KG_UI.cve ? gvId("vuln", KG_UI.cve)
      : pb === "ai" && KG_UI.aiRole ? gvId("ai_role", KG_UI.aiRole)
      : null;
    renderActionFlow({ selectNodeId: autoSelect });
    return;
  }

  if (ws === "canvas" || preferFree) {
    if (typeof WS !== "undefined") WS.setTab("canvas", { updateHash: false });
    if (preferFree && !params.get("path") && !params.get("e")) {
      setGraphMode("free");
      return;
    }
  }

  const pathParam = params.get("path");
  if (pathParam && pathParam.includes("~")) {
    const [rawA, rawB] = pathParam.split("~");
    const a = parseEnt(rawA), b = parseEnt(rawB);
    if (a && b) {
      if (preferFree) {
        if (typeof WS !== "undefined") WS.setTab("canvas", { updateHash: false });
        PATH.from = a; PATH.to = b;
        setGraphMode("free");
        if (PATH.inputs) { PATH.inputs.start.value = KG.name(a.kind, a.key); PATH.inputs.to.value = KG.name(b.kind, b.key); }
        connect();
        document.querySelector(".kg-section").scrollIntoView({ behavior: "smooth", block: "start" });
      } else if (typeof WS !== "undefined") {
        WS.openPaths(a, b);
      } else {
        KG_UI.mode = "action";
        KG_UI.playbook = "connect";
        KG_UI.connectFrom = a;
        KG_UI.connectTo = b;
        if (GV_ACTION_HOST) GV_ACTION_HOST.hidden = false;
        if (GV_FREE_HOST) GV_FREE_HOST.hidden = true;
        renderActionFlow();
      }
      return;
    }
  }

  const h = params.get("e");
  if (!h) return;
  const ent = parseEnt(h);
  if (ent) {
    if (!preferFree && ws !== "canvas" && typeof WS !== "undefined") {
      WS.openDossier(ent.kind, ent.key);
    } else if (ent.kind !== "attack") {
      if (typeof WS !== "undefined") WS.setTab("canvas", { updateHash: false });
      routeToEntity(ent.kind, ent.key, { preferFree });
      document.querySelector(".kg-section").scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }
}

function openEntityScopeInGraph(scope) {
  const ents = (scope && scope.mode === "entities" && Array.isArray(scope.entities))
    ? scope.entities.filter((e) => e && e.kind && e.key)
    : [];
  if (typeof WS !== "undefined") WS.setTab("canvas", { updateHash: true });
  if (ents.length && ents[0].kind !== "attack" && typeof routeToEntity === "function") {
    routeToEntity(ents[0].kind, ents[0].key);
  }
  renderLensDock({ mode: "entities", entities: ents.map((e) => ({ kind: e.kind, key: e.key })) });
}

async function main() {
  document.body.classList.add("loading");
  try {
    const get = async (f, optional) => { const r = await fetch(CFG.data + f); if (!r.ok) { if (optional) return null; throw new Error(`${f}: ${r.status}`); } return r.json(); };
    const [attacks, meta, ent, entClaims, world] = await Promise.all([
      get("attacks.json"), get("meta.json"), get("entities.json", true), get("claims/entities.json", true),
      fetch("world.json").then((r) => (r.ok ? r.json() : null)).catch(() => null),
    ]);
    if (typeof Charts !== "undefined") Charts.setWorld(world);
    D = { rows: decodeRows(attacks), dict: attacks.dict, meta, ent: ent || {}, entClaims: entClaims || null };
    D.victims = new Map();  // name → its logo and best evidence grade, for the victim rows
    for (const r of D.rows) {
      for (const f of ["source_kinds", "vulns", "vulns_inferred", "later_reported", "groups", "techniques", "types", "campaigns", "entry", "ai_roles", "disputed"]) if (!r[f]) r[f] = [];
      if (!r.named) continue;
      const v = D.victims.get(r.victim) || D.victims.set(r.victim, { logo: null, grade: null }).get(r.victim);
      v.logo = v.logo || r.logo;
      if (r.victim_grade && (!v.grade || GRADES.indexOf(r.victim_grade) < GRADES.indexOf(v.grade))) v.grade = r.victim_grade;
    }
  } catch (e) {
    $("meta").textContent = "The data could not be loaded: " + e.message;
    document.body.classList.remove("loading");
    return;
  }
  const m = D.meta;
  if (CFG.notice) $("meta").before(el("p", { class: "notice", text: CFG.notice }));
  $("meta").textContent = `${fmt.format(m.attacks)} attacks from ${m.first_date || "?"} to ${m.last_date || "?"}. Updated ${m.generated.slice(0, 10)}.`;
  if (CFG.sparql) {
    $("sparql-link").href = CFG.sparql;
    SpaceWake.initNav("sparql-link");
  } else {
    $("sparql-link").remove();
  }
  setupFilters();
  const initialSel = topSelection();
  D.ent = KG.build(D.ent, initialSel, D.entClaims).ent;
  if (typeof WS !== "undefined") WS.init(D, topSelection, { onOpenEntityScope: openEntityScopeInGraph });
  drawClaims();
  update();
  fromHash();
  addEventListener("hashchange", fromHash);
  $("detail-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { if (!$("pop").hidden) closePop(); else if (!$("detail").hidden) closeDetail(); return; }
    if ((e.ctrlKey || e.metaKey) && GVIEW && KG_UI.mode === "free") {
      const panel = $("panel-ws-canvas");
      const tag = document.activeElement && document.activeElement.tagName;
      if (panel && !panel.hidden && !["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
        const k = (e.key || "").toLowerCase();
        if (k === "z" && !e.shiftKey) { e.preventDefault(); GVIEW.undo(); drawList(); }
        else if ((k === "z" && e.shiftKey) || k === "y") { e.preventDefault(); GVIEW.redo(); drawList(); }
      }
    }
  });
  document.addEventListener("click", (e) => { if (!$("pop").hidden && !$("pop").contains(e.target) && !e.target.closest(".mm-node")) closePop(); });
  document.body.classList.remove("loading");
}
main();
