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
    const top = ordered ? [...rows].sort((a, b) => (a.key < b.key ? -1 : 1)).slice(-100) : [...rows].sort((a, b) => b.attacks - a.attacks).slice(0, 30);
    bars(body, top.map((g) => ({ label: dimName(S.row, g.key), value: g.attacks, unit: "attacks", key: g.key })),
      { labelWidth: 220, onClick: (d) => entity(S.row, d.key) });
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
  const tbody = el("tbody");
  for (const g of shown.slice(0, S.shown)) {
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
  const more = shown.length > S.shown ? el("button", { type: "button", class: "toggle", text: `Show ${Math.min(50, shown.length - S.shown)} more of ${fmt.format(shown.length - S.shown)}`,
    onclick: () => { S.shown += 50; drawView(sel); } }) : null;
  box.replaceChildren(el("div", { class: "explorer-tools" }, search, el("span", { class: "note", text: `${fmt.format(shown.length)} ${DIMS[S.row].plural}` })),
    el("div", { class: "tablewrap tall" }, el("table", { class: "data" }, el("thead", {}, el("tr", {}, th)), tbody)),
    ...[more, note, gap].filter(Boolean));
}

// rows × the first column's most frequent values; click a cell to see those attacks
function crossTable(sel, rows) {
  const c = S.cols[0], counts = new Map();
  for (const g of rows) for (const [k, v] of g.cols[0]) counts.set(k, (counts.get(k) || 0) + v);
  const keys = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => k);
  if (DIMS[c].order === "key") keys.sort();
  const shown = rows.slice(0, 40);
  let max = 0;
  for (const g of shown) for (const k of keys) max = Math.max(max, g.cols[0].get(k) || 0);
  const step = (v) => Math.min(7, 1 + Math.floor((6 * Math.sqrt(v)) / Math.sqrt(Math.max(max, 1))));  // square root: a few pairs dominate
  const table = el("table", { class: "data cross" },
    el("thead", {}, el("tr", {}, el("th", { text: `${DIMS[S.row].label} \\ ${DIMS[c].label}` }), keys.map((k) => el("th", { class: "n", text: dimName(c, k) })))),
    el("tbody", {}, shown.map((g) => el("tr", {}, el("th", { scope: "row", class: "rowhead", text: dimName(S.row, g.key), onclick: () => entity(S.row, g.key) }),
      keys.map((k) => {
        const v = g.cols[0].get(k) || 0;
        const td = el("td", { class: "n" + (v ? " cell" : ""), text: v ? fmt.format(v) : "", style: v ? `background: var(--seq-${step(v)}); color: ${step(v) >= 6 ? "#000" : "#fff"}` : null,
          title: v ? `${fmt.format(v)} attacks: ${dimName(S.row, g.key)} · ${dimName(c, k)}` : null });
        if (v) td.addEventListener("click", () => { S.narrow = [...S.narrow, { dim: S.row, key: g.key }, { dim: c, key: k }]; setRow("attack"); });
        return td;
      })))));
  return el("div", {}, el("div", { class: "tablewrap tall" }, table),
    el("p", { class: "note", text: `Attacks per pair; the ${keys.length} most frequent ${DIMS[c].plural} and the first ${shown.length} rows in the current order. Click a number to list those attacks.` }));
}

// victims: their logo and, when no source confirms them, the "claimed" mark (ADR 0035)
function labelCell(dim, key) {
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
const KG_KIND = { group: "group", technique: "technique", vuln: "vuln", possible: "vuln", vendor: "vendor", category: "category", ai_role: "ai_role" };

// Find attacks in the current selection associated with a graph entity, ranked with named & strongest evidence first
function attacksForEntity(kind, key) {
  const rows = topSelection();
  let matched = [];
  if (kind === "group") matched = rows.filter((r) => r.groups.includes(key));
  else if (kind === "vuln") matched = rows.filter((r) => r.vulns.includes(key) || r.vulns_inferred.includes(key));
  else if (kind === "ai_role") matched = rows.filter((r) => (r.ai_roles || []).includes(key));
  else if (kind === "technique") matched = rows.filter((r) => r.techniques.includes(key));
  else if (kind === "sector") matched = rows.filter((r) => r.sector === key);
  else if (kind === "country") matched = rows.filter((r) => r.country === key);
  else if (kind === "campaign") matched = rows.filter((r) => (r.campaigns || []).includes(key));
  else if (kind === "category") matched = rows.filter((r) => [...r.vulns, ...r.vulns_inferred].some((v) => (D.ent.vulns[v] || {}).category === key));
  else if (kind === "vendor") matched = rows.filter((r) => [...r.vulns, ...r.vulns_inferred].some((v) => (D.ent.vulns[v] || {}).vendor === key));
  else if (kind === "mcampaign") {
    const c = (D.ent.campaigns || {})[key] || {}, cves = new Set(Object.keys(c.cves || {})), grps = new Set(c.groups || []);
    matched = rows.filter((r) => (r.vulns.some((v) => cves.has(v)) || r.vulns_inferred.some((v) => cves.has(v))) && (!grps.size || r.groups.some((g) => grps.has(g))));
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

// ------------------------------------------------------------------ the knowledge graph, as a picture you grow

let GVIEW = null;
const PATH = { from: null, to: null };
function showInGraph(kind, key) {
  GVIEW.focus(kind, key);
  document.querySelector(".kg-section").scrollIntoView({ behavior: "smooth", block: "start" });
}
// a search box over the whole graph with a list of matches (arrow keys, Enter)
function kgPicker(placeholder, onPick) {
  const input = el("input", { type: "search", placeholder, autocomplete: "off", role: "combobox", "aria-expanded": "false", "aria-label": placeholder });
  const list = el("ul", { class: "kg-pick", role: "listbox", hidden: "" });
  let items = [], at = -1;
  const close = () => { list.hidden = true; input.setAttribute("aria-expanded", "false"); at = -1; };
  const pick = (x) => { input.value = KG.name(x.kind, x.key); close(); onPick(x); };
  const draw = () => list.replaceChildren(...items.map((x, i) => el("li", { role: "option", class: (i === at ? "on " : "") + `fam-${KG.FAMILY[x.kind]}`,
    "aria-selected": i === at ? "true" : "false", onmousedown: (e) => { e.preventDefault(); pick(x); } },
    el("span", { class: "glyph", text: KG.glyph(x.kind, x.key) }), el("span", { text: KG.name(x.kind, x.key) }), el("span", { class: "k", text: KG.KINDS[x.kind].label }))));
  input.addEventListener("input", () => {
    items = KG.search(input.value, 12); at = items.length ? 0 : -1; draw();
    list.hidden = !items.length; input.setAttribute("aria-expanded", String(!!items.length));
  });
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

function drawGraph() {
  GVIEW = new GraphView($("gv"), {
    onSelect: (kind, key, n) => graphPanel(kind, key, n),
    onSelectEdge: (link, nodeA, nodeB) => edgePanel(link, nodeA, nodeB),
    height: 620,
  });
  const start = kgPicker("Start from: a group, CVE, sector, technique, AI role, product…", (x) => { PATH.from = x; GVIEW.focus(x.kind, x.key); });
  const to = kgPicker("…and connect it to (optional)", (x) => { PATH.to = x; connect(); });
  const btn = (text, title, f) => el("button", { type: "button", class: "toggle", text, title, "aria-label": title, onclick: f });
  $("gv-tools").replaceChildren(start.box, to.box,
    el("span", { class: "gv-buttons" },
      btn("Back", "Undo the last step", () => { GVIEW.undo(); drawList(); }),
      btn("Fit", "Fit the picture to the frame", () => GVIEW.fit()),
      btn("+", "Zoom in", () => GVIEW.zoom(1.25)), btn("−", "Zoom out", () => GVIEW.zoom(0.8)),
      btn("Release", "Let pinned nodes move again", () => GVIEW.release())));
  PATH.inputs = { start: start.input, to: to.input };
  const fam = (f, glyphs) => el("span", { class: `lg fam-${f}` }, ...glyphs.split(" ").map((g) => el("span", { class: "glyph", text: g })), KG.FAMILIES[f]);
  $("gv-legend").replaceChildren(
    fam("threat", "G C"), fam("exposure", "CVE Pr"), fam("behaviour", "T Sw AI"), fam("defence", "M"), fam("context", "Se US"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8 }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "stated or attributed"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-claimed" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "claimed"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-speculative" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "only suspected"),
    el("span", { class: "lg" }, el("svg:svg", { width: 28, height: 8, class: "lg-inferred" }, el("svg:line", { class: "gv-edge", x1: 0, y1: 4, x2: 28, y2: 4 })), "inferred by a rule"),
    el("span", { class: "note", text: "Click a node or any link for provenance · double-click a node to open its links · drag to move and pin · ctrl + wheel to zoom" }));
  const sectors = KG.all("sector"), first = sectors.find(([k]) => k === "sector/healthcare") || sectors[0];
  if (first) { PATH.from = { kind: "sector", key: first[0] }; start.input.value = KG.name("sector", first[0]); GVIEW.focus("sector", first[0]); }
}

function syncGraph() {
  KG.build(D.ent, topSelection());
  if (!GVIEW) return;
  if (GVIEW.mode === "paths" && PATH.from && PATH.to) { connect(); return; }
  if (PATH.from) { GVIEW.focus(PATH.from.kind, PATH.from.key); return; }
  const sectors = KG.all("sector"), first = sectors.find(([k]) => k === "sector/healthcare") || sectors[0];
  if (first) {
    PATH.from = { kind: "sector", key: first[0] };
    if (PATH.inputs) PATH.inputs.start.value = KG.name("sector", first[0]);
    GVIEW.focus("sector", first[0]);
  } else {
    GVIEW.clear();
    graphPanel(null, null, null);
  }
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

// Supporting provenance for a clicked edge in the knowledge graph: loads static entity claims
// (views/claims/entities.json) and/or matching attacks (views/claims/<hh>.json), with graceful fallback.
async function edgePanel(link, nodeA, nodeB) {
  drawList();
  const panel = $("gv-panel");
  if (!link || !nodeA || !nodeB) return;

  const pill = (nd) => el("button", {
    type: "button",
    class: `tag fam-${KG.FAMILY[nd.kind]}`,
    onclick: () => GVIEW.select(nd.id),
  }, el("span", { class: "glyph", text: KG.glyph(nd.kind, nd.key) }), nd.label);

  const grade = link.grade || "stated";
  const provHost = el("div", { class: "edge-prov-host" }, el("p", { class: "note", text: "Loading supporting claims…" }));

  panel.replaceChildren(
    el("p", { class: "sub", text: "Link provenance" }),
    el("div", { class: "edge-header" }, pill(nodeA), el("span", { class: "edge-rel-pill", text: link.rel || "linked to" }), pill(nodeB)),
    el("p", { class: "edge-grade-row" },
      el("span", { class: "note", text: "Evidence grade: " }),
      el("span", { class: "grade " + (link.grade || "attributed"), text: grade })),
    provHost);

  const staticClaims = await loadStaticEntityClaims(nodeA.key, nodeB.key, link.rel);
  const parts = [];

  if (staticClaims && staticClaims.length) {
    parts.push(el("h4", { text: `Supporting claims (${fmt.format(staticClaims.length)})` }),
      ...staticClaims.slice(0, 20).map((c) => el("div", { class: "claim" }, renderClaimEntry(c))));
  }

  // Check if the edge is backed by attacks in the current selection (e.g. group ↔ sector/country/ai_role/vuln)
  const both = (k1, k2) => (nodeA.kind === k1 && nodeB.kind === k2) ? [nodeA.key, nodeB.key]
    : (nodeA.kind === k2 && nodeB.kind === k1) ? [nodeB.key, nodeA.key] : null;
  let backed = [];
  const gs = both("group", "sector"), gc = both("group", "country"), ga = both("group", "ai_role"), sa = both("sector", "ai_role"), gv = both("group", "vuln");
  if (gs) backed = attacksForEntity("group", gs[0]).filter((r) => r.sector === gs[1]);
  else if (gc) backed = attacksForEntity("group", gc[0]).filter((r) => r.country === gc[1]);
  else if (ga) backed = attacksForEntity("group", ga[0]).filter((r) => (r.ai_roles || []).includes(ga[1]));
  else if (sa) backed = attacksForEntity("sector", sa[0]).filter((r) => (r.ai_roles || []).includes(sa[1]));
  else if (gv) backed = attacksForEntity("group", gv[0]).filter((r) => r.vulns.includes(gv[1]) || r.vulns_inferred.includes(gv[1]));

  if (backed.length) {
    parts.push(notableAttacksBlock(backed, { limit: 6, title: "Attacks supporting this link" }));
  }

  // Graceful fallback when no static claim record matched (inferred rule, reference catalogue link, or shards not yet exported)
  if (!parts.length) {
    const inferredRule = (nodeA.kind === "category" || nodeB.kind === "category") ? "product-category" : null;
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
  if (!kind) {
    if (GVIEW.mode === "paths") return;
    return panel.replaceChildren(el("p", { class: "sub", text: "Nothing selected" }),
      el("p", { text: "Click a node to inspect it, or click any edge to read its supporting claims. Double-click a node, or use “Show its links”, to open its neighbours." }),
      el("h4", { text: "Or start from" }), el("div", { class: "kg-kinds" }, Object.entries(KG.KINDS).map(([k, d]) => {
        const top = KG.all(k)[0];
        return top ? el("button", { type: "button", class: `tag fam-${KG.FAMILY[k]}`, onclick: () => GVIEW.focus(k, top[0]) },
          el("span", { class: "glyph", text: KG.glyph(k, top[0]) }), `${d.label}: ${KG.name(k, top[0])}`) : null;
      })));
  }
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
      act("Start from here", () => { PATH.from = { kind, key }; PATH.inputs.start.value = KG.name(kind, key); GVIEW.focus(kind, key); }),
      PATH.from && gvId(PATH.from.kind, PATH.from.key) !== id ? act(`Connect to ${gvShort(KG.name(PATH.from.kind, PATH.from.key), 18)}`, () => { PATH.to = { kind, key }; PATH.inputs.to.value = KG.name(kind, key); connect(); }) : null,
      act("Hide", () => GVIEW.hide(id)),
      DIMS[kind] ? act("Its attacks in a table", () => { narrow(kind, key); document.querySelector("#builder").scrollIntoView({ behavior: "smooth" }); }) : null),
    notable,
    blocks.length ? el("p", { class: "note", text: "Its links. Pick one to add it to the picture." }) : null,
    linkLists(blocks, (b, k, g) => GVIEW.reveal(id, b.kind, k, KG.verb(b.title), g), 24)].filter(Boolean));
}

// the picture as a list of links, for keyboards, screen readers and copying
function drawList() {
  const rows = GVIEW.outline().filter(([a, l, b]) => a && b && !l.more);
  const nm = (n) => n.kind === "more" ? n.label : `${n.label} (${KG.KINDS[n.kind].label.toLowerCase()})`;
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
  source: (X, v) => `GRAPH ?s${v} { ?a ?sp${v} ?so${v} } ?s${v} cy:source/cy:sourceKind ${X} .`,
};
const LITERAL = new Set(["victim", "country", "region", "vendor", "year", "month"]);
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

async function main() {
  document.body.classList.add("loading");
  try {
    const get = async (f, optional) => { const r = await fetch(CFG.data + f); if (!r.ok) { if (optional) return null; throw new Error(`${f}: ${r.status}`); } return r.json(); };
    const [attacks, meta, ent] = await Promise.all([get("attacks.json"), get("meta.json"), get("entities.json", true)]);
    D = { rows: decodeRows(attacks), dict: attacks.dict, meta, ent: ent || {} };
    D.victims = new Map();  // name → its logo and best evidence grade, for the victim rows
    for (const r of D.rows) {
      for (const f of ["source_kinds", "vulns", "vulns_inferred", "later_reported", "groups", "techniques", "types", "campaigns", "entry", "ai_roles"]) if (!r[f]) r[f] = [];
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
  D.ent = KG.build(D.ent, topSelection()).ent;
  drawGraph();
  drawClaims();
  update();
  const fromHash = () => {
    const params = new URLSearchParams(location.hash.slice(1));
    const pathParam = params.get("path");
    if (pathParam && pathParam.includes("~")) {
      const [rawA, rawB] = pathParam.split("~");
      const ia = rawA.indexOf(":"), ib = rawB.indexOf(":");
      const a = { kind: rawA.slice(0, ia), key: rawA.slice(ia + 1) };
      const b = { kind: rawB.slice(0, ib), key: rawB.slice(ib + 1) };
      if (KG.KINDS[a.kind] && a.key && KG.KINDS[b.kind] && b.key) {
        PATH.from = a; PATH.to = b;
        PATH.inputs.start.value = KG.name(a.kind, a.key);
        PATH.inputs.to.value = KG.name(b.kind, b.key);
        connect();
        document.querySelector(".kg-section").scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
    }
    const h = params.get("e");
    if (!h) return;
    const i = h.indexOf(":"), kind = h.slice(0, i), key = h.slice(i + 1);
    if (KG.KINDS[kind] && key) { PATH.from = { kind, key }; PATH.inputs.start.value = KG.name(kind, key); showInGraph(kind, key); }
  };
  fromHash();
  addEventListener("hashchange", fromHash);
  $("detail-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { if (!$("pop").hidden) closePop(); else if (!$("detail").hidden) closeDetail(); } });
  document.addEventListener("click", (e) => { if (!$("pop").hidden && !$("pop").contains(e.target) && !e.target.closest(".mm-node")) closePop(); });
  document.body.classList.remove("loading");
}
main();
