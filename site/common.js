// Shared by the dashboard (app.js) and the explorer (explore.js): settings, DOM and number helpers, the
// tooltip, tables, bar and heatmap charts, regions, static claim provenance loaders, and Hugging Face Space
// status/wake-up controls. Every name comes from data: it is inserted with textContent, never as HTML.
"use strict";

const CFG = Object.assign({ data: "data/", sparql: "/sparql", ask: "/api/ask", me: "/api/me", login: "/login" }, window.CYBERKG || {});
const $ = (id) => document.getElementById(id);
const GRADES = ["confirmed", "attributed", "claimed", "speculative", "inferred"];
const NS = "http://www.w3.org/2000/svg";
const fmt = new Intl.NumberFormat("en");
const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const countryNames = (() => { try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch { return null; } })();

function el(tag, attrs = {}, ...kids) {
  const e = tag.startsWith("svg:") ? document.createElementNS(NS, tag.slice(4)) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "text") e.textContent = v;
    else if (k === "class") e.setAttribute("class", v);
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}

const country = (c) => (c && countryNames ? countryNames.of(c) || c : c || "unknown");
// ADR 0038: the evidence filter starts at "claimed or better" (leak-site claims included, marked "claimed")
const DEFAULT_GRADE = "claimed";
const pct = (a, b) => (b ? Math.round((100 * a) / b) + "%" : "–");
const median = (xs) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const days = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 864e5);
function currentMonthKey(meta) {
  const override = globalThis.CYBERKG_NOW || (typeof window !== "undefined" && window.CYBERKG_NOW);
  const nowSrc = override ? new Date(override) : new Date();
  const nowMonth = Number.isNaN(nowSrc.getTime()) ? "" : nowSrc.toISOString().slice(0, 7);
  const genMonth = meta && meta.generated ? String(meta.generated).slice(0, 7) : "";
  const lastMonth = meta && meta.last_date ? String(meta.last_date).slice(0, 7) : "";
  return [nowMonth, genMonth, lastMonth].filter((m) => /^\d{4}-\d{2}$/.test(m)).sort().pop() || "9999-12";
}
function countBy(rows, key, many = false) {
  const m = new Map();
  for (const r of rows) for (const k of many ? r[key] : [r[key]]) if (k != null && k !== "") m.set(k, (m.get(k) || 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
}

// tooltip: values lead, labels follow
const tip = $("tip");
function showTip(evt, value, label, extra) {
  tip.replaceChildren(el("strong", { text: value }), el("span", { class: "k", text: label }), ...(extra ? [el("br"), el("span", { class: "k", text: extra })] : []));
  tip.hidden = false;
  const r = evt.target.getBoundingClientRect ? evt.target.getBoundingClientRect() : null;
  const x = evt.clientX ?? (r ? r.right : 0), y = evt.clientY ?? (r ? r.top : 0);
  tip.style.left = Math.min(x + 14, innerWidth - 330) + "px";
  tip.style.top = Math.max(y - 10, 4) + "px";
}
const hideTip = () => { tip.hidden = true; };
function hover(g, value, label, extra) {
  g.setAttribute("tabindex", "0");
  g.setAttribute("aria-label", `${label}: ${value}`);
  g.addEventListener("pointermove", (e) => showTip(e, value, label, extra));
  g.addEventListener("pointerleave", hideTip);
  g.addEventListener("focus", (e) => showTip(e, value, label, extra));
  g.addEventListener("blur", hideTip);
}

// a figure: title, subtitle, chart, and its table view
function card(id, title, sub, draw, table, note) {
  const fig = $(id);
  if (!fig) return;
  const body = el("div");
  let showTable = false;
  const btn = el("button", { type: "button", class: "toggle", "aria-pressed": "false", text: "Table" });
  const render = () => {
    body.replaceChildren();
    if (showTable) body.append(tableView(table()));
    else draw(body);
  };
  btn.addEventListener("click", () => { showTable = !showTable; btn.textContent = showTable ? "Chart" : "Table"; btn.setAttribute("aria-pressed", String(showTable)); render(); });
  fig.replaceChildren(...[el("div", { class: "head" }, el("div", {}, el("h3", { text: title }), sub ? el("p", { class: "sub", text: sub }) : null), table ? btn : null), body,
    note ? el("p", { class: "note", text: note }) : null].filter(Boolean));
  render();
}
function tableView({ head, rows, numeric = [] }) {
  if (!rows.length) return el("p", { class: "empty", text: "Nothing in the current selection." });
  return el("div", { class: "tablewrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: numeric.includes(i) ? "n" : null, text: h })))),
    el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c, i) => c instanceof Node ? el("td", { class: numeric.includes(i) ? "n" : null }, c)
      : el("td", { class: numeric.includes(i) ? "n" : null, text: c ?? "–" })))))));
}
const empty = (body, text = "Nothing in the current selection.") => body.append(el("p", { class: "empty", text }));

// ------------------------------------------------------------------ charts

// a clean axis for counts: whole-number ticks, about five intervals
function axis(v) {
  const raw = Math.max(v, 1) / 5, p = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 2.5, 5, 10].map((m) => m * p).find((s) => s >= raw && Number.isInteger(s)) || 10 * p);
  return { max: Math.ceil(Math.max(v, 1) / step) * step, step };
}

// ranked horizontal bars, one hue; value at the tip
function bars(body, items, { labelWidth = 170, onClick } = {}) {
  if (!items.length) return empty(body);
  const W = Math.max(body.clientWidth || 520, 320), rowH = 26, H = items.length * rowH + 22;
  const { max, step } = axis(Math.max(...items.map((d) => d.value)));
  const x0 = labelWidth, x1 = W - 56, sx = (v) => x0 + ((x1 - x0) * v) / max;
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": items.map((d) => `${d.label} ${d.value}`).join("; ") });
  for (let v = 0; v <= max; v += step) {
    const x = sx(v);
    svg.append(el("svg:line", { class: "gridline", x1: x, x2: x, y1: 0, y2: H - 18 }), el("svg:text", { x, y: H - 4, "text-anchor": "middle", text: compact.format(v) }));
  }
  items.forEach((d, i) => {
    const y = i * rowH, w = Math.max(sx(d.value) - x0, 1), h = Math.min(16, rowH - 8);
    const g = el("svg:g", { class: "mark" });
    const room = Math.floor((labelWidth - 12) / 6.6);
    const label = d.label.length > room ? d.label.slice(0, room - 1) + "…" : d.label;
    g.append(
      el("svg:rect", { class: "hit", x: 0, y, width: W, height: rowH }),
      el("svg:text", { class: "lab", x: x0 - 8, y: y + rowH / 2 + 4, "text-anchor": "end", text: label }),
      el("svg:path", { class: "bar", d: roundRight(x0, y + (rowH - h) / 2, w, h, 4) }),
      el("svg:text", { class: "val", x: x0 + w + 6, y: y + rowH / 2 + 4, text: fmt.format(d.value) }));
    hover(g, fmt.format(d.value) + (d.unit ? " " + d.unit : ""), d.label, d.extra);
    if (onClick) {
      g.setAttribute("tabindex", "0");
      g.setAttribute("role", "button");
      g.style.cursor = "pointer";
      g.addEventListener("click", () => onClick(d));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { if (e.key === " ") e.preventDefault(); onClick(d); } });
    }
    svg.append(g);
  });
  svg.append(el("svg:line", { class: "axis", x1: x0, x2: x0, y1: 0, y2: H - 18 }));
  body.append(svg);
}
function roundRight(x, y, w, h, r) { r = Math.min(r, w, h / 2); return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`; }
function roundTop(x, y, w, h, r) { r = Math.min(r, w / 2, h); return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`; }

// heatmap: sequential, one hue, with a scale legend
function heatmap(body, rowKeys, colKeys, value, rowLabel, colLabel, onCellClick, ariaLabel = "Attacks by group and sector") {
  if (!rowKeys.length || !colKeys.length) return empty(body);
  const W = Math.max(body.clientWidth || 900, 320), left = 170, top = 70, ch = 22;
  const cw = Math.min(56, (W - left - 8) / colKeys.length), H = top + rowKeys.length * ch + 4;
  let max = 0;
  for (const r of rowKeys) for (const c of colKeys) max = Math.max(max, value(r, c));
  const step = (v) => (v ? Math.min(7, 1 + Math.floor((6 * v) / Math.max(max, 1))) : 0);
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": ariaLabel });
  colKeys.forEach((c, j) => svg.append(el("svg:text", { class: "lab", transform: `translate(${left + j * cw + cw / 2},${top - 6}) rotate(-40)`, text: colLabel(c).slice(0, 18) })));
  rowKeys.forEach((r, i) => {
    svg.append(el("svg:text", { class: "lab", x: left - 8, y: top + i * ch + ch / 2 + 4, "text-anchor": "end", text: rowLabel(r).slice(0, 26) }));
    colKeys.forEach((c, j) => {
      const v = value(r, c), g = el("svg:g", { class: "mark" });
      g.append(el("svg:rect", { class: "cell", x: left + j * cw, y: top + i * ch, width: cw, height: ch, rx: 3,
        style: `fill: ${v ? `var(--seq-${step(v)})` : "var(--grid)"}` }));
      hover(g, fmt.format(v) + " attacks", `${rowLabel(r)} · ${colLabel(c)}`);
      if (onCellClick) {
        g.setAttribute("tabindex", "0");
        g.setAttribute("role", "button");
        g.style.cursor = "pointer";
        g.addEventListener("click", () => onCellClick(r, c));
        g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { if (e.key === " ") e.preventDefault(); onCellClick(r, c); } });
      }
      svg.append(g);
    });
  });
  body.append(svg, el("div", { class: "scale" }, "Fewer", ...[1, 2, 3, 4, 5, 6, 7].map((s) => el("span", { class: "sw", style: `background: var(--seq-${s})` })), "More",
    el("span", { text: ` (darkest = ${fmt.format(max)})` })));
}

// Regions (UN M49 groupings, as used by most attack trackers). Europe also counts Cyprus, Turkey and the three
// South Caucasus states; Iran counts with the Middle East. Antarctica and uninhabited territories have no region.
const REGION_NAMES = { europe: "Europe", "north-america": "North America", "latin-america": "Latin America",
  "asia-pacific": "Asia-Pacific", "middle-east-africa": "Middle East and Africa" };
const REGION = Object.fromEntries(Object.entries({
  europe: "AD AL AM AT AX AZ BA BE BG BY CH CY CZ DE DK EE ES FI FO FR GB GE GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM TR UA VA XK",
  "north-america": "BM CA GL PM US",
  "latin-america": "AG AI AR AW BB BL BO BQ BR BS BZ CL CO CR CU CW DM DO EC FK GD GF GP GT GY HN HT JM KN KY LC MF MQ MS MX NI PA PE PR PY SR SV SX TC TT UY VC VE VG VI",
  "asia-pacific": "AF AS AU BD BN BT CC CK CN CX FJ FM GU HK ID IN IO JP KG KH KI KP KR KZ LA LK MH MM MN MO MP MV MY NC NF NP NR NU NZ PF PG PH PK PN PW SB SG TH TJ TK TL TM TO TV TW UM UZ VN VU WF WS",
  "middle-east-africa": "AE AO BF BH BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW IL IQ IR JO KE KM KW LB LR LS LY MA MG ML MR MU MW MZ NA NE NG OM PS QA RE RW SA SC SD SH SL SN SO SS ST SY SZ TD TG TN TZ UG YE YT ZA ZM ZW",
}).flatMap(([region, codes]) => codes.split(" ").map((c) => [c, region])));

function debounce(f, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; }

function logoUrl(path) { return /^logos\/(?:[0-9a-f]{2}\/)?[\w.-]+$/.test(path) ? (CFG.logos || "") + path : ""; }

async function sparql(query) {
  const r = await fetch(CFG.sparql, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/sparql-results+json" }, body: new URLSearchParams({ query }) });
  if (!r.ok) throw new Error(`SPARQL ${r.status}`);
  return (await r.json()).results.bindings.map((b) => Object.fromEntries(Object.entries(b).map(([k, v]) => [k, v.value])));
}

// attacks.json, format 2 (views.encode): column by column; few-valued columns as indexes into their values
function decodeRows(a) {
  const cols = Object.entries(a.columns).map(([c, e]) => [c,
    "c" in e ? () => e.c : "v" in e ? (k) => e.v[e.i[k]] : e.prefix ? (k) => e.prefix + e.a[k] : (k) => e.a[k]]);
  return Array.from({ length: a.n }, (_, k) => Object.fromEntries(cols.map(([c, f]) => [c, f(k)])));
}

// a name that only the attackers give is marked as their claim (ADR 0035)
function claimedMark(r) {
  return r.named && r.victim_grade !== "confirmed" && r.victim_grade !== "attributed"
    ? el("span", { class: "claimed", title: "Claimed by the attackers, not confirmed", text: "claimed" }) : null;
}

// ------------------------------------------------------------------ static claim provenance

const _CLAIM_SHARD_CACHE = new Map();
let _ENTITY_CLAIMS_CACHE = undefined;

// Deterministic 2-hex shard key (FNV-1a 32-bit mod shards), matching src/cyberkg/views.py
function claimShard(shortId, shards) {
  let h = 2166136261 >>> 0;
  for (const b of new TextEncoder().encode(shortId)) h = Math.imul(h ^ b, 16777619) >>> 0;
  return (h % shards).toString(16).padStart(2, "0");
}

function _unpackClaim(c, sources) {
  const s = (sources && sources[c.s]) || {};
  return {
    p: c.p, o: c.o, oname: c.oname || null, grade: c.g, speaker: c.sp || null,
    srcname: s.name || c.s, url: c.r || s.url || null, quote: c.q || null, date: c.d || null, rule: c.rule || null,
  };
}

async function loadStaticAttackClaims(shortId, meta) {
  const m = meta || (typeof DATA !== "undefined" && DATA && DATA.meta) || (typeof D !== "undefined" && D && D.meta);
  const n = m && m.claim_shards;
  if (!n) return null;
  const sh = claimShard(shortId, n);
  if (!_CLAIM_SHARD_CACHE.has(sh)) {
    const r = await fetch(`${CFG.data}claims/${sh}.json`);
    if (!r.ok) return null;
    _CLAIM_SHARD_CACHE.set(sh, await r.json());
  }
  const shard = _CLAIM_SHARD_CACHE.get(sh);
  const items = (shard.attacks && shard.attacks[shortId]) || [];
  return items.map((c) => _unpackClaim(c, shard.sources));
}

// Maps display relationship verbs from KG.VERB to ontology predicates stored in claims/entities.json
const _REL_PREDS = {
  exploits: ["exploits"],
  exploited: ["exploits"],
  uses: ["usesTechnique", "usesSoftware"],
  "attributed to": ["attributedTo"],
  "affects package": ["affectsPackage"],
  "rebrand of": ["rebrandOf"],
  "succeeded by": ["rebrandOf"],
};

async function loadStaticEntityClaims(subjectKey, objectKey, relVerb) {
  if (_ENTITY_CLAIMS_CACHE === undefined) {
    try {
      const r = await fetch(`${CFG.data}claims/entities.json`);
      _ENTITY_CLAIMS_CACHE = r.ok ? await r.json() : null;
    } catch {
      _ENTITY_CLAIMS_CACHE = null;
    }
  }
  if (!_ENTITY_CLAIMS_CACHE) return null;
  const ent = _ENTITY_CLAIMS_CACHE.entities || {};
  const sources = _ENTITY_CLAIMS_CACHE.sources || {};
  const allowed = relVerb && _REL_PREDS[relVerb.replace(/^←\s*/, "")] ? new Set(_REL_PREDS[relVerb.replace(/^←\s*/, "")]) : null;
  const collect = (subj, obj) => (ent[subj] || [])
    .filter((c) => (!obj || c.o === obj) && (!allowed || allowed.has(c.p)))
    .map((c) => _unpackClaim(c, sources));
  let hits = collect(subjectKey, objectKey);
  if (objectKey && !hits.length) hits = collect(objectKey, subjectKey);
  if (objectKey && !hits.length && allowed) {
    // Relax predicate filter in case predicate name differs slightly
    hits = (ent[subjectKey] || []).filter((c) => c.o === objectKey).map((c) => _unpackClaim(c, sources));
    if (!hits.length) hits = (ent[objectKey] || []).filter((c) => c.o === subjectKey).map((c) => _unpackClaim(c, sources));
  }
  return hits;
}

function renderClaimEntry(c) {
  const g = (c.grade || "").split("/").pop() || "claimed";
  const src = c.url && /^https?:\/\//.test(c.url)
    ? el("a", { href: c.url, rel: "noopener nofollow", target: "_blank", text: c.srcname || c.url })
    : el("span", { text: c.srcname || "source withheld" });
  const parts = [
    el("span", { class: "grade " + g, text: g }),
    " ",
    c.speaker ? el("span", { class: "claim-meta", text: c.speaker.split("/").pop() + " · " }) : null,
    c.rule ? el("span", { class: "claim-rule", text: `rule: ${c.rule}` }) : null,
    c.rule ? " · " : null,
    src,
    c.date ? el("span", { class: "claim-meta", text: ` (retrieved ${c.date.slice(0, 10)})` }) : null,
  ].filter(Boolean);
  return el("div", { class: "claim-entry" },
    el("div", { class: "claim-line" }, ...parts),
    c.quote ? el("p", { class: "q", text: "“" + c.quote + "”" }) : null);
}

async function renderAttackClaims(host, r, { dict = {}, meta = {} } = {}) {
  host.replaceChildren(el("p", { class: "note", text: "Loading claim provenance…" }));
  let rows = null;
  try { rows = await loadStaticAttackClaims(r.id, meta); } catch { rows = null; }
  if (!rows) {
    const iri = (meta.id_base || "") + r.id;
    if (!iri || !/^[\w:/.#-]+$/.test(iri)) {
      host.replaceChildren(el("p", { class: "note", text: "No claim provenance available for this attack." }));
      return;
    }
    const q = `PREFIX cy: <${meta.id_base.replace(/id\/$/, "ns#")}> PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?p ?o ?oname ?grade ?speaker ?src ?srcname ?url ?quote ?date WHERE {
  GRAPH ?c { <${iri}> ?p ?o } ?c cy:evidenceGrade ?grade ; cy:source ?src .
  OPTIONAL { ?c cy:speaker ?speaker } OPTIONAL { ?c cy:quote ?quote } OPTIONAL { ?o rdfs:label|cy:nameMentioned ?oname }
  OPTIONAL { ?src rdfs:label ?srcname } OPTIONAL { ?src cy:url ?url } OPTIONAL { ?c cy:retrieved ?date }
} LIMIT 300`;
    try {
      if (!CFG.sparql) throw new Error("no endpoint");
      rows = await sparql(q);
    } catch {
      const wakeBtn = SpaceWake.info() ? SpaceWake.wakeButton({
        label: "Wake live query engine to load claims",
        onReady: () => renderAttackClaims(host, r, { dict, meta }),
      }) : null;
      host.replaceChildren(...[
        el("p", { class: "note", text: "Static claim shards are not available for this build and the live SPARQL endpoint is asleep or unreachable." }),
        wakeBtn,
      ].filter(Boolean));
      return;
    }
  }
  const byFact = new Map();
  const vocabBase = meta.vocab_base || "";
  for (const x of rows) {
    const p = (x.p || "").split(/[#/]/).pop();
    const rawO = x.o || "";
    const vocabKey = vocabBase && rawO.startsWith(vocabBase) ? rawO.slice(vocabBase.length) : rawO;
    const o = x.oname
      || (rawO.includes("/anon/") || rawO.startsWith("anon/") ? "not named (only suspected, or the name may be a person's)"
      : (dict[vocabKey] && dict[vocabKey].name) || (dict[rawO] && dict[rawO].name) || rawO.split("/").pop());
    const key = p + "|" + o;
    (byFact.get(key) || byFact.set(key, { p, o, claims: [] }).get(key)).claims.push(x);
  }
  if (!byFact.size) {
    host.replaceChildren(el("p", { class: "note", text: "No claims found for this attack." }));
    return;
  }
  const byPred = new Map();
  for (const f of byFact.values()) {
    (byPred.get(f.p) || byPred.set(f.p, []).get(f.p)).push(f);
  }
  const sections = [];
  for (const [p, items] of byPred.entries()) {
    if (items.length >= 2 && ["attackDate", "recordsLeaked", "ransomDemandedUSD", "attackedBy", "directedBy"].includes(p)) {
      sections.push(el("div", { class: "claim claim-disputed" },
        el("strong", { text: `Competing claims across sources · ${p} (${items.length} values)` }),
        ...items.map((f) => el("div", { class: "claim" }, el("strong", { text: `${f.p}: ${f.o}` }), ...f.claims.map(renderClaimEntry)))));
    } else {
      for (const f of items) {
        sections.push(el("div", { class: "claim" }, el("strong", { text: `${f.p}: ${f.o}` }), ...f.claims.map(renderClaimEntry)));
      }
    }
  }
  host.replaceChildren(...sections);
}

// ------------------------------------------------------------------ Hugging Face Space status & wake-up

const SpaceWake = (() => {
  let state = "unknown";   // "unknown" | "running" | "asleep" | "waking"
  let stage = "";
  let elapsed = 0;
  let pollTimer = null;
  let startedAt = 0;
  const listeners = new Set();
  const readyCallbacks = [];

  function info() {
    const raw = CFG.askPage || CFG.sparql || "";
    if (!/^https?:\/\//i.test(raw)) return null;
    try {
      const u = new URL(raw);
      if (typeof location !== "undefined" && u.origin === location.origin) return null;
      const m = u.hostname.match(/^([^-]+)-(.+)\.hf\.space$/i);
      const api = CFG.spaceApi || (m ? `https://huggingface.co/api/spaces/${m[1]}/${m[2]}` : null);
      return {
        origin: u.origin,
        api,
        repo: m ? `${m[1]}/${m[2]}` : u.hostname,
        sparql: CFG.sparql || `${u.origin}/sparql`,
        askPage: CFG.askPage || `${u.origin}/#ask`,
      };
    } catch { return null; }
  }

  function notify() {
    const snap = { state, stage, elapsed };
    for (const entry of [...listeners]) {
      if (entry.el) {
        if (entry.el.isConnected) entry.seen = true;
        else if (entry.seen) { listeners.delete(entry); continue; }
      }
      try { entry.fn(snap); } catch { /* ignore listener errors */ }
    }
  }

  function _stageToState(st) {
    if (st === "RUNNING") return "running";
    if (st === "BUILDING" || st === "APP_STARTING" || st === "RUNNING_BUILDING") return "waking";
    return "asleep";
  }

  function _flushReady() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    while (readyCallbacks.length) {
      const cb = readyCallbacks.shift();
      try { cb(); } catch { /* ignore */ }
    }
  }

  async function check() {
    const sp = info();
    if (!sp) return { state: "running", stage: "RUNNING", elapsed: 0 };
    if (!sp.api) {
      state = state === "waking" ? "waking" : "asleep";
      notify();
      return { state, stage, elapsed };
    }
    try {
      const r = await fetch(sp.api, { cache: "no-store" });
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      stage = (d.runtime && d.runtime.stage) || "";
      const next = _stageToState(stage);
      if (state === "waking" && next === "asleep" && elapsed < 25) {
        // Space API can take a few seconds to transition from SLEEPING to APP_STARTING after wake fetch
      } else {
        state = next;
      }
      if (state === "running") _flushReady();
    } catch {
      if (state !== "waking") { state = "asleep"; stage = "UNREACHABLE"; }
    }
    notify();
    return { state, stage, elapsed };
  }

  function wake({ onReady } = {}) {
    const sp = info();
    if (!sp) { if (onReady) onReady(); return; }
    if (state === "running") { if (onReady) onReady(); return; }
    if (onReady) readyCallbacks.push(onReady);
    if (state === "waking" && pollTimer) { notify(); return; }
    state = "waking";
    stage = stage && stage !== "SLEEPING" && stage !== "PAUSED" ? stage : "APP_STARTING";
    startedAt = Date.now();
    elapsed = 0;
    notify();
    // Ping the Space origin to trigger Hugging Face auto-wake
    try { fetch(sp.origin, { mode: "no-cors", cache: "no-store" }).catch(() => {}); } catch { /* ignore */ }
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      elapsed = Math.round((Date.now() - startedAt) / 1000);
      if (elapsed > 300) {
        clearInterval(pollTimer); pollTimer = null;
        state = "asleep"; stage = "TIMEOUT";
        notify();
        return;
      }
      await check();
    }, 5000);
  }

  function subscribe(fn, elOwner = null) {
    const entry = { fn, el: elOwner, seen: !!(elOwner && elOwner.isConnected) };
    listeners.add(entry);
    fn({ state, stage, elapsed });
    return () => listeners.delete(entry);
  }

  function labelFor({ state: s, stage: st, elapsed: sec }, compactMode = false) {
    if (s === "running") return "Awake";
    if (s === "waking") {
      const step = st === "BUILDING" ? "building" : st === "APP_STARTING" ? "starting" : "waking";
      return compactMode ? `Waking up…` : `Waking up (${step}${sec ? `, ${sec}s` : ""})…`;
    }
    if (s === "unknown") return compactMode ? "Checking…" : "Checking live engine…";
    return compactMode ? "Asleep — click to wake" : "Asleep — click to wake (~1–2 min)";
  }

  function statusPill({ compact: isCompact = false, onReady = null } = {}) {
    const dot = el("span", { class: "space-dot", "aria-hidden": "true" });
    const txt = el("span", { class: "space-label", text: labelFor({ state, stage, elapsed }, isCompact) });
    const btn = el("button", { type: "button", class: "space-pill is-" + state, title: "Live query engine status (Hugging Face Space)" }, dot, txt);
    const update = (snap) => {
      btn.className = "space-pill is-" + snap.state;
      txt.textContent = labelFor(snap, isCompact);
      btn.setAttribute("aria-busy", snap.state === "waking" ? "true" : "false");
    };
    subscribe(update, btn);
    btn.addEventListener("click", () => {
      if (state === "running") { if (onReady) onReady(); }
      else wake({ onReady });
    });
    return btn;
  }

  function wakeButton({ label = "Wake live query engine", onReady = null } = {}) {
    const btn = el("button", { type: "button", class: "btn-wake", text: label });
    subscribe((snap) => {
      if (snap.state === "running") {
        btn.textContent = "Live query engine is awake";
        btn.disabled = true;
      } else if (snap.state === "waking") {
        btn.textContent = labelFor(snap, false);
        btn.disabled = true;
      } else {
        btn.textContent = label;
        btn.disabled = false;
      }
    }, btn);
    btn.addEventListener("click", () => wake({ onReady }));
    return btn;
  }

  function initNav(linkId = "sparql-link") {
    const sp = info();
    const link = $(linkId);
    if (!sp || !link) return;
    const pill = statusPill({
      compact: true,
      onReady: () => { window.open(link.href, "_blank", "noopener"); },
    });
    link.after(pill);
    check();
  }

  return { info, check, wake, subscribe, labelFor, statusPill, wakeButton, initNav };
})();
