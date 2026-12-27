// The dashboard: loads the prepared views (src/cyberkg/views.py), filters in the browser, draws plain SVG.
// Shared helpers are in common.js. Every name comes from data: it is inserted with textContent, never as HTML.
"use strict";

let DATA = null;      // {rows: [object], dict, campaigns, meta}
let WORLD = null;     // {viewBox, countries: {alpha-2: svg path}, other: [path]}, from site/world.json
let VIEW = [];        // filtered rows
let VIEW_ALL = [];    // the same filters at any evidence grade: the question sections compare grades themselves

// ------------------------------------------------------------------ helpers

const name = (key) => (key && DATA.dict[key] && DATA.dict[key].name) || (key ? key.split("/").pop() : "unknown");
function techLabel(k) { const d = DATA.dict[k]; return d ? (d.extra ? d.extra + " " : "") + (d.name || "") : k.split("/").pop(); }
function victimLabel(r) {
  if (r.named) return r.victim;
  const size = r.size ? name(r.size).toLowerCase() + " " : "";
  return `${size}${r.sector ? name(r.sector).toLowerCase() : "unknown-sector"} organisation, ${country(r.country)}`;
}

// ------------------------------------------------------------------ charts

// columns over time (one series); every column is its own hit target
function columns(body, items) {
  if (!items.length) return empty(body);
  const W = Math.max(body.clientWidth || 900, 320), H = 220, top = 10, bottom = 24, left = 44;
  const { max, step } = axis(Math.max(...items.map((d) => d.value)));
  const band = (W - left - 8) / items.length, bw = Math.max(1, Math.min(24, band - 2));
  const sy = (v) => top + (H - top - bottom) * (1 - v / max);
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "Attacks per month" });
  for (let v = 0; v <= max; v += step) {
    const y = sy(v);
    svg.append(el("svg:line", { class: v ? "gridline" : "axis", x1: left, x2: W - 8, y1: y, y2: y }), el("svg:text", { x: left - 6, y: y + 4, "text-anchor": "end", text: compact.format(v) }));
  }
  items.forEach((d, i) => {
    const x = left + i * band, g = el("svg:g", { class: "mark" });
    g.append(el("svg:rect", { class: "hit", x, y: top, width: band, height: H - top - bottom }));
    if (d.value) g.append(el("svg:path", { class: d.partial ? "bar partial" : "bar", d: roundTop(x + (band - bw) / 2, sy(d.value), bw, sy(0) - sy(d.value), Math.min(4, bw / 2)) }));
    hover(g, fmt.format(d.value) + " attacks", d.label);
    svg.append(g);
    if (d.tick) svg.append(el("svg:text", { x: x + band / 2, y: H - 6, "text-anchor": "middle", text: d.tick }));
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
      let b = null;  // each country's largest land mass only: France's frame is not stretched to French Guiana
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
      if (h / w > ratio) w = h / ratio; else h = w * ratio;  // keep the whole map's proportions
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
function apply() {
  const f = readFilters();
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
  const inSelection = DATA.rows.filter((r) => keep(r));  // every filter but the region: the tabs show these per region
  VIEW = f.region ? inSelection.filter((r) => REGION[r.country] === f.region) : inSelection;
  VIEW_ALL = DATA.rows.filter((r) => keep(r, true) && (!f.region || REGION[r.country] === f.region));
  const perRegion = new Map(countBy(inSelection.filter((r) => REGION[r.country]).map((r) => ({ region: REGION[r.country] })), "region"));
  for (const lab of $("f-region").querySelectorAll("label")) {
    const v = lab.querySelector("input").value, n = v ? perRegion.get(v) || 0 : inSelection.length;
    lab.querySelector(".n").textContent = fmt.format(n);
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
  for (const [v, t] of [["", "Whole world"], ...Object.entries(REGION_NAMES)]) {
    $("f-region").append(el("label", {}, el("input", { type: "radio", name: "region", value: v, checked: (q.get("region") || "") === v ? "" : null }),
      el("span", { class: "t", text: t }), el("span", { class: "n" })));
  }
  $("f-region").addEventListener("change", (e) => {  // a country outside the chosen region is cleared
    const c = $("f-country").value;
    if (e.target.value && c && REGION[c] !== e.target.value) $("f-country").value = "";
  });
  // ADR 0038: claimed or better by default, claims marked; readers narrow to confirmed themselves
  $("f-grade").value = q.has("grade") ? q.get("grade") : DEFAULT_GRADE;
  $("f-named").checked = q.get("named") === "1";
  $("filters").addEventListener("change", apply);
  $("f-group").addEventListener("input", debounce(apply, 250));
  $("filters").addEventListener("reset", () => setTimeout(() => {
    $("f-from").value = lo; $("f-to").value = hi; $("f-grade").value = DEFAULT_GRADE;
    $("f-region").querySelector("input[value='']").checked = true; apply();
  }));
  $("filters").addEventListener("submit", (e) => e.preventDefault());
}

// ------------------------------------------------------------------ the views

function renderAll() {
  const R = VIEW, n = R.length;
  // KPIs
  const named = R.filter((r) => r.named).length;
  const groups = new Set(R.flatMap((r) => r.groups)).size;
  const strong = R.filter((r) => r.victim_grade === "confirmed" || r.victim_grade === "attributed").length;
  const ai = R.filter((r) => r.ai_roles.length || r.ai_agents || r.swarm.length).length;
  const cveLinked = R.filter((r) => r.vulns.length || (r.vulns_inferred || []).length).length;
  const head = headline(R);
  $("kpis").replaceChildren(
    tile(head.label, fmt.format(head.value), head.sub, true),
    tile("Victim named", pct(named, n), `${fmt.format(named)} named; ${fmt.format(R.filter((r) => r.named && (r.victim_grade === "confirmed" || r.victim_grade === "attributed")).length)} of them confirmed or attributed`),
    tile("Victim confirmed or attributed", pct(strong, n), "the others are only claimed, mostly on leak sites"),
    tile("Attacker groups", fmt.format(groups), "after merging aliases and rebrands"),
    tile("AI involvement known", fmt.format(ai), `${pct(ai, n)} of attacks; unknown is not "no"`),
    tile("Linked to an exploited CVE", pct(cveLinked, n), `${fmt.format(R.filter((r) => r.vulns.length).length)} stated by a source, the rest possibly, through a group known to exploit it`));

  // Q1
  const months = new Map();
  for (const r of R) if (r.date) { const m = r.date.slice(0, 7); months.set(m, (months.get(m) || 0) + 1); }
  const f = readFilters(), series = [];
  for (let y = f.from; y <= f.to; y++) for (let m = 1; m <= 12; m++) {
    const key = `${y}-${String(m).padStart(2, "0")}`;
    if (y === f.to && key > (DATA.meta.last_date || "9999").slice(0, 7)) break;
    const partial = key === (DATA.meta.last_date || "").slice(0, 7);
    series.push({ label: monthName(key) + (partial ? ", so far" : ""), value: months.get(key) || 0, tick: m === 1 ? String(y) : null, key, partial });
  }
  const byCountry = new Map(countBy(R, "country"));
  card("c-map", "Where the victims are", "Attacks by the victim's country. Click a country to filter.",
    (b) => worldMap(b, byCountry, (code) => { $("f-country").value = code; apply(); }, f.region),
    () => ({ head: ["Country", "Attacks"], rows: [...byCountry].map(([k, v]) => [country(k), v]), numeric: [1] }),
    R.some((r) => !r.country) ? `${fmt.format(R.filter((r) => !r.country).length)} attacks (${pct(R.filter((r) => !r.country).length, n)}) have no known country and are not on the map.` : "Every attack in this selection has a known country.");

  card("c-month", "Attacks per month", "By date of attack; if unknown, by leak-site listing or disclosure date.",
    (b) => columns(b, series), () => ({ head: ["Month", "Attacks"], rows: series.map((d) => [d.key, d.value]), numeric: [1] }),
    `${pct(R.filter((r) => r.date_kind === "attack").length, n)} of these have a reported attack date. The last bar, in a darker shade, is the month so far; recent months fill in as reports arrive.`);

  const topGroups = countBy(R, "groups", true).slice(0, 12);
  card("c-groups", "Most active groups", "Attacks attributed or claimed, any evidence grade.",
    (b) => bars(b, topGroups.map(([k, v]) => ({ label: name(k), value: v, key: k })), { onClick: (d) => { $("f-group").value = d.label; apply(); } }),
    () => ({ head: ["Group", "Attacks"], rows: topGroups.map(([k, v]) => [name(k), v]), numeric: [1] }),
    `${pct(R.filter((r) => r.groups.length).length, n)} of attacks have a named group. Click a group to filter.`);

  const topCountries = countBy(R, "country").slice(0, 12);
  card("c-countries", "Most affected countries", "Country of the victim.",
    (b) => bars(b, topCountries.map(([k, v]) => ({ label: country(k), value: v, key: k })), { onClick: (d) => { $("f-country").value = d.key; apply(); } }),
    () => ({ head: ["Country", "Attacks"], rows: topCountries.map(([k, v]) => [country(k), v]), numeric: [1] }));

  const hg = topGroups.slice(0, 10).map(([k]) => k), hs = countBy(R, "sector").slice(0, 12).map(([k]) => k);
  const cell = new Map();
  for (const r of R) for (const g of r.groups) if (r.sector) cell.set(g + "|" + r.sector, (cell.get(g + "|" + r.sector) || 0) + 1);
  card("c-heat", "Which groups hit which sectors", "The ten most active groups in this selection, by sector of the victim.",
    (b) => heatmap(b, hg, hs, (g, s) => cell.get(g + "|" + s) || 0, name, name),
    () => ({ head: ["Group", ...hs.map(name)], rows: hg.map((g) => [name(g), ...hs.map((s) => cell.get(g + "|" + s) || 0)]), numeric: hs.map((_, i) => i + 1) }));

  questions(VIEW_ALL);

  // CQ9: proposed campaigns
  const inView = new Set(R.map((r) => r.id));
  const camps = DATA.campaigns.map((c) => ({ ...c, here: c.attacks.filter((a) => inView.has(a)).length })).filter((c) => c.here).slice(0, 50);
  card("c-campaigns", "Proposed campaigns", "Attacks linked by a rule: the same vulnerability and group within 30 days, or a shared supplier. Proposals for review, not reported facts.",
    (b) => camps.length ? b.append(tableView({ head: ["Campaign", "Attacks here", "All attacks", "Rule", "Evidence"],
      rows: camps.map((c) => [c.name || c.id, c.here, c.attacks.length, c.rules.join(", "), c.grade]), numeric: [1, 2] })) : empty(b, "No proposed campaign in this selection."),
    null);

  // Q4
  const techs = countBy(R, "techniques", true).slice(0, 15);
  const tf = $("f-type").value;
  card("c-techniques", "Most common techniques", tf ? `MITRE ATT&CK techniques in ${name(tf).toLowerCase()} attacks.` : "MITRE ATT&CK techniques; choose a type above to compare types.",
    (b) => bars(b, techs.map(([k, v]) => ({ label: techLabel(k), value: v })), { labelWidth: 230 }),
    () => ({ head: ["Technique", "Attacks"], rows: techs.map(([k, v]) => [techLabel(k), v]), numeric: [1] }),
    `${pct(R.filter((r) => r.techniques.length).length, n)} of attacks report a technique.`);
  const types = countBy(R, "types", true);
  card("c-types", "Types of attack", "An attack can have several types (ADR 0010).",
    (b) => bars(b, types.map(([k, v]) => ({ label: name(k), value: v, key: k })), { onClick: (d) => { $("f-type").value = d.key; apply(); } }),
    () => ({ head: ["Type", "Attacks"], rows: types.map(([k, v]) => [name(k), v]), numeric: [1] }));

  // Q5
  const fields = [["records", "Records leaked"], ["downtime_days", "Downtime"], ["ransom_usd", "Ransom demanded"], ["ransom_paid_usd", "Ransom paid"], ["disclosed", "Disclosure date"], ["techniques", "Technique"], ["groups", "Attacker group"]];
  const known = fields.map(([k, label]) => ({ label, value: R.filter((r) => Array.isArray(r[k]) ? r[k].length : r[k] != null).length, total: n }));
  card("c-known", "How much is known", "Share of attacks in this selection where each field is reported.",
    (b) => meters(b, known), () => ({ head: ["Field", "Known", "Of"], rows: known.map((d) => [d.label, d.value, d.total]), numeric: [1, 2] }),
    "Impact is rarely reported; the figures beside cover only the attacks where it is.");
  const bySector = countBy(R, "sector").slice(0, 12).map(([s, v]) => {
    const rs = R.filter((r) => r.sector === s), nums = (k) => rs.map((r) => r[k]).filter((x) => x != null);
    return [name(s), v, nums("records").length ? compact.format(nums("records").reduce((a, b) => a + b, 0)) : null,
      nums("downtime_days").length ? median(nums("downtime_days")) : null, nums("ransom_usd").length ? "$" + compact.format(median(nums("ransom_usd"))) : null,
      `${nums("records").length}/${nums("downtime_days").length}/${nums("ransom_usd").length}`];
  });
  card("c-impact", "Impact by sector", "Where reported. Known for: records / downtime / ransom.",
    (b) => b.append(tableView({ head: ["Sector", "Attacks", "Records leaked", "Median downtime (days)", "Median ransom", "Known for"], rows: bySector, numeric: [1, 2, 3, 4] })), null);

  // Q6
  const delays = new Map();
  for (const r of R) if (r.date_kind === "attack" && r.date && r.disclosed && r.country) {
    const d = days(r.date, r.disclosed);
    if (d >= 0) (delays.get(r.country) || delays.set(r.country, []).get(r.country)).push(d);
  }
  const delayRows = [...delays.entries()].filter(([, v]) => v.length >= 3).map(([c, v]) => ({ label: country(c), value: median(v), unit: "days (median)", extra: `${v.length} attacks`, n: v.length }))
    .sort((a, b) => b.value - a.value).slice(0, 20);
  card("c-delay", "Days from attack to public disclosure", "Median per country, where both dates are reported (countries with at least 3 such attacks).",
    (b) => bars(b, delayRows), () => ({ head: ["Country", "Median days", "Attacks"], rows: delayRows.map((d) => [d.label, d.value, d.n]), numeric: [1, 2] }),
    `Both dates are known for ${pct([...delays.values()].reduce((a, v) => a + v.length, 0), n)} of attacks.`);

  // Q7
  const aiRows = R.filter((r) => r.ai_roles.length || r.ai_agents || r.swarm.length).slice(0, 100);
  card("c-ai", "Attacks involving AI, LLMs or agents", "How AI was involved (weapon, unsanctioned agent, target or attack surface), agent count, human role, directing party and evidence strength (ADR 0044).",
    (b) => aiRows.length ? b.append(tableView({ head: ["Date", "Victim", "AI role", "Agents", "Human role", "Directed by", "Evidence"],
      rows: aiRows.map((r) => [r.date, victimLabel(r), r.ai_roles.map(name).join(", ") || "–", r.ai_agents ? name(r.ai_agents) : "–", r.human_role ? name(r.human_role) : "–", r.directed_by ? name(r.directed_by) : "–", r.ai_grade]) })) : empty(b, "No attack with AI involvement in this selection."),
    null, "AI roles keep attacker-side tools, unsanctioned agent escapes, attacks targeting AI systems and AI attack-surface compromises apart; secondary dataset records stay graded attributed until checked against primary reports.");

  explorer();
}

// the last full month of the selection and its change on the month before; the current month counts as "so far"
function monthName(key) { return new Date(key + "-01T00:00:00Z").toLocaleDateString("en", { month: "long", year: "numeric", timeZone: "UTC" }); }
function shiftMonth(key, by) { const d = new Date(key + "-01T00:00:00Z"); d.setUTCMonth(d.getUTCMonth() + by); return d.toISOString().slice(0, 7); }
function headline(R) {
  const f = readFilters(), latest = (DATA.meta.last_date || new Date().toISOString()).slice(0, 7);
  const current = f.to >= +latest.slice(0, 4) ? latest : null;  // a month still running
  const full = current ? shiftMonth(current, -1) : `${f.to}-12`, before = shiftMonth(full, -1);
  const count = (k) => R.filter((r) => r.date && r.date.startsWith(k)).length;
  const v = count(full), p = count(before);
  const change = p ? Math.round((100 * (v - p)) / p) : null;
  const prev = monthName(before).split(" ")[0];
  const parts = [change == null ? `none in ${prev}` : change ? `${change > 0 ? "up" : "down"} ${Math.abs(change)}% on ${prev}` : `as many as in ${prev}`];
  if (current) parts.push(`${fmt.format(count(current))} so far in ${monthName(current).split(" ")[0]}`);
  parts.push(`${fmt.format(R.length)} in this selection`);
  return { label: `Attacks in ${monthName(full)}, the last full month`, value: v, sub: parts.join(" · ") };
}

function tile(label, value, sub, hero) {
  return el("div", { class: "tile" + (hero ? " hero" : "") }, el("div", { class: "label", text: label }), el("div", { class: "value", text: value }), el("div", { class: "sub", text: sub }));
}

// ------------------------------------------------------------------ the competency questions (docs/competency-questions.md)

const kgLink = (kind, key, text) => el("a", { class: "kg", href: "explore.html#e=" + encodeURIComponent(kind + ":" + key), text: text || KG.name(kind, key) });
const linkList = (kind, keys, n = 3) => keys.length ? el("span", {}, ...keys.slice(0, n).flatMap((k, i) => [i ? ", " : "", kgLink(kind, k)]), keys.length > n ? ` +${keys.length - n}` : "") : "–";
const gradeNote = "This section counts attacks at every evidence grade, whatever the evidence filter says: it is about how the evidence compares.";
const INITIAL = "initial-access";
function bucketise(values, edges) {  // edges: [[label, test]]
  return edges.map(([label, test]) => ({ label, value: values.filter(test).length }));
}

const toExplorer = (kind, key) => { location.href = "explore.html#e=" + encodeURIComponent(kind + ":" + key); };
const clip = (t, n) => (t.length > n ? t.slice(0, n - 1) + "…" : t);
const clickable = (g, go) => { g.style.cursor = "pointer"; g.addEventListener("click", go); g.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); }); };

// a matrix, rows and columns ordered by their counts (a node-link picture of 8 × 12 links would be a hairball)
function matrix(body, rows, cols, rowN, colN, mapped) {
  if (!rows.length || !cols.length) return empty(body);
  const W = Math.max(body.clientWidth || 900, 600), labelW = 230, barW = 130, gx = labelW + barW + 12;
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

// parallel sets: every band is a whole path across the axes, so following one value keeps its paths intact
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
  const W = Math.max(body.clientWidth || 900, 600), top = 30, H = 460, gap = 8, bw = 10;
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

function questions(R) {
  const E = KG.ent, I = KG.idx, f = readFilters();
  if (!E || !Object.keys(E.vulns).length) {
    for (const id of ["c-patch", "c-category", "c-kevcat", "c-speed", "c-speed-year", "c-groups-in", "c-mitigations", "c-flow", "c-confirm", "c-confirm-delay", "c-confirm-groups", "c-mcampaigns"])
      $(id).replaceChildren(el("p", { class: "empty", text: "The reference data (entities.json) could not be loaded." }));
    return;
  }

  // CQ1, CQ3, CQ5: which exploited vulnerabilities are behind the attacks, in which products
  $("p-patch").replaceChildren(pathLine(["Attack", "attacked by", "Group", "exploits", "CVE", "affects", "Product", "category", "Product category"]),
    el("p", { class: "note", text: "A CVE is linked to an attack when a source says so (stated), or when the attack is by a group that a source says exploits it, dated from the CVE's publication to two years after (possibly; rule group-exploits-cve, graded inferred). " + gradeNote }));
  const stated = new Map(), possible = new Map();
  for (const r of R) {
    for (const v of r.vulns) stated.set(v, (stated.get(v) || 0) + 1);
    for (const v of r.vulns_inferred) possible.set(v, (possible.get(v) || 0) + 1);
  }
  const vrows = [...new Set([...stated.keys(), ...possible.keys()])].map((k) => {
    const v = E.vulns[k] || {}, by = [...(I.vulnBy.get(k) || new Map()).keys()].filter((x) => x.startsWith("group/"));
    by.sort((a, b) => (I.groupAttacks.get(b) || []).length - (I.groupAttacks.get(a) || []).length);
    return { k, v, by, s: stated.get(k) || 0, p: possible.get(k) || 0 };
  }).sort((a, b) => b.s + b.p - (a.s + a.p)).slice(0, 20);
  card("c-patch", "Exploited vulnerabilities behind the attacks in this selection", "Ranked by attacks linked to each CVE; click a CVE, group or category to follow it in the graph.",
    (b) => b.append(tableView({ head: ["CVE", "Product", "Category", "CVSS", "EPSS", "Ransomware (KEV)", "Exploited by", "Attacks: stated", "possibly"],
      rows: vrows.map((d) => [kgLink("vuln", d.k), [d.v.vendor, d.v.product].filter(Boolean).join(" ") || null,
        d.v.category ? kgLink("category", d.v.category) : null, d.v.cvss, d.v.epss != null ? (100 * d.v.epss).toFixed(0) + "%" : null,
        d.v.ransomware ? "yes" : d.v.kev ? "not known" : "not in KEV", linkList("group", d.by), d.s, d.p]), numeric: [3, 4, 7, 8] })),
    null, `${pct(R.filter((r) => r.vulns.length || r.vulns_inferred.length).length, R.length)} of attacks here are linked to a CVE; ${pct(R.filter((r) => r.vulns.length).length, R.length)} by a source's statement. EPSS: estimated chance of exploitation in the next 30 days.`);

  const byCat = new Map();
  for (const r of R) {
    const cats = new Set([...r.vulns, ...r.vulns_inferred].map((v) => (E.vulns[v] || {}).category).filter(Boolean));
    for (const c of cats) byCat.set(c, (byCat.get(c) || 0) + 1);
  }
  const catRows = [...byCat].sort((a, b) => b[1] - a[1]).slice(0, 12);
  card("c-category", "Ways in, by kind of product", "Attacks linked (stated or possibly) to a CVE in each kind of product.",
    (b) => bars(b, catRows.map(([k, v]) => ({ label: KG.name("category", k), value: v, key: k, extra: `${(I.catVulns.get(k) || new Map()).size} CVEs in this category` })), { labelWidth: 210, onClick: (d) => { location.href = "explore.html#e=" + encodeURIComponent("category:" + d.key); } }),
    () => ({ head: ["Product category", "Attacks"], rows: catRows.map(([k, v]) => [KG.name("category", k), v]), numeric: [1] }),
    "Product categories are set by a keyword rule on the vendor and product names (graded inferred).");

  const kev = Object.entries(E.vulns).filter(([, v]) => v.kev && +v.kev.slice(0, 4) >= f.from && +v.kev.slice(0, 4) <= f.to);
  const kevCat = new Map();
  for (const [, v] of kev) { const c = v.category || "product-category/other"; const x = kevCat.get(c) || kevCat.set(c, { n: 0, rw: 0 }).get(c); x.n++; if (v.ransomware) x.rw++; }
  const kevRows = [...kevCat].sort((a, b) => b[1].n - a[1].n).slice(0, 12);
  card("c-kevcat", "Exploited vulnerabilities by kind of product", `CVEs that CISA added to its catalogue of exploited vulnerabilities, ${f.from}–${f.to}.`,
    (b) => bars(b, kevRows.map(([k, x]) => ({ label: KG.name("category", k), value: x.n, key: k, extra: `${x.rw} known to be used by ransomware` })), { labelWidth: 210, onClick: (d) => { location.href = "explore.html#e=" + encodeURIComponent("category:" + d.key); } }),
    () => ({ head: ["Product category", "CVEs", "Used by ransomware"], rows: kevRows.map(([k, x]) => [KG.name("category", k), x.n, x.rw]), numeric: [1, 2] }),
    `${fmt.format(kev.length)} CVEs; ${pct(kev.filter(([, v]) => v.ransomware).length, kev.length)} known to be used in ransomware campaigns.`);

  // CQ1, CQ5 by sector: each attack path sector → group → product category, kept whole (parallel sets, not a Sankey)
  const paths = new Map();
  for (const r of R) {
    if (!r.sector) continue;
    const cats = new Set([...r.vulns, ...r.vulns_inferred].map((v) => (E.vulns[v] || {}).category).filter(Boolean));
    for (const g of r.groups) for (const c of cats) { const k = [r.sector, g, c].join("|"); paths.set(k, (paths.get(k) || 0) + 1); }
  }
  const triples = [...paths].map(([k, n]) => [...k.split("|"), n]);
  card("c-flow", "Who attacks which sector, and through what kind of product", "Each band is one path in the graph: victim sector → attacker group → category of a product with a CVE linked to the attack. Hover or focus a sector, group or category to follow its paths.",
    (b) => parallelSets(b, triples, [["sector", "Victim sector", 7], ["group", "Attacker group", 9], ["category", "Product category", 7]]),
    () => ({ head: ["Victim sector", "Attacker group", "Product category", "Attack paths"],
      rows: triples.sort((a, b) => b[3] - a[3]).slice(0, 60).map(([s, g, c, n]) => [name(s), name(g), KG.name("category", c), n]), numeric: [3] }),
    `Unit: attack paths. An attack by two groups, or linked to CVEs in two kinds of product, counts once on each path, so the bands can add up to more than the ${fmt.format(new Set(R.filter((r) => r.sector && r.groups.length && [...r.vulns, ...r.vulns_inferred].some((v) => (E.vulns[v] || {}).category)).map((r) => r.id)).size)} attacks behind them. CVE links are stated or possibly (graded inferred). Smaller sectors, groups and categories are folded into “Other”.`);

  // CQ2: how fast exploitation follows disclosure
  $("p-speed").replaceChildren(pathLine(["CVE", "published", "date", "known exploited since", "date", "← exploits", "Group", "← attacked by", "Attack"]),
    el("p", { class: "note", text: "Publication dates from the CVE List (the vendor's record), exploitation dates from CISA KEV. The first attack is the first one here by a group known to exploit the CVE, so it is only a possible first use." }));
  const gaps = kev.filter(([, v]) => v.published).map(([, v]) => days(v.published, v.kev));
  const speed = bucketise(gaps, [["Exploited before publication", (d) => d < 0], ["The same day", (d) => d === 0], ["1–7 days", (d) => d >= 1 && d <= 7],
    ["8–30 days", (d) => d >= 8 && d <= 30], ["31–90 days", (d) => d >= 31 && d <= 90], ["91–365 days", (d) => d >= 91 && d <= 365], ["Over a year", (d) => d > 365]]);
  card("c-speed", "From publication to known exploitation", `CVEs added to CISA KEV ${f.from}–${f.to}, by days from the CVE's publication to the addition.`,
    (b) => bars(b, speed.map((d) => ({ ...d, extra: pct(d.value, gaps.length) + " of these CVEs" })), { labelWidth: 200 }),
    () => ({ head: ["Days from publication to KEV", "CVEs"], rows: speed.map((d) => [d.label, d.value]), numeric: [1] }),
    gaps.length ? `Median ${median(gaps.filter((d) => d >= 0))} days for CVEs exploited after publication; ${pct(gaps.filter((d) => d <= 7).length, gaps.length)} within a week. Old CVEs added late (KEV began in November 2021) make the long tail.` : null);
  const firstAttack = new Map();
  for (const r of R) for (const v of r.vulns_inferred.concat(r.vulns)) if (r.date && (!firstAttack.has(v) || r.date < firstAttack.get(v))) firstAttack.set(v, r.date);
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
  card("c-speed-year", "Is it getting faster?", "By year of publication: median days to CISA KEV, and to the first attack here possibly through the CVE.",
    (b) => b.append(tableView({ head: ["Published", "In KEV", "Median days to KEV", "With an attack here", "Median days to first attack"], rows: yrows, numeric: [1, 2, 3, 4] })), null,
    "Recent years look faster partly because late additions have not happened yet.");

  // CQ7, CQ11: how the groups get in, and what covers it
  $("p-groups").replaceChildren(pathLine(["Attack", "attacked by", "Group", "uses", "Technique", "← mitigates", "Mitigation"]),
    el("p", { class: "note", text: "What a group uses comes from MITRE ATT&CK and ransomware.live's group profiles; mitigations from ATT&CK. " + gradeNote }));
  const topG = countBy(R, "groups", true).slice(0, 12);
  const mitScore = (g) => {
    const s = new Map();
    for (const t of (E.groups[g] || {}).techniques || []) for (const m of (E.techniques[t] || {}).mitigations || []) s.set(m, (s.get(m) || 0) + 1);
    return [...s].sort((a, b) => b[1] - a[1]).map(([m]) => m);
  };
  const ways = (g) => ((E.groups[g] || {}).techniques || []).filter((t) => ((E.techniques[t] || {}).tactics || []).includes(INITIAL));
  card("c-groups-in", "The most active groups: how they get in, with what, and what covers it", "Initial-access techniques, CVEs and tools the sources link to each group, and the mitigations that cover most of its techniques.",
    (b) => b.append(tableView({ head: ["Group", "Attacks", "Ways in (ATT&CK)", "CVEs", "Tools", "Mitigations covering most of its techniques"],
      rows: topG.map(([g, n]) => {
        const e = E.groups[g] || {}, cves = Object.keys(e.cves || {}), soft = e.software || [];
        return [kgLink("group", g, name(g)), n, linkList("technique", ways(g), 3), cves.length ? linkList("vuln", cves, 2) : "–", soft.length ? linkList("software", soft, 3) : "–", linkList("mitigation", mitScore(g), 3)];
      }), numeric: [1] })), null,
    "A blank means no source here describes it for that group, not that the group does not do it.");
  const viaTech = new Map();
  for (const r of R) {
    const techs = new Set(r.techniques);
    for (const g of r.groups) for (const t of ways(g)) techs.add(t);
    for (const t of techs) if (((E.techniques[t] || {}).tactics || []).includes(INITIAL)) viaTech.set(t, (viaTech.get(t) || 0) + 1);
  }
  const trows = [...viaTech].sort((a, b) => b[1] - a[1]).slice(0, 8);
  const rowSet = new Set(trows.map(([t]) => t)), colAtt = new Map();
  for (const r of R) {  // attacks whose group is known for a shown way in that the mitigation is mapped to, each attack once
    const techs = new Set(r.techniques.filter((t) => rowSet.has(t)));
    for (const g of r.groups) for (const t of ways(g)) if (rowSet.has(t)) techs.add(t);
    for (const m of new Set([...techs].flatMap((t) => (E.techniques[t] || {}).mitigations || []))) colAtt.set(m, (colAtt.get(m) || 0) + 1);
  }
  const mcols = [...colAtt].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([m]) => m);
  const entry = countBy(R, "entry", true);
  card("c-mitigations", "The ways in, and the mitigations ATT&CK maps to them", "Rows: initial-access techniques, by attacks whose group is known for them. Columns: mitigations, ordered by how many of those attacks they are mapped to. A filled cell: ATT&CK maps the mitigation to the technique.",
    (b) => matrix(b, trows, mcols, viaTech, colAtt, (m, t) => ((E.techniques[t] || {}).mitigations || []).includes(m)),
    () => ({ head: ["Technique", "Attacks", ...mcols.map((m) => KG.name("mitigation", m))],
      rows: trows.map(([t, n]) => [KG.name("technique", t), n, ...mcols.map((m) => (((E.techniques[t] || {}).mitigations || []).includes(m) ? "mapped" : ""))]), numeric: [1] }),
    "A mapping says ATT&CK lists the mitigation against the technique, not that it stops every attack that uses it. " + (entry.length ? `Reported for the attack itself: ${entry.slice(0, 4).map(([k, v]) => `${name(k).toLowerCase()} ${fmt.format(v)}`).join(", ")}.` : "No report here says how the attack itself got in; the rows come from what the groups are known for."));

  // CQ12, CQ13: leak-site claims confirmed by the victim's own report
  $("p-confirm").replaceChildren(pathLine(["Attack", "victim", "Organisation", "← victim", "Attack", "reported by", "Regulator notice"]),
    el("p", { class: "note", text: "A leak-site claim and the victim's own report to the US health regulator (HHS) are joined when they name the same organisation: within 60 days they are one attack (merge rule), up to a year later a probable later report (rule claim-later-reported, graded inferred). HHS covers US healthcare only. " + gradeNote }));
  const byId = new Map(DATA.rows.map((r) => [r.id, r]));
  const isLeak = (r) => r.source_kinds.includes("source-kind/leak-site-tracker"), isReg = (r) => r.source_kinds.includes("source-kind/regulator-notice");
  const confirmed = [];  // [claim row, report date, people, group keys]
  for (const r of R) {
    if (!isLeak(r)) continue;
    if (isReg(r) && r.disclosed) confirmed.push({ r, days: r.date_kind === "listed" ? days(r.date, r.disclosed) : null, people: r.records, groups: r.groups });
    for (const id of r.later_reported) { const rep = byId.get(id); if (rep) confirmed.push({ r, days: rep.disclosed && r.date ? days(r.date, rep.disclosed) : null, people: rep.records, groups: r.groups }); }
  }
  // claims against US healthcare, and any other claim a report confirmed (business associates, unknown sector)
  const confirmedIds = new Set(confirmed.map((c) => c.r.id));
  const usHealthLeak = R.filter((r) => isLeak(r) && ((r.country === "US" && r.sector === "sector/healthcare") || confirmedIds.has(r.id)));
  const regs = R.filter((r) => isReg(r)), regClaimed = new Set();
  for (const c of confirmed) { if (isReg(c.r)) regClaimed.add(c.r.id); for (const id of c.r.later_reported) regClaimed.add(id); }
  card("c-confirm", "How many claims are confirmed", "Leak-site claims that the victim itself reported to HHS, and HHS reports that a leak site claimed first.",
    (b) => meters(b, [{ label: "US healthcare leak-site claims later reported to HHS", value: confirmedIds.size, total: usHealthLeak.length },
      { label: "HHS hacking reports that a leak site claimed: the group is then known", value: regs.filter((r) => regClaimed.has(r.id)).length, total: regs.length }]),
    null, `${fmt.format(confirmed.length)} claims confirmed in this selection. A claim not found at HHS is not false: many victims are not covered entities, or report under another name.`);
  const dl = confirmed.map((c) => c.days).filter((d) => d != null);
  const dbuckets = bucketise(dl, [["Reported before the listing", (d) => d < 0], ["0–30 days after", (d) => d >= 0 && d <= 30], ["31–60", (d) => d > 30 && d <= 60],
    ["61–90", (d) => d > 60 && d <= 90], ["91–180", (d) => d > 90 && d <= 180], ["181–365", (d) => d > 180]]);
  card("c-confirm-delay", "From the leak-site claim to the victim's report", "Days from the listing to the HHS report, for confirmed claims.",
    (b) => bars(b, dbuckets, { labelWidth: 200 }), () => ({ head: ["Days", "Claims"], rows: dbuckets.map((d) => [d.label, d.value]), numeric: [1] }),
    dl.length ? `Median ${median(dl)} days. HIPAA asks for a report within 60 days of discovery.` : null);
  const perG = new Map();
  for (const r of usHealthLeak) for (const g of r.groups) { const x = perG.get(g) || perG.set(g, { claims: 0, conf: 0, days: [], people: 0 }).get(g); x.claims++; }
  const counted = new Set();
  for (const c of confirmed) for (const g of c.groups) {
    const x = perG.get(g) || perG.set(g, { claims: 0, conf: 0, days: [], people: 0 }).get(g);
    if (!counted.has(g + "|" + c.r.id)) { counted.add(g + "|" + c.r.id); x.conf++; } if (c.days != null) x.days.push(c.days); x.people += c.people || 0;
  }
  const grows = [...perG].filter(([, x]) => x.conf).sort((a, b) => b[1].people - a[1].people).slice(0, 15);
  card("c-confirm-groups", "People affected, by group", "For leak-site claims confirmed by the victim's HHS report: the people whose health information the report says was affected.",
    (b) => b.append(tableView({ head: ["Group", "Claims against US healthcare", "Confirmed by the victim", "Share", "Median days to report", "People affected"],
      rows: grows.map(([g, x]) => [kgLink("group", g, name(g)), x.claims, x.conf, pct(x.conf, x.claims), x.days.length ? median(x.days) : null, fmt.format(x.people)]), numeric: [1, 2, 4, 5] })),
    null, "Only a regulator report gives the number of people; leak sites do not. The group comes only from the leak site.");

  // CQ9: MITRE campaigns with the CVEs they exploited
  $("p-campaigns").replaceChildren(pathLine(["Campaign", "exploits", "CVE", "affects", "Product"]), pathLine(["Campaign", "attributed to", "Group", "← attacked by", "Attack"]));
  const mc = Object.entries(E.campaigns).filter(([, c]) => Object.keys(c.cves || {}).length).sort((a, b) => (b[1].last || "").localeCompare(a[1].last || "")).slice(0, 20);
  card("c-mcampaigns", "Campaigns that exploited known vulnerabilities (MITRE ATT&CK)", "The CVEs each campaign exploited, the product they affect, and the group it is attributed to.",
    (b) => b.append(tableView({ head: ["Campaign", "Seen", "CVEs", "Products", "Attributed to"],
      rows: mc.map(([k, c]) => { const cves = Object.keys(c.cves); return [kgLink("mcampaign", k), [c.first, c.last].filter(Boolean).map((d) => d.slice(0, 7)).join(" to "), linkList("vuln", cves, 3),
        [...new Set(cves.map((v) => (E.vulns[v] || {}).product).filter(Boolean))].slice(0, 2).join(", ") || null, (c.groups || []).length ? linkList("group", c.groups, 2) : "–"]; }) })), null);
}

// ------------------------------------------------------------------ explorer and details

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
  fig.replaceChildren(el("div", { class: "head" }, el("div", {}, el("h3", { text: "Attack explorer" }), el("p", { class: "sub", text: "Click an attack for its facts, sources and evidence." }))),
    el("div", { class: "explorer-tools" }, input, el("span", { class: "note", text: `${fmt.format(rows.length)} attacks` })),
    rows.length ? el("div", { class: "tablewrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Date", "Victim", "Type", "Group", "Evidence for the victim", "Sources"].map((h, i) => el("th", { class: i === 0 || i === 5 ? "n" : null, text: h })))), tbody)) : el("p", { class: "empty", text: "No attack matches." }),
    el("div", { class: "pager" }, prev, `Page ${page + 1} of ${pages}`, next));
}

const _CLAIM_SHARD_CACHE = new Map();
function claimShard(shortId, shards) {
  let h = 2166136261 >>> 0;
  for (const b of new TextEncoder().encode(shortId)) h = Math.imul(h ^ b, 16777619) >>> 0;
  return (h % shards).toString(16).padStart(2, "0");
}
async function loadStaticAttackClaims(shortId) {
  const n = DATA.meta && DATA.meta.claim_shards;
  if (!n) return null;
  const sh = claimShard(shortId, n);
  if (!_CLAIM_SHARD_CACHE.has(sh)) {
    const r = await fetch(`${CFG.data}claims/${sh}.json`);
    if (!r.ok) return null;
    _CLAIM_SHARD_CACHE.set(sh, await r.json());
  }
  const shard = _CLAIM_SHARD_CACHE.get(sh);
  const items = (shard.attacks && shard.attacks[shortId]) || [];
  return items.map((c) => {
    const s = (shard.sources && shard.sources[c.s]) || {};
    return {
      p: c.p, o: c.o, oname: c.oname || null, grade: c.g, speaker: c.sp || null,
      srcname: s.name || c.s, url: c.r || s.url || null, quote: c.q || null, date: c.d || null, rule: c.rule || null,
    };
  });
}

function setHash(h) { try { history.replaceState(null, "", location.pathname + location.search + (h ? "#" + h : "")); } catch { /* sandboxed viewers */ } }
function closeDetail() { $("detail").hidden = true; setHash(""); }
async function detail(r) {
  const box = $("detail"), body = $("detail-body");
  setHash("attack=" + encodeURIComponent(r.id));
  const copy = el("button", { type: "button", class: "toggle", text: "Copy link" });
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(location.href); copy.textContent = "Link copied"; } catch { copy.textContent = location.href; }
  });
  const caveat = r.victim_grade === "claimed" || r.victim_grade === "speculative"
    ? el("p", { class: "caveat", text: r.victim_grade === "claimed" ? "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated." : "Not confirmed: the sources only suspect it." }) : null;
  body.replaceChildren(...[el("h3", { class: "victim" }, r.logo ? el("img", { src: logoUrl(r.logo), alt: "", class: "logo-big" }) : null, el("span", { text: victimLabel(r) }), claimedMark(r)), el("p", { class: "sub", text: [r.date, r.types.map(name).join(", "), r.groups.map(name).join(", ")].filter(Boolean).join(" · ") }),
    caveat, el("p", {}, copy), el("p", { class: "note", text: "Loading the claims…" })].filter(Boolean));
  box.hidden = false;
  $("detail-close").focus();
  let rows = null;
  try { rows = await loadStaticAttackClaims(r.id); } catch { rows = null; }
  if (!rows) {
    const iri = DATA.meta.id_base + r.id;
    if (!/^[\w:/.#-]+$/.test(iri)) return;
    const q = `PREFIX cy: <${DATA.meta.id_base.replace(/id\/$/, "ns#")}> PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?p ?o ?oname ?grade ?speaker ?src ?srcname ?url ?quote ?date WHERE {
  GRAPH ?c { <${iri}> ?p ?o } ?c cy:evidenceGrade ?grade ; cy:source ?src .
  OPTIONAL { ?c cy:speaker ?speaker } OPTIONAL { ?c cy:quote ?quote } OPTIONAL { ?o rdfs:label|cy:nameMentioned ?oname }
  OPTIONAL { ?src rdfs:label ?srcname } OPTIONAL { ?src cy:url ?url } OPTIONAL { ?c cy:retrieved ?date }
} LIMIT 300`;
    try { if (!CFG.sparql) throw new Error("no endpoint"); rows = await sparql(q); } catch (e) {
      body.lastChild.textContent = "The claims could not be loaded (the live SPARQL endpoint is asleep or unreachable)."; return;
    }
  }
  body.lastChild.remove();
  const byFact = new Map();
  for (const x of rows) {
    const p = x.p.split(/[#/]/).pop();
    const rawO = x.o || "";
    const o = x.oname || (rawO.startsWith(DATA.meta.vocab_base) ? name(rawO.slice(DATA.meta.vocab_base.length))
      : rawO.includes("/anon/") || rawO.startsWith("anon/") ? "not named (only suspected, or the name may be a person's)"
      : DATA.attacks.dict && DATA.attacks.dict[rawO] && DATA.attacks.dict[rawO].name ? DATA.attacks.dict[rawO].name
      : rawO.split("/").pop());
    const key = p + "|" + o;
    (byFact.get(key) || byFact.set(key, { p, o, claims: [] }).get(key)).claims.push(x);
  }
  for (const f of byFact.values()) {
    const div = el("div", { class: "claim" }, el("strong", { text: `${f.p}: ${f.o}` }));
    for (const c of f.claims) {
      const g = c.grade.split("/").pop();
      const src = c.url && /^https?:\/\//.test(c.url) ? el("a", { href: c.url, rel: "noopener nofollow", target: "_blank", text: c.srcname || c.url }) : el("span", { text: c.srcname || "source withheld" });
      div.append(el("div", {}, el("span", { class: "grade " + g, text: g }), " ", c.speaker ? c.speaker.split("/").pop() + " · " : "", c.rule ? `rule:${c.rule} · ` : "", src, c.date ? ` (retrieved ${c.date.slice(0, 10)})` : ""));
      if (c.quote) div.append(el("p", { class: "q", text: "“" + c.quote + "”" }));
    }
    body.append(div);
  }
  if (!byFact.size) body.append(el("p", { class: "note", text: "No claims found for this attack." }));
}

// ------------------------------------------------------------------ ask

async function setupAsk() {
  if (!CFG.ask) {  // GitHub Pages: sign-in and asking happen on the Space
    const box = $("ask").querySelector(".ask");
    box.replaceChildren(CFG.askPage ? el("p", {}, "The graph agent runs on the project's Hugging Face Space: ", el("a", { href: CFG.askPage, text: "ask it there" }), ".")
      : el("p", { class: "note", text: "The graph agent is not available in this preview." }));
    return;
  }
  $("login").href = CFG.login;
  try {
    const me = await (await fetch(CFG.me, { credentials: "include" })).json();
    if (me.user) $("ask-who").textContent = me.invited ? `Signed in as ${me.user}; ${me.left_today} questions left today.` : `Signed in as ${me.user}, who is not on the invite list: use your own Hugging Face token.`;
  } catch { /* the page is served without the agent (GitHub Pages): asking still works with the Space's address */ }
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
    } catch (e) { out.textContent = "The agent is not reachable from this page."; }
  });
}

// ------------------------------------------------------------------ start

async function main() {
  document.body.classList.add("loading");
  try {
    const get = async (f) => { const r = await fetch(CFG.data + f); if (!r.ok) throw new Error(`${f}: ${r.status}`); return r.json(); };
    const [attacks, campaigns, meta, ent] = await Promise.all([get("attacks.json"), get("campaigns.json"), get("meta.json"),
      get("entities.json").catch(() => null)]);
    WORLD = await fetch("world.json").then((r) => (r.ok ? r.json() : null)).catch(() => null);
    DATA = { rows: decodeRows(attacks), dict: attacks.dict, campaigns, meta };
    for (const r of DATA.rows) for (const c of ["vulns_inferred", "later_reported", "source_kinds", "ai_roles"]) r[c] = r[c] || [];
    KG.build(ent, DATA.rows);
  } catch (e) {
    $("meta").textContent = "The data could not be loaded: " + e.message;
    document.body.classList.remove("loading");
    return;
  }
  const m = DATA.meta;
  if (CFG.notice) $("meta").before(el("p", { class: "notice", text: CFG.notice }));
  $("meta").textContent = `${fmt.format(m.attacks)} attacks from ${m.first_date || "?"} to ${m.last_date || "?"}, ${fmt.format(m.named_victims)} with a named victim. Updated ${m.generated.slice(0, 10)}.`;
  if (CFG.sparql) $("sparql-link").href = CFG.sparql; else $("sparql-link").remove();
  setupFilters();
  apply();
  setupAsk();
  $("detail-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("detail").hidden) closeDetail(); });
  const linked = decodeURIComponent((location.hash.match(/^#attack=(.+)$/) || [])[1] || "");
  const row = linked && DATA.rows.find((r) => r.id === linked);
  if (row) detail(row);
  let w = innerWidth;
  addEventListener("resize", debounce(() => { if (Math.abs(innerWidth - w) > 40) { w = innerWidth; renderAll(); } }, 200));
  document.body.classList.remove("loading");
}
main();
