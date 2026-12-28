// The knowledge graph behind the pages: the reference entities (entities.json) and the attacks (attacks.json)
// linked both ways, so any entity can be opened and its neighbours followed, with the evidence grade of each link
// (ADR 0036). Used by the dashboard's question sections and the explorer. Needs common.js. Names are inserted
// with textContent, never as HTML.
"use strict";

const KG = {
  ent: null, rows: [], idx: null,

  // reverse links and counts, built once
  build(ent, rows) {
    const e = Object.assign({ groups: {}, techniques: {}, vulns: {}, software: {}, mitigations: {}, campaigns: {}, weaknesses: {}, categories: {} }, ent || {});
    const add = (m, k, v, grade) => { const x = m.get(k) || m.set(k, new Map()).get(k); x.set(v, grade || x.get(v) || null); };
    const idx = { vulnBy: new Map(), techBy: new Map(), softBy: new Map(), mitTechs: new Map(), weakVulns: new Map(), catVulns: new Map(),
      vendorVulns: new Map(), groupCampaigns: new Map(), stated: new Map(), possible: new Map(), groupAttacks: new Map(),
      sectorGroups: new Map(), countryGroups: new Map(), groupSectors: new Map(), groupCountries: new Map(),
      aiRoleAttacks: new Map(), aiRoleGroups: new Map(), groupAiRoles: new Map(), aiRoleSectors: new Map(), sectorAiRoles: new Map(),
      degree: new Map() };
    const bump = (m, a, b) => { const x = m.get(a) || m.set(a, new Map()).get(a); x.set(b, (x.get(b) || 0) + 1); };
    for (const [g, x] of Object.entries(e.groups)) {
      for (const [v, grade] of Object.entries(x.cves || {})) add(idx.vulnBy, v, g, grade);
      for (const t of x.techniques || []) add(idx.techBy, t, g);
      for (const s of x.software || []) add(idx.softBy, s, g);
    }
    for (const [c, x] of Object.entries(e.campaigns)) {
      for (const [v, grade] of Object.entries(x.cves || {})) add(idx.vulnBy, v, c, grade);
      for (const g of x.groups || []) add(idx.groupCampaigns, g, c, "attributed");
    }
    for (const [t, x] of Object.entries(e.techniques)) for (const m of x.mitigations || []) add(idx.mitTechs, m, t);
    for (const [v, x] of Object.entries(e.vulns)) {
      for (const w of x.cwe || []) add(idx.weakVulns, w, v);
      if (x.category) add(idx.catVulns, x.category, v);
      if (x.vendor) add(idx.vendorVulns, x.vendor, v);
    }
    for (const r of rows) {
      for (const v of r.vulns || []) (idx.stated.get(v) || idx.stated.set(v, []).get(v)).push(r);
      for (const v of r.vulns_inferred || []) (idx.possible.get(v) || idx.possible.set(v, []).get(v)).push(r);
      for (const g of r.groups || []) {
        (idx.groupAttacks.get(g) || idx.groupAttacks.set(g, []).get(g)).push(r);
        if (r.sector) { bump(idx.sectorGroups, r.sector, g); bump(idx.groupSectors, g, r.sector); }
        if (r.country) { bump(idx.countryGroups, r.country, g); bump(idx.groupCountries, g, r.country); }
      }
      for (const ar of r.ai_roles || []) {
        (idx.aiRoleAttacks.get(ar) || idx.aiRoleAttacks.set(ar, []).get(ar)).push(r);
        for (const g of r.groups || []) { bump(idx.aiRoleGroups, ar, g); bump(idx.groupAiRoles, g, ar); }
        if (r.sector) { bump(idx.aiRoleSectors, ar, r.sector); bump(idx.sectorAiRoles, r.sector, ar); }
      }
    }
    Object.assign(KG, { ent: e, rows, idx });
    return KG;
  },

  name(kind, k) {
    const e = KG.ent, d = (typeof DATA !== "undefined" && DATA && DATA.dict) || (typeof D !== "undefined" && D && D.dict) || {};
    switch (kind) {
      case "group": return (e.groups[k] || {}).name || (d[k] || {}).name || k.split("/").pop();
      case "vuln": return (e.vulns[k] || {}).cve || k.split("/").pop();
      case "technique": { const t = e.techniques[k] || {}; return [t.id, t.name].filter(Boolean).join(" ") || k.split("/").pop(); }
      case "software": return (e.software[k] || {}).name || k.split("/").pop();
      case "mitigation": { const m = e.mitigations[k] || {}; return [m.id, m.name].filter(Boolean).join(" ") || k; }
      case "mcampaign": return (e.campaigns[k] || {}).name || k.split("/").pop();
      case "weakness": return `${k.split("/").pop()} ${e.weaknesses[k] || ""}`.trim();
      case "category": return e.categories[k] || k.split("/").pop();
      case "sector": return (d[k] || {}).name || k.split("/").pop();
      case "country": return country(k);
      case "ai_role": return (d[k] || {}).name || k.split("/").pop();
      default: return k;
    }
  },

  KINDS: {
    group: { label: "Attacker group", plural: "attacker groups" },
    vuln: { label: "Vulnerability (CVE)", plural: "vulnerabilities" },
    technique: { label: "Technique (ATT&CK)", plural: "techniques" },
    software: { label: "Malware or tool", plural: "malware and tools" },
    mitigation: { label: "Mitigation (ATT&CK)", plural: "mitigations" },
    mcampaign: { label: "Campaign (MITRE ATT&CK)", plural: "campaigns" },
    weakness: { label: "Weakness (CWE)", plural: "weaknesses" },
    category: { label: "Product category", plural: "product categories" },
    vendor: { label: "Vendor", plural: "vendors" },
    sector: { label: "Victim sector", plural: "victim sectors" },
    country: { label: "Victim country", plural: "victim countries" },
    ai_role: { label: "AI role", plural: "AI roles" },
  },

  // one visual vocabulary for every graph picture: a colour family and a glyph per kind (ADR 0037).
  // Three hues only (they stay apart for colour-blind readers in any pairing); the glyph and the label carry the kind.
  FAMILY: { group: "threat", mcampaign: "threat", vuln: "exposure", weakness: "exposure", category: "exposure", vendor: "exposure",
    mitigation: "defence", technique: "behaviour", software: "behaviour", ai_role: "behaviour", sector: "context", country: "context" },
  FAMILIES: { threat: "Attackers", exposure: "Weak points", defence: "Defences", behaviour: "How they operate", context: "Victims" },
  glyph(kind, k) {
    if (kind === "country") return k;
    if (kind === "technique") return "T";
    return { group: "G", mcampaign: "C", vuln: "CVE", weakness: "CWE", category: "Pr", vendor: "Ve", software: "Sw", mitigation: "M", sector: "Se", ai_role: "AI" }[kind] || "?";
  },

  // every entity of a kind, most connected first
  all(kind) {
    const e = KG.ent, i = KG.idx, n = (m, k) => (m.get(k) || []).length || (m.get(k) || new Map()).size || 0;
    const list = {
      group: () => Object.keys(e.groups).map((k) => [k, n(i.groupAttacks, k) + Object.keys(e.groups[k].cves || {}).length]),
      vuln: () => Object.keys(e.vulns).map((k) => [k, n(i.stated, k) + n(i.possible, k) + n(i.vulnBy, k)]),
      technique: () => Object.keys(e.techniques).map((k) => [k, n(i.techBy, k)]),
      software: () => Object.keys(e.software).map((k) => [k, n(i.softBy, k)]),
      mitigation: () => Object.keys(e.mitigations).map((k) => [k, n(i.mitTechs, k)]),
      mcampaign: () => Object.keys(e.campaigns).map((k) => [k, Object.keys(e.campaigns[k].cves || {}).length]),
      weakness: () => Object.keys(e.weaknesses).map((k) => [k, n(i.weakVulns, k)]),
      category: () => [...i.catVulns.keys()].map((k) => [k, n(i.catVulns, k)]),
      vendor: () => [...i.vendorVulns.keys()].map((k) => [k, n(i.vendorVulns, k)]),
      sector: () => [...i.sectorGroups.keys()].map((k) => [k, [...i.sectorGroups.get(k).values()].reduce((a, b) => a + b, 0)]),
      country: () => [...i.countryGroups.keys()].map((k) => [k, [...i.countryGroups.get(k).values()].reduce((a, b) => a + b, 0)]),
      ai_role: () => [...i.aiRoleAttacks.keys()].map((k) => [k, (i.aiRoleAttacks.get(k) || []).length]),
    }[kind];
    return list ? list().sort((a, b) => b[1] - a[1] || KG.name(kind, a[0]).localeCompare(KG.name(kind, b[0]))) : [];
  },

  search(q, limit = 30) {
    q = q.trim().toLowerCase();
    if (q.length < 2) return [];
    const out = [], e = KG.ent;
    const text = {
      group: (k) => [KG.name("group", k), ...(e.groups[k].aliases || [])],
      vuln: (k) => { const v = e.vulns[k]; return [v.cve, v.name, v.product, v.vendor]; },
      technique: (k) => [KG.name("technique", k)], software: (k) => [KG.name("software", k)],
      mitigation: (k) => [KG.name("mitigation", k)], mcampaign: (k) => [KG.name("mcampaign", k), (e.campaigns[k] || {}).id],
      weakness: (k) => [KG.name("weakness", k)], category: (k) => [KG.name("category", k)], vendor: (k) => [k],
      sector: (k) => [KG.name("sector", k)], country: (k) => [KG.name("country", k), k],
      ai_role: (k) => [KG.name("ai_role", k), k],
    };
    for (const kind of Object.keys(KG.KINDS)) {
      for (const [k, w] of KG.all(kind)) {
        const t = text[kind](k).filter(Boolean).join(" ").toLowerCase();
        const at = t.indexOf(q);
        if (at >= 0) out.push({ kind, key: k, score: (at === 0 ? 0 : 1) + 1 / (2 + w) });
      }
    }
    return out.sort((a, b) => a.score - b.score).slice(0, limit);
  },

  // what an entity is: [label, value] pairs
  facts(kind, k) {
    const e = KG.ent, i = KG.idx;
    if (kind === "vuln" && e.vulns[k]) {
      const v = e.vulns[k];
      return [["Name", v.name], ["Product", [v.vendor, v.product].filter(Boolean).join(" · ")], ["Product category", v.category ? KG.name("category", v.category) : null],
        ["Published", v.published], ["Known exploited since (CISA KEV)", v.kev], ["Used in ransomware (CISA)", v.ransomware ? "yes" : v.kev ? "not known" : null],
        ["Severity (CVSS)", v.cvss != null ? `${v.cvss} ${(v.severity || "").toLowerCase()}` : null],
        ["Exploitation likely in 30 days (EPSS)", v.epss != null ? `${(100 * v.epss).toFixed(1)}% (higher than ${(100 * v.epss_pct).toFixed(0)}% of CVEs)` : null],
        ["Exploitation can be automated (CISA)", v.automatable == null ? null : v.automatable ? "yes" : "no"],
        ["Attacks a source says exploited it", fmt.format((i.stated.get(k) || []).length)],
        ["Attacks possibly through it (inferred)", fmt.format((i.possible.get(k) || []).length)]];
    }
    if (kind === "group" && e.groups[k]) {
      const g = e.groups[k];
      return [["Also known as", (g.aliases || []).slice(0, 12).join(", ") + ((g.aliases || []).length > 12 ? "…" : "")],
        ["Suspected state sponsor", g.state ? country(g.state) : null], ["Attacks in the current selection", fmt.format((i.groupAttacks.get(k) || []).length)]];
    }
    if (kind === "technique" && e.techniques[k]) return [["Tactics", (e.techniques[k].tactics || []).join(", ")]];
    if (kind === "software" && e.software[k]) { const s = e.software[k]; return [["Kind", s.kind], ["Used for", (s.categories || []).join(", ")], ["ATT&CK ID", s.id]]; }
    if (kind === "mcampaign" && e.campaigns[k]) { const c = e.campaigns[k]; return [["ATT&CK ID", c.id], ["Seen", [c.first, c.last].filter(Boolean).join(" to ")]]; }
    if (kind === "ai_role") {
      const desc = {
        "ai-role/weapon": "Attackers used AI, an LLM or agents to carry out the attack.",
        "ai-role/unsanctioned-agent": "AI agents acted beyond operator intent, such as escaping a sandbox.",
        "ai-role/target": "An AI model, API key or ML platform was the target of the attack.",
        "ai-role/surface": "An AI agent or LLM wired to tools or data was exploited as the entry point or pivot.",
      };
      return [["Meaning (ADR 0044)", desc[k] || null], ["Attacks in the current selection", fmt.format((i.aiRoleAttacks.get(k) || []).length)]];
    }
    return [];
  },

  // what an entity links to: [{kind, title, items: [[key, grade or null, weight]]}]
  links(kind, k) {
    const e = KG.ent, i = KG.idx, out = [];
    const push = (kind2, title, items) => { items = items.filter(([x]) => x); if (items.length) out.push({ kind: kind2, title, items }); };
    const fromMap = (m) => [...(m || new Map()).entries()].map(([x, g]) => [x, g, 1]);
    const attacksOf = (g) => (i.groupAttacks.get(g) || []).length;
    if (kind === "group") {
      const g = e.groups[k] || {};
      push("vuln", "CVEs it exploits", Object.entries(g.cves || {}).map(([v, grade]) => [v, grade, (i.stated.get(v) || []).length + (i.possible.get(v) || []).length + 1]));
      push("technique", "Techniques it uses", (g.techniques || []).map((t) => [t, null, (i.techBy.get(t) || new Map()).size]));
      push("software", "Malware and tools it uses", (g.software || []).map((s) => [s, null, (i.softBy.get(s) || new Map()).size]));
      push("mcampaign", "Campaigns attributed to it (ATT&CK)", fromMap(i.groupCampaigns.get(k)));
      push("sector", "Sectors it attacked", [...(i.groupSectors.get(k) || new Map())].map(([s, c]) => [s, null, c]));
      push("country", "Countries it attacked", [...(i.groupCountries.get(k) || new Map())].map(([c, n]) => [c, null, n]));
      push("ai_role", "AI roles involved", [...(i.groupAiRoles.get(k) || new Map())].map(([a, n]) => [a, null, n]));
    } else if (kind === "sector" || kind === "country") {
      const m = (kind === "sector" ? i.sectorGroups : i.countryGroups).get(k) || new Map();
      push("group", "Groups that attacked it", [...m].map(([g, c]) => [g, null, c]));
      if (kind === "sector") push("ai_role", "AI roles involved", [...(i.sectorAiRoles.get(k) || new Map())].map(([a, c]) => [a, null, c]));
    } else if (kind === "ai_role") {
      push("group", "Groups linked to it", [...(i.aiRoleGroups.get(k) || new Map())].map(([g, c]) => [g, null, c]));
      push("sector", "Sectors affected", [...(i.aiRoleSectors.get(k) || new Map())].map(([s, c]) => [s, null, c]));
    } else if (kind === "vuln") {
      const v = e.vulns[k] || {}, by = i.vulnBy.get(k) || new Map();
      push("group", "Groups that exploit it", [...by].filter(([x]) => x.startsWith("group/")).map(([x, g]) => [x, g, attacksOf(x) + 1]));
      push("mcampaign", "Campaigns that exploited it", [...by].filter(([x]) => x.startsWith("campaign/")).map(([x, g]) => [x, g, 1]));
      push("category", "Product category", [[v.category, "inferred", 1]]);
      push("vendor", "Vendor", [[v.vendor, null, 1]]);
      push("weakness", "Weakness", (v.cwe || []).map((w) => [w, null, 1]));
    } else if (kind === "technique") {
      push("group", "Groups that use it", [...(i.techBy.get(k) || new Map()).keys()].map((g) => [g, null, attacksOf(g) + 1]));
      push("mitigation", "Mitigations that cover it", ((e.techniques[k] || {}).mitigations || []).map((m) => [m, "attributed", 1]));
    } else if (kind === "software") {
      push("group", "Groups that use it", [...(i.softBy.get(k) || new Map()).keys()].map((g) => [g, null, attacksOf(g) + 1]));
    } else if (kind === "mitigation") {
      push("technique", "Techniques it covers", [...(i.mitTechs.get(k) || new Map()).keys()].map((t) => [t, "attributed", (i.techBy.get(t) || new Map()).size]));
    } else if (kind === "mcampaign") {
      const c = e.campaigns[k] || {};
      push("group", "Attributed to", (c.groups || []).map((g) => [g, "attributed", 1]));
      push("vuln", "CVEs it exploited", Object.entries(c.cves || {}).map(([v, g]) => [v, g, 1]));
    } else if (kind === "weakness" || kind === "category" || kind === "vendor") {
      const m = { weakness: i.weakVulns, category: i.catVulns, vendor: i.vendorVulns }[kind];
      push("vuln", "Vulnerabilities", [...(m.get(k) || new Map()).keys()].map((v) => [v, null, (i.stated.get(v) || []).length + (i.possible.get(v) || []).length + (i.vulnBy.get(v) || new Map()).size]));
    }
    for (const x of out) x.items.sort((a, b) => b[2] - a[2]);
    return out;
  },

  // the short name of a link, read from the entity the list belongs to; "←" marks a link that points back at it
  VERB: { "CVEs it exploits": "exploits", "Techniques it uses": "uses", "Malware and tools it uses": "uses",
    "Campaigns attributed to it (ATT&CK)": "← attributed to", "Sectors it attacked": "attacked", "Countries it attacked": "attacked",
    "Groups that attacked it": "← attacked", "Groups that exploit it": "← exploits", "Campaigns that exploited it": "← exploited",
    "Product category": "category", "Vendor": "vendor", "Weakness": "weakness", "Groups that use it": "← uses",
    "Mitigations that cover it": "← mitigates", "Techniques it covers": "mitigates", "Attributed to": "attributed to",
    "CVEs it exploited": "exploited", "Vulnerabilities": "← in",
    "AI roles involved": "AI role", "Groups linked to it": "← AI role", "Sectors affected": "affected" },
  verb(title) { return KG.VERB[title] || title.toLowerCase(); },

  // every neighbour of an entity, flat: [{kind, key, rel, grade, weight}]
  edges(kind, k) {
    return KG.links(kind, k).flatMap((b) => b.items.map(([key, grade, weight]) => ({ kind: b.kind, key, rel: KG.verb(b.title), grade, weight })));
  },
  degree(kind, k) {
    const id = kind + "|" + k, i = KG.idx;
    if (!i.degree.has(id)) i.degree.set(id, KG.edges(kind, k).length);
    return i.degree.get(id);
  },

  // how is A connected to B: up to `n` short paths, preferring specific links over hubs (entering a node costs more the
  // more links it has: a technique that 300 groups use connects everything and explains little) and links backed by
  // many attacks over rare ones (a degree-of-interest weighting, van Ham & Perer 2009). Paths are lists of
  // [{kind, key, rel, grade}] from A to B; `rel` is the link that led to the node.
  paths(a, b, n = 3, maxHops = 5) {
    const id = (x) => x.kind + "|" + x.key, goal = id(b), found = [], penalty = new Map();
    for (let round = 0; round < n; round++) {
      const dist = new Map([[id(a), 0]]), prev = new Map(), hops = new Map([[id(a), 0]]), done = new Set();
      const queue = [[0, a]];
      let hit = null;
      while (queue.length) {
        queue.sort((x, y) => x[0] - y[0]);
        const [d, cur] = queue.shift(), cid = id(cur);
        if (done.has(cid)) continue;
        done.add(cid);
        if (cid === goal) { hit = cur; break; }
        if (hops.get(cid) >= maxHops) continue;
        for (const e of KG.edges(cur.kind, cur.key)) {
          const eid = id(e);
          if (done.has(eid)) continue;
          // a link backed by many attacks (a group's attacks on a sector or country) counts as more relevant
          const backed = (cur.kind === "sector" || cur.kind === "country" || e.kind === "sector" || e.kind === "country") ? Math.log2(1 + (e.weight || 0)) : 0;
          const cost = eid === goal ? 1 : (1 + Math.log2(1 + KG.degree(e.kind, e.key)) * (penalty.get(eid) || 1)) / (1 + 0.35 * backed);
          if (d + cost < (dist.get(eid) ?? Infinity)) {
            dist.set(eid, d + cost); prev.set(eid, [cur, e]); hops.set(eid, hops.get(cid) + 1);
            queue.push([d + cost, { kind: e.kind, key: e.key }]);
          }
        }
        if (done.size > 6000) break;  // the whole reference graph is a few thousand nodes
      }
      if (!hit) break;
      const path = [{ kind: b.kind, key: b.key, rel: null, grade: null }];
      let cur = goal;
      while (prev.has(cur)) {
        const [p, e] = prev.get(cur);
        path[0].rel = e.rel; path[0].grade = e.grade;
        path.unshift({ kind: p.kind, key: p.key, rel: null, grade: null });
        cur = id(p);
      }
      const sig = path.map(id).join(">");
      if (!found.some((f) => f.map(id).join(">") === sig)) found.push(path);
      for (const x of path.slice(1, -1)) penalty.set(id(x), (penalty.get(id(x)) || 1) * 4);
      if (path.length === 2) break;  // directly linked: nothing shorter to add
    }
    return found;
  },
};

// a radial picture of a thing and its neighbours: groups = [{label, items: [{label, title, weight, cls, onClick}]}]
function drawEgo(centreLabel, groups, opts = {}) {
  groups = groups.filter((x) => x.items.length).slice(0, opts.maxKinds || 6);
  if (!groups.length) return null;
  const W = 520, H = 440, cx = W / 2, cy = H / 2, R = 140;
  const max = Math.max(1, ...groups.flatMap((x) => x.items.map((d) => d.weight || 1)));
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "group", "aria-label": opts.aria || "Neighbourhood" });
  groups.forEach((x, i) => {
    const a0 = (2 * Math.PI * i) / groups.length - Math.PI / 2, span = (2 * Math.PI) / groups.length * 0.7;
    const ky = Math.max(14, Math.min(H - 6, cy + (R + 62) * Math.sin(a0) + 4));
    svg.append(el("svg:text", { class: "kind", x: cx + (R + 62) * Math.cos(a0), y: ky, "text-anchor": "middle", text: x.label }));
    x.items.forEach((d, j) => {
      const a = a0 + (x.items.length > 1 ? -span / 2 + (span * j) / (x.items.length - 1) : 0);
      const px = cx + R * Math.cos(a), py = cy + R * Math.sin(a), w = Math.sqrt((d.weight || 1) / max);
      svg.append(el("svg:line", { class: "ego-edge" + (d.cls ? " " + d.cls : ""), x1: cx, y1: cy, x2: px, y2: py, "stroke-width": 1 + 5 * w }));
      const g = el("svg:g", { class: "ego" });
      const short = d.label.length > 20 ? d.label.slice(0, 19) + "…" : d.label;
      g.append(el("svg:circle", { cx: px, cy: py, r: 5 + 7 * w }),
        el("svg:text", { x: px, y: py + (Math.sin(a) > 0.2 ? 24 : -14), "text-anchor": "middle", text: short }));
      hover(g, d.title || "", `${x.label}: ${d.label}`);
      if (d.onClick) {
        g.style.cursor = "pointer";
        g.addEventListener("click", () => { hideTip(); d.onClick(); });
        g.addEventListener("keydown", (ev) => { if (ev.key === "Enter") d.onClick(); });
      }
      svg.append(g);
    });
  });
  const centre = el("svg:g", { class: "ego centre" });
  centre.append(el("svg:circle", { cx, cy, r: 16 }), el("svg:text", { x: cx, y: cy + 34, "text-anchor": "middle", text: centreLabel.length > 28 ? centreLabel.slice(0, 27) + "…" : centreLabel }));
  svg.append(centre);
  return svg;
}

// a grade as a small mark (what supports a link)
function gradeMark(g) { return g ? el("span", { class: "grade " + g, text: g }) : null; }

// a path through the graph, shown under a question: ["Attack", "attacked by", "Group", "exploits", "CVE"]
// the class in a path step → [family, glyph], as in the graph's legend; dates and events carry no family
const PATH_TYPE = { Group: ["threat", "G"], Campaign: ["threat", "C"], CVE: ["exposure", "CVE"], Product: ["exposure", "Pr"], "Product category": ["exposure", "Pr"],
  Technique: ["behaviour", "T"], Mitigation: ["defence", "M"], Organisation: ["context", "Or"], Sector: ["context", "Se"], "AI role": ["behaviour", "AI"],
  Attack: ["event", "A"], "Regulator notice": ["event", "N"] };
function pathLine(steps) {
  return el("p", { class: "path", "aria-label": "Path through the graph" }, el("span", { class: "path-k", text: "Graph path" }),
    ...steps.map((s, i) => {
      if (i % 2) return el("span", { class: "rel", text: s });
      const t = PATH_TYPE[s];
      return t ? el("span", { class: "cls fam-" + t[0] }, el("span", { class: "glyph", "aria-hidden": "true", text: t[1] }), s) : el("span", { class: "cls", text: s });
    }));
}
