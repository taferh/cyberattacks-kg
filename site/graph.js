// The knowledge graph behind the pages: the reference entities (entities.json) and the attacks (attacks.json)
// linked both ways, so any entity can be opened and its neighbours followed, with the evidence grade of each link
// (ADR 0036). Used by the dashboard's question sections and the explorer. Needs common.js. Names are inserted
// with textContent, never as HTML.
"use strict";

const KG = {
  ent: null, rows: [], idx: null,

  // reverse links and counts, built once
  build(ent, rows, entClaims = null) {
    const raw = Object.assign({ groups: {}, techniques: {}, vulns: {}, software: {}, mitigations: {}, campaigns: {}, weaknesses: {}, categories: {}, packages: {} }, ent || {});
    const e = {
      groups: Object.assign({}, raw.groups),
      techniques: Object.assign({}, raw.techniques),
      vulns: raw.vulns,
      software: Object.assign({}, raw.software),
      mitigations: raw.mitigations,
      campaigns: {},
      weaknesses: raw.weaknesses,
      categories: raw.categories,
      packages: raw.packages || {},
    };
    for (const [ck, cv] of Object.entries(raw.campaigns || {})) {
      e.campaigns[ck] = Object.assign({}, cv, {
        groups: (cv.groups || []).slice(),
        techniques: (cv.techniques || []).slice(),
        software: (cv.software || []).slice(),
        ai_roles: (cv.ai_roles || []).slice(),
        cves: cv.cves || {},
      });
    }
    const claimMap = entClaims && entClaims.entities ? entClaims.entities : entClaims;
    if (claimMap && typeof claimMap === "object") {
      const addUniq = (arr, val) => { if (val && !arr.includes(val)) arr.push(val); };
      for (const [xk, items] of Object.entries(claimMap)) {
        if (!Array.isArray(items)) continue;
        if (e.campaigns[xk]) {
          const c = e.campaigns[xk];
          for (const it of items) {
            if (!it || !it.o) continue;
            if (it.p === "usesTechnique") {
              addUniq(c.techniques, it.o);
              if (it.oname && !e.techniques[it.o]) e.techniques[it.o] = { id: it.o.split("/").pop(), name: it.oname, tactics: [], mitigations: [] };
            } else if (it.p === "usesSoftware") {
              addUniq(c.software, it.o);
              if (it.oname && !e.software[it.o]) e.software[it.o] = { name: it.oname };
            } else if (it.p === "aiRole") {
              addUniq(c.ai_roles, it.o);
            } else if (it.p === "attributedTo") {
              addUniq(c.groups, it.o);
            }
          }
        }
      }
    }
    const add = (m, k, v, grade) => {
      const x = m.get(k) || m.set(k, new Map()).get(k);
      const cur = x.get(v);
      if (!cur || (grade && GRADES.indexOf(grade) >= 0 && (GRADES.indexOf(cur) < 0 || GRADES.indexOf(grade) < GRADES.indexOf(cur)))) {
        x.set(v, grade || cur || null);
      }
    };
    const idx = { vulnBy: new Map(), techBy: new Map(), softBy: new Map(), mitTechs: new Map(), weakVulns: new Map(), catVulns: new Map(),
      vendorVulns: new Map(), groupCampaigns: new Map(), techCampaigns: new Map(), softCampaigns: new Map(),
      campAiRoles: new Map(), aiRoleCampaigns: new Map(), campVictims: new Map(), mcampVictims: new Map(),
      stated: new Map(), possible: new Map(), groupAttacks: new Map(),
      sectorGroups: new Map(), countryGroups: new Map(), groupSectors: new Map(), groupCountries: new Map(),
      aiRoleAttacks: new Map(), aiRoleGroups: new Map(), groupAiRoles: new Map(), aiRoleSectors: new Map(), sectorAiRoles: new Map(),
      aiRoleTechs: new Map(), victims: new Map(), groupVictims: new Map(), aiRoleVictims: new Map(), vulnVictims: new Map(),
      rebrandBy: new Map(), rebrandedInto: new Map(), pkgVulns: new Map(), vulnPkgs: new Map(),
      allCache: new Map(), degree: new Map() };
    const bump = (m, a, b) => { const x = m.get(a) || m.set(a, new Map()).get(a); x.set(b, (x.get(b) || 0) + 1); };
    const betterGrade = (a, b) => {
      if (!b) return a || null;
      if (!a) return b;
      const ia = GRADES.indexOf(a), ib = GRADES.indexOf(b);
      if (ib < 0) return a;
      if (ia < 0) return b;
      return ib < ia ? b : a;
    };
    for (const [g, x] of Object.entries(e.groups)) {
      for (const [v, grade] of Object.entries(x.cves || {})) add(idx.vulnBy, v, g, grade);
      for (const t of x.techniques || []) add(idx.techBy, t, g);
      for (const s of x.software || []) add(idx.softBy, s, g);
      for (const prev of x.rebrand_of || []) {
        add(idx.rebrandBy, g, prev, "attributed");
        add(idx.rebrandedInto, prev, g, "attributed");
      }
    }
    for (const [pk, p] of Object.entries(e.packages)) {
      for (const v of p.vulns || []) {
        add(idx.pkgVulns, pk, v, "confirmed");
        add(idx.vulnPkgs, v, pk, "confirmed");
      }
    }
    for (const [c, x] of Object.entries(e.campaigns)) {
      for (const [v, grade] of Object.entries(x.cves || {})) add(idx.vulnBy, v, c, grade);
      for (const g of x.groups || []) add(idx.groupCampaigns, g, c, "attributed");
      for (const t of x.techniques || []) add(idx.techCampaigns, t, c, "attributed");
      for (const s of x.software || []) add(idx.softCampaigns, s, c, "attributed");
      for (const ar of x.ai_roles || []) {
        add(idx.campAiRoles, c, ar, "attributed");
        add(idx.aiRoleCampaigns, ar, c, "attributed");
      }
    }
    for (const [t, x] of Object.entries(e.techniques)) for (const m of x.mitigations || []) add(idx.mitTechs, m, t);
    for (const [v, x] of Object.entries(e.vulns)) {
      for (const w of x.cwe || []) add(idx.weakVulns, w, v);
      for (const pk of x.packages || []) {
        add(idx.vulnPkgs, v, pk, "confirmed");
        add(idx.pkgVulns, pk, v, "confirmed");
      }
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
        for (const t of r.techniques || []) bump(idx.aiRoleTechs, ar, t);
      }
      if (r.named && r.victim) {
        const vn = r.victim;
        let rec = idx.victims.get(vn);
        if (!rec) {
          rec = { count: 0, grade: null, sector: null, country: null, groups: new Map(), aiRoles: new Map(),
            vulns: new Map(), techniques: new Map(), mcampaigns: new Map(), rows: [] };
          idx.victims.set(vn, rec);
        }
        rec.count++;
        rec.grade = betterGrade(rec.grade, r.victim_grade);
        if (!rec.sector && r.sector) rec.sector = r.sector;
        if (!rec.country && r.country) rec.country = r.country;
        rec.rows.push(r);
        for (const g of r.groups || []) {
          rec.groups.set(g, betterGrade(rec.groups.get(g), r.group_grade || r.victim_grade));
          const gv = idx.groupVictims.get(g) || idx.groupVictims.set(g, new Map()).get(g);
          gv.set(vn, (gv.get(vn) || 0) + 1);
        }
        for (const ar of r.ai_roles || []) {
          rec.aiRoles.set(ar, betterGrade(rec.aiRoles.get(ar), r.ai_grade || r.victim_grade));
          const av = idx.aiRoleVictims.get(ar) || idx.aiRoleVictims.set(ar, new Map()).get(ar);
          av.set(vn, (av.get(vn) || 0) + 1);
        }
        for (const v of r.vulns || []) {
          rec.vulns.set(v, betterGrade(rec.vulns.get(v), r.victim_grade || "attributed"));
          const vv = idx.vulnVictims.get(v) || idx.vulnVictims.set(v, new Map()).get(v);
          vv.set(vn, (vv.get(vn) || 0) + 1);
        }
        for (const t of r.techniques || []) rec.techniques.set(t, (rec.techniques.get(t) || 0) + 1);
      }
    }
    // Infer links between MITRE campaigns and named victims whose name matches the campaign title in the date window
    const campEntries = Object.entries(e.campaigns).filter(([, c]) => c && c.name);
    if (campEntries.length && idx.victims.size) {
      const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const campLower = campEntries.map(([ck, c]) => {
        const lo = (c.first || c.last) ? Date.parse(c.first || c.last) - 60 * 864e5 : null;
        const hi = (c.last || c.first) ? Date.parse(c.last || c.first) + 60 * 864e5 : null;
        return { ck, c, lc: c.name.toLowerCase(), lo, hi };
      });
      for (const [vn, vRec] of idx.victims.entries()) {
        if (vn.length < 5) continue;
        const vl = vn.toLowerCase();
        let re = null;
        for (const { ck, c, lc, lo, hi } of campLower) {
          if (!lc.includes(vl)) continue;
          if (!re) re = new RegExp(`(?:^|[^a-z0-9])${esc(vl)}(?:$|[^a-z0-9])`, "i");
          if (!re.test(c.name)) continue;
          const matchedRows = vRec.rows.filter((r) => {
            if (!r.date || lo == null || hi == null) return true;
            const ms = Date.parse(r.date);
            return ms >= lo && ms <= hi;
          });
          if (!matchedRows.length) continue;
          add(idx.campVictims, ck, vn, "inferred");
          const mv = idx.mcampVictims.get(ck) || idx.mcampVictims.set(ck, new Set()).get(ck);
          mv.add(vn);
          vRec.mcampaigns.set(ck, betterGrade(vRec.mcampaigns.get(ck), "inferred"));
          for (const mr of matchedRows) {
            for (const ar of mr.ai_roles || []) {
              if (!idx.campAiRoles.get(ck)?.has(ar)) {
                add(idx.campAiRoles, ck, ar, "inferred");
                add(idx.aiRoleCampaigns, ar, ck, "inferred");
              }
            }
          }
        }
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
      case "package": { const p = e.packages[k] || {}; return p.purl || p.name || k.split("/").pop(); }
      case "category": return e.categories[k] || k.split("/").pop();
      case "sector": return (d[k] || {}).name || k.split("/").pop();
      case "country": return country(k);
      case "victim": return k;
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
    package: { label: "Software package or CI/CD", plural: "packages" },
    category: { label: "Product category", plural: "product categories" },
    vendor: { label: "Vendor", plural: "vendors" },
    victim: { label: "Victim organisation", plural: "victim organisations" },
    sector: { label: "Victim sector", plural: "victim sectors" },
    country: { label: "Victim country", plural: "victim countries" },
    ai_role: { label: "AI role", plural: "AI roles" },
  },

  // one visual vocabulary for every graph picture: a colour family and a glyph per kind (ADR 0037).
  // Three hues only (they stay apart for colour-blind readers in any pairing); the glyph and the label carry the kind.
  FAMILY: { group: "threat", mcampaign: "threat", vuln: "exposure", weakness: "exposure", package: "exposure", category: "exposure", vendor: "exposure",
    mitigation: "defence", technique: "behaviour", software: "behaviour", ai_role: "behaviour", victim: "context", sector: "context", country: "context" },
  FAMILIES: { threat: "Attackers", exposure: "Weak points", defence: "Defences", behaviour: "How they operate", context: "Victims" },
  glyph(kind, k) {
    if (kind === "country") return k;
    if (kind === "technique") return "T";
    return { group: "G", mcampaign: "C", vuln: "CVE", weakness: "CWE", package: "Pkg", category: "Pr", vendor: "Ve", software: "Sw", mitigation: "M", victim: "Or", sector: "Se", ai_role: "AI" }[kind] || "?";
  },

  // every entity of a kind, most connected first
  all(kind) {
    const e = KG.ent, i = KG.idx;
    if (i.allCache && i.allCache.has(kind)) return i.allCache.get(kind);
    const n = (m, k) => (m.get(k) || []).length || (m.get(k) || new Map()).size || 0;
    const list = {
      group: () => Object.keys(e.groups).map((k) => [k, n(i.groupAttacks, k) + Object.keys(e.groups[k].cves || {}).length]),
      vuln: () => Object.keys(e.vulns).map((k) => [k, n(i.stated, k) + n(i.possible, k) + n(i.vulnBy, k)]),
      technique: () => Object.keys(e.techniques).map((k) => [k, n(i.techBy, k) + n(i.techCampaigns, k)]),
      software: () => Object.keys(e.software).map((k) => [k, n(i.softBy, k) + n(i.softCampaigns, k)]),
      mitigation: () => Object.keys(e.mitigations).map((k) => [k, n(i.mitTechs, k)]),
      mcampaign: () => Object.keys(e.campaigns).map((k) => [k, Object.keys(e.campaigns[k].cves || {}).length + (e.campaigns[k].techniques || []).length + (i.mcampVictims.get(k) ? i.mcampVictims.get(k).size : 0)]),
      weakness: () => Object.keys(e.weaknesses).map((k) => [k, n(i.weakVulns, k)]),
      package: () => Object.keys(e.packages).map((k) => [k, n(i.pkgVulns, k) + ((e.packages[k] || {}).advisories || []).length]),
      category: () => [...i.catVulns.keys()].map((k) => [k, n(i.catVulns, k)]),
      vendor: () => [...i.vendorVulns.keys()].map((k) => [k, n(i.vendorVulns, k)]),
      victim: () => [...i.victims.entries()].map(([k, v]) => [k, v.count]),
      sector: () => [...i.sectorGroups.keys()].map((k) => [k, [...i.sectorGroups.get(k).values()].reduce((a, b) => a + b, 0)]),
      country: () => [...i.countryGroups.keys()].map((k) => [k, [...i.countryGroups.get(k).values()].reduce((a, b) => a + b, 0)]),
      ai_role: () => [...i.aiRoleAttacks.keys()].map((k) => [k, (i.aiRoleAttacks.get(k) || []).length]),
    }[kind];
    const cmp = kind === "victim"
      ? (a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)
      : (a, b) => b[1] - a[1] || KG.name(kind, a[0]).localeCompare(KG.name(kind, b[0]));
    const res = list ? list().sort(cmp) : [];
    if (i.allCache) i.allCache.set(kind, res);
    return res;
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
      weakness: (k) => [KG.name("weakness", k)],
      package: (k) => { const p = e.packages[k] || {}; return [p.purl, p.name, p.ecosystem, ...(p.advisories || [])]; },
      category: (k) => [KG.name("category", k)], vendor: (k) => [k],
      victim: (k) => [k],
      sector: (k) => [KG.name("sector", k)], country: (k) => [KG.name("country", k), k],
      ai_role: (k) => [KG.name("ai_role", k), k],
    };
    for (const kind of Object.keys(KG.KINDS)) {
      const items = KG.all(kind);
      for (const [k, w] of items) {
        const t = kind === "victim" ? k.toLowerCase() : text[kind](k).filter(Boolean).join(" ").toLowerCase();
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
        ["Suspected state sponsor", g.state ? country(g.state) : null],
        ["Observed active", g.first || g.last ? [g.first, g.last].filter(Boolean).join(" to ") : null],
        ["Attacks in the current selection", fmt.format((i.groupAttacks.get(k) || []).length)]];
    }
    if (kind === "package" && e.packages[k]) {
      const p = e.packages[k];
      return [["Package URL", p.purl], ["Ecosystem", p.ecosystem],
        ["Advisories", (p.advisories || []).slice(0, 12).join(", ")],
        ["Malicious package", p.malicious ? "yes (OpenSSF MAL)" : null]];
    }
    if (kind === "technique" && e.techniques[k]) return [["Tactics", (e.techniques[k].tactics || []).join(", ")]];
    if (kind === "software" && e.software[k]) { const s = e.software[k]; return [["Kind", s.kind], ["Used for", (s.categories || []).join(", ")], ["ATT&CK ID", s.id]]; }
    if (kind === "mcampaign" && e.campaigns[k]) { const c = e.campaigns[k]; return [["ATT&CK ID", c.id], ["Seen", [c.first, c.last].filter(Boolean).join(" to ")]]; }
    if (kind === "victim" && i.victims.has(k)) {
      const v = i.victims.get(k);
      return [["Sector", v.sector ? KG.name("sector", v.sector) : null], ["Country", v.country ? country(v.country) : null],
        ["Best evidence grade", v.grade], ["Reported attacks in selection", fmt.format(v.count)]];
    }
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
    const topVictims = (vm, limit) => [...(vm || new Map()).entries()]
      .sort((a, b) => b[1] - a[1] || ((i.victims.get(a[0])?.grade ? GRADES.indexOf(i.victims.get(a[0]).grade) : 9) - (i.victims.get(b[0])?.grade ? GRADES.indexOf(i.victims.get(b[0]).grade) : 9)))
      .slice(0, limit)
      .map(([vn, cnt]) => [vn, i.victims.get(vn)?.grade || null, cnt]);
    if (kind === "group") {
      const g = e.groups[k] || {};
      push("vuln", "CVEs it exploits", Object.entries(g.cves || {}).map(([v, grade]) => [v, grade, (i.stated.get(v) || []).length + (i.possible.get(v) || []).length + 1]));
      push("technique", "Techniques it uses", (g.techniques || []).map((t) => [t, null, (i.techBy.get(t) || new Map()).size]));
      push("software", "Malware and tools it uses", (g.software || []).map((s) => [s, null, (i.softBy.get(s) || new Map()).size]));
      push("mcampaign", "Campaigns attributed to it (ATT&CK)", fromMap(i.groupCampaigns.get(k)));
      push("group", "Rebrand or successor of", fromMap(i.rebrandBy.get(k)));
      push("group", "Succeeded by", fromMap(i.rebrandedInto.get(k)));
      push("victim", "Victims it attacked", topVictims(i.groupVictims.get(k), 40));
      push("sector", "Sectors it attacked", [...(i.groupSectors.get(k) || new Map())].map(([s, c]) => [s, null, c]));
      push("country", "Countries it attacked", [...(i.groupCountries.get(k) || new Map())].map(([c, n]) => [c, null, n]));
      push("ai_role", "AI roles involved", [...(i.groupAiRoles.get(k) || new Map())].map(([a, n]) => [a, null, n]));
    } else if (kind === "victim" && i.victims.has(k)) {
      const v = i.victims.get(k);
      push("group", "Groups that attacked it", [...v.groups.entries()].map(([g, gr]) => [g, gr, attacksOf(g) + 1]));
      push("ai_role", "AI roles involved", [...v.aiRoles.entries()].map(([ar, gr]) => [ar, gr, 2]));
      push("mcampaign", "Campaigns targeting it", [...v.mcampaigns.entries()].map(([c, gr]) => [c, gr, 2]));
      push("vuln", "CVEs exploited", [...v.vulns.entries()].map(([vl, gr]) => [vl, gr, 1]));
      push("technique", "Techniques used", [...v.techniques.entries()].map(([t, cnt]) => [t, null, cnt]));
      if (v.sector) push("sector", "Victim sector", [[v.sector, v.grade, 1]]);
      if (v.country) push("country", "Victim country", [[v.country, v.grade, 1]]);
    } else if (kind === "sector" || kind === "country") {
      const m = (kind === "sector" ? i.sectorGroups : i.countryGroups).get(k) || new Map();
      push("group", "Groups that attacked it", [...m].map(([g, c]) => [g, null, c]));
      if (kind === "sector") push("ai_role", "AI roles involved", [...(i.sectorAiRoles.get(k) || new Map())].map(([a, c]) => [a, null, c]));
    } else if (kind === "ai_role") {
      push("mcampaign", "Campaigns involving it", fromMap(i.aiRoleCampaigns.get(k)));
      push("group", "Groups linked to it", [...(i.aiRoleGroups.get(k) || new Map())].map(([g, c]) => [g, null, c]));
      push("victim", "Victims affected", [...(i.aiRoleVictims.get(k) || new Map()).entries()]
        .sort((a, b) => {
          const ga = i.victims.get(a[0])?.grade ? GRADES.indexOf(i.victims.get(a[0]).grade) : 9;
          const gb = i.victims.get(b[0])?.grade ? GRADES.indexOf(i.victims.get(b[0]).grade) : 9;
          return ga - gb || b[1] - a[1];
        })
        .slice(0, 50)
        .map(([vn, cnt]) => [vn, i.victims.get(vn)?.grade || null, cnt]));
      push("technique", "Techniques used", [...(i.aiRoleTechs.get(k) || new Map())].map(([t, c]) => [t, null, c]));
      push("sector", "Sectors affected", [...(i.aiRoleSectors.get(k) || new Map())].map(([s, c]) => [s, null, c]));
    } else if (kind === "vuln") {
      const v = e.vulns[k] || {}, by = i.vulnBy.get(k) || new Map();
      push("group", "Groups that exploit it", [...by].filter(([x]) => x.startsWith("group/")).map(([x, g]) => [x, g, attacksOf(x) + 1]));
      push("mcampaign", "Campaigns that exploited it", [...by].filter(([x]) => x.startsWith("campaign/")).map(([x, g]) => [x, g, 1]));
      push("victim", "Victims hit", topVictims(i.vulnVictims.get(k), 40));
      push("category", "Product category", [[v.category, "inferred", 1]]);
      push("vendor", "Vendor", [[v.vendor, null, 1]]);
      push("weakness", "Weakness", (v.cwe || []).map((w) => [w, null, 1]));
      push("package", "Affected packages", fromMap(i.vulnPkgs.get(k)));
    } else if (kind === "package") {
      push("vuln", "Vulnerabilities", fromMap(i.pkgVulns.get(k)));
    } else if (kind === "technique") {
      push("group", "Groups that use it", [...(i.techBy.get(k) || new Map()).keys()].map((g) => [g, null, attacksOf(g) + 1]));
      push("mcampaign", "Campaigns that used it", fromMap(i.techCampaigns.get(k)));
      push("mitigation", "Mitigations that cover it", ((e.techniques[k] || {}).mitigations || []).map((m) => [m, "attributed", 1]));
    } else if (kind === "software") {
      push("group", "Groups that use it", [...(i.softBy.get(k) || new Map()).keys()].map((g) => [g, null, attacksOf(g) + 1]));
      push("mcampaign", "Campaigns that used it", fromMap(i.softCampaigns.get(k)));
    } else if (kind === "mitigation") {
      push("technique", "Techniques it covers", [...(i.mitTechs.get(k) || new Map()).keys()].map((t) => [t, "attributed", (i.techBy.get(t) || new Map()).size]));
    } else if (kind === "mcampaign") {
      const c = e.campaigns[k] || {};
      push("group", "Attributed to", (c.groups || []).map((g) => [g, "attributed", 1]));
      push("ai_role", "AI roles involved", fromMap(i.campAiRoles.get(k)));
      push("victim", "Victims targeted", fromMap(i.campVictims.get(k)));
      push("vuln", "CVEs it exploited", Object.entries(c.cves || {}).map(([v, g]) => [v, g, 1]));
      push("technique", "Techniques it uses", (c.techniques || []).map((t) => [t, "attributed", (i.techBy.get(t) || new Map()).size + 1]));
      push("software", "Malware and tools it uses", (c.software || []).map((s) => [s, "attributed", (i.softBy.get(s) || new Map()).size + 1]));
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
    "AI roles involved": "AI role", "Groups linked to it": "← AI role", "Sectors affected": "affected",
    "Victims it attacked": "attacked", "Victims affected": "affected", "Victims targeted": "targeted",
    "Campaigns targeting it": "← targeted", "Campaigns involving it": "← AI role", "Campaigns that used it": "← uses",
    "Techniques used": "used", "Victim sector": "sector", "Victim country": "country",
    "CVEs exploited": "← exploited at", "Victims hit": "hit",
    "Affected packages": "affects package", "Rebrand or successor of": "rebrand of", "Succeeded by": "succeeded by" },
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
    // If target is a victim organisation, check its compact edge list directly so capped group/AI victim lists never hide a path
    const targetToVictim = new Map();
    if (b.kind === "victim" && KG.idx.victims.has(b.key)) {
      for (const e of KG.edges("victim", b.key)) {
        const revRel = e.rel.startsWith("← ") ? e.rel.slice(2) : "← " + e.rel;
        targetToVictim.set(id(e), { kind: b.kind, key: b.key, rel: revRel, grade: e.grade, weight: e.weight });
      }
    }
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
        const stepEdges = KG.edges(cur.kind, cur.key);
        const directToGoal = targetToVictim.get(cid);
        if (directToGoal && !stepEdges.some((e) => id(e) === goal)) stepEdges.push(directToGoal);
        for (const e of stepEdges) {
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
