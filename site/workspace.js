// Graph Workspace for explore.html (ADR 0048):
//   1. 360° Entity Dossiers (with Attack Claim & Conflict Ledger + Group rebrandOf lineage)
//   2. Multi-Hop Path Finder (live BFS over full KG, plain-English direction, subway SVG, no-path frontier)
//   3. Visual Query Builder (SHACL-guided sentence tree -> ADR 0020 GRAPH ?claim SPARQL + live results)
// All strings are inserted via textContent / DOM nodes, never innerHTML.
"use strict";

const WS = (() => {
  const CY_BASE_FALLBACK = "https://taferh.github.io/cyberattack-dashboard/";
  const GRADE_ORDER = ["confirmed", "attributed", "claimed", "inferred", "speculative"];
  const GRADE_RANK = { speculative: 0, inferred: 1, claimed: 2, attributed: 3, confirmed: 4 };
  const TAXONOMY_HUBS = new Set(["category", "country", "vendor"]);
  const TRANSIT_SKIP_KINDS = new Set(["category", "country", "vendor"]);

  const EDGE_VERBS = {
    affectsPackage: { out: "affects open-source package", in: "has vulnerability" },
    affectsProduct: { out: "affects product", in: "has vulnerability" },
    productCategory: { out: "in product category", in: "includes vulnerability" },
    vendor: { out: "made by vendor", in: "has vulnerability" },
    weakness: { out: "classified as weakness", in: "manifested in vulnerability" },
    exploits: { out: "exploits vulnerability", in: "exploited by" },
    usesTechnique: { out: "uses technique", in: "used by" },
    usesSoftware: { out: "uses malware/tool", in: "used by" },
    mitigates: { out: "mitigates technique", in: "mitigated by" },
    rebrandOf: { out: "is a rebrand of", in: "rebranded into" },
    attributedTo: { out: "attributed to group", in: "ran campaign" },
    attackedBy: { out: "attacked by", in: "carried out / claimed attack on" },
    sector: { out: "in victim sector", in: "includes victim" },
    country: { out: "in country", in: "includes victim" },
    aiRole: { out: "involves AI role", in: "observed in" },
  };

  const SHORT_VERBS = {
    affectsPackage: { out: "affects pkg", in: "has vuln" },
    affectsProduct: { out: "affects", in: "has vuln" },
    productCategory: { out: "category", in: "includes" },
    vendor: { out: "vendor", in: "has vuln" },
    weakness: { out: "weakness", in: "seen in" },
    exploits: { out: "exploits", in: "exploited by" },
    usesTechnique: { out: "uses", in: "used by" },
    usesSoftware: { out: "uses tool", in: "used by" },
    mitigates: { out: "mitigates", in: "mitigated by" },
    rebrandOf: { out: "rebrand of", in: "rebranded" },
    attributedTo: { out: "attributed to", in: "campaign" },
    attackedBy: { out: "attacked by", in: "attacked" },
    sector: { out: "in sector", in: "includes" },
    country: { out: "in country", in: "includes" },
    aiRole: { out: "AI role", in: "observed in" },
  };

  const PRED_LABELS = {
    attackedBy: "Attacker group",
    recordsLeaked: "Records leaked",
    attackDate: "Attack date",
    listedDate: "Leak-site listing date",
    disclosureDate: "Disclosure date",
    discoveryDate: "Discovery date",
    ransomDemandedUSD: "Ransom demanded (USD)",
    aiRole: "AI role",
    aiAgentCount: "AI agent scale",
    humanRole: "Human role",
    directedBy: "Directing party",
    laterReportedAs: "Later confirmed by regulator",
    exploits: "Exploited vulnerability",
    victim: "Victim organisation",
  };

  const QB_CLASSES = {
    attack:     { label: "Attack",               rdfClass: "cy:Attack",        varBase: "attack" },
    group:      { label: "Threat Group",         rdfClass: "cy:AttackerGroup", varBase: "group" },
    vuln:       { label: "Vulnerability (CVE)",  rdfClass: "cy:Vulnerability", varBase: "vuln" },
    package:    { label: "OSV Package",          rdfClass: "cy:Package",       varBase: "pkg" },
    mitigation: { label: "ATT&CK Mitigation",    rdfClass: "cy:Mitigation",    varBase: "mitigation" },
    technique:  { label: "ATT&CK Technique",     rdfClass: "cy:Technique",     varBase: "tech" },
    mcampaign:  { label: "Campaign",             rdfClass: "cy:Campaign",      varBase: "campaign" },
    ai_role:    { label: "AI Role",              rdfClass: null, scheme: "vocab:ai-role", varBase: "aiRole" },
    sector:     { label: "Victim Sector",        rdfClass: null, scheme: "vocab:sector",  varBase: "sector" },
    weakness:   { label: "Weakness (CWE)",       rdfClass: "cy:Weakness",      varBase: "weakness" },
  };
  const QB_ROOT_KINDS = ["attack", "group", "vuln", "package", "mitigation", "technique", "mcampaign", "ai_role", "sector"];

  const QB_RELATIONS = {
    attack: [
      { p: "attackedBy", dir: "out", targetKind: "group",   label: "was attacked by" },
      { p: "sector",     dir: "out", targetKind: "sector",  label: "targets victim sector" },
      { p: "aiRole",     dir: "out", targetKind: "ai_role", label: "involves AI role" },
      { p: "exploits",   dir: "out", targetKind: "vuln",    label: "exploits vulnerability" },
    ],
    group: [
      { p: "attackedBy",    dir: "in",  targetKind: "victim",    label: "attacked victim" },
      { p: "rebrandOf",     dir: "out", targetKind: "group",     label: "is a rebrand of (predecessor)" },
      { p: "rebrandOf",     dir: "in",  targetKind: "group",     label: "rebranded into (successor)" },
      { p: "exploits",      dir: "out", targetKind: "vuln",      label: "exploits vulnerability" },
      { p: "usesTechnique", dir: "out", targetKind: "technique", label: "uses technique" },
      { p: "attributedTo",  dir: "in",  targetKind: "mcampaign", label: "ran campaign" },
    ],
    victim: [
      { p: "attackedBy", dir: "out", targetKind: "group",   label: "was attacked by" },
      { p: "sector",     dir: "out", targetKind: "sector",  label: "in victim sector" },
      { p: "aiRole",     dir: "out", targetKind: "ai_role", label: "involves AI role" },
      { p: "exploits",   dir: "out", targetKind: "vuln",    label: "exploited via CVE" },
    ],
    vuln: [
      { p: "exploits",       dir: "in",  targetKind: "group",     label: "exploited by group" },
      { p: "exploits",       dir: "in",  targetKind: "mcampaign", label: "exploited in campaign" },
      { p: "affectsPackage", dir: "out", targetKind: "package",   label: "affects OSV package" },
      { p: "weakness",       dir: "out", targetKind: "weakness",  label: "classified as weakness" },
    ],
    package: [
      { p: "affectsPackage", dir: "in", targetKind: "vuln", label: "has vulnerability" },
    ],
    mcampaign: [
      { p: "attributedTo",  dir: "out", targetKind: "group",     label: "attributed to group" },
      { p: "exploits",      dir: "out", targetKind: "vuln",      label: "exploits vulnerability" },
      { p: "usesTechnique", dir: "out", targetKind: "technique", label: "uses technique" },
      { p: "aiRole",        dir: "out", targetKind: "ai_role",   label: "involves AI role" },
    ],
    technique: [
      { p: "usesTechnique", dir: "in", targetKind: "group",      label: "used by group" },
      { p: "usesTechnique", dir: "in", targetKind: "mcampaign",  label: "used in campaign" },
      { p: "mitigates",     dir: "in", targetKind: "mitigation", label: "mitigated by control" },
    ],
    mitigation: [
      { p: "mitigates", dir: "out", targetKind: "technique", label: "mitigates technique" },
    ],
    ai_role: [
      { p: "aiRole", dir: "in", targetKind: "victim",    label: "observed at victim" },
      { p: "aiRole", dir: "in", targetKind: "mcampaign", label: "observed in campaign" },
    ],
    sector: [
      { p: "sector", dir: "in", targetKind: "victim", label: "includes victim" },
    ],
    weakness: [
      { p: "weakness", dir: "in", targetKind: "vuln", label: "manifested in vulnerability" },
    ],
  };

  let dataRef = null;
  let getSelRef = () => [];
  let onOpenEntityScopeRef = null;
  let selRows = [];
  let claimLookup = new Map();
  let nodesMap = new Map();   // nodeId ("kind|key") -> { id, kind, key, label, sub }
  let adjMap = new Map();     // nodeId -> [{ from, to, p, dir, grade, src, q, attackId }]
  let attackById = new Map(); // attackId -> row
  let qbSeq = 1;

  const S = {
    tab: "dossiers",
    dossierFilter: "",
    selectedDossier: null,    // { kind, key }
    pathFrom: null,           // nodeId
    pathTo: null,             // nodeId
    pathFromFilter: "",
    pathToFilter: "",
    pathMaxHops: 5,
    pathMinGrade: "claimed",
    selectedRouteIdx: 0,
    qbPresetId: "conti-rebrand-attacks",
    qb: null,
    qbCopied: false,
    qbLens: "query",
    qbDim: null,
    qbMatrixDims: null,
    canvasReady: false,
    widgets: [],
    editingWidgetIdx: -1,
    dashFeedback: "",
    qbPinFeedback: "",
  };

  // ------------------------------------------------------------------ small helpers
  const nid = (kind, key) => `${kind}|${key}`;
  const gScore = (g) => (g in GRADE_RANK ? GRADE_RANK[g] : 2);
  const clip = (s, n) => { s = String(s || ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
  const verbFor = (p, dir) => (EDGE_VERBS[p] ? EDGE_VERBS[p][dir === "in" ? "in" : "out"] : p);
  const shortVerb = (p, dir) => (SHORT_VERBS[p] ? SHORT_VERBS[p][dir === "in" ? "in" : "out"] : p);
  const bestGrade = (a, b) => (!b ? a || "claimed" : !a ? b : gScore(b) > gScore(a) ? b : a);
  const idBase = () => (dataRef && dataRef.meta && dataRef.meta.id_base) || `${CY_BASE_FALLBACK}id/`;
  const vocabBase = () => (dataRef && dataRef.meta && dataRef.meta.vocab_base) || `${CY_BASE_FALLBACK}vocab/`;
  const nsBase = () => idBase().replace(/id\/$/, "ns#");

  function displayName(kind, key) {
    if (kind === "attack") {
      const r = attackById.get(key);
      if (r) return r.named && r.victim ? r.victim : `Unnamed attack (${key.slice(-8)})`;
      return key.split("/").pop();
    }
    return KG.name(kind, key);
  }

  function gradePill(g, prefix) {
    const gr = g && g in GRADE_RANK ? g : "claimed";
    return el("span", { class: `ws-grade g-${gr}` },
      el("span", { class: "ws-grade-dot", "aria-hidden": "true" }),
      el("span", { text: prefix ? `${prefix}: ${gr}` : gr }));
  }

  function kindGlyph(kind) {
    const g = kind === "attack" ? "A" : KG.glyph(kind, "");
    return el("span", { class: `ws-glyph k-${kind}`, text: g });
  }

  function entityChip(kind, key, labelOverride, { clickable = true } = {}) {
    const lbl = labelOverride || displayName(kind, key);
    if (!clickable) {
      return el("span", { class: "ws-chip" }, kindGlyph(kind), el("span", { text: lbl }));
    }
    return el("button", {
      type: "button",
      class: "ws-chip",
      title: "Open 360° dossier",
      onclick: () => openDossier(kind, key),
    }, kindGlyph(kind), el("span", { text: lbl }));
  }

  function tripleText(step) {
    const f = nodesMap.get(step.from);
    const t = nodesMap.get(step.to);
    const fl = f ? f.label : step.fromLabel || step.from;
    const tl = t ? t.label : step.toLabel || step.to;
    const subj = step.dir === "out" ? fl : tl;
    const obj = step.dir === "out" ? tl : fl;
    return `RDF: ${subj} ──cy:${step.p}──▶ ${obj}`;
  }

  // ------------------------------------------------------------------ claim lookup & live graph build
  function indexEntClaims(entClaims) {
    claimLookup = new Map();
    if (!entClaims || !entClaims.entities) return;
    const sources = entClaims.sources || {};
    for (const [subj, items] of Object.entries(entClaims.entities)) {
      if (!Array.isArray(items)) continue;
      for (const c of items) {
        if (!c || !c.o) continue;
        const src = sources[c.s] || {};
        const rec = { p: c.p, o: c.o, grade: c.g || "attributed", src: src.name || c.s || "Reference source", q: c.q || "" };
        const k1 = `${subj}|${c.o}`;
        const k2 = `${c.o}|${subj}`;
        (claimLookup.get(k1) || claimLookup.set(k1, []).get(k1)).push(rec);
        (claimLookup.get(k2) || claimLookup.set(k2, []).get(k2)).push(rec);
      }
    }
  }

  function claimForPair(aKey, bKey, pred) {
    const hits = claimLookup.get(`${aKey}|${bKey}`) || [];
    const exact = hits.find((h) => h.p === pred);
    return exact || hits[0] || null;
  }

  function buildGraph(rows) {
    selRows = rows || [];
    nodesMap = new Map();
    adjMap = new Map();
    attackById = new Map();
    for (const r of (dataRef ? dataRef.rows : [])) attackById.set(r.id, r);

    const addNode = (kind, key, sub = "") => {
      if (!key) return null;
      const id = nid(kind, key);
      if (!nodesMap.has(id)) {
        nodesMap.set(id, { id, kind, key, label: displayName(kind, key), sub });
        adjMap.set(id, []);
      }
      return id;
    };

    const edgeSet = new Set();
    const addEdge = (fk, fkey, p, tk, tkey, grade, src, q, attackId = null) => {
      const f = addNode(fk, fkey);
      const t = addNode(tk, tkey);
      if (!f || !t || f === t) return;
      const eKey = `${f}|${p}|${t}`;
      if (edgeSet.has(eKey)) return;
      edgeSet.add(eKey);
      const cl = claimForPair(fkey, tkey, p);
      const g = (cl && cl.grade) || grade || "attributed";
      const s = (cl && cl.src) || src || "Reference knowledge graph";
      const qt = (cl && cl.q) || q || "";
      adjMap.get(f).push({ from: f, to: t, p, dir: "out", grade: g, src: s, q: qt, attackId });
      adjMap.get(t).push({ from: t, to: f, p, dir: "in", grade: g, src: s, q: qt, attackId });
    };

    const E = KG.ent || {};
    // Reference nodes & edges
    for (const [gk, g] of Object.entries(E.groups || {})) {
      addNode("group", gk, g.first || g.last ? `Active ${g.first || "?"}–${g.last || "?"}` : "Threat group");
      for (const prev of (g.rebrand_of || [])) {
        addEdge("group", gk, "rebrandOf", "group", prev, "attributed", "MISP galaxy / reference", `${g.name || gk} carries cy:rebrandOf link to ${displayName("group", prev)}.`);
      }
      for (const [vk, vg] of Object.entries(g.cves || {})) {
        if (E.vulns && E.vulns[vk]) addEdge("group", gk, "exploits", "vuln", vk, vg || "claimed", "Group profile / ATT&CK", `${g.name || gk} linked to ${displayName("vuln", vk)}.`);
      }
      for (const tk of (g.techniques || [])) {
        if (E.techniques && E.techniques[tk]) addEdge("group", gk, "usesTechnique", "technique", tk, "attributed", "MITRE ATT&CK Enterprise", `${g.name || gk} uses ${displayName("technique", tk)}.`);
      }
      for (const sk of (g.software || [])) {
        if (E.software && E.software[sk]) addEdge("group", gk, "usesSoftware", "software", sk, "attributed", "MITRE ATT&CK Enterprise", `${g.name || gk} uses ${displayName("software", sk)}.`);
      }
    }
    for (const [pk, p] of Object.entries(E.packages || {})) {
      addNode("package", pk, `${p.ecosystem || "OSV"}${p.malicious ? " · MAL-*" : ""}`);
      for (const vk of (p.vulns || [])) {
        if (E.vulns && E.vulns[vk]) addEdge("vuln", vk, "affectsPackage", "package", pk, "confirmed", "OSV / GitHub Advisories", `OSV confirms ${displayName("vuln", vk)} affects ${p.purl || pk}.`);
      }
    }
    for (const [vk, v] of Object.entries(E.vulns || {})) {
      const subParts = [v.cvss != null ? `CVSS ${v.cvss}` : null, v.kev ? "KEV" : null].filter(Boolean);
      addNode("vuln", vk, subParts.join(" · ") || "Vulnerability");
      for (const w of (v.cwe || [])) {
        if (E.weaknesses && E.weaknesses[w] !== undefined) addEdge("vuln", vk, "weakness", "weakness", w, "confirmed", "NVD / CVE List V5", `${v.cve || vk} classified as ${w}.`);
      }
      for (const pk of (v.packages || [])) {
        if (E.packages && E.packages[pk]) addEdge("vuln", vk, "affectsPackage", "package", pk, "confirmed", "OSV / GitHub Advisories", `OSV links ${v.cve || vk} to ${displayName("package", pk)}.`);
      }
      if (v.category) addEdge("vuln", vk, "productCategory", "category", v.category, "inferred", "Rule: product-category", `Product category inferred for ${v.cve || vk}.`);
      if (v.vendor) addEdge("vuln", vk, "vendor", "vendor", v.vendor, "confirmed", "CVE List V5 / CISA KEV", `Vendor recorded for ${v.cve || vk}.`);
    }
    for (const [tk, t] of Object.entries(E.techniques || {})) {
      addNode("technique", tk, (t.tactics || []).slice(0, 2).join(", ") || "ATT&CK Technique");
      for (const mk of (t.mitigations || [])) {
        if (E.mitigations && E.mitigations[mk]) addEdge("mitigation", mk, "mitigates", "technique", tk, "attributed", "MITRE ATT&CK Enterprise", `${displayName("mitigation", mk)} mitigates ${displayName("technique", tk)}.`);
      }
    }
    for (const [mk] of Object.entries(E.mitigations || {})) addNode("mitigation", mk, "ATT&CK Mitigation");
    for (const [wk] of Object.entries(E.weaknesses || {})) addNode("weakness", wk, "CWE Weakness");
    for (const [ck, c] of Object.entries(E.campaigns || {})) {
      addNode("mcampaign", ck, c.id ? `ATT&CK ${c.id}` : "Campaign");
      for (const gk of (c.groups || [])) if (E.groups && E.groups[gk]) addEdge("mcampaign", ck, "attributedTo", "group", gk, "attributed", "MITRE ATT&CK Enterprise", `${c.name || ck} attributed to ${displayName("group", gk)}.`);
      for (const [vk, vg] of Object.entries(c.cves || {})) if (E.vulns && E.vulns[vk]) addEdge("mcampaign", ck, "exploits", "vuln", vk, vg || "attributed", "MITRE ATT&CK Enterprise", `${c.name || ck} exploited ${displayName("vuln", vk)}.`);
      for (const tk of (c.techniques || [])) if (E.techniques && E.techniques[tk]) addEdge("mcampaign", ck, "usesTechnique", "technique", tk, "attributed", "MITRE ATT&CK Enterprise", `${c.name || ck} uses ${displayName("technique", tk)}.`);
      for (const ar of (c.ai_roles || [])) addEdge("mcampaign", ck, "aiRole", "ai_role", ar, "attributed", "MITRE ATT&CK / ADR 0044", `${c.name || ck} involves AI role ${displayName("ai_role", ar)}.`);
    }

    // Aggregate named victims from current filtered rows so pathfinding spans real incidents without 50k attack nodes
    const vBest = new Map();
    const bumpPair = (map, k, grade, attackId) => {
      const cur = map.get(k);
      if (!cur || gScore(grade) > gScore(cur.grade)) map.set(k, { grade, attackId });
    };
    const vicGrp = new Map(), vicSec = new Map(), vicAi = new Map(), vicVuln = new Map();
    for (const r of selRows) {
      if (r.sector) addNode("sector", r.sector, "Victim sector");
      for (const ar of (r.ai_roles || [])) addNode("ai_role", ar, "AI role (ADR 0044)");
      if (!r.named || !r.victim) continue;
      const vn = r.victim;
      const vg = r.victim_grade || "claimed";
      vBest.set(vn, bestGrade(vBest.get(vn), vg));
      for (const g of (r.groups || [])) bumpPair(vicGrp, `${vn}|${g}`, r.group_grade || vg, r.id);
      if (r.sector) bumpPair(vicSec, `${vn}|${r.sector}`, vg, r.id);
      for (const ar of (r.ai_roles || [])) bumpPair(vicAi, `${vn}|${ar}`, r.ai_grade || vg, r.id);
      for (const v of (r.vulns || [])) bumpPair(vicVuln, `${vn}|${v}`, vg, r.id);
    }
    // Keep up to top 400 most connected/highest-grade named victims in BFS graph (plus any victim with AI role or CVE)
    const mustVictims = new Set();
    for (const key of vicAi.keys()) mustVictims.add(key.split("|")[0]);
    for (const key of vicVuln.keys()) mustVictims.add(key.split("|")[0]);
    const sortedV = [...vBest.entries()].sort((a, b) => gScore(b[1]) - gScore(a[1]) || a[0].localeCompare(b[0]));
    const keepV = new Set([...mustVictims, ...sortedV.slice(0, 350).map(([vn]) => vn)]);
    for (const vn of keepV) addNode("victim", vn, `Named victim (${vBest.get(vn) || "claimed"})`);
    const linkAgg = (map, pred, tk, src) => {
      for (const [pair, info] of map.entries()) {
        const sep = pair.lastIndexOf("|");
        const vn = pair.slice(0, sep), target = pair.slice(sep + 1);
        if (!keepV.has(vn)) continue;
        addEdge("victim", vn, pred, tk, target, info.grade, src, `Observed on reported incident against ${vn}.`, info.attackId);
      }
    };
    linkAgg(vicGrp, "attackedBy", "group", "Incident attribution claim");
    linkAgg(vicSec, "sector", "sector", "Sector classification");
    linkAgg(vicAi, "aiRole", "ai_role", "AI incident classification");
    linkAgg(vicVuln, "exploits", "vuln", "Reported incident CVE");

    // Seed smart defaults once
    if (!S.selectedDossier) S.selectedDossier = pickDefaultDossier();
    if (!S.pathFrom || !nodesMap.has(S.pathFrom) || !S.pathTo || !nodesMap.has(S.pathTo)) {
      const firstP = buildPresets()[0];
      if (firstP) { S.pathFrom = firstP.from; S.pathTo = firstP.to; S.pathMaxHops = firstP.maxHops; S.pathMinGrade = firstP.minGrade; }
      else {
        const allIds = [...nodesMap.keys()];
        S.pathFrom = allIds[0] || null;
        S.pathTo = allIds[1] || allIds[0] || null;
      }
    }
    if (!S.qb) S.qb = cloneQb(buildQbPresets()[0].spec);
  }

  // ------------------------------------------------------------------ dynamic entity resolvers (work on live & test data)
  function findGroupKey(match) {
    const E = KG.ent.groups || {};
    const m = match.toLowerCase();
    for (const [k, g] of Object.entries(E)) {
      if (k.toLowerCase() === m || k.toLowerCase().endsWith("/" + m) || (g.name || "").toLowerCase() === m) return k;
    }
    for (const [k, g] of Object.entries(E)) {
      if ((g.name || "").toLowerCase().includes(m) || (g.aliases || []).some((a) => a.toLowerCase() === m)) return k;
    }
    return null;
  }
  function findMitKey(code) {
    const E = KG.ent.mitigations || {};
    const u = code.toUpperCase();
    for (const [k, m] of Object.entries(E)) if ((m.id || "").toUpperCase() === u || k.toUpperCase().endsWith("/" + u)) return k;
    return null;
  }
  function findPkgKey(needle) {
    const E = KG.ent.packages || {};
    const n = needle.toLowerCase();
    for (const [k, p] of Object.entries(E)) {
      if (k.toLowerCase().includes(n) || (p.purl || "").toLowerCase().includes(n) || (p.name || "").toLowerCase().includes(n)) return k;
    }
    return null;
  }
  function findVulnKey(cve) {
    const E = KG.ent.vulns || {};
    const u = cve.toUpperCase();
    for (const [k, v] of Object.entries(E)) if ((v.cve || "").toUpperCase() === u || k.toUpperCase().endsWith("/" + u)) return k;
    return null;
  }
  function findSectorKey(needle) {
    const n = needle.toLowerCase();
    for (const [id, nd] of nodesMap.entries()) {
      if (nd.kind === "sector" && (nd.key.toLowerCase().includes(n) || nd.label.toLowerCase().includes(n))) return nd.key;
    }
    return null;
  }
  function findAiKey(needle) {
    const n = needle.toLowerCase();
    for (const [id, nd] of nodesMap.entries()) {
      if (nd.kind === "ai_role" && (nd.key.toLowerCase().includes(n) || nd.label.toLowerCase().includes(n))) return nd.key;
    }
    return null;
  }

  function buildPresets() {
    const out = [];
    const pushIf = (id, label, sub, fk, fkey, tk, tkey, maxHops = 5, minGrade = "claimed") => {
      if (!fkey || !tkey) return;
      const from = nid(fk, fkey), to = nid(tk, tkey);
      if (nodesMap.has(from) && nodesMap.has(to)) out.push({ id, label, sub, from, to, maxHops, minGrade });
    };
    pushIf("ray-m1051", "PyPI ray → M1051 Update Software", "4 hops · OSV → Campaign → Control", "package", findPkgKey("pypi/ray"), "mitigation", findMitKey("M1051"), 5, "claimed");
    pushIf("conti-healthcare", "Conti → Healthcare sector", "Rebrand + evidence-grade filter", "group", findGroupKey("conti"), "sector", findSectorKey("healthcare"), 5, "claimed");
    pushIf("conti-m1026", "Conti → M1026 Privileged Mgmt", "Direct vs successor routes", "group", findGroupKey("conti"), "mitigation", findMitKey("M1026"), 4, "attributed");
    pushIf("ai-m1047", "Unsanctioned AI agent → M1047 Audit", "Cross-class bridge", "ai_role", findAiKey("unsanctioned"), "mitigation", findMitKey("M1047"), 5, "attributed");
    pushIf("lockbit-m1051", "LockBit → M1051 Update Software", "Direct vs CVE bridge", "group", findGroupKey("lockbit"), "mitigation", findMitKey("M1051"), 4, "claimed");
    pushIf("tj-gap", "tj-actions/changed-files → LockBit", "No-path boundary & frontier", "package", findPkgKey("tj-actions"), "group", findGroupKey("lockbit"), 5, "speculative");
    return out;
  }

  function pickDefaultDossier() {
    const disputedAtk = (dataRef ? dataRef.rows : []).find((r) => r.named && (r.disputed || []).length > 0);
    if (disputedAtk) return { kind: "attack", key: disputedAtk.id };
    const conti = findGroupKey("conti");
    if (conti) return { kind: "group", key: conti };
    const lockbit = findGroupKey("lockbit");
    if (lockbit) return { kind: "group", key: lockbit };
    const firstG = Object.keys(KG.ent.groups || {})[0];
    if (firstG) return { kind: "group", key: firstG };
    return (dataRef && dataRef.rows[0]) ? { kind: "attack", key: dataRef.rows[0].id } : null;
  }

  // ------------------------------------------------------------------ shared step-by-step causal chain
  function renderStepChain(steps, { boundary = null, actionBtn = null } = {}) {
    let weakestIdx = -1, minScore = Infinity;
    steps.forEach((st, i) => {
      const sc = gScore(st.grade);
      if (sc < minScore) { minScore = sc; weakestIdx = i; }
    });
    const showWeak = steps.length > 1 && weakestIdx >= 0 && minScore < 4;
    const chain = el("div", { class: "ws-chain" });
    steps.forEach((st, i) => {
      const isLast = i === steps.length - 1 && !boundary;
      const isWeak = showWeak && i === weakestIdx;
      const f = nodesMap.get(st.from) || { kind: "group", key: st.from, label: st.fromLabel || st.from };
      const t = nodesMap.get(st.to) || { kind: "group", key: st.to, label: st.toLabel || st.to };
      const verb = st.verb || verbFor(st.p, st.dir || "out");
      const rdf = st.p ? tripleText(st) : null;
      const gr = st.grade && st.grade in GRADE_RANK ? st.grade : "claimed";

      chain.append(
        el("div", { class: "ws-step-row" },
          el("div", { class: "ws-step-rail" },
            el("span", { class: "ws-hop-badge" + (isWeak ? " weak" : ""), text: `Hop ${i + 1}` }),
            !isLast ? el("div", { class: `ws-step-line ${gr}` }) : null),
          el("div", { class: "ws-step-body" },
            el("div", { class: "ws-step-card" + (isWeak ? " weak" : "") },
              el("div", { class: "ws-step-top" },
                entityChip(f.kind, f.key, f.label),
                el("span", { class: "ws-verb-pill", text: `${verb} →` }),
                entityChip(t.kind, t.key, t.label),
                el("span", { class: "ws-step-right" },
                  isWeak ? el("span", { class: "ws-weakest", text: "Weakest link" }) : null,
                  gradePill(gr))),
              el("p", { class: "ws-step-src" },
                el("strong", { text: `${st.src || "Graph claim"}: ` }),
                st.q ? el("span", { text: `“${st.q}”` }) : null,
                st.attackId ? " " : null,
                st.attackId ? el("button", { type: "button", class: "ws-btn ws-btn-sm", text: "Inspect attack claims", onclick: () => openDossier("attack", st.attackId) }) : null),
              rdf ? el("div", { class: "ws-step-rdf", text: rdf }) : null))));
    });
    if (boundary) {
      chain.append(
        el("div", { class: "ws-step-row" },
          el("div", { class: "ws-step-rail" }, el("span", { class: "ws-hop-badge", text: "End" })),
          el("div", { class: "ws-step-body" },
            el("div", { class: "ws-step-card", style: "border-style:dashed;" },
              el("strong", { text: "✕ Graph boundary: " }), el("span", { text: boundary })))));
    }
    return el("div", {}, chain, actionBtn ? el("div", { class: "why-actions" }, actionBtn) : null);
  }

  // ------------------------------------------------------------------ TAB 1: 360° ENTITY DOSSIERS
  function buildDossierList(q) {
    const query = (q || "").trim().toLowerCase();
    const groups = [];
    if (query.length >= 2) {
      const atkHits = [];
      for (const r of (dataRef ? dataRef.rows : [])) {
        if (!r.named || !r.victim) continue;
        if (r.victim.toLowerCase().includes(query) || r.id.toLowerCase().includes(query)) {
          atkHits.push({ kind: "attack", key: r.id, label: `${r.victim}${r.date ? ` (${r.date.slice(0, 7)})` : ""}`, tag: (r.disputed || []).length ? "Conflict" : null });
          if (atkHits.length >= 12) break;
        }
      }
      if (atkHits.length) groups.push(["Matching Attacks", atkHits]);
      const entHits = KG.search(query, 24).filter((x) => !TAXONOMY_HUBS.has(x.kind) && x.kind !== "victim");
      if (entHits.length) groups.push(["Matching Entities", entHits.map((x) => ({ kind: x.kind, key: x.key, label: KG.name(x.kind, x.key), tag: null }))]);
      return groups;
    }

    const disputed = (dataRef ? dataRef.rows : [])
      .filter((r) => r.named && ((r.disputed || []).length > 0 || (r.later_reported || []).length > 0))
      .slice(0, 6)
      .map((r) => ({ kind: "attack", key: r.id, label: r.victim, tag: (r.disputed || []).length ? "Conflict" : "HHS" }));
    if (disputed.length) groups.push(["Disputed & Confirmed Attacks", disputed]);

    const gKeys = [findGroupKey("conti"), findGroupKey("blackbasta"), findGroupKey("lockbit"), findGroupKey("qilin"), findGroupKey("clop")]
      .filter(Boolean);
    const topG = KG.all("group").slice(0, 8).map(([k]) => k);
    const gUniq = [...new Set([...gKeys, ...topG])].slice(0, 8);
    if (gUniq.length) groups.push(["Groups & Lineage", gUniq.map((k) => {
      const g = (KG.ent.groups || {})[k] || {};
      return { kind: "group", key: k, label: g.name || k, tag: (g.rebrand_of || []).length ? "Lineage" : null };
    })]);

    const vKeys = [findVulnKey("CVE-2023-4966"), findVulnKey("CVE-2023-48022"), findVulnKey("CVE-2025-30066"), ...KG.all("vuln").slice(0, 6).map(([k]) => k)].filter(Boolean);
    const vUniq = [...new Set(vKeys)].slice(0, 6);
    if (vUniq.length) groups.push(["Vulnerabilities (CVEs)", vUniq.map((k) => ({ kind: "vuln", key: k, label: KG.name("vuln", k), tag: null }))]);

    const pKeys = [findPkgKey("pypi/ray"), findPkgKey("tj-actions"), ...KG.all("package").slice(0, 5).map(([k]) => k)].filter(Boolean);
    const pUniq = [...new Set(pKeys)].slice(0, 5);
    if (pUniq.length) groups.push(["OSV Packages", pUniq.map((k) => ({ kind: "package", key: k, label: KG.name("package", k), tag: null }))]);

    const mKeys = [findMitKey("M1051"), findMitKey("M1032"), findMitKey("M1026"), findMitKey("M1047")].filter(Boolean);
    if (mKeys.length) groups.push(["ATT&CK Mitigations", mKeys.map((k) => ({ kind: "mitigation", key: k, label: KG.name("mitigation", k), tag: null }))]);

    const aiKeys = KG.all("ai_role").slice(0, 4).map(([k]) => k);
    if (aiKeys.length) groups.push(["AI Roles", aiKeys.map((k) => ({ kind: "ai_role", key: k, label: KG.name("ai_role", k), tag: null }))]);

    return groups;
  }

  function renderAttackLedger(host, r) {
    host.replaceChildren(el("p", { class: "ws-sub", text: "Loading per-claim provenance & conflict check…" }));
    loadStaticAttackClaims(r.id, dataRef.meta).then((claims) => {
      if (!claims || !claims.length) {
        host.replaceChildren(el("p", { class: "ws-sub", text: "No static claim shard entries found for this attack." }));
        return;
      }
      const byPred = new Map();
      for (const c of claims) {
        const pk = (c.p || "").split("#").pop().split("/").pop();
        (byPred.get(pk) || byPred.set(pk, []).get(pk)).push(c);
      }
      const cards = [];
      for (const [pred, list] of byPred.entries()) {
        const vals = new Set(list.map((c) => c.oname || c.o));
        const hasConflict = vals.size > 1 && pred !== "laterReportedAs";
        cards.push(el("div", { class: "ws-ledger-card" },
          el("div", { class: "ws-ledger-head" },
            el("strong", { text: PRED_LABELS[pred] || pred }),
            hasConflict
              ? el("span", { class: "ws-conflict-tag", text: `${vals.size} competing values` })
              : el("span", { class: "ws-sub", text: `${list.length} claim${list.length > 1 ? "s" : ""}` })),
          el("div", {}, list.map((c) => el("div", { class: "ws-ledger-row" },
            el("div", { class: "ws-ledger-top" },
              el("strong", { text: c.oname || String(c.o || "").split("/").pop() }),
              el("div", { class: "ws-quick-links" },
                c.rule ? el("span", { class: "ws-sub", text: `rule: ${c.rule}` }) : null,
                gradePill((c.grade || "claimed").split("/").pop()))),
            el("div", { class: "ws-sub", text: [c.speaker ? c.speaker.split("/").pop() : null, c.srcname || null, c.date ? `retrieved ${c.date.slice(0, 10)}` : null].filter(Boolean).join(" · ") }),
            c.quote ? el("p", { class: "ws-quote", text: `“${c.quote}”` }) : null)))));
      }
      host.replaceChildren(...cards);
    }).catch(() => {
      host.replaceChildren(el("p", { class: "ws-sub", text: "Claim shard could not be loaded for this build." }));
    });
  }

  function renderDossierBody(sel) {
    const body = el("div", { class: "ws-detail-card" });
    if (!sel) {
      body.append(el("p", { class: "ws-sub", text: "Select an entity or attack on the left." }));
      return body;
    }
    const { kind, key } = sel;
    const nodeId = nid(kind, key);
    const defaultTo = kind === "mitigation" ? findSectorKey("healthcare") : findMitKey("M1051");
    const defaultToId = defaultTo ? nid(kind === "mitigation" ? "sector" : "mitigation", defaultTo) : null;

    const actions = el("div", { class: "ws-detail-actions" },
      nodesMap.has(nodeId) && defaultToId && defaultToId !== nodeId ? el("button", {
        type: "button", class: "ws-btn primary", text: "Find paths from here →",
        onclick: () => openPaths({ kind, key }, { kind: kind === "mitigation" ? "sector" : "mitigation", key: defaultTo }),
      }) : null,
      kind !== "attack" && typeof routeToEntity === "function" ? el("button", {
        type: "button", class: "ws-btn", text: "Open in Layered Graph →",
        onclick: () => { setTab("canvas"); routeToEntity(kind, key); },
      }) : null);

    body.append(el("div", { class: "ws-detail-head" },
      el("div", {},
        el("div", { class: "ws-quick-links" }, kindGlyph(kind), el("h3", { text: displayName(kind, key) })),
        el("p", { class: "ws-sub", text: `${kind === "attack" ? "Attack incident" : (KG.KINDS[kind] || {}).label || kind} · ${key}` })),
      actions));

    if (kind === "attack") {
      const r = attackById.get(key);
      if (r) {
        body.append(el("div", { class: "ws-quick-links" },
          gradePill(r.victim_grade),
          r.sector ? entityChip("sector", r.sector) : null,
          r.country ? el("span", { class: "ws-chip", text: country(r.country) }) : null,
          r.date ? el("span", { class: "ws-chip", text: `Date: ${r.date}` }) : null,
          (r.disputed || []).length ? el("span", { class: "ws-weakest", text: `Disputed: ${r.disputed.join(", ")}` }) : null,
          (r.later_reported || []).length ? gradePill("confirmed", "Regulator confirmed") : null));
        if ((r.groups || []).length || (r.vulns || []).length || (r.ai_roles || []).length) {
          body.append(el("div", { class: "ws-quick-links" },
            (r.groups || []).map((g) => entityChip("group", g)),
            (r.vulns || []).map((v) => entityChip("vuln", v)),
            (r.ai_roles || []).map((a) => entityChip("ai_role", a))));
        }
        const ledgerHost = el("div", { class: "ws-panel", style: "margin-top:0;gap:10px;" });
        body.append(el("h4", { class: "ws-side-title", text: "Claim & Conflict Ledger (RDF 1.2 named graphs)" }), ledgerHost);
        renderAttackLedger(ledgerHost, r);
      }
      return body;
    }

    const E = KG.ent || {};
    if (kind === "group") {
      const g = (E.groups || {})[key] || {};
      const preds = g.rebrand_of || [];
      const succs = [...(KG.idx.rebrandedInto.get(key) || new Map()).keys()];
      body.append(el("p", { class: "ws-sub", text: [
        `${fmt.format((KG.idx.groupAttacks.get(key) || []).length)} attacks in current filter`,
        g.first || g.last ? `Active ${g.first || "?"} to ${g.last || "?"}` : null,
        g.state ? `Suspected state: ${country(g.state)}` : null,
        (g.aliases || []).length ? `Aliases: ${g.aliases.slice(0, 6).join(", ")}` : null,
      ].filter(Boolean).join(" · ") }));

      if (preds.length || succs.length) {
        body.append(el("div", { class: "ws-subcard" },
          el("div", { class: "ws-ledger-top" }, el("h4", { text: "Operational Lineage (cy:rebrandOf · kept distinct from aliases)" }), gradePill("attributed")),
          el("div", { class: "ws-lineage-row" },
            preds.length ? [el("span", { class: "ws-sub", text: "Predecessor:" }), ...preds.map((p) => entityChip("group", p)), el("span", { class: "ws-verb-pill", text: "rebranded into →" })] : [],
            el("span", { class: "ws-chip", style: "border-color:var(--series-1);font-weight:600;" }, kindGlyph("group"), g.name || key),
            succs.length ? [el("span", { class: "ws-verb-pill", text: "rebranded into →" }), ...succs.map((s) => entityChip("group", s))] : [])));
      }

      const secEntries = [...(KG.idx.groupSectors.get(key) || new Map()).entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
      const mitScore = new Map();
      for (const tk of (g.techniques || [])) for (const mk of ((E.techniques[tk] || {}).mitigations || [])) mitScore.set(mk, (mitScore.get(mk) || 0) + 1);
      const topMits = [...mitScore.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
      body.append(el("div", { class: "ws-two-col" },
        el("div", { class: "ws-subcard" }, el("h4", { text: "Top target sectors" }),
          secEntries.length ? secEntries.map(([sk, cnt]) => el("div", { class: "ws-kv-row" }, entityChip("sector", sk), el("strong", { text: fmt.format(cnt) }))) : el("p", { class: "ws-sub", text: "No sector links in current filter." })),
        el("div", { class: "ws-subcard" }, el("h4", { text: "Top ATT&CK mitigations" }),
          topMits.length ? topMits.map(([mk, cnt]) => el("div", { class: "ws-kv-row" }, entityChip("mitigation", mk), el("span", { class: "ws-sub", text: `${cnt} techs` }))) : el("p", { class: "ws-sub", text: "No ATT&CK mapping recorded." }))));

      const cves = Object.entries(g.cves || {});
      if (cves.length) {
        body.append(el("div", { class: "ws-subcard" }, el("h4", { text: `Known exploited CVEs (${cves.length})` }),
          cves.slice(0, 10).map(([vk, gr]) => {
            const v = (E.vulns || {})[vk] || {};
            return el("div", { class: "ws-kv-row" },
              el("div", { class: "ws-quick-links" }, entityChip("vuln", vk), el("span", { class: "ws-sub", text: [v.vendor, v.product].filter(Boolean).join(" ") })),
              el("div", { class: "ws-quick-links" }, v.cvss != null ? el("span", { class: "ws-sub", text: `CVSS ${v.cvss}` }) : null, gradePill(gr || "claimed")));
          })));
      }
      const recent = (KG.idx.groupAttacks.get(key) || []).slice().sort((a, b) => (b.date || "").localeCompare(a.date || "")).slice(0, 8);
      if (recent.length) {
        body.append(el("div", { class: "ws-subcard" }, el("h4", { text: "Latest reported incidents" }),
          recent.map((r) => el("div", { class: "ws-kv-row" },
            el("div", { class: "ws-quick-links" }, entityChip("attack", r.id, r.named ? r.victim : `Unnamed (${r.id.slice(-6)})`), el("span", { class: "ws-sub", text: [r.date || "?", r.sector ? KG.name("sector", r.sector) : null].filter(Boolean).join(" · ") })),
            gradePill(r.group_grade || r.victim_grade)))));
      }
      return body;
    }

    if (kind === "vuln") {
      const v = (E.vulns || {})[key] || {};
      const gap = v.published && v.kev ? days(v.published, v.kev) : null;
      const stated = (KG.idx.stated.get(key) || []).length;
      const possible = (KG.idx.possible.get(key) || []).length;
      body.append(el("div", { class: "ws-quick-links" },
        v.cvss != null ? el("span", { class: "ws-chip", text: `CVSS ${v.cvss} ${v.severity || ""}`.trim() }) : null,
        v.epss != null ? el("span", { class: "ws-chip", text: `EPSS ${(100 * v.epss).toFixed(1)}%` }) : null,
        v.kev ? gradePill("claimed", `CISA KEV ${v.kev}`) : null,
        el("span", { class: "ws-sub", text: `${fmt.format(stated)} stated + ${fmt.format(possible)} inferred attacks` })));
      body.append(el("div", { class: "ws-subcard" }, el("h4", { text: "Exploitation timeline" }),
        el("div", { class: "ws-timeline" },
          el("div", { class: "ws-tbox" }, el("span", { text: "Published" }), el("strong", { text: v.published || "Unknown" })),
          v.kev ? el("span", { class: "ws-verb-pill", text: gap != null ? `${gap}d →` : "→" }) : null,
          v.kev ? el("div", { class: "ws-tbox warn" }, el("span", { text: "Added to CISA KEV" }), el("strong", { text: v.kev })) : null,
          v.product || v.vendor ? el("div", { class: "ws-tbox" }, el("span", { text: "Affected product" }), el("strong", { text: [v.vendor, v.product].filter(Boolean).join(" ") })) : null)));
    }

    // Generic facts + link blocks for every other entity kind
    const facts = KG.facts(kind, key).filter(([, val]) => val != null && val !== "");
    if (facts.length) {
      body.append(el("div", { class: "ws-subcard" }, el("h4", { text: "Properties" }),
        facts.map(([lbl, val]) => el("div", { class: "ws-kv-row" }, el("span", { class: "ws-sub", text: lbl }), el("strong", { text: String(val) })))));
    }
    for (const grp of KG.links(kind, key)) {
      if (!grp.items.length) continue;
      body.append(el("div", { class: "ws-subcard" }, el("h4", { text: `${grp.title} (${grp.items.length})` }),
        el("div", { class: "ws-quick-links" },
          grp.items.slice(0, 18).map(([ok, gr]) => el("span", { class: "ws-quick-links", style: "gap:4px;" }, entityChip(grp.kind, ok), gr ? gradePill(gr) : null)))));
    }
    return body;
  }

  function renderDossiers() {
    const host = $("panel-ws-dossiers");
    if (!host) return;
    const sections = buildDossierList(S.dossierFilter);
    const search = el("input", {
      type: "search", class: "ws-input", placeholder: "Search groups, CVEs, packages, attacks…",
      value: S.dossierFilter,
      oninput: (e) => {
        S.dossierFilter = e.target.value;
        renderDossiers();
        const inp = host.querySelector('input[type="search"]');
        if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
      },
    });
    const sidebar = el("div", { class: "ws-sidebar" }, search,
      sections.length ? sections.map(([title, items]) => el("div", { class: "ws-side-group" },
        el("div", { class: "ws-side-title", text: title }),
        items.map((it) => {
          const on = S.selectedDossier && S.selectedDossier.kind === it.kind && S.selectedDossier.key === it.key;
          return el("button", {
            type: "button",
            class: "ws-side-item" + (on ? " on" : ""),
            onclick: () => { S.selectedDossier = { kind: it.kind, key: it.key }; renderDossiers(); },
          }, kindGlyph(it.kind), el("span", { class: "ws-side-name", text: it.label }), it.tag ? el("span", { class: "ws-side-tag", text: it.tag }) : null);
        }))) : el("p", { class: "ws-sub", text: "No matching entities." }));

    host.replaceChildren(
      el("div", { class: "ws-dossiers-layout" }, sidebar, renderDossierBody(S.selectedDossier)));
  }

  // ------------------------------------------------------------------ TAB 2: MULTI-HOP PATH FINDER
  function analyzeRoute(steps) {
    let weakestIdx = 0, minScore = Infinity, sumScore = 0;
    const mids = [], midKinds = new Set();
    steps.forEach((st, i) => {
      const sc = gScore(st.grade);
      sumScore += sc;
      if (sc < minScore) { minScore = sc; weakestIdx = i; }
      if (i < steps.length - 1) {
        mids.push(st.to);
        const nd = nodesMap.get(st.to);
        if (nd) midKinds.add(nd.kind);
      }
    });
    return { steps, length: steps.length, weakestIdx, weakestGrade: steps[weakestIdx] ? steps[weakestIdx].grade : "claimed", weakestScore: minScore, avgScore: steps.length ? sumScore / steps.length : 0, mids, midKinds };
  }

  function searchSimple(fromId, toId, maxHops, minGrade, maxCollect = 40) {
    const minRank = gScore(minGrade);
    if (!adjMap.has(fromId) || !adjMap.has(toId) || fromId === toId) return [];
    const queue = [{ node: fromId, vis: new Set([fromId]), steps: [] }];
    const found = [];
    let shortest = null;
    while (queue.length && found.length < maxCollect) {
      const cur = queue.shift();
      const depth = cur.steps.length;
      if (shortest !== null && depth > Math.min(maxHops, shortest + 2)) break;
      if (depth >= maxHops) continue;
      for (const e of (adjMap.get(cur.node) || [])) {
        if (gScore(e.grade) < minRank || cur.vis.has(e.to)) continue;
        if (e.to !== toId) {
          const nd = nodesMap.get(e.to);
          if (nd && TRANSIT_SKIP_KINDS.has(nd.kind)) continue;
        }
        const nextSteps = cur.steps.concat(e);
        if (e.to === toId) {
          if (shortest === null) shortest = nextSteps.length;
          found.push(analyzeRoute(nextSteps));
          if (found.length >= maxCollect) break;
        } else if (nextSteps.length < maxHops && (shortest === null || nextSteps.length < Math.min(maxHops, shortest + 2))) {
          const nextVis = new Set(cur.vis);
          nextVis.add(e.to);
          queue.push({ node: e.to, vis: nextVis, steps: nextSteps });
        }
      }
    }
    return found;
  }

  function computeFrontier(fromId, minGrade) {
    const minRank = gScore(minGrade);
    const depth1 = [], depth2 = [], seen = new Set([fromId]);
    for (const e of (adjMap.get(fromId) || [])) {
      if (gScore(e.grade) < minRank || seen.has(e.to)) continue;
      const nd = nodesMap.get(e.to);
      if (nd && TRANSIT_SKIP_KINDS.has(nd.kind)) continue;
      seen.add(e.to);
      depth1.push(e);
    }
    for (const e1 of depth1) {
      for (const e2 of (adjMap.get(e1.to) || [])) {
        if (gScore(e2.grade) < minRank || seen.has(e2.to)) continue;
        const nd = nodesMap.get(e2.to);
        if (nd && TRANSIT_SKIP_KINDS.has(nd.kind)) continue;
        seen.add(e2.to);
        depth2.push(e2);
      }
    }
    return { fromId, depth1: depth1.slice(0, 6), depth2: depth2.slice(0, 8), totalReachable: seen.size - 1 };
  }

  function findPaths(fromId, toId, maxHops = 5, minGrade = "claimed") {
    if (!fromId || !toId || fromId === toId) return { sameEntity: fromId === toId, routes: [], filteredOutCount: 0, frontier: null };
    const raw = searchSimple(fromId, toId, maxHops, minGrade, 50);
    const bridgeBonus = (r) => (r.midKinds.has("vuln") || r.midKinds.has("mcampaign") || r.midKinds.has("victim") ? 1 : 0);
    raw.sort((a, b) => a.length - b.length || b.weakestScore - a.weakestScore || bridgeBonus(b) - bridgeBonus(a) || b.avgScore - a.avgScore);
    const chosen = [], used = new Set();
    for (const r of raw) {
      if (chosen.length >= 3) break;
      const sharesAll = r.mids.length > 0 && r.mids.every((m) => used.has(m));
      if (chosen.length > 0 && sharesAll) continue;
      if (chosen.length >= 1 && r.length > chosen[0].length && bridgeBonus(r) === 0 && raw.some((x) => !chosen.includes(x) && bridgeBonus(x) > 0 && x.mids.some((m) => !used.has(m)))) continue;
      chosen.push(r);
      r.mids.forEach((m) => used.add(m));
    }
    let filteredOutCount = 0;
    if (minGrade !== "speculative") {
      const relaxed = searchSimple(fromId, toId, maxHops, "speculative", 20);
      filteredOutCount = Math.max(0, relaxed.length - raw.length);
    }
    return { sameEntity: false, routes: chosen, filteredOutCount, frontier: chosen.length === 0 ? computeFrontier(fromId, minGrade) : null };
  }

  function renderSubwaySvg(routes, activeIdx, fromId, toId) {
    const maxSteps = Math.max(...routes.map((r) => r.length), 2);
    const padX = 16, nodeW = maxSteps >= 5 ? 124 : 138, nodeH = 54, gapW = maxSteps >= 5 ? 88 : 96, laneH = 92, topPad = 28;
    const W = padX * 2 + (maxSteps + 1) * nodeW + maxSteps * gapW;
    const H = topPad + routes.length * laneH + 12;
    const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, style: `min-width:${W}px;display:block;`, role: "img", "aria-label": "Multi-hop subway route diagram" });
    const defs = el("svg:defs");
    const colOf = (g) => g === "confirmed" ? "var(--fam-defence)" : g === "attributed" ? "var(--fam-exposure)" : g === "claimed" ? "#f5b942" : "var(--text-secondary)";
    for (const g of GRADE_ORDER) {
      defs.append(el("svg:marker", { id: `ws-arr-${g}`, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
        el("svg:path", { d: "M 0 1.5 L 10 5 L 0 8.5 z", fill: colOf(g) })));
    }
    svg.append(defs);
    svg.append(
      el("svg:text", { x: padX + nodeW / 2, y: 17, "text-anchor": "middle", fill: "var(--series-1)", "font-size": 12, "font-weight": 700, text: "START" }),
      el("svg:text", { x: padX + maxSteps * (nodeW + gapW) + nodeW / 2, y: 17, "text-anchor": "middle", fill: "var(--series-1)", "font-size": 12, "font-weight": 700, text: "TARGET" }));

    const order = routes.map((_, i) => i).sort((a, b) => (a === activeIdx ? 1 : b === activeIdx ? -1 : a - b));
    for (const rIdx of order) {
      const rt = routes[rIdx], isAct = rIdx === activeIdx, cy = topPad + rIdx * laneH + nodeH / 2 + 12;
      const gEl = el("svg:g", { class: "ws-subway-lane", opacity: isAct ? "1" : "0.52", onclick: () => { if (!isAct) { S.selectedRouteIdx = rIdx; renderPaths(); } } });
      const span = maxSteps * (nodeW + gapW);
      const xPos = (i) => padX + (rt.length === 1 ? (i === 0 ? 0 : span) : (span * i) / rt.length);
      rt.steps.forEach((st, i) => {
        const x1 = xPos(i) + nodeW, x2 = xPos(i + 1) - 2, midX = (x1 + x2) / 2;
        const gr = st.grade && st.grade in GRADE_RANK ? st.grade : "claimed";
        const la = { x1, y1: cy, x2, y2: cy, stroke: colOf(gr), "stroke-width": isAct ? 2.5 : 1.75, "marker-end": `url(#ws-arr-${gr})` };
        if (gr === "claimed") la["stroke-dasharray"] = "6 4";
        else if (gr === "speculative" || gr === "inferred") la["stroke-dasharray"] = "2 4";
        gEl.append(el("svg:line", la));
        gEl.append(el("svg:text", { x: midX, y: cy - 9, "text-anchor": "middle", fill: isAct ? "var(--text-primary)" : "var(--text-secondary)", "font-size": 12, "font-weight": isAct ? 600 : 400, text: shortVerb(st.p, st.dir) }));
        if (isAct && rt.length > 1 && i === rt.weakestIdx && rt.weakestScore < 4) {
          gEl.append(el("svg:text", { x: midX, y: cy + 18, "text-anchor": "middle", fill: "#f5b942", "font-size": 12, "font-weight": 600, text: "Weakest link" }));
        }
      });
      const nodeIds = [fromId, ...rt.steps.map((s) => s.to)];
      nodeIds.forEach((id, i) => {
        const nd = nodesMap.get(id) || { kind: "group", key: id, label: id };
        const isEnd = i === 0 || i === nodeIds.length - 1, nx = xPos(i), ny = cy - nodeH / 2;
        const ng = el("svg:g", { class: "ws-subway-node", onclick: (ev) => { ev.stopPropagation(); openDossier(nd.kind, nd.key); } });
        ng.append(
          el("svg:title", { text: `${nd.label} (click for 360° dossier)` }),
          el("svg:rect", { x: nx, y: ny, width: nodeW, height: nodeH, rx: 8, fill: isEnd ? "var(--surface-1)" : "var(--page)", stroke: isEnd && isAct ? "var(--series-1)" : "var(--axis)", "stroke-width": isEnd && isAct ? 2 : 1.25 }),
          el("svg:text", { x: nx + 9, y: ny + 18, fill: "var(--text-secondary)", "font-size": 12, "font-weight": 600, text: `${KG.glyph(nd.kind, "")}${!isEnd ? ` · Hop ${i}` : ""}` }),
          el("svg:text", { x: nx + 9, y: ny + 39, fill: "var(--text-primary)", "font-size": 12, "font-weight": isEnd || isAct ? 600 : 400, text: clip(nd.label, maxSteps >= 5 ? 16 : 18) }));
        gEl.append(ng);
      });
      svg.append(gEl);
    }
    return el("div", { class: "ws-subway-wrap" }, svg);
  }

  function groupedPicker(selectId, filterVal, selectedId, onFilter, onSelect) {
    const q = (filterVal || "").trim().toLowerCase();
    const sel = el("select", { id: selectId, class: "ws-select", onchange: (e) => onSelect(e.target.value) });
    const order = ["package", "vuln", "group", "mcampaign", "victim", "ai_role", "technique", "mitigation", "sector", "weakness"];
    const byKind = new Map();
    for (const nd of nodesMap.values()) {
      if (TAXONOMY_HUBS.has(nd.kind) && nd.id !== selectedId) continue;
      if (q && !nd.label.toLowerCase().includes(q) && !nd.key.toLowerCase().includes(q) && nd.id !== selectedId) continue;
      (byKind.get(nd.kind) || byKind.set(nd.kind, []).get(nd.kind)).push(nd);
    }
    for (const k of order) {
      let items = byKind.get(k);
      if (!items || !items.length) continue;
      items = items.slice().sort((a, b) => a.label.localeCompare(b.label));
      const limit = q ? 50 : 35;
      const keep = items.slice(0, limit);
      if (selectedId && !keep.some((x) => x.id === selectedId)) {
        const chosen = items.find((x) => x.id === selectedId);
        if (chosen) keep.unshift(chosen);
      }
      const og = el("optgroup", { label: `${(KG.KINDS[k] || {}).label || k} (${items.length})` });
      keep.forEach((nd) => {
        const opt = el("option", { value: nd.id, text: clip(nd.label, 42) });
        if (nd.id === selectedId) opt.selected = true;
        og.append(opt);
      });
      sel.append(og);
    }
    sel.value = selectedId || "";
    const inp = el("input", { type: "search", class: "ws-input", placeholder: "Filter…", value: filterVal || "", oninput: (e) => onFilter(e.target.value) });
    return el("div", { class: "ws-pf-field-row" }, inp, sel);
  }

  function renderPaths() {
    const host = $("panel-ws-paths");
    if (!host) return;
    const presets = buildPresets();
    const res = findPaths(S.pathFrom, S.pathTo, S.pathMaxHops, S.pathMinGrade);
    const routes = res.routes || [];
    if (S.selectedRouteIdx >= routes.length) S.selectedRouteIdx = 0;
    const active = routes[S.selectedRouteIdx] || null;

    const card = el("div", { class: "ws-card" },
      el("div", { class: "ws-card-head" },
        el("div", {},
          el("h2", { text: "Find paths between any two entities (1–5 hops)" }),
          el("p", { class: "ws-sub", text: "Live BFS across groups, CVEs, OSV packages, campaigns, named victims, techniques, mitigations, and sectors. Every hop uses plain-English direction and inline provenance." })),
        active ? gradePill(active.weakestGrade, "Weakest hop") : (!res.sameEntity ? el("span", { class: "ws-grade g-speculative", text: "Boundary / No path" }) : null)));

    if (presets.length) {
      card.append(el("div", { class: "ws-presets" }, presets.map((pr) =>
        el("button", {
          type: "button", class: "ws-preset" + (S.pathFrom === pr.from && S.pathTo === pr.to ? " on" : ""),
          onclick: () => { S.pathFrom = pr.from; S.pathTo = pr.to; S.pathMaxHops = pr.maxHops; S.pathMinGrade = pr.minGrade; S.selectedRouteIdx = 0; renderPaths(); },
        }, el("strong", { text: pr.label }), pr.sub))));
    }

    card.append(el("div", { class: "ws-pf-controls" },
      el("div", { class: "ws-pf-field" }, el("span", { text: "Start entity (From)" }),
        groupedPicker("ws-pf-from", S.pathFromFilter, S.pathFrom, (v) => { S.pathFromFilter = v; renderPaths(); }, (v) => { S.pathFrom = v; S.selectedRouteIdx = 0; renderPaths(); })),
      el("button", {
        type: "button", class: "ws-btn", title: "Swap Start and Target (flips verb direction)", text: "⇄ Swap",
        onclick: () => { const tmp = S.pathFrom; S.pathFrom = S.pathTo; S.pathTo = tmp; S.selectedRouteIdx = 0; renderPaths(); },
      }),
      el("div", { class: "ws-pf-field" }, el("span", { text: "Target entity (To)" }),
        groupedPicker("ws-pf-to", S.pathToFilter, S.pathTo, (v) => { S.pathToFilter = v; renderPaths(); }, (v) => { S.pathTo = v; S.selectedRouteIdx = 0; renderPaths(); }))));

    const gSel = el("select", { class: "ws-select", id: "ws-pf-grade", onchange: (e) => { S.pathMinGrade = e.target.value; S.selectedRouteIdx = 0; renderPaths(); } },
      el("option", { value: "speculative", text: "All grades (incl. speculative)" }),
      el("option", { value: "claimed", text: "Claimed or better" }),
      el("option", { value: "attributed", text: "Confirmed & attributed only" }),
      el("option", { value: "confirmed", text: "Confirmed only" }));
    gSel.value = S.pathMinGrade;
    const hSel = el("select", { class: "ws-select", id: "ws-pf-hops", onchange: (e) => { S.pathMaxHops = +e.target.value; S.selectedRouteIdx = 0; renderPaths(); } },
      el("option", { value: "3", text: "Up to 3 hops" }), el("option", { value: "4", text: "Up to 4 hops" }), el("option", { value: "5", text: "Up to 5 hops" }));
    hSel.value = String(S.pathMaxHops);
    card.append(el("div", { class: "ws-pf-filters" },
      el("label", {}, "Evidence floor", gSel),
      el("label", {}, "Max hops", hSel),
      el("span", { style: "margin-left:auto;", text: `Live graph: ${fmt.format(nodesMap.size)} nodes` })));

    if (res.sameEntity) {
      card.append(el("p", { class: "ws-takeaway", text: "Start and Target are the same entity. Pick two distinct entities to trace multi-hop connections." }));
    } else if (!routes.length) {
      const fr = res.frontier || { depth1: [], depth2: [], totalReachable: 0 };
      const fNd = nodesMap.get(S.pathFrom), tNd = nodesMap.get(S.pathTo);
      card.append(el("div", { class: "ws-frontier-box" },
        el("div", { class: "ws-card-head", style: "margin-bottom:0;" },
          el("div", {},
            el("strong", { text: `No path found within ${S.pathMaxHops} hops at “${S.pathMinGrade}” or better` }),
            el("p", { class: "ws-sub", text: res.filteredOutCount > 0 ? `${res.filteredOutCount} path(s) exist using weaker evidence grades.` : "Honest graph boundary: broad taxonomy nodes (category/country/vendor) are excluded from bridging unrelated entities." })),
          res.filteredOutCount > 0 ? el("button", { type: "button", class: "ws-btn primary", text: "Include weaker grades →", onclick: () => { S.pathMinGrade = "speculative"; renderPaths(); } }) : null),
        el("div", { class: "ws-frontier-grid" },
          el("div", { class: "ws-frontier-col" },
            el("strong", { text: `Reachable frontier from Start (${fr.totalReachable})` }),
            fNd ? entityChip(fNd.kind, fNd.key) : null,
            fr.depth1.length ? el("div", { class: "ws-frontier-indent" },
              el("span", { class: "ws-sub", text: "1 hop out:" }),
              fr.depth1.map((e) => {
                const nd = nodesMap.get(e.to);
                return nd ? el("div", { class: "ws-quick-links" }, el("span", { class: "ws-verb-pill", text: `${verbFor(e.p, e.dir)} →` }), entityChip(nd.kind, nd.key), gradePill(e.grade)) : null;
              }),
              fr.depth2.length ? el("div", { class: "ws-quick-links" }, el("span", { class: "ws-sub", text: "2 hops out:" }), fr.depth2.map((e) => { const nd = nodesMap.get(e.to); return nd ? entityChip(nd.kind, nd.key) : null; })) : null)
              : el("span", { class: "ws-sub", text: "No causal edges pass this evidence floor." })),
          el("div", { class: "ws-gap-badge" }, el("span", { class: "ws-gap-x", text: "✕" }), "No connecting edge"),
          el("div", { class: "ws-frontier-col" },
            el("strong", { text: "Unreached Target" }),
            tNd ? entityChip(tNd.kind, tNd.key) : null,
            el("span", { class: "ws-sub", text: "Zero valid paths connect these nodes under the current filters." })))));
    } else {
      card.append(el("div", { class: "ws-route-tabs" },
        routes.map((rt, idx) => el("button", {
          type: "button", class: "ws-btn" + (idx === S.selectedRouteIdx ? " on" : ""),
          onclick: () => { S.selectedRouteIdx = idx; renderPaths(); },
        }, `Route ${idx + 1} · ${rt.length} hop${rt.length > 1 ? "s" : ""} (${rt.mids.length ? "via " + (nodesMap.get(rt.mids[0])?.label || "") : "direct"})`, gradePill(rt.weakestGrade, "Weakest"))),
        res.filteredOutCount > 0 ? el("button", { type: "button", class: "ws-btn ws-btn-sm", text: `+${res.filteredOutCount} weaker route(s) hidden — show`, onclick: () => { S.pathMinGrade = "speculative"; renderPaths(); } }) : null));

      card.append(renderSubwaySvg(routes, S.selectedRouteIdx, S.pathFrom, S.pathTo));
      card.append(el("div", { class: "ws-legend" },
        el("span", {}, el("span", { class: "ws-leg-line confirmed" }), " confirmed"),
        el("span", {}, el("span", { class: "ws-leg-line attributed" }), " attributed"),
        el("span", {}, el("span", { class: "ws-leg-line claimed" }), " claimed"),
        el("span", {}, el("span", { class: "ws-leg-line speculative" }), " speculative / inferred")));
      card.append(renderStepChain(active.steps));
      const fn = nodesMap.get(S.pathFrom), tn = nodesMap.get(S.pathTo);
      card.append(el("p", { class: "ws-takeaway" },
        el("strong", { text: "Route takeaway: " }),
        `${fn ? fn.label : S.pathFrom} connects to ${tn ? tn.label : S.pathTo} in ${active.length} hop${active.length > 1 ? "s" : ""} (overall grade: `,
        el("strong", { text: active.weakestGrade }),
        `, set by Hop ${active.weakestIdx + 1}).`));
    }
    host.replaceChildren(card);
  }

  // ------------------------------------------------------------------ TAB 3: VISUAL QUERY BUILDER (SPARQL)
  const cloneQb = (o) => JSON.parse(JSON.stringify(o));
  const relKey = (r) => `${r.p}|${r.dir}|${r.targetKind}`;
  const findRel = (pk, k) => (QB_RELATIONS[pk] || []).find((r) => relKey(r) === k) || (QB_RELATIONS[pk] || [])[0] || null;
  const makeClause = (pk) => {
    const r = (QB_RELATIONS[pk] || [])[0];
    return r ? { id: `c_${qbSeq++}`, mode: "must", p: r.p, dir: r.dir, targetKind: r.targetKind, filterId: null, showCol: true, children: [] } : null;
  };

  function buildQbPresets() {
    const conti = findGroupKey("conti");
    return [
      {
        id: "conti-rebrand-attacks", label: "Attacks by Conti-rebrand successors", sub: "2-hop lineage + OPTIONAL sector",
        spec: { rootKind: "attack", minGrade: "claimed", sparqlMode: "named-graphs", aggMode: "rows", clauses: [
          { id: "c_1", mode: "must", p: "attackedBy", dir: "out", targetKind: "group", filterId: null, showCol: true,
            children: [{ id: "c_2", mode: "must", p: "rebrandOf", dir: "out", targetKind: "group", filterId: conti || null, showCol: false, children: [] }] },
          { id: "c_3", mode: "optional", p: "sector", dir: "out", targetKind: "sector", filterId: null, showCol: true, children: [] },
        ] },
      },
      {
        id: "controls-cve-groups", label: "Controls blocking CVE-exploiting groups", sub: "3-hop defence-to-exposure tree",
        spec: { rootKind: "mitigation", minGrade: "claimed", sparqlMode: "named-graphs", aggMode: "rows", clauses: [
          { id: "c_10", mode: "must", p: "mitigates", dir: "out", targetKind: "technique", filterId: null, showCol: true,
            children: [{ id: "c_11", mode: "must", p: "usesTechnique", dir: "in", targetKind: "group", filterId: null, showCol: true,
              children: [{ id: "c_12", mode: "must", p: "exploits", dir: "out", targetKind: "vuln", filterId: null, showCol: true, children: [] }] }] },
        ] },
      },
      {
        id: "unexploited-osv-cves", label: "OSV packages with unexploited CVEs", sub: "FILTER NOT EXISTS (gap detection)",
        spec: { rootKind: "package", minGrade: "speculative", sparqlMode: "named-graphs", aggMode: "rows", clauses: [
          { id: "c_20", mode: "must", p: "affectsPackage", dir: "in", targetKind: "vuln", filterId: null, showCol: true,
            children: [
              { id: "c_21", mode: "not", p: "exploits", dir: "in", targetKind: "group", filterId: null, showCol: false, children: [] },
              { id: "c_22", mode: "not", p: "exploits", dir: "in", targetKind: "mcampaign", filterId: null, showCol: false, children: [] },
            ] },
        ] },
      },
      {
        id: "groups-exploiting-cves", label: "Threat groups exploiting CVEs", sub: "Claimed vs Attributed leak test",
        spec: { rootKind: "group", minGrade: "attributed", sparqlMode: "named-graphs", aggMode: "rows", clauses: [
          { id: "c_30", mode: "must", p: "exploits", dir: "out", targetKind: "vuln", filterId: null, showCol: true, children: [] },
        ] },
      },
      {
        id: "ai-roles-controls", label: "AI roles → Campaigns → Controls", sub: "Cross-class 3-hop pattern",
        spec: { rootKind: "ai_role", minGrade: "attributed", sparqlMode: "named-graphs", aggMode: "rows", clauses: [
          { id: "c_40", mode: "must", p: "aiRole", dir: "in", targetKind: "mcampaign", filterId: null, showCol: true,
            children: [{ id: "c_41", mode: "must", p: "usesTechnique", dir: "out", targetKind: "technique", filterId: null, showCol: false,
              children: [{ id: "c_42", mode: "must", p: "mitigates", dir: "in", targetKind: "mitigation", filterId: null, showCol: true, children: [] }] }] },
        ] },
      },
    ];
  }

  function entityIri(kind, key) {
    if (!key) return null;
    if (kind === "sector" || kind === "ai_role") return `<${vocabBase()}${key.replace(/^vocab\//, "")}>`;
    if (kind === "victim") return `<${idBase()}org/${encodeURIComponent(key)}>`;
    return `<${idBase()}${key}>`;
  }

  function compileSparql(qb) {
    const rm = QB_CLASSES[qb.rootKind] || QB_CLASSES.attack;
    const rootVar = `?${rm.varBase}`;
    const isNamed = qb.sparqlMode === "named-graphs";
    const allowed = GRADE_ORDER.filter((g) => gScore(g) >= gScore(qb.minGrade));
    const needFilter = isNamed && qb.minGrade !== "speculative";
    let step = 0;
    const selectVars = [{ var: rootVar, label: rm.label, key: "__root" }];

    const emitTriple = (sv, p, ov, dir, ind) => {
      const i = ++step, cv = `?c${i}`, gv = `?g${i}`;
      const subj = dir === "out" ? sv : ov, obj = dir === "out" ? ov : sv;
      const out = [];
      if (p === "sector") {
        const org = `?org${i}`;
        if (dir === "out") {
          out.push(`${ind}${sv} cy:victim ${org} .`);
          if (isNamed) out.push(`${ind}GRAPH ${cv} { ${org} cy:sector ${ov} }`, `${ind}${cv} cy:evidenceGrade ${gv} .`);
          else out.push(`${ind}${org} cy:sector ${ov} .`);
        } else {
          out.push(`${ind}${org} cy:sector ${sv} .`);
          if (isNamed) out.push(`${ind}GRAPH ${cv} { ${ov} cy:victim ${org} }`, `${ind}${cv} cy:evidenceGrade ${gv} .`);
          else out.push(`${ind}${ov} cy:victim ${org} .`);
        }
      } else if (isNamed) {
        out.push(`${ind}GRAPH ${cv} { ${subj} cy:${p} ${obj} }`, `${ind}${cv} cy:evidenceGrade ${gv} .`);
      } else {
        out.push(`${ind}${subj} cy:${p} ${obj} .`);
      }
      if (needFilter) {
        const vals = allowed.map((g) => `<${vocabBase()}evidence-grade/${g}>`).join(", ");
        out.push(`${ind}FILTER (${gv} IN (${vals}))`);
      }
      return out;
    };

    const emitClause = (cl, pv, ind, inNeg) => {
      const tm = QB_CLASSES[cl.targetKind] || { label: cl.targetKind, varBase: cl.targetKind };
      const neg = inNeg || cl.mode === "not";
      const tv = cl.filterId ? entityIri(cl.targetKind, cl.filterId) : `?${tm.varBase}_${step + 1}`;
      if (!neg && cl.showCol && !cl.filterId) selectVars.push({ var: tv, label: tm.label, key: cl.id });
      const ii = cl.mode === "optional" || cl.mode === "not" ? ind + "  " : ind;
      const inner = [...emitTriple(pv, cl.p, tv, cl.dir, ii)];
      for (const ch of (cl.children || [])) inner.push(...emitClause(ch, tv, ii, neg));
      if (cl.mode === "optional") return [`${ind}OPTIONAL {`, ...inner, `${ind}}`];
      if (cl.mode === "not") return [`${ind}FILTER NOT EXISTS {`, ...inner, `${ind}}`];
      return inner;
    };

    const where = [];
    if (rm.rdfClass) where.push(`  ${rootVar} a ${rm.rdfClass} .`);
    else if (rm.scheme) where.push(`  ${rootVar} skos:inScheme ${rm.scheme} .`);
    for (const cl of (qb.clauses || [])) where.push(...emitClause(cl, rootVar, "  ", false));

    const header = [
      `PREFIX cy: <${nsBase()}>`,
      `PREFIX vocab: <${vocabBase()}>`,
      `PREFIX skos: <http://www.w3.org/2004/02/skos/core#>`,
      isNamed ? `# ADR 0020 provenance-aware: wraps each hop in GRAPH ?claim (${qb.minGrade}+)` : `# WARNING: Naive union graph ignores GRAPH ?claim — mixes all evidence grades!`,
    ];
    if (qb.aggMode === "count") {
      const ct = selectVars.length > 1 ? selectVars[1].var : rootVar;
      return { sparql: [...header, `SELECT ${rootVar} (COUNT(DISTINCT ${ct}) AS ?matches) WHERE {`, ...where, `}`, `GROUP BY ${rootVar}`, `ORDER BY DESC(?matches)`, `LIMIT 50`].join("\n"), selectVars };
    }
    return { sparql: [...header, `SELECT DISTINCT ${selectVars.map((v) => v.var).join(" ")} WHERE {`, ...where, `}`, `LIMIT 50`].join("\n"), selectVars };
  }

  function evalRefClauses(curNodeId, clauses, minRank) {
    let binds = [{ cols: {}, grades: [] }];
    for (const cl of (clauses || [])) {
      const next = [];
      for (const b of binds) {
        const nbrs = (adjMap.get(curNodeId) || []).filter((e) => {
          if (e.p !== cl.p || e.dir !== cl.dir || gScore(e.grade) < minRank) return false;
          const nd = nodesMap.get(e.to);
          if (!nd || nd.kind !== cl.targetKind) return false;
          return !cl.filterId || nd.key === cl.filterId;
        });
        if (cl.mode === "not") {
          let hit = false;
          for (const e of nbrs) { if (evalRefClauses(e.to, cl.children || [], minRank).length) { hit = true; break; } }
          if (!hit) next.push(b);
        } else {
          const hits = [];
          for (const e of nbrs) {
            const subs = evalRefClauses(e.to, cl.children || [], minRank);
            const nd = nodesMap.get(e.to);
            for (const sb of subs) {
              const cols = Object.assign({}, b.cols, sb.cols);
              if (cl.showCol && !cl.filterId && nd) cols[cl.id] = { kind: nd.kind, key: nd.key };
              hits.push({ cols, grades: b.grades.concat([e.grade], sb.grades) });
            }
          }
          if (hits.length) next.push(...hits);
          else if (cl.mode === "optional") next.push(b);
        }
      }
      binds = next;
      if (!binds.length) break;
    }
    return binds;
  }

  function evalAttackRow(r, clauses, minRank) {
    let binds = [{ cols: {}, grades: [] }];
    for (const cl of (clauses || [])) {
      const next = [];
      for (const b of binds) {
        const cands = [];
        const vg = r.victim_grade || "claimed";
        if (cl.p === "attackedBy" && cl.dir === "out") {
          for (const g of (r.groups || [])) cands.push({ kind: "group", key: g, grade: r.group_grade || vg });
        } else if (cl.p === "sector" && cl.dir === "out" && r.sector) {
          cands.push({ kind: "sector", key: r.sector, grade: vg });
        } else if (cl.p === "aiRole" && cl.dir === "out") {
          for (const a of (r.ai_roles || [])) cands.push({ kind: "ai_role", key: a, grade: r.ai_grade || vg });
        } else if (cl.p === "exploits" && cl.dir === "out") {
          for (const v of (r.vulns || [])) cands.push({ kind: "vuln", key: v, grade: vg });
        }
        const ok = cands.filter((c) => gScore(c.grade) >= minRank && c.kind === cl.targetKind && (!cl.filterId || c.key === cl.filterId));
        if (cl.mode === "not") {
          let hit = false;
          for (const c of ok) { if (evalRefClauses(nid(c.kind, c.key), cl.children || [], minRank).length) { hit = true; break; } }
          if (!hit) next.push(b);
        } else {
          const hits = [];
          for (const c of ok) {
            const cid = nid(c.kind, c.key);
            const subs = (cl.children || []).length ? (adjMap.has(cid) ? evalRefClauses(cid, cl.children, minRank) : []) : [{ cols: {}, grades: [] }];
            for (const sb of subs) {
              const cols = Object.assign({}, b.cols, sb.cols);
              if (cl.showCol && !cl.filterId) cols[cl.id] = { kind: c.kind, key: c.key };
              hits.push({ cols, grades: b.grades.concat([c.grade], sb.grades) });
            }
          }
          if (hits.length) next.push(...hits);
          else if (cl.mode === "optional") next.push(b);
        }
      }
      binds = next;
      if (!binds.length) break;
    }
    return binds;
  }

  function qbCols(qb) {
    const rm = QB_CLASSES[qb.rootKind] || QB_CLASSES.attack;
    const cols = [{ key: "__root", label: rm.label, kind: qb.rootKind }];
    const walk = (list) => {
      for (const cl of (list || [])) {
        if (cl.mode === "not") continue;
        if (cl.showCol && !cl.filterId) cols.push({ key: cl.id, label: (QB_CLASSES[cl.targetKind] || {}).label || cl.targetKind, kind: cl.targetKind });
        walk(cl.children || []);
      }
    };
    walk(qb.clauses || []);
    return cols;
  }

  function evaluateQuery(qb, overrideMinGrade = null) {
    const minG = overrideMinGrade !== null ? overrideMinGrade : (qb.sparqlMode === "named-graphs" ? qb.minGrade : "speculative");
    const minRank = gScore(minG);
    const cols = qbCols(qb);
    const rows = [], seen = new Set();
    const record = (rootEnt, b) => {
      const colObj = Object.assign({ __root: rootEnt }, b.cols);
      const dk = cols.map((c) => (colObj[c.key] ? `${colObj[c.key].kind}:${colObj[c.key].key}` : "")).join("|");
      if (seen.has(dk)) return;
      seen.add(dk);
      let weakest = "confirmed", ws = Infinity;
      for (const g of b.grades) { const sc = gScore(g); if (sc < ws) { ws = sc; weakest = g; } }
      rows.push({ root: rootEnt, cols: colObj, weakest: b.grades.length ? weakest : "confirmed", gradeCount: b.grades.length });
    };

    if (qb.rootKind === "attack") {
      for (const r of selRows) {
        const bs = evalAttackRow(r, qb.clauses || [], minRank);
        for (const b of bs) {
          record({ kind: "attack", key: r.id }, b);
          if (rows.length >= 2500) break;
        }
        if (rows.length >= 2500) break;
      }
    } else {
      for (const nd of nodesMap.values()) {
        if (nd.kind !== qb.rootKind) continue;
        for (const b of evalRefClauses(nd.id, qb.clauses || [], minRank)) record({ kind: nd.kind, key: nd.key }, b);
      }
    }

    let grouped = null;
    if (qb.aggMode === "count") {
      const m = new Map();
      for (const r of rows) {
        const k = nid(r.root.kind, r.root.key);
        const cur = m.get(k) || { root: r.root, count: 0, weakest: r.weakest, ws: gScore(r.weakest) };
        cur.count++;
        const sc = gScore(r.weakest);
        if (sc < cur.ws) { cur.ws = sc; cur.weakest = r.weakest; }
        m.set(k, cur);
      }
      grouped = [...m.values()].sort((a, b) => b.count - a.count || displayName(a.root.kind, a.root.key).localeCompare(displayName(b.root.kind, b.root.key)));
    }
    return { cols, rows, grouped };
  }

  function renderQbClause(cl, parentKind, siblings, depth) {
    const rels = QB_RELATIONS[parentKind] || [];
    const targetList = [...nodesMap.values()].filter((n) => n.kind === cl.targetKind).sort((a, b) => a.label.localeCompare(b.label)).slice(0, 60);
    const tLabel = (QB_CLASSES[cl.targetKind] || {}).label || cl.targetKind;
    const modeSel = el("select", { class: "ws-qb-select", onchange: (e) => { cl.mode = e.target.value; if (cl.mode === "not") cl.showCol = false; S.qbPresetId = null; renderBuilder(); } },
      el("option", { value: "must", text: "where" }), el("option", { value: "optional", text: "optionally" }), el("option", { value: "not", text: "excluding (NOT)" }));
    modeSel.value = cl.mode;
    const relSel = el("select", { class: "ws-qb-select", onchange: (e) => { const nr = findRel(parentKind, e.target.value); if (nr) { cl.p = nr.p; cl.dir = nr.dir; cl.targetKind = nr.targetKind; cl.filterId = null; cl.children = []; } S.qbPresetId = null; renderBuilder(); } },
      rels.map((r) => { const o = el("option", { value: relKey(r), text: r.label }); if (relKey(r) === relKey(cl)) o.selected = true; return o; }));
    const tgtSel = el("select", { class: "ws-qb-select", onchange: (e) => { cl.filterId = e.target.value === "__any" ? null : e.target.value; if (cl.filterId) cl.showCol = false; S.qbPresetId = null; renderBuilder(); } },
      el("option", { value: "__any", text: `Any ${tLabel}` }),
      targetList.map((n) => { const o = el("option", { value: n.key, text: `= ${clip(n.label, 34)}` }); if (cl.filterId === n.key) o.selected = true; return o; }));
    tgtSel.value = cl.filterId || "__any";
    const cls = cl.mode === "not" ? "ws-qb-branch-not" : cl.mode === "optional" ? "ws-qb-branch-opt" : "ws-qb-branch";
    return el("div", { class: cls },
      el("div", { class: "ws-qb-row" },
        modeSel, relSel, tgtSel,
        cl.mode !== "not" && !cl.filterId ? el("button", { type: "button", class: "ws-btn ws-btn-sm" + (cl.showCol ? " on" : ""), text: cl.showCol ? "✓ Column" : "+ Column", onclick: () => { cl.showCol = !cl.showCol; S.qbPresetId = null; renderBuilder(); } }) : null,
        depth < 3 && (QB_RELATIONS[cl.targetKind] || []).length && !cl.filterId ? el("button", { type: "button", class: "ws-btn ws-btn-sm", text: "↳ Refine", onclick: () => { const ch = makeClause(cl.targetKind); if (ch) { cl.children.push(ch); S.qbPresetId = null; renderBuilder(); } } }) : null,
        el("button", { type: "button", class: "ws-btn ws-btn-sm", "aria-label": "Remove condition", text: "×", onclick: () => { const idx = siblings.indexOf(cl); if (idx >= 0) siblings.splice(idx, 1); S.qbPresetId = null; renderBuilder(); } })),
      (cl.children || []).map((ch) => renderQbClause(ch, cl.targetKind, cl.children, depth + 1)));
  }

  function renderBuilder() {
    const host = $("panel-ws-builder");
    if (!host) return;
    const presets = buildQbPresets();
    if (!S.qb) S.qb = cloneQb(presets[0].spec);
    const qb = S.qb;
    const compiled = compileSparql(qb);
    const res = evaluateQuery(qb);
    let leakCount = 0;
    if (qb.sparqlMode === "union" && qb.minGrade !== "speculative") {
      leakCount = Math.max(0, res.rows.length - evaluateQuery(qb, qb.minGrade).rows.length);
    }

    const intro = el("div", { class: "ws-card" },
      el("div", { class: "ws-card-head", style: "margin-bottom:8px;" },
        el("div", {},
          el("h2", { text: "Sparnatural-style Visual Query Builder (SHACL-guided)" }),
          el("p", { class: "ws-sub", text: "Build multi-hop pattern queries without writing SPARQL. Every hop automatically compiles to ADR 0020 GRAPH ?claim syntax so evidence grades stay intact." })),
        el("button", { type: "button", class: "ws-btn", text: "Know 2 entities? Use Path Finder →", onclick: () => setTab("paths") })),
      el("div", { class: "ws-presets", style: "margin-bottom:0;" }, presets.map((pr) =>
        el("button", {
          type: "button", class: "ws-preset" + (S.qbPresetId === pr.id ? " on" : ""),
          onclick: () => { S.qbPresetId = pr.id; S.qb = cloneQb(pr.spec); S.qbCopied = false; renderBuilder(); },
        }, el("strong", { text: pr.label }), pr.sub))));

    const rootSel = el("select", { id: "ws-qb-root", class: "ws-qb-select", onchange: (e) => { qb.rootKind = e.target.value; qb.clauses = []; const f = makeClause(qb.rootKind); if (f) qb.clauses.push(f); S.qbPresetId = null; renderBuilder(); } },
      QB_ROOT_KINDS.map((k) => { const o = el("option", { value: k, text: QB_CLASSES[k].label }); if (k === qb.rootKind) o.selected = true; return o; }));
    const aggSel = el("select", { id: "ws-qb-agg", class: "ws-qb-select", onchange: (e) => { qb.aggMode = e.target.value; renderBuilder(); } },
      el("option", { value: "rows", text: "Matching rows" }), el("option", { value: "count", text: "Grouped counts" }));
    aggSel.value = qb.aggMode;
    const grSel = el("select", { id: "ws-qb-grade", class: "ws-qb-select", onchange: (e) => { qb.minGrade = e.target.value; renderBuilder(); } },
      el("option", { value: "speculative", text: "All grades (incl. speculative)" }),
      el("option", { value: "claimed", text: "Claimed or better" }),
      el("option", { value: "attributed", text: "Attributed or better" }),
      el("option", { value: "confirmed", text: "Confirmed only" }));
    grSel.value = qb.minGrade;

    const treeCard = el("div", { class: "ws-card" },
      el("div", { class: "ws-card-head" },
        el("h3", { text: "1. Build your question" }),
        el("button", { type: "button", class: "ws-btn ws-btn-sm", text: "+ Add filter", onclick: () => { const c = makeClause(qb.rootKind); if (c) { qb.clauses.push(c); S.qbPresetId = null; renderBuilder(); } } })),
      el("div", { class: "ws-qb-bar" },
        el("strong", { text: "Find all" }), rootSel,
        el("span", { class: "ws-sub", style: "margin:0;", text: "Output" }), aggSel,
        el("span", { class: "ws-sub", style: "margin:0;", text: "Evidence floor" }), grSel),
      el("div", { style: "margin-top:10px;display:flex;flex-direction:column;gap:8px;" },
        qb.clauses.length ? qb.clauses.map((cl) => renderQbClause(cl, qb.rootKind, qb.clauses, 0)) : el("p", { class: "ws-sub", text: "Click “+ Add filter” to add a SHACL-valid hop." })));

    const runUrl = CFG.sparql ? `${CFG.sparql}#q=${encodeURIComponent(compiled.sparql)}` : null;
    const sparqlCard = el("div", { class: "ws-card", style: "display:flex;flex-direction:column;gap:10px;" },
      el("div", { class: "ws-card-head", style: "margin-bottom:0;" },
        el("h3", { text: "2. Compiled QLever SPARQL" }),
        el("div", { class: "ws-quick-links" },
          el("button", { type: "button", class: "ws-btn ws-btn-sm", text: S.qbCopied ? "Copied ✓" : "Copy", onclick: () => { if (navigator.clipboard) navigator.clipboard.writeText(compiled.sparql).catch(() => {}); S.qbCopied = true; renderBuilder(); } }),
          runUrl ? el("button", {
            type: "button", class: "ws-btn ws-btn-sm primary", text: "Open in /sparql →",
            onclick: () => {
              if (typeof SpaceWake !== "undefined" && SpaceWake.info()) SpaceWake.wake({ onReady: () => window.open(runUrl, "_blank", "noopener") });
              else window.open(runUrl, "_blank", "noopener");
            },
          }) : null)),
      el("div", { class: "ws-mode-toggle" },
        el("button", { type: "button", class: qb.sparqlMode === "named-graphs" ? "on" : "", text: "ADR 0020 GRAPH ?claim", onclick: () => { qb.sparqlMode = "named-graphs"; renderBuilder(); } }),
        el("button", { type: "button", class: qb.sparqlMode === "union" ? "on-warn" : "", text: "Naive Union Graph", onclick: () => { qb.sparqlMode = "union"; renderBuilder(); } })),
      qb.sparqlMode === "union"
        ? el("div", { class: "ws-warn-box" },
            el("strong", { text: "Naive union omits GRAPH ?claim: " }),
            `QLever mixes speculative/claimed statements with confirmed records`,
            leakCount > 0 ? ` (${leakCount} extra weaker row(s) leaked in right now!).` : ".")
        : el("p", { class: "ws-sub", style: "margin:0;", text: "Each hop wraps its triple in GRAPH ?cN and filters cy:evidenceGrade automatically." }),
      el("pre", { class: "ws-sparql-pre", text: compiled.sparql }));

    // Results table
    const cols = res.cols || [];
    let body;
    if (qb.aggMode === "count") {
      const gr = res.grouped || [];
      body = gr.length ? el("div", { class: "tablewrap" }, el("table", { class: "data" },
        el("thead", {}, el("tr", {}, el("th", { text: QB_CLASSES[qb.rootKind].label }), el("th", { class: "n", text: "Matches" }), el("th", { text: "Weakest evidence" }))),
        el("tbody", {}, gr.slice(0, 100).map((g) => el("tr", {},
          el("td", {}, entityChip(g.root.kind, g.root.key)),
          el("td", { class: "n", text: fmt.format(g.count) }),
          el("td", {}, gradePill(g.weakest)))))))
        : el("p", { class: "ws-sub", style: "padding:12px;", text: "0 matches under the current pattern and evidence floor." });
    } else {
      const rows = res.rows || [];
      body = rows.length ? el("div", { class: "tablewrap" }, el("table", { class: "data" },
        el("thead", {}, el("tr", {},
          cols.map((c) => el("th", { text: c.label })),
          el("th", { text: "Weakest evidence" }),
          cols.length > 1 ? el("th", { class: "n", text: "Explain" }) : null)),
        el("tbody", {}, rows.slice(0, 100).map((r) => {
          const second = cols.length > 1 ? r.cols[cols[1].key] : null;
          const leaked = qb.sparqlMode === "union" && r.gradeCount > 0 && gScore(r.weakest) < gScore(qb.minGrade);
          return el("tr", {},
            cols.map((c) => {
              const v = r.cols[c.key];
              return el("td", {}, v ? entityChip(v.kind, v.key) : "—");
            }),
            el("td", {}, leaked ? el("span", { class: "ws-quick-links" }, gradePill(r.weakest), el("span", { class: "ws-weakest", text: "Leaked" })) : gradePill(r.weakest)),
            cols.length > 1 ? el("td", { class: "n" }, second && nodesMap.has(nid(r.root.kind, r.root.key)) && nodesMap.has(nid(second.kind, second.key))
              ? el("button", { type: "button", class: "ws-btn ws-btn-sm", text: "Trace path →", onclick: () => openPaths(r.root, second, { minGrade: qb.sparqlMode === "named-graphs" ? qb.minGrade : "speculative" }) }) : "—") : null);
        }))))
        : el("p", { class: "ws-sub", style: "padding:12px;", text: `0 matching results at “${qb.minGrade}” or better.` });
    }
    const qbLensChoices = [
      ["query", "Query Table"],
      ["map", "World Map"],
      ["trend", "Monthly Trend"],
      ["bars", "Top Breakdown"],
      ["matrix", "Coverage Matrix"],
    ];
    const hasCharts = typeof Charts !== "undefined";
    const activeQbLens = hasCharts ? (S.qbLens || "query") : "query";
    let qbLensHost = null;
    let qbLensHandle = null;

    const qbPinBtn = hasCharts ? el("button", {
      type: "button",
      class: "ws-btn ws-btn-sm lens-pin-btn",
      text: "Pin to My Dashboard",
      onclick: () => {
        const pinLens = activeQbLens === "query" ? "table" : activeQbLens;
        const activeDim = pinLens === "bars"
          ? (qbLensHandle ? qbLensHandle.getDim() : (S.qbDim || undefined))
          : undefined;
        const activeMatrix = pinLens === "matrix"
          ? (qbLensHandle ? qbLensHandle.getMatrixDims() : (S.qbMatrixDims || undefined))
          : undefined;
        const ok = pinWidget({
          scope: { mode: "qb", qb: cloneQb(qb) },
          lens: pinLens,
          dim: activeDim,
          matrixDims: activeMatrix,
          title: `Visual query (${(QB_CLASSES[qb.rootKind] || {}).label || qb.rootKind})`,
          wd: pinLens === "map" || pinLens === "matrix" ? 2 : 1,
        });
        S.qbPinFeedback = ok ? "pinned" : "full";
        renderBuilder();
      },
    }) : null;
    const qbPinNotice = hasCharts && S.qbPinFeedback === "pinned"
      ? el("button", {
          type: "button",
          class: "ws-btn ws-btn-sm ws-pin-confirm",
          text: "Pinned ✓ (Open My Dashboard →)",
          onclick: () => setTab("dashboard", { updateHash: true }),
        })
      : (hasCharts && S.qbPinFeedback === "full"
        ? el("span", { class: "ws-dash-feedback", role: "status", text: "Dashboard full (12 / 12)" })
        : null);

    const qbLensBar = hasCharts ? el("div", { class: "ws-qb-lens-bar lens-bar", role: "tablist", "aria-label": "Query result visualization lens" },
      qbLensChoices.map(([lk, lbl]) => el("button", {
        type: "button",
        role: "tab",
        class: "lens-pill" + (activeQbLens === lk ? " on" : ""),
        "data-lens": lk,
        "aria-selected": String(activeQbLens === lk),
        text: lbl,
        onclick: () => { S.qbLens = lk; S.qbPinFeedback = ""; renderBuilder(); },
      })),
      el("span", { class: "ws-qb-pin-actions" }, qbPinBtn, qbPinNotice)) : null;

    let resContent = body;
    if (hasCharts && activeQbLens !== "query") {
      const fm = _readGlobalFilterMeta();
      qbLensHost = el("div", { class: "ws-qb-lens-host", style: "padding:12px 16px;" });
      qbLensHandle = Charts.renderLensCard(qbLensHost, {
        scope: { mode: "qb", qb },
        lens: activeQbLens,
        dim: S.qbDim || undefined,
        matrixDims: S.qbMatrixDims || undefined,
        rows: selRows,
        meta: dataRef && dataRef.meta,
        region: fm.region,
        fromYear: fm.fromYear,
        toYear: fm.toYear,
        onLensChange: (l) => { S.qbLens = l === "table" ? "query" : l; S.qbPinFeedback = ""; renderBuilder(); },
        onDimChange: (d) => { S.qbDim = d; S.qbPinFeedback = ""; },
        onMatrixChange: (md) => { S.qbMatrixDims = md; S.qbPinFeedback = ""; },
        onOpenAttack: (r) => { if (typeof openAttackDetail === "function") openAttackDetail(r); },
      });
      resContent = qbLensHost;
    }

    const resCard = el("div", { class: "ws-card", style: "padding:0;overflow:hidden;" },
      el("div", { class: "ws-card-head", style: "padding:12px 16px;margin:0;border-bottom:1px solid var(--grid);" },
        el("div", {}, el("h3", { text: "3. Live results (browser preview over full view)" }),
          el("p", { class: "ws-sub", text: `Runs instantly over ${fmt.format(selRows.length)} filtered attacks and ${fmt.format(nodesMap.size)} graph nodes.` })),
        el("strong", { text: qb.aggMode === "count" ? `${(res.grouped || []).length} groups` : `${fmt.format(res.rows.length)} rows${res.rows.length > 100 ? " (first 100)" : ""}` })),
      qbLensBar,
      resContent);

    host.replaceChildren(intro, el("div", { class: "ws-qb-layout" }, treeCard, sparqlCard), resCard);
  }

  // ------------------------------------------------------------------ TAB 5: MY CUSTOM DASHBOARD
  const _maxWidgets = () => (typeof Charts !== "undefined" && Charts.MAX_WIDGETS) ? Charts.MAX_WIDGETS : 12;

  const DASH_STARTER_PRESETS = [
    {
      label: "+ Pin Global Threat Footprint Map",
      spec: { title: "Global Threat Footprint Map", scope: { mode: "entities", entities: [] }, lens: "map", wd: 2 },
    },
    {
      label: "+ Pin Monthly Incident Trend",
      spec: { title: "Monthly Incident Trend", scope: { mode: "entities", entities: [] }, lens: "trend", wd: 1 },
    },
    {
      label: "+ Pin Group × Sector Coverage Matrix",
      spec: { title: "Group × Sector Coverage Matrix", scope: { mode: "entities", entities: [] }, lens: "matrix", wd: 2 },
    },
  ];

  function _normalizeDashWidget(raw) {
    return (typeof Charts !== "undefined" && typeof Charts.normalizeWidget === "function")
      ? Charts.normalizeWidget(raw)
      : null;
  }

  function _updateDashboardTabLabel() {
    const tab = $("tab-ws-dashboard");
    if (!tab) return;
    const n = S.widgets.length;
    tab.textContent = n > 0 ? `5 · My Dashboard (${n})` : "5 · My Dashboard";
  }

  function _dashboardHash() {
    if (S.widgets.length && typeof Charts !== "undefined" && typeof Charts.encodeWidgets === "function") {
      return `#ws=dashboard&w=${Charts.encodeWidgets(S.widgets)}`;
    }
    return "#ws=dashboard";
  }

  function _syncDashboardHash() {
    if (S.tab === "dashboard" && typeof history !== "undefined" && history.replaceState) {
      history.replaceState(null, "", _dashboardHash());
    }
  }

  function getWidgets() {
    return S.widgets.map((w) => Object.assign({}, w));
  }

  function setWidgets(widgets) {
    const cap = _maxWidgets();
    const next = [];
    if (Array.isArray(widgets)) {
      for (const raw of widgets) {
        if (next.length >= cap) break;
        const n = _normalizeDashWidget(raw);
        if (n) next.push(n);
      }
    }
    S.widgets = next;
    S.editingWidgetIdx = -1;
    S.dashFeedback = "";
    _updateDashboardTabLabel();
    if (S.tab === "dashboard") renderDashboard();
  }

  function pinWidget(spec, { open = false } = {}) {
    if (S.widgets.length >= _maxWidgets()) return false;
    const n = _normalizeDashWidget(spec);
    if (!n) return false;
    S.widgets.push(n);
    S.dashFeedback = "";
    _updateDashboardTabLabel();
    if (open) {
      setTab("dashboard", { updateHash: true });
    } else if (S.tab === "dashboard") {
      _syncDashboardHash();
      renderDashboard();
    }
    return true;
  }

  function _moveWidget(idx, delta) {
    const target = idx + delta;
    if (target < 0 || target >= S.widgets.length) return;
    const item = S.widgets.splice(idx, 1)[0];
    S.widgets.splice(target, 0, item);
    S.editingWidgetIdx = -1;
    _syncDashboardHash();
    renderDashboard();
  }

  function _removeWidget(idx) {
    if (idx < 0 || idx >= S.widgets.length) return;
    S.widgets.splice(idx, 1);
    S.editingWidgetIdx = -1;
    S.dashFeedback = "";
    _updateDashboardTabLabel();
    _syncDashboardHash();
    renderDashboard();
  }

  function _readGlobalFilterMeta() {
    const regionEl = $("f-region");
    const fromEl = $("f-from");
    const toEl = $("f-to");
    const fromVal = fromEl && fromEl.value ? +fromEl.value : null;
    const toVal = toEl && toEl.value ? +toEl.value : null;
    return {
      region: regionEl ? regionEl.value || "" : "",
      fromYear: Number.isFinite(fromVal) && fromVal > 0 ? fromVal : null,
      toYear: Number.isFinite(toVal) && toVal > 0 ? toVal : null,
    };
  }

  function renderDashboard() {
    const host = $("panel-ws-dashboard");
    if (!host) return;
    _updateDashboardTabLabel();
    const cap = _maxWidgets();
    const count = S.widgets.length;
    const hash = _dashboardHash();

    const copyBtn = el("button", {
      type: "button",
      class: "ws-btn primary",
      text: "Copy Shareable Dashboard Link",
      onclick: async () => {
        if (typeof history !== "undefined" && history.replaceState) {
          history.replaceState(null, "", hash);
        }
        const base = (typeof location !== "undefined" && location.href)
          ? location.href.split("#")[0]
          : "";
        const shareUrl = base + hash;
        let copied = false;
        try {
          if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(shareUrl);
            copied = true;
          }
        } catch {
          copied = false;
        }
        S.dashFeedback = copied
          ? "Shareable link copied ✓"
          : "URL updated — copy from the address bar";
        const fb = host.querySelector(".ws-dash-feedback");
        if (fb) fb.textContent = S.dashFeedback;
      },
    });

    const clearBtn = count > 0 ? el("button", {
      type: "button",
      class: "ws-btn",
      text: "Clear all",
      onclick: () => {
        S.widgets = [];
        S.editingWidgetIdx = -1;
        S.dashFeedback = "";
        _updateDashboardTabLabel();
        _syncDashboardHash();
        renderDashboard();
      },
    }) : null;

    const headCard = el("div", { class: "ws-card" },
      el("div", { class: "ws-card-head", style: "margin-bottom:0;" },
        el("div", {},
          el("h2", { text: "My Custom Dashboard" }),
          el("p", { class: "ws-sub", text: "Stateless board of Pinned Widgets encoded inside the URL fragment — no account or database required. Every widget re-projects live when top filters change." })),
        el("div", { class: "ws-dash-head-actions" },
          el("span", { class: "ws-chip ws-dash-count", text: `${count} / ${cap}` }),
          copyBtn,
          clearBtn)),
      el("span", { class: "ws-dash-feedback", role: "status", "aria-live": "polite", text: S.dashFeedback || "" }));

    if (count === 0) {
      const emptyCard = el("div", { class: "ws-card ws-dash-empty" },
        el("h3", { text: "Start with a curated view — or pin any Lens from Tab 3 or Tab 4" }),
        el("p", { class: "ws-sub", text: "Click a starter preset below to pin it immediately:" }),
        el("div", { class: "ws-dash-preset-row" },
          DASH_STARTER_PRESETS.map((pr) => el("button", {
            type: "button",
            class: "ws-btn ws-dash-preset-btn",
            text: pr.label,
            onclick: () => pinWidget(pr.spec),
          }))));
      host.replaceChildren(headCard, emptyCard);
      return;
    }

    const fm = _readGlobalFilterMeta();
    const grid = el("div", { class: "ws-dash-grid" });
    S.widgets.forEach((w, idx) => {
      const card = el("div", { class: "ws-dash-widget" + (w.wd === 2 ? " is-wide" : "") });
      const hasEntities = w.scope && w.scope.mode === "entities" && Array.isArray(w.scope.entities) && w.scope.entities.length > 0;
      const isQb = w.scope && w.scope.mode === "qb" && Boolean(w.scope.qb);
      const portalBtn = hasEntities
        ? el("button", {
            type: "button",
            class: "ws-btn ws-btn-sm ws-dash-portal-btn",
            text: "Open in Graph ↗",
            onclick: () => {
              const scopeCopy = JSON.parse(JSON.stringify(w.scope));
              if (onOpenEntityScopeRef) onOpenEntityScopeRef(scopeCopy);
              else if (typeof openEntityScopeInGraph === "function") openEntityScopeInGraph(scopeCopy);
              else setTab("canvas", { updateHash: true });
            },
          })
        : (isQb
          ? el("button", {
              type: "button",
              class: "ws-btn ws-btn-sm ws-dash-portal-btn",
              text: "Edit Query ↗",
              onclick: () => {
                S.qb = cloneQb(w.scope.qb);
                S.qbPresetId = null;
                S.qbCopied = false;
                setTab("builder", { updateHash: true });
              },
            })
          : null);
      const renameBtn = el("button", {
        type: "button",
        class: "ws-btn ws-btn-sm ws-dash-rename-btn",
        title: "Rename widget",
        "aria-label": "Rename widget",
        text: "✎",
        onclick: () => {
          S.editingWidgetIdx = S.editingWidgetIdx === idx ? -1 : idx;
          renderDashboard();
          if (S.editingWidgetIdx === idx) {
            const inp = host.querySelector(".ws-dash-rename-input");
            if (inp && typeof inp.focus === "function") inp.focus();
          }
        },
      });
      const moveLeft = el("button", {
        type: "button",
        class: "ws-btn ws-btn-sm",
        title: "Move widget left",
        "aria-label": "Move widget left",
        text: "←",
        disabled: idx === 0 ? true : null,
        onclick: () => _moveWidget(idx, -1),
      });
      if (idx === 0) moveLeft.disabled = true;
      const moveRight = el("button", {
        type: "button",
        class: "ws-btn ws-btn-sm",
        title: "Move widget right",
        "aria-label": "Move widget right",
        text: "→",
        disabled: idx === count - 1 ? true : null,
        onclick: () => _moveWidget(idx, 1),
      });
      if (idx === count - 1) moveRight.disabled = true;
      const widthBtn = el("button", {
        type: "button",
        class: "ws-btn ws-btn-sm",
        title: w.wd === 2 ? "Switch to single-column width" : "Expand to double-column width",
        "aria-label": w.wd === 2 ? "Switch to 1× width" : "Expand to 2× width",
        text: w.wd === 2 ? "1×" : "2×",
        onclick: () => {
          w.wd = w.wd === 2 ? 1 : 2;
          _syncDashboardHash();
          renderDashboard();
        },
      });
      const removeBtn = el("button", {
        type: "button",
        class: "ws-btn ws-btn-sm",
        title: "Remove widget",
        "aria-label": "Remove widget",
        text: "×",
        onclick: () => _removeWidget(idx),
      });
      const controls = el("div", { class: "ws-dash-controls" }, portalBtn, renameBtn, moveLeft, moveRight, widthBtn, removeBtn);

      let renameBar = null;
      if (S.editingWidgetIdx === idx) {
        const input = el("input", {
          type: "text",
          class: "ws-input ws-dash-rename-input",
          "aria-label": "Widget title",
          maxlength: "120",
          value: w.title || "",
          placeholder: "Custom widget title",
        });
        input.value = w.title || "";
        const saveTitle = () => {
          const nextTitle = (input.value || "").trim().slice(0, 120);
          if (nextTitle) w.title = nextTitle;
          else delete w.title;
          S.editingWidgetIdx = -1;
          _syncDashboardHash();
          renderDashboard();
        };
        const cancelTitle = () => {
          S.editingWidgetIdx = -1;
          renderDashboard();
        };
        input.addEventListener("keydown", (e) => {
          if (e.key === "Enter") { e.preventDefault(); saveTitle(); }
          else if (e.key === "Escape") { e.preventDefault(); cancelTitle(); }
        });
        renameBar = el("div", { class: "ws-dash-rename-row" },
          input,
          el("button", { type: "button", class: "ws-btn ws-btn-sm primary ws-dash-rename-save", text: "Save", onclick: saveTitle }),
          el("button", { type: "button", class: "ws-btn ws-btn-sm ws-dash-rename-cancel", text: "Cancel", onclick: cancelTitle }));
      }

      const lensHost = el("div", { class: "ws-dash-widget-body" });
      if (typeof Charts !== "undefined" && typeof Charts.renderLensCard === "function") {
        Charts.renderLensCard(lensHost, {
          scope: w.scope,
          lens: w.lens,
          dim: w.dim,
          matrixDims: w.matrixDims,
          title: w.title || null,
          rows: selRows,
          meta: dataRef && dataRef.meta,
          region: fm.region,
          fromYear: fm.fromYear,
          toYear: fm.toYear,
          headerActions: controls,
          onLensChange: (l) => {
            w.lens = l;
            _syncDashboardHash();
          },
          onDimChange: (d) => {
            w.dim = d;
            _syncDashboardHash();
          },
          onMatrixChange: (md) => {
            w.matrixDims = md;
            _syncDashboardHash();
          },
          onOpenAttack: (r) => {
            if (typeof openAttackDetail === "function") openAttackDetail(r);
          },
        });
      } else {
        lensHost.append(el("div", { class: "lens-card" },
          el("div", { class: "lens-head" }, el("h3", { text: w.title || w.lens }), controls),
          el("p", { class: "ws-sub", text: "Chart module unavailable." })));
      }
      if (renameBar) card.append(renameBar);
      card.append(lensHost);
      grid.append(card);
    });

    host.replaceChildren(headCard, grid);
  }

  // ------------------------------------------------------------------ tab routing & public API
  const ALL_TABS = ["dossiers", "paths", "builder", "canvas", "dashboard"];

  function setTab(id, { updateHash = false } = {}) {
    if (!ALL_TABS.includes(id)) id = "dossiers";
    S.tab = id;
    const bar = $("ws-tabs");
    if (bar) {
      for (const b of bar.querySelectorAll('[role="tab"]')) {
        const on = b.dataset.ws === id;
        b.setAttribute("aria-selected", String(on));
        b.setAttribute("tabindex", on ? "0" : "-1");
      }
    }
    for (const t of ALL_TABS) {
      const p = $("panel-ws-" + t);
      if (p) p.hidden = t !== id;
    }
    if (id === "dossiers") renderDossiers();
    else if (id === "paths") renderPaths();
    else if (id === "builder") renderBuilder();
    else if (id === "dashboard") renderDashboard();
    else if (id === "canvas" && !S.canvasReady) {
      S.canvasReady = true;
      if (typeof drawGraph === "function") drawGraph();
      if (typeof update === "function") update();
    }
    if (updateHash && typeof history !== "undefined" && history.replaceState) {
      history.replaceState(null, "", id === "dashboard" ? _dashboardHash() : `#ws=${id}`);
    }
  }

  function openDossier(kind, key) {
    S.selectedDossier = { kind, key };
    setTab("dossiers");
  }

  function openPaths(fromEnt, toEnt, opts = {}) {
    if (fromEnt && fromEnt.kind && fromEnt.key) {
      const fid = nid(fromEnt.kind, fromEnt.key);
      if (nodesMap.has(fid)) S.pathFrom = fid;
    }
    if (toEnt && toEnt.kind && toEnt.key) {
      const tid = nid(toEnt.kind, toEnt.key);
      if (nodesMap.has(tid)) S.pathTo = tid;
    }
    if (opts.minGrade) S.pathMinGrade = opts.minGrade;
    if (opts.maxHops) S.pathMaxHops = opts.maxHops;
    S.selectedRouteIdx = 0;
    setTab("paths");
  }

  function init(dataObj, getSelectionFn, opts = {}) {
    dataRef = dataObj;
    getSelRef = getSelectionFn || (() => (dataObj && dataObj.rows) || []);
    onOpenEntityScopeRef = (opts && typeof opts.onOpenEntityScope === "function") ? opts.onOpenEntityScope : null;
    indexEntClaims(dataObj.entClaims);
    buildGraph(getSelRef());
    _updateDashboardTabLabel();

    const bar = $("ws-tabs");
    if (bar) {
      for (const b of bar.querySelectorAll('[role="tab"]')) {
        b.addEventListener("click", () => setTab(b.dataset.ws, { updateHash: true }));
      }
    }
    setTab(S.tab);
  }

  function sync(rows) {
    if (!dataRef) return;
    buildGraph(rows || getSelRef());
    if (S.tab === "dossiers") renderDossiers();
    else if (S.tab === "paths") renderPaths();
    else if (S.tab === "builder") renderBuilder();
    else if (S.tab === "dashboard") renderDashboard();
  }

  return {
    init, sync, setTab, openDossier, openPaths,
    renderDossiers, renderPaths, renderBuilder, renderDashboard,
    pinWidget, setWidgets, getWidgets,
    findPaths, compileSparql, evaluateQuery, verbFor,
    _state: S, _nodes: () => nodesMap, _presets: buildPresets, _qbPresets: buildQbPresets,
  };
})();

