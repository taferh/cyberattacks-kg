// Unified Degree-of-Interest Graph workspace, multi-hop Causal Path finder, and Pivot Shelf.
// Zero build step, zero external dependencies beyond optional vendored d3-force on window.d3.
// Pure DOM node construction only (no unsafe markup string APIs).
// Registers window.CKG.registerMode("graph", renderGraph) and exposes window.CKG.Network.
(function (root) {
  "use strict";

  const CKG = root.CKG;
  const Viz = CKG && CKG.Viz;
  if (!CKG || !Viz) {
    throw new Error("site/network.js requires window.CKG and window.CKG.Viz");
  }

  const { el, svgEl, fmt, gradeRank, countryName, regionOf, announce, toCsv, daysBetween, victimDisplay } = CKG;
  const { dictLabel, worldMap, monthlyTimeline, facetBars, matrix, dataTable, showTip, hideTip } = Viz;

  const DEFAULT_MAX_NODES = 50;
  const MAX_DOI_HINTS = 4;
  const MAX_GRAPH_UNDO = 30;
  const DEFAULT_PER_TYPE_FANOUT = 10;
  const MAX_PATH_HOPS = 5;
  const MAX_PATH_ROUTES = 3;
  const CARD_W = 208;
  const CARD_H = 96;
  const STAGE_WIDTH = 1280;
  // Broad taxonomy hubs may be Start or End endpoints, never intermediate bridge hops.
  const HUB_TRANSIT_EXCLUDED_KINDS = Object.freeze(new Set(["country", "category", "vendor", "size-band"]));

  // Colorblind-safe families with non-color monogram glyphs (zero violet/purple on dark).
  const FAMILY_META = Object.freeze({
    adversary: { key: "adversary", label: "Adversary", color: "var(--net-fam-adversary)", col: 0 },
    exposure: { key: "exposure", label: "Exposure", color: "var(--net-fam-exposure)", col: 2 },
    behaviour: { key: "behaviour", label: "Behaviour", color: "var(--net-fam-behaviour)", col: 3 },
    defence: { key: "defence", label: "Defence", color: "var(--net-fam-defence)", col: 4 },
    context: { key: "context", label: "Context", color: "var(--net-fam-context)", col: 1 },
  });

  const KIND_META = Object.freeze({
    group: { family: "adversary", monogram: "G", label: "Group", plural: "Groups", col: 0 },
    campaign: { family: "adversary", monogram: "C", label: "Campaign", plural: "Campaigns", col: 0 },
    "directing-party": { family: "adversary", monogram: "DP", label: "Directing party", plural: "Directing parties", col: 0 },
    vuln: { family: "exposure", monogram: "CVE", label: "Vulnerability", plural: "Vulnerabilities", col: 2 },
    package: { family: "exposure", monogram: "PKG", label: "Package", plural: "Packages", col: 2 },
    weakness: { family: "exposure", monogram: "CWE", label: "Weakness", plural: "Weaknesses", col: 2 },
    entry: { family: "exposure", monogram: "EN", label: "Entry point", plural: "Entry points", col: 2 },
    category: { family: "exposure", monogram: "CAT", label: "Category", plural: "Categories", col: 2 },
    vendor: { family: "exposure", monogram: "VND", label: "Vendor", plural: "Vendors", col: 2 },
    technique: { family: "behaviour", monogram: "T", label: "Technique", plural: "Techniques", col: 3 },
    software: { family: "behaviour", monogram: "SW", label: "Software", plural: "Software", col: 3 },
    ai_role: { family: "behaviour", monogram: "AI", label: "AI role", plural: "AI roles", col: 3 },
    mitigation: { family: "defence", monogram: "M", label: "Mitigation", plural: "Mitigations", col: 4 },
    attack: { family: "context", monogram: "ATK", label: "Attack", plural: "Attacks", col: 1 },
    sector: { family: "context", monogram: "SE", label: "Sector", plural: "Sectors", col: 1 },
    country: { family: "context", monogram: "CC", label: "Country", plural: "Countries", col: 1 },
    "size-band": { family: "context", monogram: "SZ", label: "Size band", plural: "Size bands", col: 1 },
    overflow: { family: "context", monogram: "+", label: "More", plural: "More", col: 2 },
    cluster: { family: "context", monogram: "∑", label: "Cluster", plural: "Clusters", col: 2 },
    combo: { family: "context", monogram: "∑", label: "Combo", plural: "Combos", col: 2 },
  });

  // Strict epistemic edge certainty encoding (Guo et al. 2015 + WCAG 1.4.1):
  // never hue + lightness alone; stroke dash grain + non-color glyph badge.
  function gradeStyle(grade) {
    const g = String(grade || "claimed").toLowerCase();
    if (g === "confirmed") return { grade: "confirmed", style: "solid", dasharray: null, glyph: CKG.gradeGlyph("confirmed"), label: "Confirmed" };
    if (g === "attributed") return { grade: "attributed", style: "solid", dasharray: null, glyph: CKG.gradeGlyph("attributed"), label: "Attributed" };
    if (g === "speculative") return { grade: "speculative", style: "dotted", dasharray: "2 4", glyph: CKG.gradeGlyph("speculative"), label: "Speculative" };
    if (g === "inferred") return { grade: "inferred", style: "dashed", dasharray: "7 4", glyph: CKG.gradeGlyph("inferred"), label: "Inferred" };
    return { grade: "claimed", style: "dotted", dasharray: "2 4", glyph: CKG.gradeGlyph("claimed"), label: "Claimed" };
  }

  // Bidirectional plain-English step verbs for predicates.
  const EDGE_VERBS = Object.freeze({
    attackedBy: { fwd: "attacked by", rev: "attacks" },
    exploits: { fwd: "exploits", rev: "exploited by" },
    affectsPackage: { fwd: "affects package", rev: "affected by" },
    hasWeakness: { fwd: "has weakness", rev: "weakness in" },
    inCategory: { fwd: "in category", rev: "category of" },
    entryPoint: { fwd: "entered via", rev: "entry point for" },
    usesTechnique: { fwd: "uses technique", rev: "used by" },
    usesSoftware: { fwd: "uses software", rev: "used by" },
    mitigates: { fwd: "mitigates", rev: "mitigated by" },
    rebrandOf: { fwd: "rebrand of", rev: "succeeded by" },
    partOf: { fwd: "part of", rev: "includes" },
    directedBy: { fwd: "directed by", rev: "directs" },
    aiRole: { fwd: "uses AI as", rev: "AI role in" },
    targetsSector: { fwd: "targets sector", rev: "targeted by" },
    targetsCountry: { fwd: "targets country", rev: "targeted by" },
    laterReportedAs: { fwd: "later reported as", rev: "earlier leak claim" },
  });

  function kindMeta(kind) {
    return KIND_META[kind] || KIND_META.attack;
  }

  function _bestGrade(a, b) {
    if (!a) return b || "claimed";
    if (!b) return a;
    return gradeRank(a) <= gradeRank(b) ? a : b;
  }

  function _shortLabel(text, maxLen = 22) {
    const s = String(text || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  function _anchorDate(rows, meta) {
    if (meta && meta.last_date) return String(meta.last_date).slice(0, 10);
    let maxD = null;
    for (const r of rows || []) {
      if (r && r.date && (!maxD || r.date > maxD)) maxD = String(r.date).slice(0, 10);
    }
    return maxD;
  }

  // ------------------------------------------------------------------ Graph Data Index

  function buildGraphIndex(data, opts = {}) {
    const rows = Array.isArray(opts.rows) ? opts.rows : ((data && data.rows) || []);
    const entities = (data && data.entities) || {};
    const dict = (data && data.dict) || {};
    const meta = (data && data.meta) || null;
    const proposedCampaigns = (data && Array.isArray(data.campaigns)) ? data.campaigns : [];
    const showInferred = Boolean(opts.showInferred);
    const anchor = _anchorDate(rows, meta);

    const nodes = new Map();
    const edgeMap = new Map();
    let inferredHidden = 0;

    const ensureNode = (id, kind, props = {}) => {
      if (!id) return null;
      const key = String(id);
      const km = kindMeta(kind);
      let node = nodes.get(key);
      if (!node) {
        node = {
          id: key,
          kind,
          family: km.family,
          monogram: km.monogram,
          label: props.label || (kind === "country" ? countryName(key) : dictLabel(key, dict)),
          attackCount: 0,
          isKev: false,
          ransomware: false,
          recent: false,
          inferred: Boolean(props.inferred),
          grade: props.grade || null,
          lastDate: null,
          attackIds: [],
          degree: 0,
          meta: Object.assign({}, props.meta || {}),
        };
        nodes.set(key, node);
      } else {
        if (props.label && (node.label === node.id || node.label === "Unknown")) node.label = props.label;
        if (props.inferred === false) node.inferred = false;
        if (props.grade) node.grade = _bestGrade(node.grade, props.grade);
        if (props.meta) Object.assign(node.meta, props.meta);
      }
      return node;
    };

    const addEdge = (from, to, predicate, grade, claimInfo = null, isDisputed = false) => {
      if (!from || !to || from === to) return false;
      const g = String(grade || "claimed").toLowerCase();
      if (g === "inferred" && !showInferred) {
        inferredHidden++;
        return false;
      }
      if (!nodes.has(from) || !nodes.has(to)) return false;
      const key = `${from}|${predicate}|${to}`;
      let edge = edgeMap.get(key);
      if (!edge) {
        const gs = gradeStyle(g);
        const verbs = EDGE_VERBS[predicate] || { fwd: predicate, rev: predicate };
        edge = {
          id: key,
          from,
          to,
          predicate,
          verbFwd: verbs.fwd,
          verbRev: verbs.rev,
          grade: gs.grade,
          gradeStyle: gs.style,
          inferred: gs.grade === "inferred",
          disputed: Boolean(isDisputed),
          label: `${nodes.get(from).label} ${verbs.fwd} ${nodes.get(to).label}`,
          claims: [],
          weight: 0,
          statedCount: 0,
          inferredCount: 0,
        };
        edgeMap.set(key, edge);
      } else {
        edge.grade = _bestGrade(edge.grade, g);
        const gs = gradeStyle(edge.grade);
        edge.gradeStyle = gs.style;
        edge.inferred = gs.grade === "inferred";
        if (isDisputed) edge.disputed = true;
      }
      edge.weight++;
      if (g === "inferred") edge.inferredCount++;
      else edge.statedCount++;
      if (claimInfo && edge.claims.length < 16) {
        edge.claims.push(Object.assign({ p: predicate, o: to, g }, claimInfo));
      }
      return true;
    };

    const markRecent = (node, dateIso) => {
      if (!dateIso) return;
      const d = String(dateIso).slice(0, 10);
      if (!node.lastDate || d > node.lastDate) node.lastDate = d;
      if (anchor) {
        const diff = daysBetween(d, anchor);
        if (diff != null && diff >= 0 && diff <= 180) node.recent = true;
      }
    };

    // 1. Seed reference entities
    for (const [gid, g] of Object.entries(entities.groups || {})) {
      ensureNode(gid, "group", {
        label: g.name || dictLabel(gid, dict),
        meta: {
          state: g.state,
          aliases: g.aliases || [],
          first: g.first || null,
          last: g.last || null,
          rebrandOf: Array.isArray(g.rebrand_of) ? g.rebrand_of : (g.rebrand_of ? [g.rebrand_of] : []),
        },
      });
      if (g.last) markRecent(nodes.get(gid), g.last);
    }
    for (const [vid, v] of Object.entries(entities.vulns || {})) {
      const node = ensureNode(vid, "vuln", {
        label: v.cve || vid,
        meta: {
          cvss: v.cvss,
          epss: v.epss,
          severity: v.severity || null,
          vendor: v.vendor,
          product: v.product,
          kev: v.kev,
          ransomware: Boolean(v.ransomware),
        },
      });
      if (v.kev) node.isKev = true;
      if (v.ransomware) node.ransomware = true;
      if (v.kev) markRecent(node, v.kev);
    }
    for (const [pid, p] of Object.entries(entities.packages || {})) {
      ensureNode(pid, "package", {
        label: p.name || dictLabel(pid, dict),
        meta: {
          ecosystem: p.ecosystem,
          purl: p.purl,
          malicious: Boolean(p.malicious),
          cveCount: Array.isArray(p.vulns) ? p.vulns.length : 0,
        },
      });
    }
    for (const [tid, t] of Object.entries(entities.techniques || {})) {
      ensureNode(tid, "technique", {
        label: t.name ? `${t.id || tid} · ${t.name}` : (t.id || tid),
        meta: { mitreId: t.id || tid, tactics: t.tactics || [] },
      });
    }
    for (const [mid, m] of Object.entries(entities.mitigations || {})) {
      ensureNode(mid, "mitigation", {
        label: m.name ? `${m.id || mid} · ${m.name}` : (m.id || mid),
        meta: { mitreId: m.id || mid },
      });
    }
    for (const [sid, s] of Object.entries(entities.software || {})) {
      ensureNode(sid, "software", {
        label: s.name || s.id || sid,
        meta: { kind: s.kind || null, mitreId: s.id || sid },
      });
    }
    for (const [cid, c] of Object.entries(entities.campaigns || {})) {
      ensureNode(cid, "campaign", {
        label: c.name || dictLabel(cid, dict),
        inferred: false,
        grade: "attributed",
        meta: { first: c.first, last: c.last },
      });
    }
    for (const [wid, label] of Object.entries(entities.weaknesses || {})) {
      ensureNode(wid, "weakness", { label: typeof label === "string" ? label : wid });
    }
    for (const [catId, label] of Object.entries(entities.categories || {})) {
      ensureNode(catId, "category", { label: typeof label === "string" ? label : dictLabel(catId, dict) });
    }

    // 2. Wire entity reference edges
    for (const [gid, g] of Object.entries(entities.groups || {})) {
      if (g.cves && typeof g.cves === "object") {
        for (const [vid, grade] of Object.entries(g.cves)) {
          ensureNode(vid, "vuln", { label: vid });
          addEdge(gid, vid, "exploits", grade || "claimed", { srcname: "Reference mapping", note: "Group CVE association" });
        }
      }
      for (const tid of g.techniques || []) {
        ensureNode(tid, "technique", { label: tid });
        addEdge(gid, tid, "usesTechnique", "attributed", { srcname: "ATT&CK" });
      }
      for (const sid of g.software || []) {
        ensureNode(sid, "software", { label: sid });
        addEdge(gid, sid, "usesSoftware", "attributed", { srcname: "ATT&CK" });
      }
      for (const prev of g.rebrand_of || []) {
        ensureNode(prev, "group", { label: dictLabel(prev, dict) });
        addEdge(gid, prev, "rebrandOf", "attributed", { srcname: "Group lineage" });
      }
    }

    for (const [tid, t] of Object.entries(entities.techniques || {})) {
      for (const mid of t.mitigations || []) {
        ensureNode(mid, "mitigation", { label: mid });
        addEdge(mid, tid, "mitigates", "confirmed", { srcname: "ATT&CK Mitigation" });
      }
    }

    for (const [vid, v] of Object.entries(entities.vulns || {})) {
      for (const wid of v.cwe || []) {
        ensureNode(wid, "weakness", { label: (entities.weaknesses && entities.weaknesses[wid]) || wid });
        addEdge(vid, wid, "hasWeakness", "confirmed", { srcname: "NVD / CWE" });
      }
      if (v.category) {
        ensureNode(v.category, "category", { label: (entities.categories && entities.categories[v.category]) || dictLabel(v.category, dict) });
        addEdge(vid, v.category, "inCategory", "confirmed", { srcname: "Product category" });
      }
      for (const pid of v.packages || []) {
        ensureNode(pid, "package", { label: (entities.packages && entities.packages[pid] && entities.packages[pid].name) || dictLabel(pid, dict) });
        addEdge(vid, pid, "affectsPackage", "confirmed", { srcname: "OSV" });
      }
    }

    for (const [pid, p] of Object.entries(entities.packages || {})) {
      for (const vid of p.vulns || []) {
        ensureNode(vid, "vuln", { label: vid });
        addEdge(vid, pid, "affectsPackage", "confirmed", { srcname: "OSV" });
      }
    }

    for (const [cid, c] of Object.entries(entities.campaigns || {})) {
      for (const gid of c.groups || []) {
        ensureNode(gid, "group", { label: dictLabel(gid, dict) });
        addEdge(gid, cid, "partOf", "attributed", { srcname: "ATT&CK Campaign" });
      }
      for (const tid of c.techniques || []) {
        ensureNode(tid, "technique", { label: tid });
        addEdge(cid, tid, "usesTechnique", "attributed", { srcname: "ATT&CK Campaign" });
      }
      for (const sid of c.software || []) {
        ensureNode(sid, "software", { label: sid });
        addEdge(cid, sid, "usesSoftware", "attributed", { srcname: "ATT&CK Campaign" });
      }
      for (const aid of c.ai_roles || []) {
        ensureNode(aid, "ai_role", { label: dictLabel(aid, dict) });
        addEdge(cid, aid, "aiRole", "attributed", { srcname: "ATT&CK Campaign" });
      }
    }

    // 3. Wire attack rows — strictly protect anonymous victims!
    // Pass 1: create attack nodes and direct edges; collect later_reported links.
    const namedAttackIds = new Set();
    const pendingLaterLinks = [];
    for (const r of rows) {
      if (!r || typeof r !== "object") continue;
      const isNamed = Boolean(r.named && r.victim);
      const disputedSet = new Set(Array.isArray(r.disputed) ? r.disputed : []);
      const groupDisputed = disputedSet.has("attackedBy");
      const directedDisputed = disputedSet.has("directedBy");
      const atkDisputed = disputedSet.has("attackDate")
        || disputedSet.has("recordsLeaked")
        || disputedSet.has("ransomDemandedUSD");
      const anyDisputed = groupDisputed || directedDisputed || atkDisputed;
      const rowGrade = r.victim_grade || "claimed";
      const groups = Array.isArray(r.groups) ? r.groups : [];
      const vulns = Array.isArray(r.vulns) ? r.vulns : [];
      const vulnsInf = Array.isArray(r.vulns_inferred) ? r.vulns_inferred : [];
      const entries = Array.isArray(r.entry) ? r.entry : [];
      const techs = Array.isArray(r.techniques) ? r.techniques : [];
      const aiRoles = Array.isArray(r.ai_roles) ? r.ai_roles : [];

      let atkNode = null;
      if (isNamed && r.id) {
        namedAttackIds.add(r.id);
        atkNode = ensureNode(r.id, "attack", {
          label: String(r.victim),
          grade: rowGrade,
          meta: {
            date: r.date || null,
            sector: r.sector || null,
            country: r.country || null,
            named: true,
            disputed: anyDisputed,
            disputedCount: disputedSet.size,
          },
        });
        if (anyDisputed) atkNode.disputed = true;
        atkNode.attackCount++;
        atkNode.attackIds.push(r.id);
        markRecent(atkNode, r.date);
      }

      if (r.sector) {
        const sn = ensureNode(r.sector, "sector", { label: dictLabel(r.sector, dict) });
        sn.attackCount++;
        if (r.id) sn.attackIds.push(r.id);
        markRecent(sn, r.date);
        if (atkNode) addEdge(atkNode.id, sn.id, "targetsSector", rowGrade, { date: r.date, srcname: "Incident report" }, atkDisputed);
        for (const gid of groups) {
          ensureNode(gid, "group", { label: dictLabel(gid, dict) });
          addEdge(gid, sn.id, "targetsSector", r.group_grade || rowGrade, { date: r.date, srcname: "Incident aggregation" }, groupDisputed);
        }
      }

      if (r.country) {
        const cn = ensureNode(r.country, "country", { label: countryName(r.country) });
        cn.attackCount++;
        if (r.id) cn.attackIds.push(r.id);
        markRecent(cn, r.date);
        if (atkNode) addEdge(atkNode.id, cn.id, "targetsCountry", rowGrade, { date: r.date, srcname: "Incident report" }, atkDisputed);
        for (const gid of groups) {
          ensureNode(gid, "group", { label: dictLabel(gid, dict) });
          addEdge(gid, cn.id, "targetsCountry", r.group_grade || rowGrade, { date: r.date, srcname: "Incident aggregation" }, groupDisputed);
        }
      }

      if (r.directed_by) {
        const dn = ensureNode(r.directed_by, "directing-party", { label: dictLabel(r.directed_by, dict) });
        dn.attackCount++;
        markRecent(dn, r.date);
        if (atkNode) addEdge(atkNode.id, dn.id, "directedBy", r.directed_grade || rowGrade, { date: r.date }, directedDisputed);
        for (const gid of groups) {
          ensureNode(gid, "group", { label: dictLabel(gid, dict) });
          addEdge(gid, dn.id, "directedBy", r.directed_grade || rowGrade, { date: r.date }, directedDisputed);
        }
      }

      for (const gid of groups) {
        const gn = ensureNode(gid, "group", { label: dictLabel(gid, dict) });
        gn.attackCount++;
        if (r.id) gn.attackIds.push(r.id);
        markRecent(gn, r.date);
        if (atkNode) {
          addEdge(atkNode.id, gid, "attackedBy", r.group_grade || rowGrade, { date: r.date, srcname: "Attribution claim" }, groupDisputed);
        }
      }

      for (const vid of vulns) {
        const vn = ensureNode(vid, "vuln", { label: vid });
        vn.attackCount++;
        if (r.id) vn.attackIds.push(r.id);
        markRecent(vn, r.date);
        if (atkNode) addEdge(atkNode.id, vid, "exploits", r.vuln_grade || rowGrade, { date: r.date, srcname: "Stated vulnerability" }, disputedSet.has("exploits"));
        for (const gid of groups) addEdge(gid, vid, "exploits", r.vuln_grade || rowGrade, { date: r.date, srcname: "Stated incident link" });
      }

      for (const vid of vulnsInf) {
        if (!showInferred) {
          inferredHidden++;
          continue;
        }
        const vn = ensureNode(vid, "vuln", { label: vid, inferred: true });
        vn.attackCount++;
        if (r.id) vn.attackIds.push(r.id);
        if (atkNode) addEdge(atkNode.id, vid, "exploits", "inferred", { rule: "vulns_inferred", date: r.date });
        for (const gid of groups) addEdge(gid, vid, "exploits", "inferred", { rule: "vulns_inferred", date: r.date });
      }

      for (const eid of entries) {
        const en = ensureNode(eid, "entry", { label: dictLabel(eid, dict) });
        en.attackCount++;
        if (r.id) en.attackIds.push(r.id);
        markRecent(en, r.date);
        if (atkNode) addEdge(atkNode.id, eid, "entryPoint", rowGrade, { date: r.date });
        for (const gid of groups) addEdge(gid, eid, "entryPoint", r.group_grade || rowGrade, { date: r.date });
      }

      for (const tid of techs) {
        const tn = ensureNode(tid, "technique", { label: tid });
        tn.attackCount++;
        if (atkNode) addEdge(atkNode.id, tid, "usesTechnique", rowGrade, { date: r.date });
        for (const gid of groups) addEdge(gid, tid, "usesTechnique", rowGrade, { date: r.date });
      }

      for (const aid of aiRoles) {
        const an = ensureNode(aid, "ai_role", { label: dictLabel(aid, dict) });
        an.attackCount++;
        if (r.id) an.attackIds.push(r.id);
        markRecent(an, r.date);
        if (atkNode) addEdge(atkNode.id, aid, "aiRole", rowGrade, { date: r.date });
        for (const gid of groups) addEdge(gid, aid, "aiRole", rowGrade, { date: r.date });
      }

      if (Array.isArray(r.later_reported) && r.later_reported.length) {
        if (!showInferred) {
          inferredHidden += r.later_reported.length;
        } else if (atkNode) {
          pendingLaterLinks.push({ fromId: atkNode.id, date: r.date, targets: r.later_reported });
        }
      }
    }

    // Pass 2: wire laterReportedAs edges after all named attack nodes exist regardless of row ordering.
    for (const item of pendingLaterLinks) {
      for (const otherId of item.targets) {
        if (namedAttackIds.has(otherId)) {
          addEdge(item.fromId, otherId, "laterReportedAs", "inferred", { rule: "later_reported", date: item.date });
        }
      }
    }

    // 4. Proposed campaigns (strictly gated on showInferred!)
    for (const c of proposedCampaigns) {
      if (!c) continue;
      const cid = c.id || c.campaign;
      if (!cid) continue;
      if (!showInferred) {
        inferredHidden++;
        continue;
      }
      const cn = ensureNode(cid, "campaign", {
        label: c.name || dictLabel(cid, dict),
        inferred: true,
        grade: "inferred",
        meta: { rule: c.rule || "proposed", attackCount: Array.isArray(c.attacks) ? c.attacks.length : 0 },
      });
      cn.attackCount += Array.isArray(c.attacks) ? c.attacks.length : 0;
      for (const aid of c.attacks || []) {
        if (namedAttackIds.has(aid)) {
          addEdge(aid, cid, "partOf", "inferred", { rule: c.rule || "proposed_campaign" });
        }
      }
      for (const gid of c.groups || []) {
        ensureNode(gid, "group", { label: dictLabel(gid, dict) });
        addEdge(gid, cid, "partOf", "inferred", { rule: c.rule || "proposed_campaign" });
      }
    }

    // 5. Build undirected adjacency list for fast DOI expansion and BFS
    const edges = [...edgeMap.values()];
    const adj = new Map();
    for (const id of nodes.keys()) adj.set(id, []);
    for (const edge of edges) {
      const f = nodes.get(edge.from);
      const t = nodes.get(edge.to);
      if (f) f.degree++;
      if (t) t.degree++;
      adj.get(edge.from).push({ neighbor: edge.to, edge, direction: "fwd", verb: edge.verbFwd });
      adj.get(edge.to).push({ neighbor: edge.from, edge, direction: "rev", verb: edge.verbRev });
    }

    return {
      nodes,
      edges,
      adj,
      showInferred,
      anchor,
      counts: {
        totalNodes: nodes.size,
        totalEdges: edges.length,
        inferredHidden,
      },
    };
  }

  // ------------------------------------------------------------------ Seeds, DOI & Focal Neighborhood

  function pickDefaultSeeds(index) {
    const seeds = [];
    const groups = [...index.nodes.values()]
      .filter((n) => n.kind === "group")
      .sort((a, b) => b.attackCount - a.attackCount || b.degree - a.degree || a.label.localeCompare(b.label));
    if (groups.length) seeds.push(groups[0].id);

    const kevs = [...index.nodes.values()]
      .filter((n) => n.kind === "vuln" && n.isKev)
      .sort((a, b) => b.attackCount - a.attackCount || b.degree - a.degree || a.label.localeCompare(b.label));
    if (kevs.length) seeds.push(kevs[0].id);

    if (index.nodes.has("sector/healthcare")) seeds.push("sector/healthcare");
    else {
      const sectors = [...index.nodes.values()]
        .filter((n) => n.kind === "sector")
        .sort((a, b) => b.attackCount - a.attackCount || a.label.localeCompare(b.label));
      if (sectors.length) seeds.push(sectors[0].id);
    }

    if (!seeds.length && index.nodes.size) {
      const first = [...index.nodes.values()].sort((a, b) => b.degree - a.degree)[0];
      seeds.push(first.id);
    }
    return [...new Set(seeds)];
  }

  function computeDoiScore(node, hopDist, query = "") {
    if (!node) return 0;
    const aPriori = Math.log1p(node.attackCount || 0) * 1.6
      + (node.isKev ? 3.2 : 0)
      + (node.ransomware ? 1.4 : 0)
      + (node.recent ? 1.5 : 0)
      + (node.kind === "group" || node.kind === "vuln" ? 0.6 : 0)
      + Math.log1p(node.degree || 0) * 0.4;
    const hopTerm = hopDist === 0 ? 12 : hopDist === 1 ? 4.5 : hopDist === 2 ? 2.2 : Math.max(0.2, 1.5 / (hopDist || 1));
    const q = String(query || "").trim().toLowerCase();
    const searchBonus = q && (node.label.toLowerCase().includes(q) || node.id.toLowerCase().includes(q)) ? 8 : 0;
    return Number((aPriori + hopTerm + searchBonus).toFixed(2));
  }

  function buildFocalSubgraph(index, opts = {}) {
    const maxNodes = Math.max(6, Number(opts.maxNodes || DEFAULT_MAX_NODES));
    const perTypeCap = Math.max(3, Number(opts.perTypeCap || DEFAULT_PER_TYPE_FANOUT));
    const query = String(opts.query || "");
    const hiddenFamilies = new Set(opts.hiddenFamilies || []);
    const hiddenGrades = new Set(opts.hiddenGrades || []);
    const groupByType = Boolean(opts.groupByType);

    const rawSeeds = Array.isArray(opts.seedIds) && opts.seedIds.length ? opts.seedIds : pickDefaultSeeds(index);
    const seedIds = rawSeeds.filter((id) => index.nodes.has(id));
    if (!seedIds.length) {
      return { nodes: [], edges: [], seedIds: [], overflowCount: 0, denseWarning: false, totalFrontier: 0 };
    }
    const seedSet = new Set(seedIds);
    const expandedSet = new Set(Array.isArray(opts.expandedIds) ? opts.expandedIds : seedIds);
    const collapsedSet = new Set(Array.isArray(opts.collapsedIds) ? opts.collapsedIds : []);
    for (const cid of collapsedSet) expandedSet.delete(cid);

    const nodeAllowed = (node) => node && !hiddenFamilies.has(node.family);
    const edgeAllowed = (edge) => edge && !hiddenGrades.has(edge.gradeStyle);

    // Collect included entity nodes respecting maxNodes and per-type fanout.
    const includedIds = new Set();
    const hopMap = new Map();
    const overflowSpecs = [];

    for (const sid of seedIds) {
      const sn = index.nodes.get(sid);
      if (!nodeAllowed(sn)) continue;
      includedIds.add(sid);
      hopMap.set(sid, 0);
    }

    const frontierByParent = new Map();
    for (const parentId of [...expandedSet]) {
      if (!includedIds.has(parentId) && !seedSet.has(parentId)) continue;
      const adjList = index.adj.get(parentId) || [];
      const parentHop = hopMap.get(parentId) ?? 0;

      // Group candidate neighbors by predicate/kind so hubs don't starve other edge types
      const groups = new Map();
      for (const entry of adjList) {
        if (!edgeAllowed(entry.edge)) continue;
        const nb = index.nodes.get(entry.neighbor);
        if (!nodeAllowed(nb) || includedIds.has(nb.id)) continue;
        const gKey = `${entry.edge.predicate}::${nb.kind}`;
        if (!groups.has(gKey)) groups.set(gKey, { predicate: entry.edge.predicate, kind: nb.kind, items: [] });
        groups.get(gKey).items.push({ nb, edge: entry.edge, doi: computeDoiScore(nb, parentHop + 1, query) });
      }

      const hiddenForParent = [];
      for (const grp of groups.values()) {
        grp.items.sort((a, b) => b.doi - a.doi || a.nb.label.localeCompare(b.nb.label));
        const budgetLeft = Math.max(0, maxNodes - includedIds.size - overflowSpecs.length);
        const takeLimit = Math.min(groupByType ? grp.items.length : perTypeCap, budgetLeft > 2 ? Math.min(perTypeCap, budgetLeft - 1) : 0);
        const taken = groupByType ? grp.items.slice(0, Math.min(grp.items.length, maxNodes)) : grp.items.slice(0, takeLimit);
        const omitted = grp.items.slice(taken.length);

        for (const item of taken) {
          if (!groupByType && includedIds.size >= maxNodes - 2) {
            omitted.push(item);
            continue;
          }
          includedIds.add(item.nb.id);
          if (!hopMap.has(item.nb.id)) hopMap.set(item.nb.id, parentHop + 1);
        }

        if (!groupByType && omitted.length > 0) {
          overflowSpecs.push({
            id: `overflow:${parentId}:${grp.predicate}:${grp.kind}`,
            parentId,
            predicate: grp.predicate,
            targetKind: grp.kind,
            count: omitted.length,
            hiddenIds: omitted.map((x) => x.nb.id),
          });
          hiddenForParent.push(...omitted.map((x) => x.nb.id));
        }
      }
      if (hiddenForParent.length) frontierByParent.set(parentId, hiddenForParent);
    }

    // Group-by-Type folding collapses non-seed nodes by kind into cluster nodes
    let finalNodes = [];
    let finalEdges = [];
    let overflowCount = 0;

    if (groupByType) {
      const clustersByKind = new Map();
      const keptIds = new Set();
      for (const id of includedIds) {
        const n = index.nodes.get(id);
        if (!n) continue;
        if (seedSet.has(id)) {
          keptIds.add(id);
          finalNodes.push(Object.assign({}, n, {
            isSeed: true,
            isExpanded: expandedSet.has(id),
            hasHiddenNeighbors: false,
            doi: computeDoiScore(n, 0, query),
            doiHint: false,
          }));
        } else {
          if (!clustersByKind.has(n.kind)) clustersByKind.set(n.kind, []);
          clustersByKind.get(n.kind).push(n);
        }
      }

      const memberToCluster = new Map();
      for (const [kind, members] of clustersByKind.entries()) {
        if (members.length <= 1) {
          const n = members[0];
          keptIds.add(n.id);
          finalNodes.push(Object.assign({}, n, {
            isSeed: false,
            isExpanded: expandedSet.has(n.id),
            hasHiddenNeighbors: false,
            doi: computeDoiScore(n, hopMap.get(n.id) ?? 1, query),
            doiHint: false,
          }));
          continue;
        }
        const cid = `cluster:${kind}`;
        const km = kindMeta(kind);
        for (const m of members) memberToCluster.set(m.id, cid);
        finalNodes.push({
          id: cid,
          kind: "cluster",
          foldedKind: kind,
          family: km.family,
          monogram: km.monogram,
          label: `${members.length} ${km.label}${members.length === 1 ? "" : "s"}`,
          count: members.length,
          memberIds: members.map((m) => m.id),
          isCluster: true,
          isOverflow: false,
          degree: members.length,
          doi: 1,
          doiHint: false,
        });
      }

      const edgeSeen = new Set();
      for (const e of index.edges) {
        if (!edgeAllowed(e)) continue;
        const src = keptIds.has(e.from) ? e.from : memberToCluster.get(e.from);
        const dst = keptIds.has(e.to) ? e.to : memberToCluster.get(e.to);
        if (!src || !dst || src === dst) continue;
        const k = `${src}|${e.predicate}|${dst}`;
        if (edgeSeen.has(k)) continue;
        edgeSeen.add(k);
        finalEdges.push(Object.assign({}, e, { id: k, from: src, to: dst }));
      }
    } else {
      for (const id of includedIds) {
        const n = index.nodes.get(id);
        if (!n) continue;
        const allNbs = (index.adj.get(id) || []).filter((x) => edgeAllowed(x.edge) && nodeAllowed(index.nodes.get(x.neighbor)));
        const hiddenNbs = allNbs.filter((x) => !includedIds.has(x.neighbor));
        finalNodes.push(Object.assign({}, n, {
          isSeed: seedSet.has(id),
          isExpanded: expandedSet.has(id),
          hasHiddenNeighbors: hiddenNbs.length > 0,
          hiddenNeighborCount: hiddenNbs.length,
          doi: computeDoiScore(n, hopMap.get(id) ?? 1, query),
          doiHint: false,
        }));
      }

      // Attach +N more overflow pseudo-nodes within maxNodes budget
      const roomForOverflow = Math.max(0, maxNodes - finalNodes.length);
      const keptOverflows = overflowSpecs.slice(0, roomForOverflow);
      const droppedOverflows = overflowSpecs.slice(roomForOverflow);
      for (const ov of keptOverflows) {
        overflowCount += ov.count;
        const km = kindMeta(ov.targetKind);
        finalNodes.push({
          id: ov.id,
          kind: "overflow",
          family: km.family,
          monogram: "+",
          label: `+${ov.count} more`,
          count: ov.count,
          parentId: ov.parentId,
          predicate: ov.predicate,
          targetKind: ov.targetKind,
          hiddenIds: ov.hiddenIds,
          isOverflow: true,
          isCluster: false,
          degree: ov.count,
          doi: 0,
          doiHint: false,
        });
        finalEdges.push({
          id: `edge:${ov.id}`,
          from: ov.parentId,
          to: ov.id,
          predicate: ov.predicate,
          verbFwd: "more links",
          verbRev: "linked from",
          grade: "claimed",
          gradeStyle: "dotted",
          inferred: false,
          disputed: false,
          isOverflowEdge: true,
          label: `${ov.count} more ${km.label.toLowerCase()} nodes`,
          claims: [],
          weight: ov.count,
        });
      }
      for (const ov of droppedOverflows) overflowCount += ov.count;

      const nodeIdSet = new Set(finalNodes.map((n) => n.id));
      for (const e of index.edges) {
        if (!edgeAllowed(e)) continue;
        if (nodeIdSet.has(e.from) && nodeIdSet.has(e.to)) {
          finalEdges.push(e);
        }
      }
    }

    // Highlight top 3-4 highest-DOI expansion hints on non-seed unexpanded nodes with hidden neighbors
    const hintCandidates = finalNodes
      .filter((n) => !n.isOverflow && !n.isCluster && n.hasHiddenNeighbors && !n.isSeed)
      .sort((a, b) => b.doi - a.doi || a.label.localeCompare(b.label));
    const hints = hintCandidates.length ? hintCandidates : finalNodes.filter((n) => !n.isOverflow && !n.isCluster && n.hasHiddenNeighbors);
    for (let i = 0; i < Math.min(MAX_DOI_HINTS, hints.length); i++) {
      hints[i].doiHint = true;
    }

    const totalFrontier = overflowCount + [...includedIds].reduce((acc, id) => {
      const n = finalNodes.find((x) => x.id === id);
      return acc + (n && n.hiddenNeighborCount ? n.hiddenNeighborCount : 0);
    }, 0);

    return {
      nodes: finalNodes,
      edges: finalEdges,
      seedIds,
      overflowCount,
      totalFrontier,
      denseWarning: overflowCount > 0 || finalNodes.length >= maxNodes || index.counts.totalNodes > maxNodes && overflowCount > 0,
    };
  }

  // ------------------------------------------------------------------ Predicate Ports (Faceted Link Menus)

  function _kindPlural(kind) {
    const km = kindMeta(kind);
    return km.plural || `${km.label}s`;
  }

  function getPredicatePorts(index, nodeId, opts = {}) {
    if (!index || !nodeId || !index.adj || !index.adj.has(nodeId)) return [];
    const hiddenFamilies = new Set(opts.hiddenFamilies || []);
    const hiddenGrades = new Set(opts.hiddenGrades || []);
    const includedSet = new Set(opts.includedIds || []);
    const facets = new Map();

    for (const entry of index.adj.get(nodeId) || []) {
      if (!entry || !entry.edge || hiddenGrades.has(entry.edge.gradeStyle)) continue;
      const nb = index.nodes.get(entry.neighbor);
      if (!nb || hiddenFamilies.has(nb.family)) continue;
      const direction = entry.direction === "rev" ? "rev" : "fwd";
      const predicate = entry.edge.predicate;
      const key = `${direction}|${predicate}|${nb.kind}`;
      if (!facets.has(key)) {
        const arrow = direction === "fwd" ? "→" : "←";
        const kindLabel = _kindPlural(nb.kind);
        facets.set(key, {
          key,
          direction,
          arrow,
          predicate,
          verb: entry.verb || predicate,
          neighborKind: nb.kind,
          kindLabel,
          label: `${arrow} ${entry.verb || predicate} · ${kindLabel}`,
          totalCount: 0,
          hiddenCount: 0,
          seenIds: new Set(),
          neighbors: [],
        });
      }
      const facet = facets.get(key);
      if (facet.seenIds.has(nb.id)) continue;
      facet.seenIds.add(nb.id);
      const hidden = !includedSet.has(nb.id);
      facet.totalCount++;
      if (hidden) facet.hiddenCount++;
      facet.neighbors.push({
        id: nb.id,
        label: nb.label,
        kind: nb.kind,
        family: nb.family,
        monogram: nb.monogram,
        doi: computeDoiScore(nb, 1, ""),
        grade: entry.edge.grade,
        hidden,
      });
    }

    const out = [...facets.values()].map((f) => {
      f.neighbors.sort((a, b) => b.doi - a.doi || a.label.localeCompare(b.label));
      return {
        key: f.key,
        direction: f.direction,
        arrow: f.arrow,
        predicate: f.predicate,
        verb: f.verb,
        neighborKind: f.neighborKind,
        kindLabel: f.kindLabel,
        label: f.label,
        totalCount: f.totalCount,
        hiddenCount: f.hiddenCount,
        neighbors: f.neighbors,
      };
    });
    out.sort((a, b) => b.totalCount - a.totalCount || a.label.localeCompare(b.label));
    return out;
  }

  function _emptyGradeCounts() {
    return { confirmed: 0, attributed: 0, claimed: 0, speculative: 0, inferred: 0 };
  }

  function _cloneCombo(c) {
    return {
      id: c.id,
      parentId: c.parentId,
      predicate: c.predicate,
      direction: c.direction,
      neighborKind: c.neighborKind,
      verb: c.verb,
      label: c.label,
      memberIds: [...(c.memberIds || [])],
      memberGrades: Object.assign({}, c.memberGrades || {}),
      gradeCounts: Object.assign(_emptyGradeCounts(), c.gradeCounts || {}),
      topSectors: (c.topSectors || []).map((s) => Object.assign({}, s)),
      topCountries: (c.topCountries || []).map((x) => Object.assign({}, x)),
      createdAt: c.createdAt,
    };
  }

  function _recomputeGradeCounts(memberIds, memberGrades) {
    const gc = _emptyGradeCounts();
    for (const id of memberIds) {
      const g = String((memberGrades && memberGrades[id]) || "claimed").toLowerCase();
      if (g in gc) gc[g]++;
      else gc.claimed++;
    }
    return gc;
  }

  function createComboSupernode(index, parentId, predicate, direction, neighborKind, dataOrRows, opts = {}) {
    if (!index || !parentId || !index.adj || !index.adj.has(parentId)) return null;
    const dir = direction === "rev" ? "rev" : "fwd";
    const hiddenFamilies = new Set((opts && opts.hiddenFamilies) || []);
    const hiddenGrades = new Set((opts && opts.hiddenGrades) || []);
    const rows = Array.isArray(dataOrRows)
      ? dataOrRows
      : ((dataOrRows && Array.isArray(dataOrRows.rows)) ? dataOrRows.rows : []);
    const dict = (dataOrRows && dataOrRows.dict) || {};

    const candidates = [];
    const seen = new Set();
    let verb = predicate;
    for (const entry of index.adj.get(parentId) || []) {
      if (!entry || !entry.edge || hiddenGrades.has(entry.edge.gradeStyle)) continue;
      if (entry.edge.predicate !== predicate) continue;
      const eDir = entry.direction === "rev" ? "rev" : "fwd";
      if (eDir !== dir) continue;
      const nb = index.nodes.get(entry.neighbor);
      if (!nb || hiddenFamilies.has(nb.family) || (neighborKind && nb.kind !== neighborKind) || seen.has(nb.id)) continue;
      seen.add(nb.id);
      if (entry.verb) verb = entry.verb;
      candidates.push({
        id: nb.id,
        label: nb.label,
        kind: nb.kind,
        grade: entry.edge.grade || nb.grade || "claimed",
        doi: computeDoiScore(nb, 1, ""),
        meta: nb.meta || {},
      });
    }
    if (!candidates.length) return null;

    candidates.sort((a, b) => b.doi - a.doi || a.label.localeCompare(b.label));
    const memberIds = candidates.map((c) => c.id);
    const memberGrades = {};
    for (const c of candidates) memberGrades[c.id] = String(c.grade || "claimed").toLowerCase();
    const gradeCounts = _recomputeGradeCounts(memberIds, memberGrades);

    // Derive top sectors and countries safely from rows matching members (or member meta).
    const memberSet = new Set(memberIds);
    const secCounts = new Map();
    const ctyCounts = new Map();
    const bump = (map, k) => { if (k) map.set(k, (map.get(k) || 0) + 1); };
    for (const r of rows) {
      if (!r || typeof r !== "object") continue;
      let hit = false;
      if (neighborKind === "attack") hit = Boolean(r.named && memberSet.has(r.id));
      else if (neighborKind === "vuln") hit = (Array.isArray(r.vulns) && r.vulns.some((v) => memberSet.has(v))) || (index.showInferred && Array.isArray(r.vulns_inferred) && r.vulns_inferred.some((v) => memberSet.has(v)));
      else if (neighborKind === "group") hit = Array.isArray(r.groups) && r.groups.some((g) => memberSet.has(g));
      else if (neighborKind === "technique") hit = Array.isArray(r.techniques) && r.techniques.some((t) => memberSet.has(t));
      else if (neighborKind === "entry") hit = Array.isArray(r.entry) && r.entry.some((e) => memberSet.has(e));
      else if (neighborKind === "ai_role") hit = Array.isArray(r.ai_roles) && r.ai_roles.some((a) => memberSet.has(a));
      else if (neighborKind === "sector") hit = memberSet.has(r.sector);
      else if (neighborKind === "country") hit = memberSet.has(r.country);
      else if (neighborKind === "directing-party") hit = memberSet.has(r.directed_by);
      if (hit) {
        bump(secCounts, r.sector);
        bump(ctyCounts, r.country);
      }
    }
    if (!secCounts.size && !ctyCounts.size) {
      for (const c of candidates) {
        if (c.meta.sector) bump(secCounts, c.meta.sector);
        if (c.meta.country) bump(ctyCounts, c.meta.country);
      }
    }
    const topSectors = [...secCounts.entries()]
      .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
      .slice(0, 3)
      .map(([id, count]) => ({ id, label: dictLabel(id, dict), count }));
    const topCountries = [...ctyCounts.entries()]
      .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
      .slice(0, 3)
      .map(([id, count]) => ({ id, label: countryName(id), count }));

    const resolvedKind = neighborKind || candidates[0].kind;
    return {
      id: `combo:${parentId}:${dir}:${predicate}:${resolvedKind}`,
      parentId,
      predicate,
      direction: dir,
      neighborKind: resolvedKind,
      verb,
      label: `${memberIds.length} ${_kindPlural(resolvedKind)}`,
      memberIds,
      memberGrades,
      gradeCounts,
      topSectors,
      topCountries,
      createdAt: new Date().toISOString(),
    };
  }

  // ------------------------------------------------------------------ Multi-Hop Causal Path Finder

  function _weakestGrade(grades) {
    let worst = null;
    let worstRank = -1;
    for (const g of grades) {
      const r = gradeRank(g);
      if (r > worstRank) {
        worstRank = r;
        worst = g;
      }
    }
    return worst || "claimed";
  }

  function _bfsFrontier(index, startId, maxHops, allowedEdge) {
    const visited = new Set([startId]);
    const blockedHubClasses = new Set();
    const queue = [{ id: startId, depth: 0 }];
    while (queue.length) {
      const cur = queue.shift();
      if (cur.depth >= maxHops) continue;
      for (const entry of index.adj.get(cur.id) || []) {
        if (!allowedEdge(entry.edge)) continue;
        const nb = index.nodes.get(entry.neighbor);
        if (!nb) continue;
        if (HUB_TRANSIT_EXCLUDED_KINDS.has(nb.kind)) {
          blockedHubClasses.add(nb.kind);
          continue;
        }
        if (visited.has(nb.id)) continue;
        visited.add(nb.id);
        queue.push({ id: nb.id, depth: cur.depth + 1 });
      }
    }
    return { count: Math.max(0, visited.size - 1), visited, blockedHubClasses };
  }

  // BFS up to maxHops (default 5), returning up to maxRoutes (default 3) diverse routes.
  // Broad taxonomy hubs (country, category, vendor, size-band) are strictly excluded from transit hops.
  function findCausalPaths(index, fromId, toId, opts = {}) {
    const maxHops = Math.max(1, Math.min(8, Number(opts.maxHops || MAX_PATH_HOPS)));
    const maxRoutes = Math.max(1, Math.min(5, Number(opts.maxRoutes || MAX_PATH_ROUTES)));
    const hiddenGrades = new Set(opts.hiddenGrades || []);
    const allowedEdge = (e) => e && !hiddenGrades.has(e.gradeStyle);

    if (!index || !fromId || !toId || !index.nodes.has(fromId) || !index.nodes.has(toId) || fromId === toId) {
      return {
        routes: [],
        frontier: { fromReachable: 0, toReachable: 0, blockedHubClasses: [], maxHops },
      };
    }

    const candidates = [];
    const seenSigs = new Set();
    const penalized = new Set();

    // Fast index-pointer BFS prioritizing reference entities over high-fanout attack nodes
    const searchOnce = (penalizeSet) => {
      const refQueue = [{ id: fromId, hops: 0, nodes: [fromId], steps: [] }];
      const atkQueue = [];
      let rHead = 0;
      let aHead = 0;
      const visitedDepth = new Map([[fromId, 0]]);
      let expansions = 0;
      const MAX_EXPANSIONS = 12000;

      while ((rHead < refQueue.length || aHead < atkQueue.length) && expansions < MAX_EXPANSIONS) {
        const cur = rHead < refQueue.length ? refQueue[rHead++] : atkQueue[aHead++];
        expansions++;
        if (cur.id === toId) {
          const sig = cur.nodes.join("->");
          if (!seenSigs.has(sig)) {
            seenSigs.add(sig);
            return cur;
          }
          continue;
        }
        if (cur.hops >= maxHops) continue;

        const adjList = index.adj.get(cur.id) || [];
        for (let i = 0; i < adjList.length; i++) {
          const entry = adjList[i];
          if (!allowedEdge(entry.edge)) continue;
          const nextId = entry.neighbor;
          if (cur.nodes.includes(nextId)) continue;
          const nextNode = index.nodes.get(nextId);
          if (!nextNode) continue;
          // Strict hub-transit exclusion: hub kinds may be start/end, NEVER intermediate!
          if (nextId !== toId && HUB_TRANSIT_EXCLUDED_KINDS.has(nextNode.kind)) continue;
          // For diversity on subsequent routes, defer penalized middle nodes unless direct target
          if (nextId !== toId && penalizeSet.has(nextId)) continue;

          const nextHops = cur.hops + 1;
          const prevDepth = visitedDepth.get(nextId);
          if (nextId !== toId && prevDepth !== undefined && prevDepth < nextHops) continue;
          if (nextId !== toId && prevDepth === nextHops && rHead + aHead > 2000) continue;
          visitedDepth.set(nextId, Math.min(prevDepth ?? nextHops, nextHops));

          const nextState = {
            id: nextId,
            hops: nextHops,
            nodes: cur.nodes.concat(nextId),
            steps: cur.steps.concat({
              from: cur.id,
              to: nextId,
              predicate: entry.edge.predicate,
              direction: entry.direction,
              verb: entry.verb,
              grade: entry.edge.grade,
              gradeStyle: entry.edge.gradeStyle,
              disputed: entry.edge.disputed,
              label: entry.edge.label,
              claims: entry.edge.claims || [],
            }),
          };
          if (nextId === toId) {
            const sig = nextState.nodes.join("->");
            if (!seenSigs.has(sig)) {
              seenSigs.add(sig);
              return nextState;
            }
          } else if (nextNode.kind === "attack") {
            if (atkQueue.length < 2500) atkQueue.push(nextState);
          } else {
            refQueue.push(nextState);
          }
        }
      }
      return null;
    };

    for (let r = 0; r < maxRoutes; r++) {
      const found = searchOnce(penalized);
      if (!found) break;
      const weakest = _weakestGrade(found.steps.map((s) => s.grade));
      candidates.push({
        nodes: found.nodes,
        steps: found.steps,
        hops: found.steps.length,
        weakestGrade: weakest,
        weakestStyle: gradeStyle(weakest),
      });
      for (const mid of found.nodes.slice(1, -1)) {
        penalized.add(mid);
      }
    }

    if (candidates.length) {
      return { routes: candidates, frontier: null };
    }

    // Honest reachable-frontier notice when no non-hub path exists within maxHops
    const fA = _bfsFrontier(index, fromId, maxHops, allowedEdge);
    const fB = _bfsFrontier(index, toId, maxHops, allowedEdge);
    const blocked = [...new Set([...fA.blockedHubClasses, ...fB.blockedHubClasses])].sort();
    return {
      routes: [],
      frontier: {
        fromId,
        toId,
        fromReachable: fA.count,
        toReachable: fB.count,
        blockedHubClasses: blocked,
        maxHops,
      },
    };
  }

  function scorePathfinderRoutes(index, routes) {
    if (!Array.isArray(routes) || !routes.length) return [];

    // Count how many distinct routes traverse each intermediate node ID.
    const bridgeRouteCounts = new Map();
    for (const route of routes) {
      if (!route || !Array.isArray(route.nodes)) continue;
      const mids = new Set(route.nodes.slice(1, -1));
      for (const mid of mids) {
        bridgeRouteCounts.set(mid, (bridgeRouteCounts.get(mid) || 0) + 1);
      }
    }

    const scored = routes.map((route) => {
      const routeNodes = Array.isArray(route && route.nodes) ? route.nodes : [];
      const steps = Array.isArray(route && route.steps) ? route.steps : [];
      const hops = steps.length;
      const weakestGrade = (route && route.weakestGrade) || _weakestGrade(steps.map((s) => s && s.grade));
      const weakestRank = gradeRank(weakestGrade);

      const attackIdSet = new Set();
      let fallbackVolume = 0;
      let maxEpss = null;
      let kevCount = 0;

      for (const nid of routeNodes) {
        const node = index && index.nodes ? index.nodes.get(nid) : null;
        if (!node) continue;
        if (node.kind === "vuln") {
          if (node.isKev === true) kevCount++;
          const rawEpss = node.meta && node.meta.epss;
          if (rawEpss !== null && rawEpss !== undefined && rawEpss !== "") {
            const val = Number(rawEpss);
            if (Number.isFinite(val)) {
              const norm = val > 1 ? Math.min(1, val / 100) : Math.max(0, val);
              if (maxEpss === null || norm > maxEpss) maxEpss = norm;
            }
          }
        }
        if (HUB_TRANSIT_EXCLUDED_KINDS.has(node.kind)) continue;
        if (Array.isArray(node.attackIds) && node.attackIds.length > 0) {
          for (const aid of node.attackIds) {
            if (aid) attackIdSet.add(aid);
          }
        } else if (node.attackCount) {
          fallbackVolume += Number(node.attackCount) || 0;
        }
      }

      const incidentVolume = attackIdSet.size > 0 ? attackIdSet.size : fallbackVolume;
      let disputedSteps = 0;
      let claimCount = 0;
      for (const s of steps) {
        if (s && s.disputed) disputedSteps++;
        if (s && Array.isArray(s.claims)) claimCount += s.claims.length;
      }
      const hasDisputed = disputedSteps > 0;
      const sharedBridgeIds = routeNodes
        .slice(1, -1)
        .filter((mid, idx, arr) => arr.indexOf(mid) === idx && (bridgeRouteCounts.get(mid) || 0) >= 2);

      return Object.assign({}, route, {
        nodes: routeNodes,
        steps,
        hops,
        weakestGrade,
        weakestRank,
        weakestStyle: (route && route.weakestStyle) || gradeStyle(weakestGrade),
        incidentVolume,
        maxEpss,
        kevCount,
        hasDisputed,
        disputedSteps,
        claimCount,
        sharedBridgeIds,
      });
    });

    scored.sort((a, b) => (
      a.hops - b.hops
      || a.weakestRank - b.weakestRank
      || (a.hasDisputed ? 1 : 0) - (b.hasDisputed ? 1 : 0)
      || ((b.maxEpss ?? -1) - (a.maxEpss ?? -1))
      || b.incidentVolume - a.incidentVolume
      || a.nodes.join("->").localeCompare(b.nodes.join("->"))
    ));

    const maxVolume = scored.reduce((m, r) => Math.max(m, r.incidentVolume), 0);
    const maxRouteEpss = scored.reduce((m, r) => Math.max(m, r.maxEpss !== null ? r.maxEpss : 0), 0);

    return scored.map((r, idx) => Object.assign({}, r, {
      rank: idx + 1,
      volumePct: maxVolume > 0 ? Math.round((r.incidentVolume / maxVolume) * 100) : 0,
      epssPct: (r.maxEpss !== null && maxRouteEpss > 0) ? Math.round((r.maxEpss / maxRouteEpss) * 100) : 0,
    }));
  }

  function buildPathPresets(index) {
    const presets = [];
    const groups = [...index.nodes.values()].filter((n) => n.kind === "group")
      .sort((a, b) => b.attackCount - a.attackCount || b.degree - a.degree);
    const mitigations = [...index.nodes.values()].filter((n) => n.kind === "mitigation")
      .sort((a, b) => b.degree - a.degree);
    const kevs = [...index.nodes.values()].filter((n) => n.kind === "vuln" && n.isKev)
      .sort((a, b) => b.attackCount - a.attackCount || b.degree - a.degree);
    const pkgs = [...index.nodes.values()].filter((n) => n.kind === "package")
      .sort((a, b) => b.degree - a.degree);

    if (groups[0] && mitigations[0]) {
      presets.push({ label: `${groups[0].label} → ${mitigations[0].label}`, from: groups[0].id, to: mitigations[0].id });
    }
    if (groups[0] && kevs[0]) {
      presets.push({ label: `${groups[0].label} → ${kevs[0].label}`, from: groups[0].id, to: kevs[0].id });
    }
    if (groups[0] && pkgs[0]) {
      presets.push({ label: `${groups[0].label} → ${pkgs[0].label}`, from: groups[0].id, to: pkgs[0].id });
    }
    if (groups[0] && groups[1]) {
      presets.push({ label: `${groups[0].label} → ${groups[1].label}`, from: groups[0].id, to: groups[1].id });
    }
    return presets.slice(0, 4);
  }

  // ------------------------------------------------------------------ Layout helpers

  function layoutCausalLayers(nodes, width = STAGE_WIDTH, height = 620) {
    const pos = new Map();
    const cols = [[], [], [], [], []];
    for (const n of nodes) {
      const km = kindMeta(n.foldedKind || n.targetKind || n.neighborKind || n.kind);
      const col = Math.max(0, Math.min(4, km.col));
      cols[col].push(n);
    }
    const padX = Math.min(124, Math.max(108, Math.round(width * 0.096)));
    const headerClearance = 104;
    const padBottom = 80;
    const colStep = (width - padX * 2) / 4;
    cols.forEach((list, c) => {
      list.sort((a, b) => (b.isSeed ? 1 : 0) - (a.isSeed ? 1 : 0) || (b.doi || 0) - (a.doi || 0) || a.label.localeCompare(b.label));
      const x = padX + c * colStep;
      const availH = Math.max(140, height - headerClearance - padBottom);
      const stepY = list.length > 1 ? Math.max(168, Math.min(184, availH / (list.length - 1))) : 0;
      const totalH = stepY * Math.max(0, list.length - 1);
      const startY = Math.max(headerClearance, headerClearance + (availH - totalH) / 2);
      list.forEach((n, idx) => {
        pos.set(n.id, { x: Math.round(x), y: Math.round(startY + idx * stepY), col: c });
      });
    });
    return pos;
  }

  function _edgePathData(p1, p2, layoutMode) {
    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const halfW = CARD_W / 2;
    let x1 = p1.x;
    let y1 = p1.y;
    let x2 = p2.x;
    let y2 = p2.y;
    let cx1;
    let cy1;
    let cx2;
    let cy2;

    if (layoutMode === "layers") {
      if (p1.col !== undefined && p2.col !== undefined && p1.col === p2.col) {
        // Same-column link curves out gently to the right so it never cuts behind adjacent cards.
        x1 = p1.x + halfW;
        x2 = p2.x + halfW;
        const arc = Math.max(64, Math.min(140, Math.abs(dy) * 0.45));
        cx1 = x1 + arc;
        cy1 = y1;
        cx2 = x2 + arc;
        cy2 = y2;
      } else {
        const dir = dx >= 0 ? 1 : -1;
        x1 = p1.x + dir * halfW;
        x2 = p2.x - dir * halfW;
        const span = Math.max(48, Math.abs(x2 - x1) * 0.48);
        cx1 = x1 + dir * span;
        cy1 = y1;
        cx2 = x2 - dir * span;
        cy2 = y2;
      }
    } else {
      const dist = Math.hypot(dx, dy) || 1;
      const nx = dx / dist;
      const ny = dy / dist;
      const trim = Math.min(halfW * 0.55, dist * 0.25);
      x1 = p1.x + nx * trim;
      y1 = p1.y + ny * trim;
      x2 = p2.x - nx * trim;
      y2 = p2.y - ny * trim;
      const bend = Math.min(48, dist * 0.14);
      cx1 = x1 + (x2 - x1) * 0.35 - ny * bend;
      cy1 = y1 + (y2 - y1) * 0.35 + nx * bend;
      cx2 = x1 + (x2 - x1) * 0.65 - ny * bend;
      cy2 = y1 + (y2 - y1) * 0.65 + nx * bend;
    }

    const r = (v) => Math.round(v * 10) / 10;
    const mx = Math.round(0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2);
    const my = Math.round(0.125 * y1 + 0.375 * cy1 + 0.375 * cy2 + 0.125 * y2);
    const d = `M ${r(x1)} ${r(y1)} C ${r(cx1)} ${r(cy1)}, ${r(cx2)} ${r(cy2)}, ${r(x2)} ${r(y2)}`;
    return { d, mx, my, x1: r(x1), y1: r(y1), x2: r(x2), y2: r(y2) };
  }

  function _onActivateKey(handler) {
    return (evt) => {
      if (!evt) return;
      if (evt.key === "Enter" || evt.key === " ") {
        if (typeof evt.preventDefault === "function") evt.preventDefault();
        if (typeof evt.stopPropagation === "function") evt.stopPropagation();
        handler(evt);
      }
    };
  }

  function _wireTablistKeys(buttons, onActivate) {
    buttons.forEach((btn, idx) => {
      btn.addEventListener("keydown", (evt) => {
        if (!evt) return;
        const moveFocus = (targetIdx) => {
          evt.preventDefault();
          buttons.forEach((b, i) => b.setAttribute("tabindex", i === targetIdx ? "0" : "-1"));
          buttons[targetIdx].focus();
        };
        if (evt.key === "ArrowRight") moveFocus((idx + 1) % buttons.length);
        else if (evt.key === "ArrowLeft") moveFocus((idx - 1 + buttons.length) % buttons.length);
        else if (evt.key === "Home") moveFocus(0);
        else if (evt.key === "End") moveFocus(buttons.length - 1);
        else if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          onActivate(idx);
        }
      });
    });
  }

  function layoutForceNeighborhood(nodes, edges, width = STAGE_WIDTH, height = 720, pinnedPos = {}, priorPos = {}) {
    const pos = new Map();
    if (!nodes.length) return pos;

    const cx = width / 2;
    const cy = height / 2;
    const minRadius = Math.min(width, height) * 0.34;
    const ringRadius = Math.max(minRadius, (Math.max(1, nodes.length - 1) * (CARD_W + 24)) / (2 * Math.PI));
    const radius = Math.min(Math.max(width, height) * 0.42, ringRadius);
    const hasPrior = priorPos && Object.keys(priorPos).length > 0;

    // Build neighbor lookup so newly added nodes spawn near their connected parent.
    const neighbors = new Map();
    for (const e of edges || []) {
      if (!neighbors.has(e.from)) neighbors.set(e.from, []);
      if (!neighbors.has(e.to)) neighbors.set(e.to, []);
      neighbors.get(e.from).push(e.to);
      neighbors.get(e.to).push(e.from);
    }

    const simNodes = nodes.map((n, idx) => {
      const pin = pinnedPos && pinnedPos[n.id];
      const prev = priorPos && priorPos[n.id];
      if (pin) {
        return { id: n.id, x: pin.x, y: pin.y, fx: pin.x, fy: pin.y, anchorFixed: true };
      }
      if (prev && Number.isFinite(prev.x) && Number.isFinite(prev.y)) {
        // Hold already-settled unpinned nodes steady during incremental expand/collapse.
        return { id: n.id, x: prev.x, y: prev.y, fx: prev.x, fy: prev.y, anchorFixed: true };
      }
      const angle = (2 * Math.PI * idx) / Math.max(1, nodes.length);
      let sx = cx + (n.isSeed ? 0 : Math.cos(angle) * radius);
      let sy = cy + (n.isSeed ? 0 : Math.sin(angle) * radius);
      if (hasPrior) {
        const parentId = (neighbors.get(n.id) || []).find((nb) => (pinnedPos && pinnedPos[nb]) || (priorPos && priorPos[nb]));
        const pAnchor = parentId ? ((pinnedPos && pinnedPos[parentId]) || priorPos[parentId]) : null;
        if (pAnchor) {
          sx = pAnchor.x + Math.cos(angle) * (CARD_W + 40);
          sy = pAnchor.y + Math.sin(angle) * (CARD_H + 56);
        }
      }
      return {
        id: n.id,
        x: sx,
        y: sy,
        fx: n.isSeed && nodes.length > 2 && !hasPrior ? cx : null,
        fy: n.isSeed && nodes.length > 2 && !hasPrior ? cy : null,
        anchorFixed: false,
      };
    });
    const nodeIds = new Set(simNodes.map((n) => n.id));
    const simLinks = (edges || [])
      .filter((e) => nodeIds.has(e.from) && nodeIds.has(e.to))
      .map((e) => ({ source: e.from, target: e.to }));

    const d3 = root.d3;
    if (d3 && typeof d3.forceSimulation === "function") {
      try {
        const sim = d3.forceSimulation(simNodes)
          .force("link", d3.forceLink(simLinks).id((d) => d.id).distance(260).strength(0.45))
          .force("charge", d3.forceManyBody().strength(-900))
          .force("center", d3.forceCenter(cx, cy))
          .stop();
        if (typeof d3.forceCollide === "function") {
          sim.force("collide", d3.forceCollide(118));
        }
        const ticks = hasPrior ? 30 : 80;
        for (let i = 0; i < ticks; i++) sim.tick();
      } catch {
        // Fallback coordinates already initialized above.
      }
    }

    // Post-relaxation overlap separation pass ensuring cards never overlap.
    // Anchored (pinned or priorPos-held) nodes stay put when pushed against movable nodes.
    const minDX = CARD_W + 24;
    const minDY = 160;
    const padX = CARD_W / 2 + 16;
    const padY = CARD_H / 2 + 16;
    const maxX = Math.max(padX, width - padX);
    const maxY = Math.max(padY, height - padY);
    for (let iter = 0; iter < 40; iter++) {
      let movedAny = false;
      for (let i = 0; i < simNodes.length; i++) {
        for (let j = i + 1; j < simNodes.length; j++) {
          const a = simNodes[i];
          const b = simNodes[j];
          if (a.anchorFixed && b.anchorFixed) continue;
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          if (Math.abs(dx) < minDX && Math.abs(dy) < minDY) {
            if (dx === 0 && dy === 0) { dx = 1; dy = 0; }
            const ox = minDX - Math.abs(dx);
            const oy = minDY - Math.abs(dy);
            const pushX = ox <= oy;
            const shiftX = pushX ? (dx >= 0 ? ox : -ox) : 0;
            const shiftY = pushX ? 0 : (dy >= 0 ? oy : -oy);
            if (a.anchorFixed) {
              b.x += shiftX;
              b.y += shiftY;
            } else if (b.anchorFixed) {
              a.x -= shiftX;
              a.y -= shiftY;
            } else {
              a.x -= shiftX * 0.5;
              a.y -= shiftY * 0.5;
              b.x += shiftX * 0.5;
              b.y += shiftY * 0.5;
            }
            movedAny = true;
          }
        }
      }
      for (const sn of simNodes) {
        if (!sn.anchorFixed) {
          sn.x = Math.max(padX, Math.min(maxX, Number.isFinite(sn.x) ? sn.x : cx));
          sn.y = Math.max(padY, Math.min(maxY, Number.isFinite(sn.y) ? sn.y : cy));
        }
      }
      if (!movedAny) break;
    }

    for (const sn of simNodes) {
      const x = sn.anchorFixed
        ? Math.round(sn.x)
        : Math.max(padX, Math.min(maxX, Math.round(Number.isFinite(sn.x) ? sn.x : cx)));
      const y = sn.anchorFixed
        ? Math.round(sn.y)
        : Math.max(padY, Math.min(maxY, Math.round(Number.isFinite(sn.y) ? sn.y : cy)));
      pos.set(sn.id, { x, y, pinned: Boolean(pinnedPos && pinnedPos[sn.id]) });
    }
    return pos;
  }

  function zoomTier(k) {
    const val = Number(k || 1);
    if (val < 0.7) return "low";
    if (val >= 1.35) return "high";
    return "mid";
  }

  // ------------------------------------------------------------------ TimeArcs Temporal-Causal Swimlanes (2020–2026)

  const TIMEARCS_START = "2020-01-01";
  const TIMEARCS_FOCUS_KEYS = Object.freeze(["all", "lineage", "kev", "lag", "ai"]);
  const TIMEARCS_AI_ROLES = Object.freeze([
    { id: "ai-role/weapon", label: "AI · Weapon" },
    { id: "ai-role/target", label: "AI · Target" },
    { id: "ai-role/surface", label: "AI · Surface" },
    { id: "ai-role/unsanctioned-agent", label: "AI · Unsanctioned Agent" },
  ]);

  function _iso10(val) {
    if (!val) return null;
    const s = String(val).trim().slice(0, 10);
    return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
  }

  function _minDate(a, b) {
    if (!a) return b || null;
    if (!b) return a || null;
    return a <= b ? a : b;
  }

  function _maxDate(a, b) {
    if (!a) return b || null;
    if (!b) return a || null;
    return a >= b ? a : b;
  }

  function _ticksFromMap(ymMap) {
    const out = [];
    for (const [ym, count] of ymMap.entries()) {
      if (count > 0) out.push({ ym, count });
    }
    out.sort((a, b) => a.ym.localeCompare(b.ym));
    return out;
  }

  function _mergeLane(laneMap, lane) {
    if (!lane || !lane.id) return null;
    const existing = laneMap.get(lane.id);
    if (!existing) {
      const tickMap = new Map();
      for (const t of lane.ticks || []) {
        if (t && t.ym) tickMap.set(t.ym, (tickMap.get(t.ym) || 0) + Number(t.count || 0));
      }
      const copy = {
        id: lane.id,
        kind: lane.kind || "group",
        family: lane.family || kindMeta(lane.kind || "group").family,
        monogram: lane.monogram || kindMeta(lane.kind || "group").monogram,
        label: lane.label || lane.id,
        firstDate: _iso10(lane.firstDate),
        lastDate: _iso10(lane.lastDate),
        attackCount: Number(lane.attackCount || 0),
        ticks: _ticksFromMap(tickMap),
        synthetic: Boolean(lane.synthetic),
        lens: lane.lens || "lineage",
        meta: Object.assign({}, lane.meta || {}),
        _tickMap: tickMap,
      };
      laneMap.set(copy.id, copy);
      return copy;
    }
    existing.firstDate = _minDate(existing.firstDate, _iso10(lane.firstDate));
    existing.lastDate = _maxDate(existing.lastDate, _iso10(lane.lastDate));
    if (Number(lane.attackCount || 0) > existing.attackCount) {
      existing.attackCount = Number(lane.attackCount || 0);
    }
    for (const t of lane.ticks || []) {
      if (!t || !t.ym) continue;
      const cur = existing._tickMap.get(t.ym) || 0;
      if (Number(t.count || 0) > cur) existing._tickMap.set(t.ym, Number(t.count || 0));
    }
    existing.ticks = _ticksFromMap(existing._tickMap);
    if (existing.synthetic && !lane.synthetic) existing.synthetic = false;
    if (lane.meta) Object.assign(existing.meta, lane.meta);
    return existing;
  }

  function _finalizeLane(lane) {
    return {
      id: lane.id,
      kind: lane.kind,
      family: lane.family,
      monogram: lane.monogram,
      label: lane.label,
      firstDate: lane.firstDate,
      lastDate: lane.lastDate,
      attackCount: lane.attackCount,
      ticks: lane.ticks,
      synthetic: lane.synthetic,
      lens: lane.lens,
      meta: lane.meta,
    };
  }

  function _makeTimeArc(opts) {
    const gs = gradeStyle(opts.grade || (opts.inferred ? "inferred" : "attributed"));
    const fromDate = _iso10(opts.fromDate);
    const toDate = _iso10(opts.toDate);
    const lagDays = opts.lagDays != null
      ? opts.lagDays
      : (fromDate && toDate ? daysBetween(fromDate, toDate) : null);
    return {
      id: opts.id,
      fromLaneId: opts.fromLaneId,
      toLaneId: opts.toLaneId,
      fromEntityId: opts.fromEntityId !== undefined ? opts.fromEntityId : opts.fromLaneId,
      toEntityId: opts.toEntityId !== undefined ? opts.toEntityId : opts.toLaneId,
      fromDate,
      toDate,
      predicate: opts.predicate,
      label: opts.label,
      grade: gs.grade,
      gradeStyle: gs.style,
      inferred: Boolean(opts.inferred || gs.grade === "inferred"),
      lagDays,
      rule: opts.rule || null,
      lens: opts.lens,
      claims: Array.isArray(opts.claims) ? opts.claims : [],
    };
  }

  function _formatLagShort(lagDays) {
    if (lagDays == null || !Number.isFinite(lagDays)) return "";
    if (lagDays === 0) return "0d";
    return lagDays > 0 ? `+${lagDays}d` : `${lagDays}d`;
  }

  function _buildGroupActivity(rows, startYm, endYm) {
    const stats = new Map();
    for (const r of rows) {
      if (!r || !Array.isArray(r.groups)) continue;
      const d = _iso10(r.date);
      const ym = d ? d.slice(0, 7) : null;
      for (const gid of r.groups) {
        if (!gid) continue;
        let st = stats.get(gid);
        if (!st) {
          st = { count: 0, firstDate: null, lastDate: null, ymMap: new Map() };
          stats.set(gid, st);
        }
        st.count++;
        if (d) {
          st.firstDate = _minDate(st.firstDate, d);
          st.lastDate = _maxDate(st.lastDate, d);
          if ((!startYm || ym >= startYm) && (!endYm || ym <= endYm)) {
            st.ymMap.set(ym, (st.ymMap.get(ym) || 0) + 1);
          }
        }
      }
    }
    return stats;
  }

  function _buildLineageLens(entities, dict, rows, startDate, endDate, maxLanes) {
    const groups = entities.groups || {};
    const groupStats = _buildGroupActivity(rows, startDate.slice(0, 7), endDate.slice(0, 7));
    const rebrandEdges = [];
    const rebrandParticipants = new Set();

    for (const [gid, g] of Object.entries(groups)) {
      if (!g) continue;
      const preds = Array.isArray(g.rebrand_of) ? g.rebrand_of : (g.rebrand_of ? [g.rebrand_of] : []);
      for (const prev of preds) {
        if (!prev || prev === gid) continue;
        rebrandParticipants.add(prev);
        rebrandParticipants.add(gid);
        rebrandEdges.push({ prev, next: gid });
      }
    }

    const makeGroupLane = (gid) => {
      const g = groups[gid] || {};
      const st = groupStats.get(gid) || { count: 0, firstDate: null, lastDate: null, ymMap: new Map() };
      const firstDate = _minDate(_iso10(g.first), st.firstDate);
      const lastDate = _maxDate(_iso10(g.last), st.lastDate);
      return {
        id: gid,
        kind: "group",
        family: "adversary",
        monogram: "G",
        label: g.name || dictLabel(gid, dict),
        firstDate,
        lastDate,
        attackCount: st.count,
        ticks: _ticksFromMap(st.ymMap),
        synthetic: false,
        lens: "lineage",
        meta: { state: g.state || null, rebrandOf: Array.isArray(g.rebrand_of) ? g.rebrand_of : [] },
      };
    };

    const candidateIds = [...rebrandParticipants].sort((a, b) => {
      const ca = (groupStats.get(a) && groupStats.get(a).count) || 0;
      const cb = (groupStats.get(b) && groupStats.get(b).count) || 0;
      return cb - ca || a.localeCompare(b);
    });

    const chosenIds = new Set(candidateIds.slice(0, maxLanes));
    if (chosenIds.size < Math.min(maxLanes, 6)) {
      const activeExtra = [...groupStats.entries()]
        .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
        .map(([gid]) => gid);
      for (const gid of activeExtra) {
        if (chosenIds.size >= Math.min(maxLanes, 8)) break;
        chosenIds.add(gid);
      }
    }

    const lanes = [...chosenIds].map(makeGroupLane);
    const laneById = new Map(lanes.map((l) => [l.id, l]));
    const arcs = [];
    for (const re of rebrandEdges) {
      if (!chosenIds.has(re.prev) || !chosenIds.has(re.next)) continue;
      const pLane = laneById.get(re.prev);
      const nLane = laneById.get(re.next);
      const fromDate = pLane.lastDate || pLane.firstDate || startDate;
      const toDate = nLane.firstDate || nLane.lastDate || fromDate;
      arcs.push(_makeTimeArc({
        id: `ta:lineage:${re.prev}->${re.next}`,
        fromLaneId: re.prev,
        toLaneId: re.next,
        fromEntityId: re.next,
        toEntityId: re.prev,
        fromDate,
        toDate,
        predicate: "rebrandOf",
        label: `${pLane.label} → ${nLane.label} (rebrand)`,
        grade: "attributed",
        inferred: false,
        lens: "lineage",
        claims: [{ srcname: "Group lineage", note: "rebrand_of", date: toDate }],
      }));
    }
    return { lanes, arcs };
  }

  function _buildKevLens(entities, dict, rows, startDate, endDate, maxLanes) {
    const vulns = entities.vulns || {};
    const groups = entities.groups || {};
    const groupStats = _buildGroupActivity(rows, startDate.slice(0, 7), endDate.slice(0, 7));
    const startYm = startDate.slice(0, 7);
    const endYm = endDate.slice(0, 7);

    const byCve = new Map();
    for (const r of rows) {
      if (!r || !Array.isArray(r.vulns) || !r.vulns.length) continue;
      const d = _iso10(r.date);
      const ym = d ? d.slice(0, 7) : null;
      for (const vid of r.vulns) {
        const v = vulns[vid];
        if (!v || !v.kev) continue;
        let entry = byCve.get(vid);
        if (!entry) {
          entry = {
            vid,
            kevDate: _iso10(v.kev),
            count: 0,
            earliestDate: null,
            latestDate: null,
            earliestRow: null,
            ymMap: new Map(),
            grade: r.vuln_grade || r.group_grade || "attributed",
          };
          byCve.set(vid, entry);
        }
        entry.count++;
        entry.grade = _bestGrade(entry.grade, r.vuln_grade || r.group_grade || "attributed");
        if (d) {
          if (!entry.earliestDate || d < entry.earliestDate) {
            entry.earliestDate = d;
            entry.earliestRow = r;
          }
          entry.latestDate = _maxDate(entry.latestDate, d);
          if ((!startYm || ym >= startYm) && (!endYm || ym <= endYm)) {
            entry.ymMap.set(ym, (entry.ymMap.get(ym) || 0) + 1);
          }
        } else if (!entry.earliestRow) {
          entry.earliestRow = r;
        }
      }
    }

    const sortedCves = [...byCve.values()].sort((a, b) => {
      const va = vulns[a.vid] || {};
      const vb = vulns[b.vid] || {};
      return b.count - a.count
        || Number(vb.cvss || 0) - Number(va.cvss || 0)
        || Number(vb.epss || 0) - Number(va.epss || 0)
        || a.vid.localeCompare(b.vid);
    });

    const laneMap = new Map();
    const arcs = [];
    for (const c of sortedCves) {
      if (laneMap.size >= maxLanes) break;
      const v = vulns[c.vid] || {};
      const r = c.earliestRow;
      let peerLane = null;
      if (r && Array.isArray(r.groups) && r.groups.length) {
        const gid = r.groups[0];
        const g = groups[gid] || {};
        const st = groupStats.get(gid) || { count: 1, firstDate: c.earliestDate, lastDate: c.latestDate, ymMap: new Map() };
        peerLane = {
          id: gid,
          kind: "group",
          family: "adversary",
          monogram: "G",
          label: g.name || dictLabel(gid, dict),
          firstDate: _minDate(_iso10(g.first), st.firstDate),
          lastDate: _maxDate(_iso10(g.last), st.lastDate),
          attackCount: st.count,
          ticks: _ticksFromMap(st.ymMap),
          synthetic: false,
          lens: "kev",
          meta: { state: g.state || null },
        };
      } else if (r) {
        const isNamed = Boolean(r.named && r.victim);
        const safeLabel = victimDisplay(r, dict);
        const ymMap = new Map();
        const rd = _iso10(r.date);
        if (rd) ymMap.set(rd.slice(0, 7), 1);
        peerLane = {
          id: isNamed && r.id ? r.id : `anon-kev:${c.vid}`,
          kind: "attack",
          family: "context",
          monogram: "ATK",
          label: safeLabel,
          firstDate: rd || c.kevDate,
          lastDate: rd || c.kevDate,
          attackCount: 1,
          ticks: _ticksFromMap(ymMap),
          synthetic: !isNamed,
          lens: "kev",
          meta: { named: isNamed },
        };
      }

      const needed = (laneMap.has(c.vid) ? 0 : 1) + (peerLane && !laneMap.has(peerLane.id) ? 1 : 0);
      if (laneMap.size + needed > maxLanes && laneMap.size > 0) continue;

      const cveLane = {
        id: c.vid,
        kind: "vuln",
        family: "exposure",
        monogram: "CVE",
        label: v.cve || c.vid,
        firstDate: _minDate(c.kevDate, c.earliestDate),
        lastDate: _maxDate(c.kevDate, c.latestDate),
        attackCount: c.count,
        ticks: _ticksFromMap(c.ymMap),
        synthetic: false,
        lens: "kev",
        meta: { kev: c.kevDate, cvss: v.cvss, epss: v.epss, ransomware: Boolean(v.ransomware) },
      };
      _mergeLane(laneMap, cveLane);
      if (peerLane) {
        _mergeLane(laneMap, peerLane);
        const lagDays = c.kevDate && c.earliestDate ? daysBetween(c.kevDate, c.earliestDate) : null;
        arcs.push(_makeTimeArc({
          id: `ta:kev:${c.vid}->${peerLane.id}`,
          fromLaneId: c.vid,
          toLaneId: peerLane.id,
          fromEntityId: c.vid,
          toEntityId: peerLane.synthetic ? null : peerLane.id,
          fromDate: c.kevDate,
          toDate: c.earliestDate || c.kevDate,
          predicate: "exploits",
          label: `${cveLane.label} KEV → ${peerLane.label}${lagDays != null ? ` (${_formatLagShort(lagDays)})` : ""}`,
          grade: c.grade,
          inferred: false,
          lagDays,
          lens: "kev",
          claims: [{ srcname: "CISA KEV / incident link", date: c.earliestDate || c.kevDate, note: lagDays != null ? `KEV lag ${lagDays}d` : null }],
        }));
      }
    }
    return { lanes: [...laneMap.values()].map(_finalizeLane), arcs };
  }

  function _buildLagLens(dict, rows, maxLanes) {
    const rowById = new Map();
    for (const r of rows) {
      if (!r || !r.id) continue;
      const rid = String(r.id);
      rowById.set(rid, r);
      if (!rid.startsWith("attack/")) rowById.set(`attack/${rid}`, r);
      else rowById.set(rid.slice(7), r);
    }

    const laneMap = new Map();
    const arcs = [];
    const seenArcIds = new Set();
    let pairIdx = 0;

    for (const r of rows) {
      if (!r || !Array.isArray(r.later_reported) || !r.later_reported.length) continue;
      for (const rawTargetId of r.later_reported) {
        if (laneMap.size >= maxLanes) break;
        const tid = String(rawTargetId || "");
        const target = rowById.get(tid) || null;
        pairIdx++;

        const srcNamed = Boolean(r.named && r.victim);
        const dstNamed = Boolean(target && target.named && target.victim);
        const srcBase = victimDisplay(r, dict);
        const dstBase = target ? victimDisplay(target, dict) : (srcNamed ? "Regulator report" : victimDisplay(r, dict));
        const sameName = srcBase === dstBase;
        const srcLabel = sameName ? `${srcBase} (leak)` : srcBase;
        const dstLabel = sameName ? `${dstBase} (regulator)` : dstBase;

        const srcId = srcNamed && r.id ? String(r.id) : `anon-lag-src:${pairIdx}`;
        const dstId = dstNamed && target && target.id ? String(target.id) : `anon-lag-dst:${pairIdx}`;
        if (srcId === dstId) continue;
        const arcId = `ta:lag:${srcId}->${dstId}`;
        if (seenArcIds.has(arcId)) continue;

        const fromDate = _iso10(r.date);
        const toDate = _iso10(target && target.date) || fromDate;
        const lagDays = fromDate && toDate ? daysBetween(fromDate, toDate) : null;

        const needed = (laneMap.has(srcId) ? 0 : 1) + (laneMap.has(dstId) ? 0 : 1);
        if (laneMap.size + needed > maxLanes && laneMap.size > 0) continue;

        seenArcIds.add(arcId);
        const srcYm = new Map();
        if (fromDate) srcYm.set(fromDate.slice(0, 7), 1);
        const dstYm = new Map();
        if (toDate) dstYm.set(toDate.slice(0, 7), 1);

        _mergeLane(laneMap, {
          id: srcId,
          kind: "attack",
          family: "context",
          monogram: "ATK",
          label: srcLabel,
          firstDate: fromDate,
          lastDate: fromDate,
          attackCount: 1,
          ticks: _ticksFromMap(srcYm),
          synthetic: !srcNamed,
          lens: "lag",
          meta: { named: srcNamed, role: "leak-site" },
        });
        _mergeLane(laneMap, {
          id: dstId,
          kind: "attack",
          family: "context",
          monogram: "ATK",
          label: dstLabel,
          firstDate: toDate,
          lastDate: toDate,
          attackCount: 1,
          ticks: _ticksFromMap(dstYm),
          synthetic: !dstNamed,
          lens: "lag",
          meta: { named: dstNamed, role: "regulator" },
        });

        arcs.push(_makeTimeArc({
          id: arcId,
          fromLaneId: srcId,
          toLaneId: dstId,
          fromEntityId: srcNamed ? srcId : null,
          toEntityId: dstNamed ? dstId : null,
          fromDate,
          toDate,
          predicate: "laterReportedAs",
          label: `${srcLabel} → ${dstLabel}${lagDays != null ? ` (${_formatLagShort(lagDays)})` : ""}`,
          grade: "inferred",
          inferred: true,
          lagDays,
          rule: "later_reported",
          lens: "lag",
          claims: [{ rule: "later_reported", date: toDate, note: lagDays != null ? `Lag ${lagDays} days` : "Inferred leak-to-regulator link" }],
        }));
      }
    }

    return { lanes: [...laneMap.values()].map(_finalizeLane), arcs };
  }

  function _buildAiLens(entities, dict, rows, startDate, endDate, maxLanes) {
    const groups = entities.groups || {};
    const groupStats = _buildGroupActivity(rows, startDate.slice(0, 7), endDate.slice(0, 7));
    const startYm = startDate.slice(0, 7);
    const endYm = endDate.slice(0, 7);

    const roleLabels = new Map(TIMEARCS_AI_ROLES.map((r) => [r.id, r.label]));
    const roleData = new Map();

    for (const r of rows) {
      if (!r || !Array.isArray(r.ai_roles) || !r.ai_roles.length) continue;
      const d = _iso10(r.date);
      const ym = d ? d.slice(0, 7) : null;
      const rGroups = Array.isArray(r.groups) ? r.groups : [];
      for (const rawRole of r.ai_roles) {
        if (!rawRole) continue;
        const aid = String(rawRole).startsWith("ai-role/") ? String(rawRole) : `ai-role/${rawRole}`;
        let st = roleData.get(aid);
        if (!st) {
          st = {
            id: aid,
            label: roleLabels.get(aid) || dictLabel(aid, dict),
            count: 0,
            firstDate: null,
            lastDate: null,
            ymMap: new Map(),
            links: new Map(),
          };
          roleData.set(aid, st);
        }
        st.count++;
        if (d) {
          st.firstDate = _minDate(st.firstDate, d);
          st.lastDate = _maxDate(st.lastDate, d);
          if ((!startYm || ym >= startYm) && (!endYm || ym <= endYm)) {
            st.ymMap.set(ym, (st.ymMap.get(ym) || 0) + 1);
          }
        }
        if (rGroups.length) {
          for (const gid of rGroups) {
            if (!gid) continue;
            let lk = st.links.get(gid);
            if (!lk) {
              lk = { id: gid, kind: "group", count: 0, firstDate: d, lastDate: d, grade: r.group_grade || r.victim_grade || "attributed", row: r };
              st.links.set(gid, lk);
            }
            lk.count++;
            lk.firstDate = _minDate(lk.firstDate, d);
            lk.lastDate = _maxDate(lk.lastDate, d);
            lk.grade = _bestGrade(lk.grade, r.group_grade || r.victim_grade || "attributed");
          }
        } else if (r.named && r.victim && r.id) {
          let lk = st.links.get(r.id);
          if (!lk) {
            lk = { id: r.id, kind: "attack", count: 1, firstDate: d, lastDate: d, grade: r.victim_grade || "claimed", row: r };
            st.links.set(r.id, lk);
          }
        }
      }
    }

    const laneMap = new Map();
    const arcs = [];
    const roleOrder = [
      ...TIMEARCS_AI_ROLES.map((x) => x.id).filter((id) => roleData.has(id)),
      ...[...roleData.keys()].filter((id) => !roleLabels.has(id)).sort(),
    ];

    for (const aid of roleOrder) {
      if (laneMap.size >= maxLanes) break;
      const st = roleData.get(aid);
      _mergeLane(laneMap, {
        id: st.id,
        kind: "ai_role",
        family: "behaviour",
        monogram: "AI",
        label: st.label,
        firstDate: st.firstDate,
        lastDate: st.lastDate,
        attackCount: st.count,
        ticks: _ticksFromMap(st.ymMap),
        synthetic: false,
        lens: "ai",
        meta: { roleId: st.id },
      });
    }

    for (const aid of roleOrder) {
      const st = roleData.get(aid);
      const topLinks = [...st.links.values()].sort((a, b) => b.count - a.count || a.id.localeCompare(b.id)).slice(0, 3);
      for (const lk of topLinks) {
        if (!laneMap.has(lk.id) && laneMap.size >= maxLanes) continue;
        if (lk.kind === "group") {
          const g = groups[lk.id] || {};
          const gst = groupStats.get(lk.id) || { count: lk.count, firstDate: lk.firstDate, lastDate: lk.lastDate, ymMap: new Map() };
          _mergeLane(laneMap, {
            id: lk.id,
            kind: "group",
            family: "adversary",
            monogram: "G",
            label: g.name || dictLabel(lk.id, dict),
            firstDate: _minDate(_iso10(g.first), gst.firstDate),
            lastDate: _maxDate(_iso10(g.last), gst.lastDate),
            attackCount: gst.count,
            ticks: _ticksFromMap(gst.ymMap),
            synthetic: false,
            lens: "ai",
            meta: { state: g.state || null },
          });
        } else {
          const ymMap = new Map();
          if (lk.firstDate) ymMap.set(lk.firstDate.slice(0, 7), 1);
          _mergeLane(laneMap, {
            id: lk.id,
            kind: "attack",
            family: "context",
            monogram: "ATK",
            label: victimDisplay(lk.row, dict),
            firstDate: lk.firstDate,
            lastDate: lk.lastDate,
            attackCount: lk.count,
            ticks: _ticksFromMap(ymMap),
            synthetic: false,
            lens: "ai",
            meta: { named: true },
          });
        }
        const peerLabel = laneMap.get(lk.id).label;
        arcs.push(_makeTimeArc({
          id: `ta:ai:${aid}->${lk.id}`,
          fromLaneId: aid,
          toLaneId: lk.id,
          fromDate: lk.firstDate || st.firstDate,
          toDate: lk.lastDate || lk.firstDate || st.lastDate,
          predicate: "aiRole",
          label: `${st.label} → ${peerLabel}`,
          grade: lk.grade,
          inferred: false,
          lens: "ai",
          claims: [{ srcname: "Incident AI role claim", date: lk.firstDate || st.firstDate }],
        }));
      }
    }

    return { lanes: [...laneMap.values()].map(_finalizeLane), arcs };
  }

  function buildTimeArcsModel(index, data, opts = {}) {
    const safeData = data && typeof data === "object" ? data : {};
    const entities = safeData.entities || {};
    const dict = safeData.dict || {};
    const meta = safeData.meta || {};
    const rows = Array.isArray(opts.rows)
      ? opts.rows
      : (Array.isArray(safeData.rows) ? safeData.rows : []);
    const rawFocus = String(opts.focus || "all").toLowerCase();
    const focus = TIMEARCS_FOCUS_KEYS.includes(rawFocus) ? rawFocus : "all";
    const showInferred = opts.showInferred !== undefined
      ? Boolean(opts.showInferred)
      : Boolean(index && index.showInferred);
    const maxLanes = Math.max(1, Math.min(48, Number(opts.maxLanes || 18)));

    const startDate = TIMEARCS_START;
    const rawEnd = _iso10(opts.anchorDate) || _iso10(index && index.anchor) || _iso10(meta.last_date) || _anchorDate(rows, meta) || "2026-12-31";
    const endDate = rawEnd >= startDate ? rawEnd : "2026-12-31";

    if (focus === "lag" && !showInferred) {
      return {
        startDate,
        endDate,
        focus,
        lanes: [],
        arcs: [],
        needsInferred: true,
        counts: { totalLanes: 0, totalArcs: 0, statedArcs: 0, inferredArcs: 0 },
      };
    }

    let finalLanes = [];
    let finalArcs = [];

    if (focus === "lineage") {
      const res = _buildLineageLens(entities, dict, rows, startDate, endDate, maxLanes);
      finalLanes = res.lanes;
      finalArcs = res.arcs;
    } else if (focus === "kev") {
      const res = _buildKevLens(entities, dict, rows, startDate, endDate, maxLanes);
      finalLanes = res.lanes;
      finalArcs = res.arcs;
    } else if (focus === "lag") {
      const res = _buildLagLens(dict, rows, maxLanes);
      finalLanes = res.lanes;
      finalArcs = res.arcs;
    } else if (focus === "ai") {
      const res = _buildAiLens(entities, dict, rows, startDate, endDate, maxLanes);
      finalLanes = res.lanes;
      finalArcs = res.arcs;
    } else {
      const buckets = [
        _buildLineageLens(entities, dict, rows, startDate, endDate, maxLanes),
        _buildKevLens(entities, dict, rows, startDate, endDate, maxLanes),
        _buildAiLens(entities, dict, rows, startDate, endDate, maxLanes),
      ];
      if (showInferred) {
        buckets.push(_buildLagLens(dict, rows, maxLanes));
      }
      const laneBySource = new Map();
      for (const b of buckets) {
        for (const l of b.lanes) laneBySource.set(`${l.lens}:${l.id}`, l);
      }

      const laneMap = new Map();
      const arcMap = new Map();
      const maxArcLen = Math.max(0, ...buckets.map((b) => b.arcs.length));
      for (let i = 0; i < maxArcLen; i++) {
        for (const b of buckets) {
          const arc = b.arcs[i];
          if (!arc) continue;
          if (arc.inferred && !showInferred) continue;
          if (arcMap.has(arc.id)) continue;
          const srcLane = laneBySource.get(`${arc.lens}:${arc.fromLaneId}`);
          const dstLane = laneBySource.get(`${arc.lens}:${arc.toLaneId}`);
          if (!srcLane || !dstLane) continue;
          const needed = (laneMap.has(srcLane.id) ? 0 : 1) + (laneMap.has(dstLane.id) ? 0 : 1);
          if (laneMap.size + needed > maxLanes) continue;
          _mergeLane(laneMap, srcLane);
          _mergeLane(laneMap, dstLane);
          arcMap.set(arc.id, arc);
        }
      }
      if (laneMap.size < maxLanes) {
        const maxLaneLen = Math.max(0, ...buckets.map((b) => b.lanes.length));
        for (let i = 0; i < maxLaneLen && laneMap.size < maxLanes; i++) {
          for (const b of buckets) {
            const l = b.lanes[i];
            if (!l || laneMap.size >= maxLanes) continue;
            if (!laneMap.has(l.id)) _mergeLane(laneMap, l);
          }
        }
      }
      finalLanes = [...laneMap.values()].map(_finalizeLane);
      finalArcs = [...arcMap.values()].filter((a) => laneMap.has(a.fromLaneId) && laneMap.has(a.toLaneId));
    }

    if (!showInferred) {
      finalArcs = finalArcs.filter((a) => !a.inferred);
      const activeLaneIds = new Set();
      for (const a of finalArcs) {
        activeLaneIds.add(a.fromLaneId);
        activeLaneIds.add(a.toLaneId);
      }
      finalLanes = finalLanes.filter((l) => activeLaneIds.has(l.id) || (Array.isArray(l.ticks) && l.ticks.length > 0));
    }

    const inferredArcs = finalArcs.filter((a) => a.inferred).length;
    const statedArcs = finalArcs.length - inferredArcs;

    return {
      startDate,
      endDate,
      focus,
      lanes: finalLanes,
      arcs: finalArcs,
      needsInferred: false,
      counts: {
        totalLanes: finalLanes.length,
        totalArcs: finalArcs.length,
        statedArcs,
        inferredArcs,
      },
    };
  }

  // ------------------------------------------------------------------ Interactive State & Undo/Redo

  const _state = {
    subMode: "focal", // "focal" | "paths" | "timearcs"
    layout: "layers", // "layers" | "force" | "matrix"
    seedIds: [],
    expandedIds: [],
    collapsedIds: [],
    groupByType: false,
    hiddenFamilies: [],
    hiddenGrades: [],
    selectedIds: [],
    zoom: 1,
    panX: 0,
    panY: 0,
    query: "",
    pinnedPos: {},
    layoutPos: {},
    pathFrom: "",
    pathTo: "",
    pathAlign: "left", // "left" | "pivot"
    timearcsFocus: "all", // "all" | "lineage" | "kev" | "lag" | "ai"
    pivotLens: "map",
    showTable: false,
    combos: [],
    openPortNodeId: null,
    openPortFacetKey: null,
    openPortSearch: "",
    openClaimEdgeId: null,
  };

  let _undoStack = [];
  let _redoStack = [];
  let _lastMount = null;
  let _pendingRestoreFocus = null;

  function _clearOpenPopovers() {
    _state.openPortNodeId = null;
    _state.openPortFacetKey = null;
    _state.openPortSearch = "";
    _state.openClaimEdgeId = null;
  }

  function _snapshot() {
    return {
      subMode: _state.subMode,
      layout: _state.layout,
      seedIds: [..._state.seedIds],
      expandedIds: [..._state.expandedIds],
      collapsedIds: [..._state.collapsedIds],
      groupByType: _state.groupByType,
      hiddenFamilies: [..._state.hiddenFamilies],
      hiddenGrades: [..._state.hiddenGrades],
      pathFrom: _state.pathFrom,
      pathTo: _state.pathTo,
      pathAlign: _state.pathAlign,
      timearcsFocus: _state.timearcsFocus,
      combos: _state.combos.map(_cloneCombo),
    };
  }

  function _applySnapshot(snap) {
    _state.subMode = snap.subMode;
    _state.layout = snap.layout;
    _state.seedIds = [...snap.seedIds];
    _state.expandedIds = [...snap.expandedIds];
    _state.collapsedIds = [...snap.collapsedIds];
    _state.groupByType = Boolean(snap.groupByType);
    _state.hiddenFamilies = [...snap.hiddenFamilies];
    _state.hiddenGrades = [...snap.hiddenGrades];
    _state.pathFrom = snap.pathFrom || "";
    _state.pathTo = snap.pathTo || "";
    _state.pathAlign = snap.pathAlign === "pivot" ? "pivot" : "left";
    _state.timearcsFocus = TIMEARCS_FOCUS_KEYS.includes(snap.timearcsFocus) ? snap.timearcsFocus : "all";
    _state.combos = Array.isArray(snap.combos) ? snap.combos.map(_cloneCombo) : [];
    _clearOpenPopovers();
  }

  function _pushUndo() {
    _undoStack.push(_snapshot());
    if (_undoStack.length > MAX_GRAPH_UNDO) {
      _undoStack = _undoStack.slice(_undoStack.length - MAX_GRAPH_UNDO);
    }
    _redoStack = [];
  }

  function _rerenderLast() {
    if (_lastMount && _lastMount.container && _lastMount.ctx) {
      renderGraph(_lastMount.container, _lastMount.ctx);
    }
  }

  function unpackComboSupernode(comboId, count = 5) {
    const idx = _state.combos.findIndex((c) => c.id === comboId);
    if (idx === -1) return { comboId, promotedIds: [], remainingCount: 0, removed: false };
    _pushUndo();
    const combo = _state.combos[idx];
    const n = Math.max(1, Number(count || 5));
    const promotedIds = combo.memberIds.slice(0, n);
    const remainingIds = combo.memberIds.slice(n);
    _state.seedIds = [...new Set(_state.seedIds.concat(promotedIds))];
    let removed = false;
    if (!remainingIds.length) {
      _state.combos.splice(idx, 1);
      _state.selectedIds = _state.selectedIds.filter((id) => id !== comboId);
      removed = true;
    } else {
      combo.memberIds = remainingIds;
      combo.gradeCounts = _recomputeGradeCounts(remainingIds, combo.memberGrades);
      combo.label = `${remainingIds.length} ${_kindPlural(combo.neighborKind)}`;
    }
    _rerenderLast();
    return { comboId, promotedIds, remainingCount: remainingIds.length, removed };
  }

  function _dissolveComboSupernode(comboId) {
    const idx = _state.combos.findIndex((c) => c.id === comboId);
    if (idx === -1) return false;
    _pushUndo();
    _state.combos.splice(idx, 1);
    _state.selectedIds = _state.selectedIds.filter((id) => id !== comboId);
    _rerenderLast();
    return true;
  }

  function setSeed(idOrIds) {
    const ids = Array.isArray(idOrIds)
      ? [...new Set(idOrIds.filter(Boolean).map(String))]
      : (idOrIds ? [String(idOrIds)] : []);
    if (!ids.length) return;
    _pushUndo();
    _state.subMode = "focal";
    _state.seedIds = ids;
    _state.expandedIds = [...ids];
    _state.collapsedIds = [];
    _state.combos = [];
    _state.layoutPos = {};
    _clearOpenPopovers();
    _rerenderLast();
  }

  function setLayout(layout) {
    if (layout !== "layers" && layout !== "force" && layout !== "matrix") return;
    _state.layout = layout;
    _clearOpenPopovers();
    _rerenderLast();
  }

  function setSubMode(subMode) {
    if (subMode !== "focal" && subMode !== "paths" && subMode !== "timearcs") return;
    _state.subMode = subMode;
    _clearOpenPopovers();
    _rerenderLast();
  }

  function undoGraph() {
    if (!_undoStack.length) return false;
    _redoStack.push(_snapshot());
    _applySnapshot(_undoStack.pop());
    _clearOpenPopovers();
    _rerenderLast();
    return true;
  }

  function redoGraph() {
    if (!_redoStack.length) return false;
    _undoStack.push(_snapshot());
    _applySnapshot(_redoStack.pop());
    _clearOpenPopovers();
    _rerenderLast();
    return true;
  }

  function getUndoDepth() {
    return _undoStack.length;
  }

  function getRedoDepth() {
    return _redoStack.length;
  }

  function getSelection() {
    return [..._state.selectedIds];
  }

  function setSelection(ids) {
    _state.selectedIds = Array.isArray(ids) ? [...new Set(ids.filter(Boolean).map(String))] : [];
    _rerenderLast();
  }

  function clearSelection() {
    _state.selectedIds = [];
    _rerenderLast();
  }

  function _buildPathNodeChips(node) {
    const chips = [];
    const m = node.meta || {};
    if (node.isKev) chips.push(_chip("KEV", "is-kev"));
    if (node.kind === "vuln") {
      if (m.cvss != null && m.cvss !== "") chips.push(_chip(`CVSS ${m.cvss}`, "mono"));
      if (m.epss != null && m.epss !== "") {
        const epssNum = Number(m.epss);
        if (Number.isFinite(epssNum)) {
          const pct = Math.round(epssNum * (epssNum <= 1 ? 100 : 1));
          chips.push(_chip(`EPSS ${pct}%`, "mono"));
        }
      }
    } else if (node.kind === "package") {
      if (m.ecosystem) chips.push(_chip(String(m.ecosystem)));
      if (m.malicious) chips.push(_chip("malicious", "is-disputed"));
    } else if (node.kind === "group") {
      if (m.state) chips.push(_chip(String(m.state)));
    }
    if (node.attackCount > 0 && !HUB_TRANSIT_EXCLUDED_KINDS.has(node.kind)) {
      chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
    }
    return chips;
  }

  function _computePivotColumns(scoredRoutes, maxCols) {
    const bridgeCol = new Map();
    for (const r of scoredRoutes) {
      const len = r.nodes.length;
      const shared = new Set(r.sharedBridgeIds || []);
      for (let i = 1; i < len - 1; i++) {
        const nid = r.nodes[i];
        if (!shared.has(nid)) continue;
        const prev = bridgeCol.get(nid);
        if (prev === undefined || i > prev) {
          bridgeCol.set(nid, Math.max(1, Math.min(maxCols - 2, i)));
        }
      }
    }

    return scoredRoutes.map((r) => {
      const len = r.nodes.length;
      if (len <= 1) return [0];
      if (len === 2) return [0, maxCols - 1];
      if (len >= maxCols) return r.nodes.map((_, i) => i);

      const cols = new Array(len);
      cols[0] = 0;
      cols[len - 1] = maxCols - 1;
      const shared = new Set(r.sharedBridgeIds || []);
      // First pin any shared bridge nodes to their canonical slot while keeping strict ascending order.
      for (let i = 1; i < len - 1; i++) {
        if (shared.has(r.nodes[i]) && bridgeCol.has(r.nodes[i])) {
          const target = bridgeCol.get(r.nodes[i]);
          const minAllowed = i;
          const maxAllowed = (maxCols - 1) - (len - 1 - i);
          cols[i] = Math.max(minAllowed, Math.min(maxAllowed, target));
        }
      }
      // Distribute remaining intermediate nodes evenly inside each unassigned gap.
      let start = 0;
      while (start < len - 1) {
        let end = start + 1;
        while (end < len - 1 && cols[end] === undefined) end++;
        const gapCount = end - start - 1;
        if (gapCount > 0) {
          const span = cols[end] - cols[start];
          for (let k = 1; k <= gapCount; k++) {
            const ideal = Math.round(cols[start] + (span * k) / (gapCount + 1));
            const minSlot = cols[start] + k;
            const maxSlot = cols[end] - (gapCount - k + 1);
            cols[start + k] = Math.max(minSlot, Math.min(maxSlot, ideal));
          }
        }
        start = end;
      }
      return cols;
    });
  }

  function _renderPathCardNode(node, isShared, slotCol, isPivot, store) {
    const openNode = () => store.setInspector({ kind: node.kind, id: node.id, label: node.label });
    const chips = _buildPathNodeChips(node);
    const cardAttrs = {
      class: `path-card-node net-fam-${node.family}${isShared ? " is-shared-bridge" : ""}`,
      "data-node-id": node.id,
      "data-col": String(slotCol),
      role: "button",
      tabindex: "0",
      "aria-label": `${node.label} (${kindMeta(node.kind).label})${isShared ? ", shared bridge" : ""}`,
      onclick: openNode,
      onkeydown: _onActivateKey(openNode),
    };
    if (isPivot) cardAttrs.style = `grid-column: ${slotCol * 2 + 1};`;

    return el("div", cardAttrs,
      el("span", { class: "path-card-stripe", "aria-hidden": "true" }),
      el("div", { class: "path-card-head" },
        el("span", { class: "path-card-mono mono", text: node.monogram }),
        el("span", { class: "path-card-kind", text: kindMeta(node.kind).label })
      ),
      el("div", { class: "path-card-title", text: node.label }),
      chips.length ? el("div", { class: "path-card-chips" }, chips) : null,
      isShared ? el("span", { class: "path-shared-badge", text: "⑂ Shared bridge" }) : null
    );
  }

  function _renderPathConnector(step, fromCol, toCol, isPivot, store) {
    const gs = gradeStyle(step.grade);
    const openEdge = () => store.setInspector({
      kind: "edge",
      from: step.from,
      to: step.to,
      predicate: step.predicate,
      grade: step.grade,
      label: step.label,
      claims: step.claims || [],
    });
    const attrs = {
      class: `path-step-connector net-edge-${gs.style}${step.disputed ? " is-disputed" : ""}`,
      "data-grade": step.grade,
      "data-grade-style": gs.style,
      "data-from": step.from,
      "data-to": step.to,
      role: "button",
      tabindex: "0",
      "aria-label": `${step.label || step.verb} (${gs.label}${step.disputed ? ", disputed" : ""})`,
      onclick: openEdge,
      onkeydown: _onActivateKey(openEdge),
    };
    if (isPivot) attrs.style = `grid-column: ${fromCol * 2 + 2} / ${toCol * 2 + 1};`;

    return el("div", attrs,
      el("span", {
        class: "path-connector-label",
        text: `${gs.glyph}${step.disputed ? " ⚡" : ""} ${step.verb}`,
      }),
      el("span", { class: "path-connector-track", "aria-hidden": "true" },
        el("span", { class: `path-connector-line is-${gs.style}${step.disputed ? " is-disputed" : ""}` }),
        el("span", { class: "path-connector-arrow", text: "→" })
      )
    );
  }

  function _renderPathMetrics(route) {
    const wStyle = route.weakestStyle || gradeStyle(route.weakestGrade);
    const hasExposure = route.maxEpss !== null || route.kevCount > 0;
    const exposureParts = [];
    if (route.maxEpss !== null) exposureParts.push(`${Math.round(route.maxEpss * 100)}% EPSS`);
    if (route.kevCount > 0) exposureParts.push(`${route.kevCount} KEV`);
    const exposureText = hasExposure ? exposureParts.join(" · ") : "–";

    const conflictText = route.hasDisputed
      ? `⚡ ${route.disputedSteps} disputed step${route.disputedSteps === 1 ? "" : "s"}`
      : "Clean";

    return el("div", { class: "path-metrics", role: "group", "aria-label": `Route ${route.rank} metrics` },
      el("div", { class: "path-metric" },
        el("span", { class: "path-metric-label", text: "Weakest Evidence" }),
        el("span", { class: `path-metric-val grade-text-${wStyle.grade}`, text: `${wStyle.glyph} ${wStyle.label}` })
      ),
      el("div", { class: "path-metric" },
        el("span", { class: "path-metric-label", text: "Incident Volume" }),
        el("div", { class: "path-metric-bar-row" },
          el("span", { class: "path-metric-val mono", text: fmt.format(route.incidentVolume) }),
          el("span", { class: "path-sparkbar", "aria-hidden": "true" },
            el("span", { class: "path-sparkbar-fill is-volume", style: `width: ${route.volumePct}%;` })
          )
        )
      ),
      el("div", { class: "path-metric" },
        el("span", { class: "path-metric-label", text: "Peak Exposure" }),
        el("div", { class: "path-metric-bar-row" },
          el("span", { class: "path-metric-val mono", text: exposureText }),
          route.maxEpss !== null
            ? el("span", { class: "path-sparkbar", "aria-hidden": "true" },
                el("span", { class: "path-sparkbar-fill is-exposure", style: `width: ${route.epssPct}%;` })
              )
            : null
        )
      ),
      el("div", { class: "path-metric" },
        el("span", { class: "path-metric-label", text: "Conflict Status" }),
        el("span", { class: `path-metric-val${route.hasDisputed ? " is-disputed" : " is-clean"}`, text: conflictText })
      )
    );
  }

  function _renderPathProvenance(route, index, store) {
    const claimLabel = `${route.claimCount} claim${route.claimCount === 1 ? "" : "s"}`;
    const items = route.steps.map((step) => {
      const gs = gradeStyle(step.grade);
      const fromNode = index.nodes.get(step.from);
      const toNode = index.nodes.get(step.to);
      const fromLabel = fromNode ? fromNode.label : step.from;
      const toLabel = toNode ? toNode.label : step.to;
      const claims = Array.isArray(step.claims) ? step.claims : [];
      const openEdge = () => store.setInspector({
        kind: "edge",
        from: step.from,
        to: step.to,
        predicate: step.predicate,
        grade: step.grade,
        label: step.label,
        claims,
      });

      const claimRows = claims.length
        ? el("ul", { class: "path-prov-claims" },
            claims.map((c) => {
              const parts = [
                c.srcname || c.rule || "Source claim",
                c.date ? String(c.date).slice(0, 10) : null,
                c.rule && c.srcname ? `rule: ${c.rule}` : null,
                c.note || null,
              ].filter(Boolean);
              return el("li", { class: "path-prov-claim", text: parts.join(" · ") });
            })
          )
        : el("p", { class: "card-note path-prov-empty", text: "No attached source claims recorded." });

      return el("li", { class: "path-prov-step" },
        el("div", { class: "path-prov-step-head" },
          el("span", { class: "path-prov-step-title", text: `${fromLabel} —${step.verb}→ ${toLabel}` }),
          el("span", { class: `badge grade-${gs.grade}`, text: `${gs.glyph} ${gs.label}` }),
          step.disputed ? el("span", { class: "badge path-conflict-chip is-disputed", text: "⚡ Disputed" }) : null,
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm path-prov-inspect-btn",
            text: "Inspect edge →",
            onclick: openEdge,
          })
        ),
        claimRows
      );
    });

    return el("details", { class: "path-provenance" },
      el("summary", { text: `Show step provenance (${claimLabel})` }),
      el("ol", { class: "path-prov-list" }, items)
    );
  }

  function _renderPathsSection(index, store, onUpdate) {
    const refNodes = [];
    const atkNodes = [];
    for (const n of index.nodes.values()) {
      if (n.kind === "attack") atkNodes.push(n);
      else refNodes.push(n);
    }
    refNodes.sort((a, b) => (b.degree || 0) - (a.degree || 0) || a.label.localeCompare(b.label));
    atkNodes.sort((a, b) => (b.degree || 0) - (a.degree || 0) || a.label.localeCompare(b.label));
    const optionNodes = refNodes.concat(atkNodes.slice(0, 150));
    const optionIds = new Set(optionNodes.map((n) => n.id));
    const presets = buildPathPresets(index);

    if (!_state.pathFrom && presets[0]) _state.pathFrom = presets[0].from;
    if (!_state.pathTo && presets[0]) _state.pathTo = presets[0].to;

    const makeOptions = (selectedId) => {
      const opts = [el("option", { value: "", text: "Select entity…" })];
      if (selectedId && !optionIds.has(selectedId) && index.nodes.has(selectedId)) {
        const sn = index.nodes.get(selectedId);
        opts.push(el("option", { value: sn.id, selected: true, text: `[${sn.monogram}] ${sn.label}` }));
      }
      for (const n of optionNodes) {
        const opt = el("option", { value: n.id, selected: n.id === selectedId, text: `[${n.monogram}] ${n.label}` });
        opts.push(opt);
      }
      return opts;
    };

    const fromSelect = el("select", {
      class: "path-from",
      "aria-label": "Path start entity",
      onchange: (evt) => { _state.pathFrom = evt.target.value; },
    }, makeOptions(_state.pathFrom));
    fromSelect.value = _state.pathFrom || "";

    const toSelect = el("select", {
      class: "path-to",
      "aria-label": "Path end entity",
      onchange: (evt) => { _state.pathTo = evt.target.value; },
    }, makeOptions(_state.pathTo));
    toSelect.value = _state.pathTo || "";

    const findBtn = el("button", {
      type: "button",
      class: "btn btn-sm btn-primary path-find-btn",
      text: "Find Paths",
      onclick: () => {
        _pushUndo();
        _state.pathFrom = fromSelect.value;
        _state.pathTo = toSelect.value;
        onUpdate();
      },
    });

    const swapBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm path-swap-btn",
      text: "Swap A ↔ B",
      onclick: () => {
        _pushUndo();
        const tmp = fromSelect.value;
        _state.pathFrom = toSelect.value;
        _state.pathTo = tmp;
        onUpdate();
      },
    });

    const isPivot = _state.pathAlign === "pivot";
    const setAlign = (next) => {
      const normalized = next === "pivot" ? "pivot" : "left";
      if (_state.pathAlign === normalized) return;
      _pushUndo();
      _state.pathAlign = normalized;
      onUpdate();
    };
    const alignSwitch = el("div", { class: "path-align-switch segmented", role: "group", "aria-label": "Route alignment" },
      el("button", {
        type: "button",
        class: `path-align-btn${!isPivot ? " is-active" : ""}`,
        "data-align": "left",
        "aria-pressed": String(!isPivot),
        text: "Left-Aligned",
        onclick: () => setAlign("left"),
      }),
      el("button", {
        type: "button",
        class: `path-align-btn${isPivot ? " is-active" : ""}`,
        "data-align": "pivot",
        "aria-pressed": String(isPivot),
        text: "Pivot-Aligned",
        onclick: () => setAlign("pivot"),
      })
    );

    const presetRow = presets.length
      ? el("div", { class: "path-presets", role: "group", "aria-label": "Curated path presets" },
          el("span", { class: "kpi-label", text: "Presets" }),
          presets.map((pr) =>
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm path-preset",
              text: pr.label,
              onclick: () => {
                _pushUndo();
                _state.pathFrom = pr.from;
                _state.pathTo = pr.to;
                onUpdate();
              },
            })
          )
        )
      : null;

    const controls = el("div", { class: "path-controls card" },
      el("div", { class: "path-controls-row" },
        el("label", { class: "path-field" }, el("span", { class: "scope-label", text: "From (A)" }), fromSelect),
        swapBtn,
        el("label", { class: "path-field" }, el("span", { class: "scope-label", text: "To (B)" }), toSelect),
        findBtn
      ),
      el("div", { class: "path-controls-meta" },
        presetRow || el("span", null),
        alignSwitch
      ),
      el("p", { class: "card-note", text: "Searches up to 5 hops for up to 5 ranked diverse routes. Broad taxonomy hubs (country, category, vendor, size-band) are excluded from intermediate transit hops." })
    );

    const resultParts = [];
    if (_state.pathFrom && _state.pathTo && _state.pathFrom !== _state.pathTo) {
      const res = findCausalPaths(index, _state.pathFrom, _state.pathTo, {
        maxHops: MAX_PATH_HOPS,
        maxRoutes: 5,
        hiddenGrades: _state.hiddenGrades,
      });

      if (res.routes.length) {
        const scored = scorePathfinderRoutes(index, res.routes);
        const maxCols = Math.max(2, ...scored.map((r) => r.nodes.length));
        const pivotColsByRoute = isPivot ? _computePivotColumns(scored, maxCols) : null;

        const cards = scored.map((route, rIdx) => {
          const wStyle = route.weakestStyle || gradeStyle(route.weakestGrade);
          const sharedSet = new Set(route.sharedBridgeIds || []);
          const colSlots = isPivot ? pivotColsByRoute[rIdx] : route.nodes.map((_, i) => i);

          const stripItems = [];
          route.nodes.forEach((nid, nIdx) => {
            const n = index.nodes.get(nid) || { id: nid, kind: "attack", family: "context", monogram: "?", label: nid, meta: {} };
            const isShared = nIdx > 0 && nIdx < route.nodes.length - 1 && sharedSet.has(n.id);
            stripItems.push(_renderPathCardNode(n, isShared, colSlots[nIdx], isPivot, store));
            if (nIdx < route.steps.length) {
              stripItems.push(_renderPathConnector(route.steps[nIdx], colSlots[nIdx], colSlots[nIdx + 1], isPivot, store));
            }
          });

          const stripAttrs = {
            class: `path-strip${isPivot ? " is-pivot-aligned" : ""}`,
            role: "group",
            "aria-label": `Route ${route.rank} pathway strip`,
          };
          if (isPivot) {
            stripAttrs.style = `--path-cols: ${maxCols}; grid-template-columns: repeat(${Math.max(1, maxCols * 2 - 1)}, minmax(0, auto));`;
          }

          const openCanvasBtn = el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm path-open-canvas-btn",
            text: "Open Route on Card Canvas →",
            onclick: () => {
              _pushUndo();
              _state.subMode = "focal";
              _state.seedIds = [...route.nodes];
              _state.expandedIds = [];
              _state.collapsedIds = [];
              _state.combos = [];
              _state.layoutPos = {};
              _clearOpenPopovers();
              onUpdate();
            },
          });

          return el("article", { class: "path-route-card card", "data-rank": String(route.rank) },
            el("div", { class: "path-route-head" },
              el("div", { class: "path-route-head-main" },
                el("span", { class: "badge mono path-rank-badge", text: `#${route.rank}` }),
                el("h3", { text: `Route ${route.rank} · ${route.hops} hop${route.hops === 1 ? "" : "s"}` }),
                el("span", {
                  class: `badge grade-${wStyle.grade} path-weakest-badge`,
                  "data-grade-style": wStyle.style,
                  text: `${wStyle.glyph} Weakest link: ${wStyle.label}`,
                }),
                el("span", {
                  class: `badge path-conflict-chip${route.hasDisputed ? " is-disputed" : " is-clean"}`,
                  text: route.hasDisputed
                    ? `⚡ Disputed (${route.disputedSteps})`
                    : "Clean",
                })
              ),
              openCanvasBtn
            ),
            el("div", { class: "path-strip-wrap" },
              el("div", stripAttrs, stripItems)
            ),
            _renderPathMetrics(route),
            _renderPathProvenance(route, index, store)
          );
        });
        resultParts.push(el("div", { class: `path-routes${isPivot ? " is-pivot-aligned" : ""}` }, cards));
      } else if (res.frontier) {
        const blockedList = res.frontier.blockedHubClasses.length
          ? res.frontier.blockedHubClasses.join(", ")
          : "none encountered";
        resultParts.push(
          el("div", { class: "path-frontier card", role: "status" },
            el("h3", { text: `No causal route within ${res.frontier.maxHops} hops` }),
            el("p", { text: `Reachable entities from A: ${fmt.format(res.frontier.fromReachable)} · Reachable entities from B: ${fmt.format(res.frontier.toReachable)}.` }),
            el("p", { class: "card-note", text: `Excluded broad hub classes blocked from transit: ${blockedList}.` })
          )
        );
      }
    } else {
      resultParts.push(el("div", { class: "empty-state", text: "Choose two distinct entities above or pick a curated preset to trace up to 5 ranked diverse routes." }));
    }

    return el("div", { class: "path-workspace" }, controls, resultParts);
  }

  // ------------------------------------------------------------------ Knowledge Cards & Port Popover

  function _shortPurl(purl) {
    const s = String(purl || "").replace(/^pkg:/, "");
    return s.length > 26 ? s.slice(0, 25) + "…" : s;
  }

  function _chip(text, cls = "") {
    return el("span", { class: `net-chip${cls ? " " + cls : ""}`, text });
  }

  function _buildCardBadges(node) {
    const badges = [];
    if (node.isOverflow || node.isCluster) return badges;
    if (node.isKev) badges.push(_chip("KEV", "is-kev"));
    if (node.disputed || (node.meta && node.meta.disputed)) badges.push(_chip("⚡ Disputed", "is-disputed"));
    if (node.inferred) badges.push(_chip("◇ Inferred", "is-inferred"));
    else if (node.grade && node.kind === "attack") {
      const gs = gradeStyle(node.grade);
      badges.push(_chip(gs.glyph, `grade-${gs.grade}`));
    }
    return badges;
  }

  function _buildCardChips(node, dict) {
    const chips = [];
    const extras = [];
    const m = node.meta || {};

    if (node.kind === "group") {
      if (node.attackCount) chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
      if (m.state) chips.push(_chip(String(m.state)));
      if (Array.isArray(m.aliases) && m.aliases.length) chips.push(_chip(`${m.aliases.length} alias${m.aliases.length === 1 ? "" : "es"}`));
      if (Array.isArray(m.rebrandOf) && m.rebrandOf.length) chips.push(_chip("rebrand", "is-rebrand"));
      if (m.first || m.last) extras.push(_chip(`${m.first || "?"}–${m.last || "present"}`, "mono"));
    } else if (node.kind === "vuln") {
      if (m.cvss != null && m.cvss !== "") chips.push(_chip(`CVSS ${m.cvss}`, "mono"));
      if (m.epss != null && m.epss !== "") {
        const epssNum = Number(m.epss);
        if (Number.isFinite(epssNum)) {
          const pct = Math.round(epssNum * (epssNum <= 1 ? 100 : 1));
          chips.push(_chip(`EPSS ${pct}%`, "mono"));
        }
      }
      if (node.attackCount) chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
      if (m.vendor || m.product) extras.push(_chip([m.vendor, m.product].filter(Boolean).join(" / ")));
    } else if (node.kind === "package") {
      if (m.ecosystem) chips.push(_chip(String(m.ecosystem)));
      if (m.malicious) chips.push(_chip("malicious", "is-disputed"));
      if (m.cveCount) chips.push(_chip(`${m.cveCount} CVE`, "mono"));
      if (m.purl) extras.push(_chip(_shortPurl(m.purl), "mono"));
    } else if (node.kind === "attack") {
      if (m.date) chips.push(_chip(String(m.date).slice(0, 10), "mono"));
      if (m.sector) chips.push(_chip(dictLabel(m.sector, dict)));
      if (m.country) chips.push(_chip(String(m.country)));
      if (node.grade) {
        const gs = gradeStyle(node.grade);
        extras.push(_chip(`${gs.glyph} ${gs.label}`, `grade-${gs.grade}`));
      }
      if (m.disputedCount) extras.push(_chip(`⚡ ${m.disputedCount} disputed`, "is-disputed"));
    } else if (node.kind === "technique" || node.kind === "mitigation" || node.kind === "software") {
      if (m.mitreId) chips.push(_chip(String(m.mitreId), "mono"));
      if (Array.isArray(m.tactics) && m.tactics.length) extras.push(_chip(m.tactics.slice(0, 2).join(", ")));
      if (node.attackCount) chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
      else if (node.degree) chips.push(_chip(`${node.degree} links`, "mono"));
    } else if (node.kind === "campaign") {
      if (node.attackCount) chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
      if (m.first || m.last) extras.push(_chip(`${m.first || "?"}–${m.last || "?"}`, "mono"));
    } else if (node.kind === "sector" || node.kind === "country" || node.kind === "entry" || node.kind === "ai_role" || node.kind === "directing-party" || node.kind === "weakness" || node.kind === "category") {
      if (node.attackCount) chips.push(_chip(`${fmt.format(node.attackCount)} atk`, "mono"));
      if (node.degree) extras.push(_chip(`${node.degree} links`, "mono"));
    }
    return { chips, extras };
  }

  function _renderPortPopover(node, p, index, opts, onClose, onAddIds, onCreateCombo, width, height) {
    const facets = getPredicatePorts(index, node.id, {
      hiddenFamilies: opts.hiddenFamilies,
      hiddenGrades: opts.hiddenGrades,
      includedIds: opts.includedIds,
    });
    const popW = 296;
    const sx = p.x * _state.zoom + _state.panX;
    const sy = p.y * _state.zoom + _state.panY;
    const halfW = (CARD_W / 2) * _state.zoom;
    const halfH = (CARD_H / 2) * _state.zoom;
    const rawLeft = sx + halfW + 10;
    const popLeft = rawLeft + popW > width ? Math.max(8, sx - halfW - popW - 10) : Math.max(8, rawLeft);
    const popTop = Math.max(8, Math.min(Math.max(8, height - 260), sy - halfH));

    const closeAndFocus = (evt) => {
      if (evt && evt.stopPropagation) evt.stopPropagation();
      onClose();
    };

    const facetEls = facets.map((facet) => {
      const isOpen = _state.openPortFacetKey === facet.key;
      const facetBtn = el("button", {
        type: "button",
        class: `net-port-facet${isOpen ? " is-active" : ""}`,
        "data-facet-key": facet.key,
        "data-predicate": facet.predicate,
        "data-direction": facet.direction,
        "aria-expanded": String(isOpen),
        onclick: (evt) => {
          if (evt && evt.stopPropagation) evt.stopPropagation();
          _state.openPortFacetKey = isOpen ? null : facet.key;
          _state.openPortSearch = "";
          if (opts.onRerender) opts.onRerender();
        },
      },
        el("span", { class: "net-port-facet-label", text: facet.label }),
        el("span", { class: "net-port-facet-count mono", text: `${facet.totalCount}` + (facet.hiddenCount < facet.totalCount ? ` (${facet.hiddenCount} hidden)` : "") })
      );

      if (!isOpen) return el("div", { class: "net-port-facet-item" }, facetBtn);

      const listEl = el("div", { class: "net-port-neighbors" });
      const buildNeighborRows = (qStr) => {
        const q = String(qStr || "").trim().toLowerCase();
        const matched = q
          ? facet.neighbors.filter((nb) => nb.label.toLowerCase().includes(q) || nb.id.toLowerCase().includes(q))
          : facet.neighbors;
        const rows = matched.slice(0, 20).map((nb) =>
          el("div", { class: "net-port-neighbor", "data-neighbor-id": nb.id },
            el("span", { class: "net-port-neighbor-label", text: nb.label }),
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm net-port-add-one",
              "data-neighbor-id": nb.id,
              disabled: !nb.hidden,
              text: nb.hidden ? "+ Add" : "Shown",
              onclick: (evt) => {
                if (evt && evt.stopPropagation) evt.stopPropagation();
                onAddIds([nb.id]);
              },
            })
          )
        );
        if (!rows.length) rows.push(el("p", { class: "card-note net-port-empty", text: "No matching links." }));
        listEl.replaceChildren(...rows);
      };

      const searchInput = el("input", {
        type: "search",
        class: "net-port-search",
        "aria-label": `Filter ${facet.label}`,
        placeholder: "Filter links…",
        value: _state.openPortSearch || "",
        oninput: (evt) => {
          _state.openPortSearch = (evt && evt.target && evt.target.value) || "";
          buildNeighborRows(_state.openPortSearch);
        },
        onclick: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
      });
      buildNeighborRows(_state.openPortSearch);

      const hiddenTop5 = facet.neighbors.filter((nb) => nb.hidden).slice(0, 5).map((nb) => nb.id);
      const batchActions = el("div", { class: "net-port-batch" },
        el("button", {
          type: "button",
          class: "btn btn-sm net-port-add-top5",
          disabled: hiddenTop5.length === 0,
          text: "+ Add top 5 by DOI",
          onclick: (evt) => {
            if (evt && evt.stopPropagation) evt.stopPropagation();
            if (hiddenTop5.length) onAddIds(hiddenTop5);
          },
        }),
        facet.totalCount >= 3
          ? el("button", {
              type: "button",
              class: "btn btn-sm net-port-create-combo",
              text: `+ Combo (${facet.totalCount})`,
              onclick: (evt) => {
                if (evt && evt.stopPropagation) evt.stopPropagation();
                if (onCreateCombo) onCreateCombo(facet);
              },
            })
          : null
      );

      return el("div", { class: "net-port-facet-item is-open" },
        facetBtn,
        el("div", { class: "net-port-facet-body" }, searchInput, batchActions, listEl)
      );
    });

    return el("div", {
      class: "net-port-popover",
      role: "dialog",
      "aria-label": `Links from ${node.label}`,
      "data-node-id": node.id,
      style: `--pop-left: ${Math.round(popLeft)}px; --pop-top: ${Math.round(popTop)}px; --pop-width: ${popW}px;`,
      onmousedown: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
      onclick: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
      onkeydown: (evt) => {
        if (evt && evt.key === "Escape") {
          if (typeof evt.preventDefault === "function") evt.preventDefault();
          if (typeof evt.stopPropagation === "function") evt.stopPropagation();
          onClose();
        }
      },
    },
      el("div", { class: "net-port-head" },
        el("strong", { text: `Links · ${node.label}` }),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm net-port-close",
          "aria-label": "Close links menu",
          text: "×",
          onclick: closeAndFocus,
        })
      ),
      facetEls.length
        ? el("div", { class: "net-port-list" }, facetEls)
        : el("p", { class: "card-note", text: "No visible links under active filters." })
    );
  }

  function _renderClaimQuickCard(edge, mx, my, onClose, onInspect, width, height) {
    const gs = gradeStyle(edge.grade);
    const claims = Array.isArray(edge.claims) ? edge.claims : [];
    const statedCount = Number.isFinite(edge.statedCount)
      ? edge.statedCount
      : claims.filter((c) => String(c.g || "").toLowerCase() !== "inferred").length;
    const inferredCount = Number.isFinite(edge.inferredCount)
      ? edge.inferredCount
      : claims.filter((c) => String(c.g || "").toLowerCase() === "inferred").length;

    const qcW = 280;
    const sx = mx * _state.zoom + _state.panX;
    const sy = my * _state.zoom + _state.panY;
    const viewW = Math.min(width, Math.max(320, width));
    const viewH = Math.max(240, height);
    const left = Math.max(8, Math.min(Math.max(8, viewW - qcW - 8), Math.round(sx - qcW / 2)));
    const top = Math.max(8, Math.min(Math.max(8, viewH - 200), Math.round(sy + 18)));

    const sampleItems = claims.slice(0, 3).map((c) => {
      const cGrade = String(c.g || "claimed").toLowerCase();
      const sourceLabel = c.srcname || (c.rule ? `rule:${c.rule}` : "Source claim");
      const metaParts = [sourceLabel, c.date ? String(c.date).slice(0, 10) : ""].filter(Boolean);
      return el("li", { class: `net-claim-sample${cGrade === "inferred" ? " is-inferred" : ""}` },
        el("span", { class: `grade-${cGrade}`, text: `${CKG.gradeGlyph(cGrade)} ` }),
        el("span", { text: metaParts.join(" · ") })
      );
    });

    return el("div", {
      class: "net-claim-quickcard",
      role: "dialog",
      "aria-label": `Claims for ${edge.label}`,
      "data-edge-id": edge.id,
      style: `--pop-left: ${left}px; --pop-top: ${top}px; --pop-width: ${qcW}px;`,
      onmousedown: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
      onclick: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
      onkeydown: (evt) => {
        if (evt && evt.key === "Escape") {
          if (typeof evt.preventDefault === "function") evt.preventDefault();
          if (typeof evt.stopPropagation === "function") evt.stopPropagation();
          onClose();
        }
      },
    },
      el("div", { class: "net-claim-qc-head" },
        el("strong", { text: `${gs.glyph} ${edge.verbFwd || edge.predicate}` }),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm net-claim-qc-close",
          "aria-label": "Close claim summary",
          text: "×",
          onclick: (evt) => {
            if (evt && evt.stopPropagation) evt.stopPropagation();
            onClose();
          },
        })
      ),
      el("div", { class: "net-claim-qc-counts" },
        el("span", { class: "net-chip mono", text: `${statedCount} stated` }),
        inferredCount > 0 ? el("span", { class: "net-chip is-inferred mono", text: `◇ ${inferredCount} inferred` }) : null,
        edge.disputed ? el("span", { class: "net-chip is-disputed", text: "⚡ disputed" }) : null
      ),
      sampleItems.length
        ? el("ul", { class: "net-claim-qc-list" }, sampleItems)
        : el("p", { class: "card-note", text: "Summary link — open Inspector for full claim provenance." }),
      el("button", {
        type: "button",
        class: "btn btn-sm net-claim-open-inspector",
        text: "Open full dossier in Inspector →",
        onclick: (evt) => {
          if (evt && evt.stopPropagation) evt.stopPropagation();
          onInspect();
        },
      })
    );
  }

  // ------------------------------------------------------------------ TimeArcs UI

  const TIMEARCS_FOCUS_SPECS = Object.freeze([
    { key: "all", label: "All Causal Arcs" },
    { key: "lineage", label: "Actor Lineage" },
    { key: "kev", label: "KEV Velocity" },
    { key: "lag", label: "Leak → Regulator Lag ◇" },
    { key: "ai", label: "AI Emergence" },
  ]);

  function _activateOnKey(evt, fn) {
    if (!evt) return;
    if (evt.key === "Enter" || evt.key === " ") {
      if (evt.preventDefault) evt.preventDefault();
      fn();
    }
  }

  function _buildTimeArcsCsv(model) {
    const headers = [
      "record_type",
      "lens",
      "id",
      "from_label",
      "predicate",
      "to_label",
      "from_date",
      "to_date",
      "lag_days",
      "grade",
      "inferred",
      "rule",
      "attack_count",
    ];
    const laneById = new Map(model.lanes.map((l) => [l.id, l]));
    const rows = [];
    for (const lane of model.lanes) {
      rows.push([
        "lane",
        lane.lens,
        lane.synthetic ? "" : lane.id,
        lane.label,
        "",
        "",
        lane.firstDate || "",
        lane.lastDate || "",
        "",
        "",
        "false",
        "",
        lane.attackCount,
      ]);
    }
    for (const arc of model.arcs) {
      const fromLane = laneById.get(arc.fromLaneId);
      const toLane = laneById.get(arc.toLaneId);
      rows.push([
        "arc",
        arc.lens,
        arc.id,
        fromLane ? fromLane.label : (arc.fromEntityId || ""),
        arc.predicate,
        toLane ? toLane.label : (arc.toEntityId || ""),
        arc.fromDate || "",
        arc.toDate || "",
        arc.lagDays != null ? arc.lagDays : "",
        arc.grade,
        arc.inferred ? "true" : "false",
        arc.rule || "",
        "",
      ]);
    }
    return toCsv(headers, rows);
  }

  function _renderTimeArcsSvg(model, store) {
    const lanes = model.lanes;
    const arcs = model.arcs;
    const laneW = 304;
    const plotW = 820;
    const padRight = 44;
    const headerH = 44;
    const pitch = 40;
    const padBottom = 28;
    const totalW = laneW + plotW + padRight;
    const totalH = headerH + lanes.length * pitch + padBottom;

    const startMs = Date.parse(`${model.startDate}T00:00:00Z`);
    const endMs = Date.parse(`${model.endDate}T00:00:00Z`);
    const spanMs = Math.max(86400000, endMs - startMs);

    const xOfDate = (iso) => {
      const t = iso ? Date.parse(`${String(iso).slice(0, 10)}T00:00:00Z`) : NaN;
      const clamped = Number.isNaN(t) ? startMs : Math.max(startMs, Math.min(endMs, t));
      return laneW + ((clamped - startMs) / spanMs) * plotW;
    };

    const startYear = Number(model.startDate.slice(0, 4)) || 2020;
    const endYear = Number(model.endDate.slice(0, 4)) || 2026;
    const yearEls = [];
    for (let yr = startYear; yr <= endYear; yr++) {
      const x = xOfDate(`${yr}-01-01`);
      yearEls.push(
        svgEl("line", {
          class: "timearcs-gridline",
          x1: x,
          y1: headerH - 8,
          x2: x,
          y2: totalH - padBottom + 6,
        }),
        svgEl("text", {
          class: "timearcs-year-label",
          x: x,
          y: 22,
          "text-anchor": "middle",
          text: String(yr),
        })
      );
    }

    const laneY = new Map();
    const laneById = new Map();
    lanes.forEach((l, idx) => {
      laneY.set(l.id, headerH + idx * pitch + pitch / 2);
      laneById.set(l.id, l);
    });

    const maxTick = Math.max(1, ...lanes.flatMap((l) => (l.ticks || []).map((t) => Number(t.count || 0))));
    const laneNodes = [];
    const arcNodes = [];

    const setSpotlight = (activeLaneId) => {
      if (!activeLaneId) {
        for (const elNode of laneNodes) {
          elNode.classList.remove("is-spotlight", "is-dimmed");
        }
        for (const elArc of arcNodes) {
          elArc.classList.remove("is-spotlight", "is-dimmed");
        }
        return;
      }
      const connected = new Set([activeLaneId]);
      for (const a of arcs) {
        if (a.fromLaneId === activeLaneId) connected.add(a.toLaneId);
        if (a.toLaneId === activeLaneId) connected.add(a.fromLaneId);
      }
      for (const elNode of laneNodes) {
        const lid = elNode.getAttribute("data-lane-id");
        elNode.classList.toggle("is-spotlight", connected.has(lid));
        elNode.classList.toggle("is-dimmed", !connected.has(lid));
      }
      for (const elArc of arcNodes) {
        const hit = elArc.getAttribute("data-from-lane") === activeLaneId
          || elArc.getAttribute("data-to-lane") === activeLaneId;
        elArc.classList.toggle("is-spotlight", hit);
        elArc.classList.toggle("is-dimmed", !hit);
      }
    };

    const arcLayerChildren = [];
    for (const arc of arcs) {
      const y1 = laneY.get(arc.fromLaneId);
      const y2 = laneY.get(arc.toLaneId);
      if (y1 == null || y2 == null) continue;
      const x1 = xOfDate(arc.fromDate || model.startDate);
      const x2 = xOfDate(arc.toDate || arc.fromDate || model.endDate);
      const dy = Math.abs(y2 - y1);
      const dx = x2 - x1;
      let d;
      let midX;
      let midY;
      if (dy < 1) {
        const lift = Math.max(18, Math.min(44, Math.abs(dx) * 0.25 + 18));
        d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${x1.toFixed(1)} ${(y1 - lift).toFixed(1)}, ${x2.toFixed(1)} ${(y2 - lift).toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        midX = (x1 + x2) / 2;
        midY = y1 - lift * 0.75;
      } else {
        const bulge = Math.max(26, Math.min(92, dy * 0.32 + Math.abs(dx) * 0.08));
        const dir = x2 >= x1 ? 1 : -1;
        const c1x = Math.min(totalW - 12, Math.max(laneW + 4, x1 + bulge * dir * 0.65));
        const c2x = Math.min(totalW - 12, Math.max(laneW + 4, x2 + bulge * dir * 0.65));
        d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${c1x.toFixed(1)} ${y1.toFixed(1)}, ${c2x.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        midX = (x1 + 3 * c1x + 3 * c2x + x2) / 8;
        midY = (y1 + y2) / 2;
      }

      const gs = gradeStyle(arc.grade);
      const fromLane = laneById.get(arc.fromLaneId);
      const toLane = laneById.get(arc.toLaneId);
      const hasSyntheticEndpoint = arc.fromEntityId === null || arc.toEntityId === null;
      const lagTxt = arc.lagDays != null ? ` (${_formatLagShort(arc.lagDays)})` : "";
      const tipText = `${fromLane ? fromLane.label : arc.fromLaneId} → ${toLane ? toLane.label : arc.toLaneId} · ${arc.predicate} · ${gs.glyph} ${gs.label}${lagTxt}${hasSyntheticEndpoint ? " (anonymous endpoint — not navigable)" : ""}`;
      const openArc = () => {
        if (hasSyntheticEndpoint) return;
        store.setInspector({
          kind: "edge",
          from: arc.fromEntityId,
          to: arc.toEntityId,
          predicate: arc.predicate,
          grade: arc.grade,
          label: arc.label,
          claims: arc.claims || [],
        });
      };

      const arcAttrs = {
        class: `timearcs-arc grade-${gs.grade}${arc.inferred ? " is-inferred" : ""}${hasSyntheticEndpoint ? " is-synthetic" : ""}`,
        d,
        fill: "none",
        "data-arc-id": arc.id,
        "data-from-lane": arc.fromLaneId,
        "data-to-lane": arc.toLaneId,
        "data-grade-style": gs.style,
        "aria-label": tipText,
        onmouseenter: (evt) => {
          showTip(tipText, evt);
          arcEl.classList.add("is-spotlight");
        },
        onmouseleave: () => {
          hideTip();
          arcEl.classList.remove("is-spotlight");
        },
      };
      if (!hasSyntheticEndpoint) {
        arcAttrs.role = "button";
        arcAttrs.tabindex = "0";
        arcAttrs.onclick = openArc;
        arcAttrs.onkeydown = (evt) => _activateOnKey(evt, openArc);
        arcAttrs.onfocus = () => arcEl.classList.add("is-spotlight");
        arcAttrs.onblur = () => arcEl.classList.remove("is-spotlight");
      }
      if (gs.dasharray) arcAttrs["stroke-dasharray"] = gs.dasharray;
      const arcEl = svgEl("path", arcAttrs);
      arcNodes.push(arcEl);
      arcLayerChildren.push(arcEl);

      // Endpoint markers
      arcLayerChildren.push(
        svgEl("circle", {
          class: `timearcs-arc-dot is-start grade-${gs.grade}`,
          cx: x1.toFixed(1),
          cy: y1.toFixed(1),
          r: 3.5,
          "aria-hidden": "true",
        }),
        svgEl("circle", {
          class: `timearcs-arc-dot is-end grade-${gs.grade}`,
          cx: x2.toFixed(1),
          cy: y2.toFixed(1),
          r: 3.5,
          "aria-hidden": "true",
        })
      );

      if (arc.inferred) {
        arcLayerChildren.push(
          svgEl("text", {
            class: "timearcs-arc-glyph",
            x: midX.toFixed(1),
            y: (midY + 4).toFixed(1),
            "text-anchor": "middle",
            "aria-hidden": "true",
            text: "◇",
          })
        );
      }
    }

    const laneLayerChildren = [];
    for (const lane of lanes) {
      const y = laneY.get(lane.id);
      const fm = FAMILY_META[lane.family] || FAMILY_META.context;
      const spanStart = lane.firstDate ? xOfDate(lane.firstDate) : laneW;
      const spanEnd = lane.lastDate ? xOfDate(lane.lastDate) : spanStart;
      const spanW = Math.max(6, spanEnd - spanStart);
      const displayLabel = _shortLabel(lane.label, 38);
      const tipText = `${lane.label} · ${lane.monogram} · ${lane.attackCount} attack${lane.attackCount === 1 ? "" : "s"}${lane.firstDate ? ` · ${lane.firstDate}` : ""}${lane.lastDate && lane.lastDate !== lane.firstDate ? ` to ${lane.lastDate}` : ""}${lane.synthetic ? " (anonymous summary — not navigable)" : ""}`;
      const openLane = () => {
        if (lane.synthetic) return;
        store.setInspector({ kind: lane.kind, id: lane.id, label: lane.label });
      };

      const tickEls = (lane.ticks || []).map((t) => {
        const tx = xOfDate(`${t.ym}-15`);
        const th = Math.max(5, Math.min(20, 4 + Math.round((Number(t.count || 0) / maxTick) * 16)));
        return svgEl("rect", {
          class: "timearcs-tick",
          x: (tx - 2).toFixed(1),
          y: (y - th / 2).toFixed(1),
          width: 4,
          height: th,
          rx: 1.5,
          fill: fm.color,
          "aria-hidden": "true",
        });
      });

      const laneAttrs = {
        class: `timearcs-lane${lane.synthetic ? " is-synthetic" : ""}`,
        "data-lane-id": lane.id,
        "data-family": lane.family,
        "aria-label": tipText,
        onmouseenter: (evt) => {
          showTip(tipText, evt);
          setSpotlight(lane.id);
        },
        onmouseleave: () => {
          hideTip();
          setSpotlight(null);
        },
      };
      if (!lane.synthetic) {
        laneAttrs.role = "button";
        laneAttrs.tabindex = "0";
        laneAttrs.onclick = openLane;
        laneAttrs.onkeydown = (evt) => _activateOnKey(evt, openLane);
        laneAttrs.onfocus = () => setSpotlight(lane.id);
        laneAttrs.onblur = () => setSpotlight(null);
      }

      const laneGroup = svgEl("g", laneAttrs,
        svgEl("rect", {
          class: "timearcs-lane-bg",
          x: 0,
          y: (y - pitch / 2 + 2).toFixed(1),
          width: totalW,
          height: pitch - 4,
          rx: 4,
        }),
        svgEl("line", {
          class: "timearcs-lane-guide",
          x1: laneW,
          y1: y.toFixed(1),
          x2: laneW + plotW,
          y2: y.toFixed(1),
        }),
        svgEl("circle", {
          class: "timearcs-lane-dot",
          cx: 16,
          cy: y.toFixed(1),
          r: 5,
          fill: fm.color,
          "aria-hidden": "true",
        }),
        svgEl("text", {
          class: "timearcs-lane-mono",
          x: 28,
          y: (y + 4).toFixed(1),
          text: lane.monogram,
        }),
        svgEl("text", {
          class: "timearcs-lane-label",
          x: 64,
          y: (y + 4).toFixed(1),
          text: displayLabel,
        }),
        svgEl("rect", {
          class: "timearcs-span",
          x: spanStart.toFixed(1),
          y: (y - 3).toFixed(1),
          width: spanW.toFixed(1),
          height: 6,
          rx: 3,
          fill: fm.color,
          "aria-hidden": "true",
        }),
        tickEls
      );

      laneNodes.push(laneGroup);
      laneLayerChildren.push(laneGroup);
    }

    return svgEl("svg", {
      class: "timearcs-svg",
      viewBox: `0 0 ${totalW} ${totalH}`,
      role: "img",
      "aria-label": `TimeArcs temporal-causal swimlanes (${model.startDate.slice(0, 4)}–${model.endDate.slice(0, 4)}), ${lanes.length} swimlanes and ${arcs.length} causal arcs.`,
    },
      svgEl("g", { class: "timearcs-grid-layer" }, yearEls),
      svgEl("g", { class: "timearcs-lane-layer" }, laneLayerChildren),
      svgEl("g", { class: "timearcs-arc-layer" }, arcLayerChildren)
    );
  }

  function _renderTimeArcsTableFallback(model, store) {
    const laneById = new Map(model.lanes.map((l) => [l.id, l]));
    return el("details", { class: "timearcs-table-fallback card" },
      el("summary", { text: `Accessible Swimlane & Arc Table (${model.lanes.length} lanes · ${model.arcs.length} arcs)` }),
      el("div", { class: "table-wrap" },
        el("table", { class: "data" },
          el("caption", { class: "sr-only", text: "Plotted TimeArcs swimlanes" }),
          el("thead", null,
            el("tr", null,
              el("th", { scope: "col", text: "Swimlane" }),
              el("th", { scope: "col", text: "Type" }),
              el("th", { scope: "col", text: "Lens" }),
              el("th", { scope: "col", text: "Active Span" }),
              el("th", { scope: "col", text: "Attacks" }),
              el("th", { scope: "col", text: "Action" })
            )
          ),
          el("tbody", null,
            model.lanes.map((lane) =>
              el("tr", null,
                el("td", { text: lane.label }),
                el("td", { text: lane.monogram }),
                el("td", { text: lane.lens }),
                el("td", { text: lane.firstDate ? `${lane.firstDate} → ${lane.lastDate || lane.firstDate}` : "–" }),
                el("td", { class: "mono", text: fmt.format(lane.attackCount || 0) }),
                el("td", null,
                  lane.synthetic
                    ? el("span", { class: "card-note", text: "Anonymous" })
                    : el("button", {
                        type: "button",
                        class: "btn btn-ghost btn-sm",
                        text: "Inspect",
                        onclick: () => store.setInspector({ kind: lane.kind, id: lane.id, label: lane.label }),
                      })
                )
              )
            )
          )
        )
      ),
      model.arcs.length
        ? el("div", { class: "table-wrap" },
            el("table", { class: "data" },
              el("caption", { class: "sr-only", text: "Plotted TimeArcs causal arcs" }),
              el("thead", null,
                el("tr", null,
                  el("th", { scope: "col", text: "From" }),
                  el("th", { scope: "col", text: "Predicate" }),
                  el("th", { scope: "col", text: "To" }),
                  el("th", { scope: "col", text: "Window" }),
                  el("th", { scope: "col", text: "Evidence" }),
                  el("th", { scope: "col", text: "Action" })
                )
              ),
              el("tbody", null,
                model.arcs.map((arc) => {
                  const gs = gradeStyle(arc.grade);
                  const fromLane = laneById.get(arc.fromLaneId);
                  const toLane = laneById.get(arc.toLaneId);
                  const hasSyntheticEndpoint = arc.fromEntityId === null || arc.toEntityId === null;
                  const winTxt = `${arc.fromDate || "–"} → ${arc.toDate || "–"}${arc.lagDays != null ? ` (${_formatLagShort(arc.lagDays)})` : ""}`;
                  return el("tr", null,
                    el("td", { text: fromLane ? fromLane.label : (arc.fromEntityId || "–") }),
                    el("td", { text: arc.predicate }),
                    el("td", { text: toLane ? toLane.label : (arc.toEntityId || "–") }),
                    el("td", { class: "mono", text: winTxt }),
                    el("td", { text: `${gs.glyph} ${gs.label}` }),
                    el("td", null,
                      hasSyntheticEndpoint
                        ? el("span", { class: "card-note", text: "Anonymous link" })
                        : el("button", {
                            type: "button",
                            class: "btn btn-ghost btn-sm",
                            text: "Inspect",
                            onclick: () => store.setInspector({
                              kind: "edge",
                              from: arc.fromEntityId,
                              to: arc.toEntityId,
                              predicate: arc.predicate,
                              grade: arc.grade,
                              label: arc.label,
                              claims: arc.claims || [],
                            }),
                          })
                    )
                  );
                })
              )
            )
          )
        : null
    );
  }

  function _renderTimeArcsSection(index, data, filteredRows, store, onUpdate) {
    const st = store.getState();
    const model = buildTimeArcsModel(index, data, {
      rows: filteredRows,
      focus: _state.timearcsFocus,
      showInferred: st.showInferred,
      anchorDate: index.anchor,
      maxLanes: 18,
    });

    const seedableIds = model.lanes
      .filter((l) => !l.synthetic && l.id)
      .map((l) => l.id)
      .slice(0, 12);

    const setFocus = (nextFocus) => {
      const norm = TIMEARCS_FOCUS_KEYS.includes(nextFocus) ? nextFocus : "all";
      if (_state.timearcsFocus === norm) return;
      _pushUndo();
      _state.timearcsFocus = norm;
      onUpdate();
    };

    const focusSwitch = el("div", {
      class: "timearcs-focus-switch segmented",
      role: "group",
      "aria-label": "TimeArcs focus lens",
    }, TIMEARCS_FOCUS_SPECS.map((spec) => {
      const active = _state.timearcsFocus === spec.key;
      return el("button", {
        type: "button",
        class: `timearcs-focus-btn${active ? " is-active" : ""}`,
        "data-focus": spec.key,
        "aria-pressed": String(active),
        text: spec.label,
        onclick: () => setFocus(spec.key),
      });
    }));

    const csvBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm timearcs-csv-btn",
      text: "CSV",
      onclick: () => Viz.downloadCsv("timearcs.csv", _buildTimeArcsCsv(model)),
    });

    const sendCanvasBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm timearcs-send-canvas-btn",
      disabled: seedableIds.length === 0,
      text: "Send Swimlanes to Card Canvas →",
      onclick: () => {
        if (!seedableIds.length) return;
        _pushUndo();
        _state.seedIds = [...seedableIds];
        _state.expandedIds = [];
        _state.collapsedIds = [];
        _state.combos = [];
        _state.layoutPos = {};
        _state.subMode = "focal";
        onUpdate();
      },
    });

    const controls = el("div", { class: "timearcs-controls card" },
      el("div", { class: "timearcs-controls-row" },
        focusSwitch,
        el("div", { class: "timearcs-actions" }, csvBtn, sendCanvasBtn)
      ),
      el("div", { class: "timearcs-summary-row" },
        el("span", { class: "badge mono", text: `${model.startDate.slice(0, 4)}–${model.endDate.slice(0, 4)}` }),
        el("span", { class: "badge mono", text: `${model.counts.totalLanes} lanes · ${model.counts.totalArcs} arcs` }),
        el("span", { class: "badge mono", text: `${model.counts.statedArcs} stated · ◇ ${model.counts.inferredArcs} inferred` }),
        el("span", { class: "card-note", text: "Hover or focus a swimlane to spotlight its causal arcs. Dashed ◇ arcs are rule-inferred leads." })
      )
    );

    let body;
    if (model.needsInferred) {
      body = el("div", { class: "timearcs-inferred-prompt card empty-state" },
        el("h3", { text: "Inferred Leads Required for Leak-Site → Regulator Lag" }),
        el("p", {
          class: "card-note",
          text: "later_reported links connect ransomware leak-site claims to subsequent regulator breach reports by rule rather than direct source statement. They are hidden by default so inferred leads are never mixed with stated evidence.",
        }),
        el("button", {
          type: "button",
          class: "btn btn-primary btn-sm timearcs-enable-inferred-btn",
          text: "Enable Inferred Leads (◇)",
          onclick: () => {
            store.setShowInferred(true);
            if (typeof onUpdate === "function") onUpdate();
          },
        })
      );
    } else if (!model.lanes.length) {
      body = el("div", { class: "timearcs-empty card empty-state" },
        el("h3", { text: "No swimlanes match this lens and scope" }),
        el("p", { class: "card-note", text: "Try switching the TimeArcs focus lens or widening the global filters." })
      );
    } else {
      body = el("div", { class: "timearcs-body" },
        el("div", { class: "timearcs-chart-card card" },
          _renderTimeArcsSvg(model, store)
        ),
        _renderTimeArcsTableFallback(model, store)
      );
    }

    return el("section", { class: "timearcs-shell", "aria-label": "TimeArcs temporal-causal swimlanes" },
      controls,
      body
    );
  }

  // ------------------------------------------------------------------ Render Graph Mode

  const _handoffByStore = new WeakMap();

  function _getHandoffState(store) {
    let hs = _handoffByStore.get(store);
    if (!hs) {
      hs = { focus: null, subview: null, path: null, pathFrom: null, pathTo: null };
      _handoffByStore.set(store, hs);
    }
    return hs;
  }

  function renderGraph(container, ctx) {
    if (!container || !ctx) return;
    _lastMount = { container, ctx };
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const st = store.getState();
    const filteredRows = store.filterRows();
    const hs = _getHandoffState(store);

    // Honor handoffs from pulse-inspector.js, defend.js & explore.html only when they change
    const incomingFocus = (st.extra && st.extra.focus) || null;
    if (incomingFocus && incomingFocus !== hs.focus) {
      hs.focus = incomingFocus;
      _state.seedIds = [incomingFocus];
      _state.expandedIds = [incomingFocus];
      _state.collapsedIds = [];
      _state.combos = [];
      _state.layoutPos = {};
      _state.subMode = "focal";
    }
    if (st.subview && st.subview !== hs.subview) {
      hs.subview = st.subview;
      if (st.subview === "paths") {
        _state.subMode = "paths";
      } else if (st.subview === "timearcs") {
        _state.subMode = "timearcs";
      } else if (st.subview === "neighborhood") {
        _state.subMode = "focal";
      } else if (st.subview === "layers" || st.subview === "force" || st.subview === "matrix") {
        _state.layout = st.subview;
        _state.subMode = "focal";
      }
    }
    const incomingPath = (st.extra && st.extra.path) ? String(st.extra.path) : null;
    if (incomingPath && incomingPath !== hs.path) {
      hs.path = incomingPath;
      const sep = incomingPath.includes("|") ? "|" : (incomingPath.includes("->") ? "->" : null);
      if (sep) {
        const [pFrom, pTo] = incomingPath.split(sep).map((s) => s.trim());
        if (pFrom) _state.pathFrom = pFrom;
        if (pTo) _state.pathTo = pTo;
      }
      _state.subMode = "paths";
    }
    const incomingPathFrom = (st.extra && st.extra.pathFrom) || null;
    if (incomingPathFrom && incomingPathFrom !== hs.pathFrom) {
      hs.pathFrom = incomingPathFrom;
      _state.pathFrom = incomingPathFrom;
      _state.subMode = "paths";
    }
    const incomingPathTo = (st.extra && st.extra.pathTo) || null;
    if (incomingPathTo && incomingPathTo !== hs.pathTo) {
      hs.pathTo = incomingPathTo;
      _state.pathTo = incomingPathTo;
      _state.subMode = "paths";
    }

    const index = buildGraphIndex(data, { rows: filteredRows, showInferred: st.showInferred });
    if (!_state.seedIds.length || !_state.seedIds.some((id) => index.nodes.has(id))) {
      _state.seedIds = pickDefaultSeeds(index);
      _state.expandedIds = [..._state.seedIds];
    }

    const header = el("div", { class: "section-header" },
      el("h2", { text: "Graph" }),
      el("p", { class: "section-sub", text: "Knowledge Card neighborhood explorer, Pathfinder ranked multi-hop pathways & TimeArcs (2020–2026) swimlanes. Edges encode certainty via stroke pattern (solid = confirmed/attributed, dotted = claimed/speculative, dashed ◇ = inferred)." })
    );

    const modeSpecs = [
      { key: "focal", label: "Focal Neighborhood" },
      { key: "paths", label: "Connect A → B" },
      { key: "timearcs", label: "TimeArcs (2020–2026)" },
    ];
    const activateMode = (nextMode) => {
      if (_state.subMode === nextMode) return;
      _pushUndo();
      _state.subMode = nextMode;
      renderGraph(container, ctx);
    };
    const modeButtons = modeSpecs.map((ms) => {
      const selected = _state.subMode === ms.key;
      return el("button", {
        type: "button",
        role: "tab",
        id: `net-mode-tab-${ms.key}`,
        class: `net-mode-btn${selected ? " is-active" : ""}`,
        "aria-selected": String(selected),
        "aria-controls": `net-mode-panel-${ms.key}`,
        tabindex: selected ? "0" : "-1",
        "data-submode": ms.key,
        text: ms.label,
        onclick: () => activateMode(ms.key),
      });
    });
    _wireTablistKeys(modeButtons, (idx) => activateMode(modeSpecs[idx].key));
    const modeSwitcher = el("div", { class: "net-mode-switch segmented", role: "tablist", "aria-label": "Graph view mode" }, modeButtons);

    if (_state.subMode === "paths") {
      const pathToolbar = el("div", { class: "net-toolbar", role: "toolbar", "aria-label": "Graph controls" },
        modeSwitcher,
        el("div", { class: "net-toolbar-group" },
          el("span", { class: "net-counter badge mono", text: `${index.counts.totalNodes} indexed · ${index.counts.totalEdges} edges` }),
          el("button", { type: "button", class: "btn btn-ghost btn-sm net-undo", disabled: _undoStack.length === 0, text: "Undo", onclick: () => undoGraph() }),
          el("button", { type: "button", class: "btn btn-ghost btn-sm net-redo", disabled: _redoStack.length === 0, text: "Redo", onclick: () => redoGraph() })
        )
      );
      const pathsPanel = el("div", {
        id: "net-mode-panel-paths",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-paths",
      }, _renderPathsSection(index, store, () => renderGraph(container, ctx)));
      const hiddenFocalPanel = el("div", {
        id: "net-mode-panel-focal",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-focal",
        hidden: true,
      });
      const hiddenTimeArcsPanel = el("div", {
        id: "net-mode-panel-timearcs",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-timearcs",
        hidden: true,
      });
      container.replaceChildren(
        el("div", { class: "net-shell" },
          header,
          pathToolbar,
          hiddenFocalPanel,
          pathsPanel,
          hiddenTimeArcsPanel
        )
      );
      return;
    }

    if (_state.subMode === "timearcs") {
      const taToolbar = el("div", { class: "net-toolbar", role: "toolbar", "aria-label": "Graph controls" },
        modeSwitcher,
        el("div", { class: "net-toolbar-group" },
          el("span", { class: "net-counter badge mono", text: `${index.counts.totalNodes} indexed · ${index.counts.totalEdges} edges` }),
          el("button", { type: "button", class: "btn btn-ghost btn-sm net-undo", disabled: _undoStack.length === 0, text: "Undo", onclick: () => undoGraph() }),
          el("button", { type: "button", class: "btn btn-ghost btn-sm net-redo", disabled: _redoStack.length === 0, text: "Redo", onclick: () => redoGraph() })
        )
      );
      const hiddenFocalPanel = el("div", {
        id: "net-mode-panel-focal",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-focal",
        hidden: true,
      });
      const hiddenPathsPanel = el("div", {
        id: "net-mode-panel-paths",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-paths",
        hidden: true,
      });
      const timearcsPanel = el("div", {
        id: "net-mode-panel-timearcs",
        role: "tabpanel",
        "aria-labelledby": "net-mode-tab-timearcs",
      }, _renderTimeArcsSection(index, data, filteredRows, store, () => renderGraph(container, ctx)));
      container.replaceChildren(
        el("div", { class: "net-shell" },
          header,
          taToolbar,
          hiddenFocalPanel,
          hiddenPathsPanel,
          timearcsPanel
        )
      );
      return;
    }

    const subgraph = buildFocalSubgraph(index, {
      seedIds: _state.seedIds,
      expandedIds: _state.expandedIds,
      collapsedIds: _state.collapsedIds,
      groupByType: _state.groupByType,
      hiddenFamilies: _state.hiddenFamilies,
      hiddenGrades: _state.hiddenGrades,
      query: _state.query,
      maxNodes: DEFAULT_MAX_NODES,
    });

    // Compute effective visible Combo Supernodes without mutating _state.combos destructively
    const hiddenFamSet = new Set(_state.hiddenFamilies || []);
    const hiddenGradeSet = new Set(_state.hiddenGrades || []);
    const _effectiveCombo = (c) => {
      if (!c || !Array.isArray(c.memberIds) || !c.memberIds.length) return null;
      const parentNode = index.nodes.get(c.parentId);
      if (!parentNode || hiddenFamSet.has(parentNode.family)) return null;
      const dir = c.direction === "rev" ? "rev" : "fwd";
      const adjByNeighbor = new Map();
      for (const entry of index.adj.get(c.parentId) || []) {
        if (!entry || !entry.edge) continue;
        if (entry.edge.predicate !== c.predicate) continue;
        const eDir = entry.direction === "rev" ? "rev" : "fwd";
        if (eDir !== dir) continue;
        adjByNeighbor.set(entry.neighbor, entry.edge);
      }
      const visibleIds = [];
      const visibleGrades = {};
      for (const mid of c.memberIds) {
        const nb = index.nodes.get(mid);
        if (!nb || hiddenFamSet.has(nb.family)) continue;
        const adjEdge = adjByNeighbor.get(mid);
        if (!adjEdge) continue;
        const g = String(adjEdge.grade || (c.memberGrades && c.memberGrades[mid]) || "claimed").toLowerCase();
        if (!st.showInferred && g === "inferred") continue;
        if (hiddenGradeSet.has(gradeStyle(g).style)) continue;
        visibleIds.push(mid);
        visibleGrades[mid] = g;
      }
      if (!visibleIds.length) return null;
      const gc = _recomputeGradeCounts(visibleIds, visibleGrades);
      const statedCount = gc.confirmed + gc.attributed + gc.claimed + gc.speculative;
      const inferredCount = gc.inferred;
      let edgeGrade;
      if (inferredCount > 0 && statedCount === 0) edgeGrade = "inferred";
      else if (gc.confirmed > 0) edgeGrade = "confirmed";
      else if (gc.attributed > 0) edgeGrade = "attributed";
      else if (gc.claimed > 0) edgeGrade = "claimed";
      else edgeGrade = "speculative";
      const edgeGs = gradeStyle(edgeGrade);
      return Object.assign({}, c, {
        label: `${visibleIds.length} ${_kindPlural(c.neighborKind)}`,
        memberIds: visibleIds,
        memberGrades: visibleGrades,
        gradeCounts: gc,
        edgeGrade: edgeGs.grade,
        edgeGradeStyle: edgeGs.style,
        edgeInferred: edgeGs.grade === "inferred",
        statedCount,
        inferredCount,
      });
    };
    const activeCombos = _state.combos.map(_effectiveCombo).filter(Boolean);
    if (activeCombos.length && !_state.groupByType) {
      const seedSetNow = new Set(_state.seedIds);
      const hiddenByCombo = new Set();
      for (const c of activeCombos) {
        for (const mid of c.memberIds) {
          if (!seedSetNow.has(mid)) hiddenByCombo.add(mid);
        }
      }
      subgraph.nodes = subgraph.nodes.filter((n) => !hiddenByCombo.has(n.id));
      const keptNodeIds = new Set(subgraph.nodes.map((n) => n.id));
      subgraph.edges = subgraph.edges.filter((e) => keptNodeIds.has(e.from) && keptNodeIds.has(e.to));
      for (const c of activeCombos) {
        if (!keptNodeIds.has(c.parentId)) continue;
        const km = kindMeta(c.neighborKind);
        subgraph.nodes.push({
          id: c.id,
          kind: "combo",
          neighborKind: c.neighborKind,
          family: km.family,
          monogram: "∑",
          label: c.label,
          count: c.memberIds.length,
          parentId: c.parentId,
          predicate: c.predicate,
          direction: c.direction,
          memberIds: c.memberIds,
          gradeCounts: c.gradeCounts,
          topSectors: c.topSectors,
          topCountries: c.topCountries,
          isCombo: true,
          isOverflow: false,
          isCluster: false,
          degree: c.memberIds.length,
          doi: 1.5,
          doiHint: false,
        });
        keptNodeIds.add(c.id);
        const fromId = c.direction === "rev" ? c.id : c.parentId;
        const toId = c.direction === "rev" ? c.parentId : c.id;
        subgraph.edges.push({
          id: `edge:${c.id}`,
          from: fromId,
          to: toId,
          predicate: c.predicate,
          verbFwd: c.verb || c.predicate,
          verbRev: c.verb || c.predicate,
          grade: c.edgeGrade,
          gradeStyle: c.edgeGradeStyle,
          inferred: c.edgeInferred,
          disputed: false,
          isComboEdge: true,
          label: `${c.verb || c.predicate} ${c.label}`,
          claims: [],
          weight: c.memberIds.length,
          statedCount: c.statedCount,
          inferredCount: c.inferredCount,
        });
      }
      // Also drop any +N more overflow node whose hiddenIds are completely covered by an active combo
      const allComboMembers = new Set();
      for (const c of activeCombos) for (const mid of c.memberIds) allComboMembers.add(mid);
      subgraph.nodes = subgraph.nodes.filter((n) => !n.isOverflow || !(n.hiddenIds || []).every((hid) => allComboMembers.has(hid)));
      const afterIds = new Set(subgraph.nodes.map((n) => n.id));
      subgraph.edges = subgraph.edges.filter((e) => afterIds.has(e.from) && afterIds.has(e.to));
    }

    const width = STAGE_WIDTH;
    const colCounts = [0, 0, 0, 0, 0];
    for (const n of subgraph.nodes) {
      const km = kindMeta(n.foldedKind || n.targetKind || n.neighborKind || n.kind);
      colCounts[Math.max(0, Math.min(4, km.col))]++;
    }
    const maxColLen = Math.max(1, ...colCounts);
    const height = _state.layout === "layers"
      ? Math.max(640, (maxColLen - 1) * 168 + 230)
      : Math.max(680, Math.ceil(Math.sqrt(Math.max(1, subgraph.nodes.length))) * 220);
    const tier = zoomTier(_state.zoom);
    const positions = _state.layout === "force"
      ? layoutForceNeighborhood(subgraph.nodes, subgraph.edges, width, height, _state.pinnedPos, _state.layoutPos)
      : layoutCausalLayers(subgraph.nodes, width, height);
    if (_state.layout === "force") {
      const nextLayoutPos = {};
      for (const [id, p] of positions.entries()) {
        nextLayoutPos[id] = { x: p.x, y: p.y };
      }
      _state.layoutPos = nextLayoutPos;
    }

    const layoutSwitcher = el("div", { class: "net-layout-switch segmented", role: "group", "aria-label": "Graph layout" },
      [["layers", "Causal Layers"], ["force", "Force Neighborhood"], ["matrix", "Adjacency Matrix"]].map(([key, label]) =>
        el("button", {
          type: "button",
          class: `net-layout-btn${_state.layout === key ? " is-active" : ""}`,
          "data-layout": key,
          "aria-pressed": String(_state.layout === key),
          text: label,
          onclick: () => {
            _pushUndo();
            _state.layout = key;
            renderGraph(container, ctx);
          },
        })
      )
    );

    const zoomReadout = el("span", { class: "net-zoom-readout mono", text: `${Math.round(_state.zoom * 100)}%` });
    const zoomControls = el("div", { class: "net-zoom-controls", role: "group", "aria-label": "Zoom controls" },
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm net-zoom-out",
        "aria-label": "Zoom out",
        text: "−",
        onclick: () => {
          _state.zoom = Math.max(0.4, Number((_state.zoom - 0.2).toFixed(2)));
          renderGraph(container, ctx);
        },
      }),
      zoomReadout,
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm net-zoom-in",
        "aria-label": "Zoom in",
        text: "+",
        onclick: () => {
          _state.zoom = Math.min(2.4, Number((_state.zoom + 0.2).toFixed(2)));
          renderGraph(container, ctx);
        },
      }),
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm net-zoom-fit",
        text: "Fit",
        onclick: () => {
          _state.zoom = 1;
          _state.panX = 0;
          _state.panY = 0;
          renderGraph(container, ctx);
        },
      }),
      _state.layout === "force"
        ? el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm net-unpin-btn",
            text: "Release Pins",
            onclick: () => {
              _state.pinnedPos = {};
              _state.layoutPos = {};
              renderGraph(container, ctx);
            },
          })
        : null
    );

    const toolbar = el("div", { class: "net-toolbar", role: "toolbar", "aria-label": "Graph controls" },
      modeSwitcher,
      layoutSwitcher,
      el("div", { class: "net-toolbar-group" },
        el("span", { class: "net-counter badge mono", text: `${subgraph.nodes.length} nodes · ${subgraph.edges.length} edges` }),
        zoomControls,
        el("button", {
          type: "button",
          class: `btn btn-sm net-group-toggle${_state.groupByType ? " is-active" : ""}`,
          "aria-pressed": String(_state.groupByType),
          text: _state.groupByType ? "Ungroup Types" : "Group by Type",
          onclick: () => {
            _pushUndo();
            _state.groupByType = !_state.groupByType;
            renderGraph(container, ctx);
          },
        }),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm net-undo",
          disabled: _undoStack.length === 0,
          text: "Undo",
          onclick: () => undoGraph(),
        }),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm net-redo",
          disabled: _redoStack.length === 0,
          text: "Redo",
          onclick: () => redoGraph(),
        })
      )
    );

    // Entity-family & Evidence-grade facet toggle pills
    const facetRow = el("div", { class: "net-facet-bar", role: "group", "aria-label": "Graph facet filters" },
      el("div", { class: "net-facet-group" },
        el("span", { class: "scope-label", text: "Families" }),
        Object.values(FAMILY_META).map((fam) => {
          const active = !_state.hiddenFamilies.includes(fam.key);
          return el("button", {
            type: "button",
            class: `net-facet-pill net-facet-family net-fam-${fam.key}${active ? " is-active" : ""}`,
            "data-family": fam.key,
            "aria-pressed": String(active),
            text: fam.label,
            onclick: () => {
              _pushUndo();
              if (active) _state.hiddenFamilies.push(fam.key);
              else _state.hiddenFamilies = _state.hiddenFamilies.filter((x) => x !== fam.key);
              renderGraph(container, ctx);
            },
          });
        })
      ),
      el("div", { class: "net-facet-group" },
        el("span", { class: "scope-label", text: "Edge grain" }),
        [["solid", "━━ Confirmed / Attributed"], ["dotted", "··· Claimed / Speculative"], ["dashed", "╌╌ ◇ Inferred"]].map(([gsKey, label]) => {
          const active = !_state.hiddenGrades.includes(gsKey);
          return el("button", {
            type: "button",
            class: `net-facet-pill net-facet-grade${active ? " is-active" : ""}`,
            "data-grade-style": gsKey,
            "aria-pressed": String(active),
            text: label,
            onclick: () => {
              _pushUndo();
              if (active) _state.hiddenGrades.push(gsKey);
              else _state.hiddenGrades = _state.hiddenGrades.filter((x) => x !== gsKey);
              renderGraph(container, ctx);
            },
          });
        })
      )
    );

    const warningBanner = subgraph.denseWarning
      ? el("div", { class: "net-density-warning", role: "note" },
          el("span", { text: `Readability budget (${DEFAULT_MAX_NODES} nodes) reached — ${subgraph.overflowCount} extra neighbor${subgraph.overflowCount === 1 ? "" : "s"} folded into +N more nodes.` }),
          el("div", { class: "net-density-actions" },
            el("button", {
              type: "button",
              class: "btn btn-sm",
              text: "Group by Type",
              onclick: () => {
                _pushUndo();
                _state.groupByType = true;
                renderGraph(container, ctx);
              },
            }),
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm",
              text: "Switch to Adjacency Matrix",
              onclick: () => {
                _pushUndo();
                _state.layout = "matrix";
                renderGraph(container, ctx);
              },
            })
          )
        )
      : null;

    let canvasSection;
    if (_state.layout === "matrix") {
      const entityNodes = subgraph.nodes.filter((n) => !n.isOverflow && !n.isCluster);
      const mNodes = entityNodes.slice(0, 24);
      const mRows = mNodes.map((n) => ({ key: n.id, label: `[${n.monogram}] ${_shortLabel(n.label, 18)}` }));
      const mCols = mNodes.map((n) => ({ key: n.id, label: _shortLabel(n.label, 12) }));
      const edgeLookup = new Map();
      const values = {};
      for (const r of mRows) values[r.key] = {};
      for (const e of subgraph.edges) {
        if (values[e.from] && mCols.some((c) => c.key === e.to)) {
          values[e.from][e.to] = (values[e.from][e.to] || 0) + (e.weight || 1);
          edgeLookup.set(`${e.from}|${e.to}`, e);
        }
        if (values[e.to] && mCols.some((c) => c.key === e.from)) {
          values[e.to][e.from] = (values[e.to][e.from] || 0) + (e.weight || 1);
          edgeLookup.set(`${e.to}|${e.from}`, e);
        }
      }
      const mWrap = el("div", { class: "net-matrix-wrap card", "data-layout": "matrix" });
      matrix(mWrap, {
        title: "Active Subgraph Adjacency Matrix",
        note: "– indicates no observed edge (unscored ≠ 0). Click a populated cell to open its relationship dossier.",
        rowLabel: "Entity",
        rows: mRows,
        cols: mCols,
        values,
        csvFilename: "graph-adjacency.csv",
        onCellClick: (rk, ck) => {
          const edge = edgeLookup.get(`${rk}|${ck}`);
          if (edge) {
            store.setInspector({
              kind: "edge",
              from: edge.from,
              to: edge.to,
              predicate: edge.predicate,
              grade: edge.grade,
              label: edge.label,
              claims: edge.claims || [],
            });
          }
        },
      });
      canvasSection = mWrap;
    } else {
      const svg = svgEl("svg", {
        class: "net-svg",
        width: String(width),
        height: String(height),
        viewBox: `0 0 ${width} ${height}`,
        role: "img",
        "aria-label": `Graph showing ${subgraph.nodes.length} nodes and ${subgraph.edges.length} edges`,
      });

      const viewportG = svgEl("g", { class: "net-viewport" });

      // Column headers in Causal Layers mode
      if (_state.layout === "layers") {
        const layerLabels = ["Adversary / Campaign", "Intrusion / Context", "Exposure / Weak Point", "Behaviour / Arsenal", "Defence"];
        const padX = Math.min(124, Math.max(108, Math.round(width * 0.096)));
        const colStep = (width - padX * 2) / 4;
        const headerG = svgEl("g", { class: "net-layer-headers", "aria-hidden": "true" });
        layerLabels.forEach((lbl, idx) => {
          headerG.appendChild(svgEl("text", {
            x: String(padX + idx * colStep),
            y: "28",
            "text-anchor": "middle",
            "font-size": "12",
            class: "net-layer-title",
            text: lbl,
          }));
        });
        viewportG.appendChild(headerG);
      }

      const edgeDomByNode = new Map();
      const nodeDomById = new Map();
      const neighborsById = new Map();
      for (const n of subgraph.nodes) {
        edgeDomByNode.set(n.id, []);
        neighborsById.set(n.id, new Set([n.id]));
      }

      const claimPillsMeta = [];
      const edgeLayer = svgEl("g", { class: "net-edges" });
      for (const edge of subgraph.edges) {
        const p1 = positions.get(edge.from);
        const p2 = positions.get(edge.to);
        if (!p1 || !p2) continue;
        const gs = gradeStyle(edge.grade);
        const geom = _edgePathData(p1, p2, _state.layout);
        const edgeGroup = svgEl("g", { class: "net-edge-group" });
        const openEdge = (evt) => {
          if (evt && evt.stopPropagation) evt.stopPropagation();
          if (edge.isOverflowEdge || edge.isComboEdge) return;
          store.setInspector({
            kind: "edge",
            from: edge.from,
            to: edge.to,
            predicate: edge.predicate,
            grade: edge.grade,
            label: edge.label,
            claims: edge.claims || [],
          });
        };
        const pathEl = svgEl("path", {
          class: `net-edge net-edge-${gs.style}${edge.disputed ? " is-disputed" : ""}${edge.isOverflowEdge ? " is-overflow-edge" : ""}`,
          d: geom.d,
          fill: "none",
          "stroke-dasharray": gs.dasharray,
          "data-edge-id": edge.id,
          "data-grade": edge.grade,
          "data-grade-style": gs.style,
          "data-from": edge.from,
          "data-to": edge.to,
          role: "button",
          tabindex: "0",
          "aria-label": `${edge.label} (${gs.label}${edge.disputed ? ", disputed" : ""})`,
          onclick: openEdge,
          onkeydown: _onActivateKey(openEdge),
        });
        edgeGroup.appendChild(pathEl);

        if (!edge.isOverflowEdge && (tier === "mid" || tier === "high" || edge.inferred || edge.disputed)) {
          const badgeText = [
            CKG.gradeGlyph(edge.grade),
            edge.disputed ? "!" : "",
            tier === "high" ? (edge.verbFwd || edge.predicate) : "",
          ].filter(Boolean).join(" ");
          if (badgeText) {
            edgeGroup.appendChild(svgEl("text", {
              x: String(geom.mx),
              y: String(geom.my - 4),
              "text-anchor": "middle",
              "font-size": "12",
              "aria-hidden": "true",
              class: `net-edge-badge${edge.disputed ? " is-disputed" : ""}`,
              text: badgeText,
            }));
          }
        }
        if (!edge.isOverflowEdge && !edge.isComboEdge) {
          claimPillsMeta.push({ edge, geom, gs, openEdge });
        }
        edgeLayer.appendChild(edgeGroup);

        if (edgeDomByNode.has(edge.from)) edgeDomByNode.get(edge.from).push(edgeGroup);
        if (edgeDomByNode.has(edge.to)) edgeDomByNode.get(edge.to).push(edgeGroup);
        if (neighborsById.has(edge.from)) neighborsById.get(edge.from).add(edge.to);
        if (neighborsById.has(edge.to)) neighborsById.get(edge.to).add(edge.from);
      }
      viewportG.appendChild(edgeLayer);
      svg.appendChild(viewportG);

      const marqueeRect = svgEl("rect", { class: "net-marquee", hidden: true });
      svg.appendChild(marqueeRect);

      const applySpotlight = (nodeId) => {
        const pills = cardLayer ? [...cardLayer.querySelectorAll(".net-claim-pill")] : [];
        if (!nodeId) {
          for (const nd of nodeDomById.values()) nd.classList.remove("is-dimmed", "is-spotlight");
          for (const list of edgeDomByNode.values()) {
            for (const eg of list) eg.classList.remove("is-dimmed", "is-spotlight");
          }
          for (const pl of pills) pl.classList.remove("is-spotlight");
          return;
        }
        const keep = neighborsById.get(nodeId) || new Set([nodeId]);
        for (const [id, nd] of nodeDomById.entries()) {
          nd.classList.toggle("is-spotlight", keep.has(id));
          nd.classList.toggle("is-dimmed", !keep.has(id));
        }
        const activeEdges = new Set(edgeDomByNode.get(nodeId) || []);
        const activeEdgeIds = new Set();
        for (const list of edgeDomByNode.values()) {
          for (const eg of list) {
            const on = activeEdges.has(eg);
            eg.classList.toggle("is-spotlight", on);
            eg.classList.toggle("is-dimmed", !on);
            if (on) {
              const ln = eg.querySelector && eg.querySelector("[data-edge-id]");
              if (ln) activeEdgeIds.add(ln.getAttribute("data-edge-id"));
            }
          }
        }
        for (const pl of pills) {
          pl.classList.toggle("is-spotlight", activeEdgeIds.has(pl.getAttribute("data-edge-id")));
        }
      };

      const selectedSet = new Set(_state.selectedIds);
      const includedIdList = subgraph.nodes.filter((n) => !n.isOverflow && !n.isCluster && !n.isCombo).map((n) => n.id);
      const dict = (data && data.dict) || {};
      const cardLayer = el("div", { class: "net-card-layer" });

      let openPopoverEl = null;
      for (const node of subgraph.nodes) {
        const p = positions.get(node.id);
        if (!p) continue;
        const isExpanded = _state.expandedIds.includes(node.id) && !_state.collapsedIds.includes(node.id);
        const isSelected = selectedSet.has(node.id);
        const isCombo = Boolean(node.isCombo);
        const isSummary = Boolean(node.isOverflow || node.isCluster || isCombo);
        const activateNode = (evt) => {
          if (evt && evt.stopPropagation) evt.stopPropagation();
          if (node.isOverflow) {
            _pushUndo();
            if (!_state.expandedIds.includes(node.parentId)) _state.expandedIds.push(node.parentId);
            const addBatch = (node.hiddenIds || []).slice(0, 6);
            _state.seedIds = [...new Set(_state.seedIds.concat(addBatch))];
            renderGraph(container, ctx);
            return;
          }
          if (node.isCluster) {
            _pushUndo();
            _state.groupByType = false;
            renderGraph(container, ctx);
            return;
          }
          if (evt && evt.shiftKey) {
            const cur = new Set(_state.selectedIds);
            if (cur.has(node.id)) cur.delete(node.id);
            else cur.add(node.id);
            _state.selectedIds = [...cur];
            renderGraph(container, ctx);
            return;
          }
          _state.selectedIds = [node.id];
          if (!isCombo) {
            store.setInspector({ kind: node.kind, id: node.id, label: node.label });
          }
          renderGraph(container, ctx);
        };

        const km = kindMeta(node.kind);
        const { chips, extras } = isSummary ? { chips: [], extras: [] } : _buildCardChips(node, dict);
        const badges = isCombo
          ? [_chip(`${node.count || 0}`, "mono is-combo-count")]
          : _buildCardBadges(node);

        const cardEl = el("div", {
          class: `net-node net-card net-fam-${node.family}${node.isSeed ? " is-seed" : ""}${node.isOverflow ? " is-overflow" : ""}${node.isCluster ? " is-cluster" : ""}${isCombo ? " is-combo" : ""}${isSelected ? " is-selected" : ""}${p.pinned ? " is-pinned" : ""}`,
          style: `left: ${Math.round(p.x - CARD_W / 2)}px; top: ${Math.round(p.y - CARD_H / 2)}px; width: ${CARD_W}px;`,
          "data-node-id": node.id,
          "data-kind": node.kind,
          "data-family": node.family,
          "data-doi-hint": node.doiHint ? "true" : "false",
          "data-selected": isSelected ? "true" : "false",
          role: "button",
          tabindex: "0",
          "aria-label": `${node.label} (${node.kind})${isSelected ? ", selected" : ""}`,
          onmouseenter: () => applySpotlight(node.id),
          onmouseleave: () => applySpotlight(null),
          onfocus: () => applySpotlight(node.id),
          onblur: () => applySpotlight(null),
          onmousedown: _state.layout === "force" && !isSummary
            ? (evt) => {
                if (!evt || evt.shiftKey) return;
                if (evt.stopPropagation) evt.stopPropagation();
                const startX = evt.clientX || 0;
                const startY = evt.clientY || 0;
                const origX = p.x;
                const origY = p.y;
                let moved = false;
                const onMove = (me) => {
                  const dx = ((me.clientX || 0) - startX) / Math.max(0.4, _state.zoom);
                  const dy = ((me.clientY || 0) - startY) / Math.max(0.4, _state.zoom);
                  if (Math.abs(dx) > 2 || Math.abs(dy) > 2) moved = true;
                  const nx = Math.max(CARD_W / 2 + 8, Math.min(width - CARD_W / 2 - 8, Math.round(origX + dx)));
                  const ny = Math.max(CARD_H / 2 + 8, Math.min(height - CARD_H / 2 - 8, Math.round(origY + dy)));
                  _state.pinnedPos[node.id] = { x: nx, y: ny };
                  cardEl.setAttribute("style", `left: ${Math.round(nx - CARD_W / 2)}px; top: ${Math.round(ny - CARD_H / 2)}px; width: ${CARD_W}px;`);
                };
                const onUp = () => {
                  if (typeof root.removeEventListener === "function") {
                    root.removeEventListener("mousemove", onMove);
                    root.removeEventListener("mouseup", onUp);
                  }
                  if (moved) renderGraph(container, ctx);
                };
                if (typeof root.addEventListener === "function") {
                  root.addEventListener("mousemove", onMove);
                  root.addEventListener("mouseup", onUp);
                }
              }
            : null,
          onclick: activateNode,
          onkeydown: _onActivateKey(activateNode),
        });

        cardEl.appendChild(el("span", { class: "net-card-stripe", "aria-hidden": "true" }));
        cardEl.appendChild(el("div", { class: "net-card-head" },
          el("span", { class: "net-card-mono mono", text: node.monogram }),
          el("span", { class: "net-card-kind", text: km.label }),
          badges.length ? el("span", { class: "net-card-badges" }, badges) : null
        ));
        cardEl.appendChild(el("div", { class: "net-card-title", text: node.label }));

        if (isCombo) {
          const gc = node.gradeCounts || _emptyGradeCounts();
          const totalG = Math.max(1, Object.values(gc).reduce((a, b) => a + (b || 0), 0));
          const gradeSummary = ["confirmed", "attributed", "claimed", "speculative", "inferred"]
            .filter((g) => gc[g] > 0)
            .map((g) => `${gc[g]} ${g}`)
            .join(", ");
          const barSegs = ["confirmed", "attributed", "claimed", "speculative", "inferred"]
            .filter((g) => gc[g] > 0)
            .map((g) => el("span", {
              class: `net-combo-seg is-${g}`,
              style: `width: ${Math.max(4, Math.round((gc[g] / totalG) * 100))}%`,
              title: `${gc[g]} ${g}`,
            }));
          cardEl.appendChild(el("div", {
            class: "net-combo-bar",
            role: "img",
            "aria-label": `Evidence distribution: ${gradeSummary || "none"}`,
          }, barSegs));

          const comboChips = [];
          for (const sec of (node.topSectors || []).slice(0, 2)) {
            comboChips.push(_chip(sec.label));
          }
          for (const cty of (node.topCountries || []).slice(0, 2)) {
            comboChips.push(_chip(cty.id, "mono"));
          }
          if (comboChips.length) {
            cardEl.appendChild(el("div", { class: "net-card-chips" }, comboChips));
          }
          cardEl.appendChild(el("div", { class: "net-card-foot net-combo-foot" },
            el("button", {
              type: "button",
              class: "net-combo-unpack",
              "data-combo-id": node.id,
              text: node.count <= 5 ? `Unpack all (${node.count})` : "Unpack top 5",
              onclick: (evt) => {
                if (evt && evt.stopPropagation) evt.stopPropagation();
                unpackComboSupernode(node.id, 5);
              },
              onkeydown: _onActivateKey(() => unpackComboSupernode(node.id, 5)),
            }),
            el("button", {
              type: "button",
              class: "net-combo-dissolve",
              "data-combo-id": node.id,
              text: "Dissolve",
              onclick: (evt) => {
                if (evt && evt.stopPropagation) evt.stopPropagation();
                _dissolveComboSupernode(node.id);
              },
              onkeydown: _onActivateKey(() => _dissolveComboSupernode(node.id)),
            })
          ));
        } else if (isSummary) {
          cardEl.appendChild(el("div", { class: "net-card-chips" },
            _chip(`${node.count || 0} item${node.count === 1 ? "" : "s"}`, "mono")
          ));
        } else {
          if (chips.length || extras.length) {
            cardEl.appendChild(el("div", { class: "net-card-chips" },
              chips,
              extras.length ? el("span", { class: "net-card-extra" }, extras) : null
            ));
          }
          const footChildren = [];
          if (node.hasHiddenNeighbors || isExpanded) {
            const toggleExpand = (evt) => {
              if (evt && evt.stopPropagation) evt.stopPropagation();
              _pushUndo();
              if (isExpanded) {
                _state.expandedIds = _state.expandedIds.filter((x) => x !== node.id);
                if (!_state.collapsedIds.includes(node.id)) _state.collapsedIds.push(node.id);
              } else {
                _state.collapsedIds = _state.collapsedIds.filter((x) => x !== node.id);
                if (!_state.expandedIds.includes(node.id)) _state.expandedIds.push(node.id);
              }
              renderGraph(container, ctx);
            };
            footChildren.push(el("button", {
              type: "button",
              class: "net-node-expand",
              "data-node-id": node.id,
              "aria-label": isExpanded ? `Collapse ${node.label}` : `Expand ${node.label}`,
              text: isExpanded ? "−" : "+",
              onclick: toggleExpand,
              onkeydown: _onActivateKey(toggleExpand),
            }));
          }
          const nodePorts = getPredicatePorts(index, node.id, {
            hiddenFamilies: _state.hiddenFamilies,
            hiddenGrades: _state.hiddenGrades,
            includedIds: includedIdList,
          });
          const portOpen = _state.openPortNodeId === node.id;
          const togglePort = (evt) => {
            if (evt && evt.stopPropagation) evt.stopPropagation();
            _state.openPortNodeId = portOpen ? null : node.id;
            _state.openPortFacetKey = null;
            _state.openPortSearch = "";
            if (!portOpen) _state.openClaimEdgeId = null;
            renderGraph(container, ctx);
          };
          footChildren.push(el("button", {
            type: "button",
            class: `net-port-trigger${portOpen ? " is-active" : ""}`,
            "data-node-id": node.id,
            "aria-haspopup": "dialog",
            "aria-expanded": String(portOpen),
            text: `+ Links (${nodePorts.length})`,
            onclick: togglePort,
            onkeydown: _onActivateKey(togglePort),
          }));
          cardEl.appendChild(el("div", { class: "net-card-foot" }, footChildren));

          if (portOpen) {
            openPopoverEl = _renderPortPopover(
              node,
              p,
              index,
              {
                hiddenFamilies: _state.hiddenFamilies,
                hiddenGrades: _state.hiddenGrades,
                includedIds: includedIdList,
                onRerender: () => renderGraph(container, ctx),
              },
              () => {
                _pendingRestoreFocus = { type: "port", nodeId: node.id };
                _clearOpenPopovers();
                renderGraph(container, ctx);
              },
              (idsToAdd) => {
                if (!idsToAdd || !idsToAdd.length) return;
                _pushUndo();
                _state.seedIds = [...new Set(_state.seedIds.concat(idsToAdd))];
                _clearOpenPopovers();
                renderGraph(container, ctx);
              },
              (facet) => {
                const combo = createComboSupernode(index, node.id, facet.predicate, facet.direction, facet.neighborKind, {
                  rows: filteredRows,
                  dict,
                }, {
                  hiddenFamilies: _state.hiddenFamilies,
                  hiddenGrades: _state.hiddenGrades,
                });
                if (!combo) return;
                _pushUndo();
                _state.combos = _state.combos.filter((c) => c.id !== combo.id).concat(combo);
                // Ensure members aren't pinned as individual seeds while grouping them
                const memberSet = new Set(combo.memberIds);
                _state.seedIds = _state.seedIds.filter((id) => id === node.id || !memberSet.has(id));
                _clearOpenPopovers();
                renderGraph(container, ctx);
              },
              width,
              height
            );
          }
        }

        cardLayer.appendChild(cardEl);
        nodeDomById.set(node.id, cardEl);
      }

      // Render clickable HTML Claim Pills at cubic-bezier edge midpoints
      let openQuickCardEl = null;
      const densePills = claimPillsMeta.length > 16;
      for (const item of claimPillsMeta) {
        const { edge, geom, gs, openEdge } = item;
        const count = Number.isFinite(edge.weight) && edge.weight > 0
          ? edge.weight
          : Math.max(1, (edge.claims || []).length);
        const pillText = `${gs.glyph} ${edge.verbFwd || edge.predicate} · ${count}${edge.disputed ? " ⚡ disputed" : ""}`;
        const isQcOpen = _state.openClaimEdgeId === edge.id;
        const isHighSignal = edge.disputed || edge.inferred || isQcOpen || selectedSet.has(edge.from) || selectedSet.has(edge.to);
        const passiveDense = densePills && !isHighSignal;
        const toggleClaimCard = (evt) => {
          if (evt && evt.stopPropagation) evt.stopPropagation();
          _state.openClaimEdgeId = isQcOpen ? null : edge.id;
          if (!isQcOpen) {
            _state.openPortNodeId = null;
            _state.openPortFacetKey = null;
            _state.openPortSearch = "";
          }
          renderGraph(container, ctx);
        };
        cardLayer.appendChild(el("button", {
          type: "button",
          class: `net-claim-pill grade-${gs.grade}${edge.disputed ? " is-disputed" : ""}${edge.inferred ? " is-inferred" : ""}${isQcOpen ? " is-active" : ""}${passiveDense ? " is-passive-dense" : ""}`,
          style: `left: ${geom.mx}px; top: ${geom.my}px;`,
          "data-edge-id": edge.id,
          "data-grade": edge.grade,
          "data-grade-style": gs.style,
          "aria-haspopup": "dialog",
          "aria-expanded": String(isQcOpen),
          text: pillText,
          onmousedown: (evt) => { if (evt && evt.stopPropagation) evt.stopPropagation(); },
          onclick: toggleClaimCard,
          onkeydown: _onActivateKey(toggleClaimCard),
        }));
        if (isQcOpen) {
          openQuickCardEl = _renderClaimQuickCard(
            edge,
            geom.mx,
            geom.my,
            () => {
              _pendingRestoreFocus = { type: "claim", edgeId: edge.id };
              _clearOpenPopovers();
              renderGraph(container, ctx);
            },
            () => openEdge(),
            width,
            height
          );
        }
      }

      const stageStyle = () => `width: ${width}px; height: ${height}px; transform: translate(${_state.panX}px, ${_state.panY}px) scale(${_state.zoom}); transform-origin: 0 0;`;
      const stageInner = el("div", {
        class: "net-stage-inner",
        style: stageStyle(),
      }, svg, cardLayer);

      // Corner minimap reflecting viewport rectangle inside graph bounds
      const mmW = 148;
      const mmH = 84;
      const minimap = svgEl("svg", {
        class: "net-minimap",
        viewBox: `0 0 ${width} ${height}`,
        width: String(mmW),
        height: String(mmH),
        "aria-hidden": "true",
      });
      for (const n of subgraph.nodes) {
        const p = positions.get(n.id);
        if (!p) continue;
        minimap.appendChild(svgEl("circle", {
          cx: String(p.x),
          cy: String(p.y),
          r: n.isSeed ? "14" : "10",
          class: `net-minimap-dot net-fam-${n.family}`,
        }));
      }
      const vpW = Math.round(width / Math.max(0.4, _state.zoom));
      const vpH = Math.round(height / Math.max(0.4, _state.zoom));
      const vpX = Math.round((-_state.panX) / Math.max(0.4, _state.zoom));
      const vpY = Math.round((-_state.panY) / Math.max(0.4, _state.zoom));
      const minimapViewport = svgEl("rect", {
        x: String(vpX),
        y: String(vpY),
        width: String(vpW),
        height: String(vpH),
        class: "net-minimap-viewport",
      });
      minimap.appendChild(minimapViewport);

      let lastPanned = false;
      const canvasChildren = [stageInner, minimap];
      if (openPopoverEl) canvasChildren.push(openPopoverEl);
      if (openQuickCardEl) canvasChildren.push(openQuickCardEl);

      canvasSection = el("div", {
        class: "net-canvas-wrap card",
        "data-layout": _state.layout,
        "data-zoom-tier": tier,
        onkeydown: (evt) => {
          if (evt && evt.key === "Escape" && (_state.openPortNodeId || _state.openClaimEdgeId)) {
            if (typeof evt.preventDefault === "function") evt.preventDefault();
            if (typeof evt.stopPropagation === "function") evt.stopPropagation();
            _pendingRestoreFocus = _state.openPortNodeId
              ? { type: "port", nodeId: _state.openPortNodeId }
              : { type: "claim", edgeId: _state.openClaimEdgeId };
            _clearOpenPopovers();
            renderGraph(container, ctx);
          }
        },
        onclick: () => {
          if (lastPanned) {
            lastPanned = false;
            return;
          }
          if (_state.openPortNodeId || _state.openClaimEdgeId) {
            _clearOpenPopovers();
            renderGraph(container, ctx);
          }
        },
        onwheel: (evt) => {
          if (evt && typeof evt.preventDefault === "function") evt.preventDefault();
          const delta = evt && evt.deltaY > 0 ? -0.15 : 0.15;
          _state.zoom = Math.max(0.4, Math.min(2.4, Number((_state.zoom + delta).toFixed(2))));
          const z = Math.max(0.4, _state.zoom);
          stageInner.setAttribute("style", stageStyle());
          zoomReadout.textContent = `${Math.round(_state.zoom * 100)}%`;
          canvasSection.setAttribute("data-zoom-tier", zoomTier(_state.zoom));
          minimapViewport.setAttribute("x", String(Math.round((-_state.panX) / z)));
          minimapViewport.setAttribute("y", String(Math.round((-_state.panY) / z)));
          minimapViewport.setAttribute("width", String(Math.round(width / z)));
          minimapViewport.setAttribute("height", String(Math.round(height / z)));
        },
        onmousedown: (evt) => {
          if (!evt || typeof canvasSection.getBoundingClientRect !== "function") return;
          const rect = canvasSection.getBoundingClientRect();
          if (!rect || !rect.width || !rect.height) return;
          const z = Math.max(0.4, _state.zoom);
          const toStageX = (cx) => (cx - rect.left - _state.panX) / z;
          const toStageY = (cy) => (cy - rect.top - _state.panY) / z;
          const sx = toStageX(evt.clientX || 0);
          const sy = toStageY(evt.clientY || 0);

          if (evt.shiftKey) {
            // Shift-drag marquee box multi-select
            marqueeRect.hidden = false;
            const onMove = (me) => {
              const cx = toStageX(me.clientX || 0);
              const cy = toStageY(me.clientY || 0);
              marqueeRect.setAttribute("x", String(Math.min(sx, cx)));
              marqueeRect.setAttribute("y", String(Math.min(sy, cy)));
              marqueeRect.setAttribute("width", String(Math.abs(cx - sx)));
              marqueeRect.setAttribute("height", String(Math.abs(cy - sy)));
            };
            const onUp = (ue) => {
              marqueeRect.hidden = true;
              if (typeof root.removeEventListener === "function") {
                root.removeEventListener("mousemove", onMove);
                root.removeEventListener("mouseup", onUp);
              }
              const ex = toStageX(ue.clientX || 0);
              const ey = toStageY(ue.clientY || 0);
              const x0 = Math.min(sx, ex);
              const x1 = Math.max(sx, ex);
              const y0 = Math.min(sy, ey);
              const y1 = Math.max(sy, ey);
              if (x1 - x0 < 8 && y1 - y0 < 8) return;
              const hits = [];
              for (const n of subgraph.nodes) {
                if (n.isOverflow || n.isCluster) continue;
                const p = positions.get(n.id);
                if (!p) continue;
                if (p.x >= x0 && p.x <= x1 && p.y >= y0 && p.y <= y1) hits.push(n.id);
              }
              if (hits.length) {
                _state.selectedIds = [...new Set(_state.selectedIds.concat(hits))];
                renderGraph(container, ctx);
              }
            };
            if (typeof root.addEventListener === "function") {
              root.addEventListener("mousemove", onMove);
              root.addEventListener("mouseup", onUp);
            }
          } else {
            // Background drag pan
            const startClientX = evt.clientX || 0;
            const startClientY = evt.clientY || 0;
            const startPanX = _state.panX;
            const startPanY = _state.panY;
            let panned = false;
            lastPanned = false;
            const onMove = (me) => {
              const dx = (me.clientX || 0) - startClientX;
              const dy = (me.clientY || 0) - startClientY;
              if (Math.abs(dx) > 3 || Math.abs(dy) > 3) panned = true;
              _state.panX = Math.round(startPanX + dx);
              _state.panY = Math.round(startPanY + dy);
              stageInner.setAttribute("style", stageStyle());
            };
            const onUp = () => {
              if (typeof root.removeEventListener === "function") {
                root.removeEventListener("mousemove", onMove);
                root.removeEventListener("mouseup", onUp);
              }
              if (panned) {
                lastPanned = true;
                renderGraph(container, ctx);
              } else if (_state.openPortNodeId || _state.openClaimEdgeId) {
                _clearOpenPopovers();
                renderGraph(container, ctx);
              }
            };
            if (typeof root.addEventListener === "function") {
              root.addEventListener("mousemove", onMove);
              root.addEventListener("mouseup", onUp);
            }
          }
        },
      }, canvasChildren);
    }

    // Collapsible Accessible Node / Edge Table
    const tableFallback = el("details", { class: "net-table-fallback card" },
      el("summary", { text: `Accessible node & edge table (${subgraph.nodes.length} nodes, ${subgraph.edges.length} edges)` }),
      el("div", { class: "table-wrap" },
        el("table", { class: "data" },
          el("caption", { class: "sr-only", text: "Rendered graph nodes" }),
          el("thead", null,
            el("tr", null,
              el("th", { scope: "col", text: "Node" }),
              el("th", { scope: "col", text: "Kind" }),
              el("th", { scope: "col", class: "n", text: "Degree" }),
              el("th", { scope: "col", text: "Actions" })
            )
          ),
          el("tbody", null,
            subgraph.nodes.map((n) => {
              const isExp = _state.expandedIds.includes(n.id) && !_state.collapsedIds.includes(n.id);
              return el("tr", null,
                el("td", { text: n.label }),
                el("td", { text: kindMeta(n.kind).label }),
                el("td", { class: "n", text: fmt.format(n.degree || n.count || 0) }),
                el("td", { class: "net-table-actions" },
                  !n.isOverflow && !n.isCluster && !n.isCombo
                    ? el("button", {
                        type: "button",
                        class: "btn btn-ghost btn-sm",
                        text: "Inspect",
                        onclick: () => store.setInspector({ kind: n.kind, id: n.id, label: n.label }),
                      })
                    : null,
                  !n.isOverflow && !n.isCluster && (n.hasHiddenNeighbors || isExp)
                    ? el("button", {
                        type: "button",
                        class: "btn btn-ghost btn-sm",
                        text: isExp ? "Collapse" : "Expand",
                        onclick: () => {
                          _pushUndo();
                          if (isExp) {
                            _state.expandedIds = _state.expandedIds.filter((x) => x !== n.id);
                            if (!_state.collapsedIds.includes(n.id)) _state.collapsedIds.push(n.id);
                          } else {
                            _state.collapsedIds = _state.collapsedIds.filter((x) => x !== n.id);
                            if (!_state.expandedIds.includes(n.id)) _state.expandedIds.push(n.id);
                          }
                          renderGraph(container, ctx);
                        },
                      })
                    : null,
                  !n.isOverflow && !n.isCluster
                    ? el("button", {
                        type: "button",
                        class: "btn btn-ghost btn-sm",
                        text: _state.selectedIds.includes(n.id) ? "Deselect" : "Select",
                        onclick: () => {
                          const cur = new Set(_state.selectedIds);
                          if (cur.has(n.id)) cur.delete(n.id);
                          else cur.add(n.id);
                          _state.selectedIds = [...cur];
                          renderGraph(container, ctx);
                        },
                      })
                    : null
                )
              );
            })
          )
        )
      ),
      subgraph.edges.length
        ? el("div", { class: "table-wrap net-edge-table-wrap" },
            el("table", { class: "data" },
              el("caption", { class: "sr-only", text: "Rendered graph edges" }),
              el("thead", null,
                el("tr", null,
                  el("th", { scope: "col", text: "From" }),
                  el("th", { scope: "col", text: "Relationship" }),
                  el("th", { scope: "col", text: "To" }),
                  el("th", { scope: "col", text: "Evidence" }),
                  el("th", { scope: "col", text: "Action" })
                )
              ),
              el("tbody", null,
                subgraph.edges.map((e) => {
                  const gs = gradeStyle(e.grade);
                  return el("tr", null,
                    el("td", { text: (index.nodes.get(e.from) && index.nodes.get(e.from).label) || e.from }),
                    el("td", { text: e.verbFwd || e.predicate }),
                    el("td", { text: (index.nodes.get(e.to) && index.nodes.get(e.to).label) || e.to }),
                    el("td", { text: `${gs.glyph} ${gs.label}${e.disputed ? " !" : ""}` }),
                    el("td", null,
                      !e.isOverflowEdge && !e.isComboEdge
                        ? el("button", {
                            type: "button",
                            class: "btn btn-ghost btn-sm",
                            text: "Inspect Edge",
                            onclick: () => store.setInspector({
                              kind: "edge",
                              from: e.from,
                              to: e.to,
                              predicate: e.predicate,
                              grade: e.grade,
                              label: e.label,
                              claims: e.claims || [],
                            }),
                          })
                        : null
                    )
                  );
                })
              )
            )
          )
        : null
    );

    const pivotShelf = _renderPivotShelf(
      _state.selectedIds.length ? _state.selectedIds : subgraph.nodes.filter((n) => !n.isOverflow && !n.isCluster).map((n) => n.id),
      _state.selectedIds.length ? "selected" : "subgraph",
      index,
      data,
      store,
      () => renderGraph(container, ctx),
      activeCombos
    );

    const focalPanel = el("div", {
      id: "net-mode-panel-focal",
      role: "tabpanel",
      "aria-labelledby": "net-mode-tab-focal",
    },
      facetRow,
      warningBanner,
      canvasSection,
      pivotShelf,
      tableFallback
    );
    const hiddenPathsPanel = el("div", {
      id: "net-mode-panel-paths",
      role: "tabpanel",
      "aria-labelledby": "net-mode-tab-paths",
      hidden: true,
    });
    const hiddenTimeArcsPanel = el("div", {
      id: "net-mode-panel-timearcs",
      role: "tabpanel",
      "aria-labelledby": "net-mode-tab-timearcs",
      hidden: true,
    });

    const shell = el("div", { class: "net-shell" },
      header,
      toolbar,
      focalPanel,
      hiddenPathsPanel,
      hiddenTimeArcsPanel
    );
    container.replaceChildren(shell);

    if (_pendingRestoreFocus && canvasSection) {
      const rf = _pendingRestoreFocus;
      _pendingRestoreFocus = null;
      let targetBtn = null;
      if (rf.type === "port") {
        targetBtn = [...canvasSection.querySelectorAll(".net-port-trigger")]
          .find((b) => b.getAttribute("data-node-id") === rf.nodeId);
      } else if (rf.type === "claim") {
        targetBtn = [...canvasSection.querySelectorAll(".net-claim-pill")]
          .find((b) => b.getAttribute("data-edge-id") === rf.edgeId);
      }
      if (targetBtn && typeof targetBtn.focus === "function") {
        targetBtn.focus();
      }
    } else if (canvasSection && (_state.openPortNodeId || _state.openClaimEdgeId)) {
      const dlg = canvasSection.querySelector(".net-port-popover, .net-claim-quickcard");
      if (dlg) {
        const focusTarget = (dlg.querySelector && dlg.querySelector("input, button")) || dlg;
        if (focusTarget && typeof focusTarget.focus === "function") {
          focusTarget.focus();
        }
      }
    }
  }

  // ------------------------------------------------------------------ Coupled Pivot Shelf

  const BRIDGE_DESCRIPTIONS = Object.freeze({
    package: "Package → CVE → Group → Attack",
    weakness: "Weakness (CWE) → CVE → Group → Attack",
    category: "Category → CVE → Group → Attack",
    software: "Software → Group → Attack",
    technique: "Technique → Group → Attack",
    mitigation: "Mitigation → Technique → Group → Attack",
    campaign: "Campaign → Attack / Group",
  });

  function resolveSelectionRows(selectedIds, index, allRows, showInferred = false, combos = _state.combos) {
    const rows = Array.isArray(allRows) ? allRows : [];
    const comboMap = new Map();
    for (const c of Array.isArray(combos) ? combos : []) {
      if (c && c.id && Array.isArray(c.memberIds)) comboMap.set(c.id, c);
    }
    const expanded = [];
    for (const rawId of Array.isArray(selectedIds) ? selectedIds : []) {
      if (comboMap.has(rawId)) {
        for (const mid of comboMap.get(rawId).memberIds) expanded.push(mid);
      } else {
        expanded.push(rawId);
      }
    }
    const ids = [...new Set(expanded)].filter((id) => index && index.nodes.has(id));
    if (!ids.length) {
      return { rows, bridges: [], scopeKinds: [] };
    }

    // Group selected entity IDs by kind (OR-within same kind, AND-across different kinds)
    const byKind = new Map();
    for (const id of ids) {
      const node = index.nodes.get(id);
      if (!node || node.isOverflow || node.isCluster) continue;
      if (!byKind.has(node.kind)) byKind.set(node.kind, []);
      byKind.get(node.kind).push(id);
    }

    const bridges = new Set();
    const matchers = [];

    const expandNeighbors = (seedId, targetKinds) => {
      const out = new Set();
      for (const entry of index.adj.get(seedId) || []) {
        const nb = index.nodes.get(entry.neighbor);
        if (nb && targetKinds.includes(nb.kind)) out.add(nb.id);
      }
      return out;
    };

    for (const [kind, kindIds] of byKind.entries()) {
      const idSet = new Set(kindIds);
      if (kind === "attack") {
        matchers.push((r) => idSet.has(r.id));
      } else if (kind === "group") {
        matchers.push((r) => Array.isArray(r.groups) && r.groups.some((g) => idSet.has(g)));
      } else if (kind === "sector") {
        matchers.push((r) => idSet.has(r.sector));
      } else if (kind === "country") {
        matchers.push((r) => idSet.has(r.country));
      } else if (kind === "entry") {
        matchers.push((r) => Array.isArray(r.entry) && r.entry.some((e) => idSet.has(e)));
      } else if (kind === "ai_role") {
        matchers.push((r) => Array.isArray(r.ai_roles) && r.ai_roles.some((a) => idSet.has(a)));
      } else if (kind === "directing-party") {
        matchers.push((r) => idSet.has(r.directed_by));
      } else if (kind === "vuln") {
        matchers.push((r) => {
          const list = showInferred && Array.isArray(r.vulns_inferred)
            ? (Array.isArray(r.vulns) ? r.vulns : []).concat(r.vulns_inferred)
            : (Array.isArray(r.vulns) ? r.vulns : []);
          return list.some((v) => idSet.has(v));
        });
      } else if (kind === "package" || kind === "weakness" || kind === "category") {
        bridges.add(BRIDGE_DESCRIPTIONS[kind]);
        const cveSet = new Set();
        const grpSet = new Set();
        for (const sid of kindIds) {
          for (const vid of expandNeighbors(sid, ["vuln"])) {
            cveSet.add(vid);
            for (const gid of expandNeighbors(vid, ["group"])) grpSet.add(gid);
          }
        }
        matchers.push((r) => {
          const vulns = showInferred && Array.isArray(r.vulns_inferred)
            ? (Array.isArray(r.vulns) ? r.vulns : []).concat(r.vulns_inferred)
            : (Array.isArray(r.vulns) ? r.vulns : []);
          if (vulns.some((v) => cveSet.has(v))) return true;
          return Array.isArray(r.groups) && r.groups.some((g) => grpSet.has(g));
        });
      } else if (kind === "software") {
        bridges.add(BRIDGE_DESCRIPTIONS.software);
        const grpSet = new Set();
        for (const sid of kindIds) {
          for (const gid of expandNeighbors(sid, ["group"])) grpSet.add(gid);
        }
        matchers.push((r) => Array.isArray(r.groups) && r.groups.some((g) => grpSet.has(g)));
      } else if (kind === "technique") {
        bridges.add(BRIDGE_DESCRIPTIONS.technique);
        const grpSet = new Set();
        for (const tid of kindIds) {
          for (const gid of expandNeighbors(tid, ["group"])) grpSet.add(gid);
        }
        matchers.push((r) => (
          (Array.isArray(r.techniques) && r.techniques.some((t) => idSet.has(t)))
          || (Array.isArray(r.groups) && r.groups.some((g) => grpSet.has(g)))
        ));
      } else if (kind === "mitigation") {
        bridges.add(BRIDGE_DESCRIPTIONS.mitigation);
        const techSet = new Set();
        const grpSet = new Set();
        for (const mid of kindIds) {
          for (const tid of expandNeighbors(mid, ["technique"])) {
            techSet.add(tid);
            for (const gid of expandNeighbors(tid, ["group"])) grpSet.add(gid);
          }
        }
        matchers.push((r) => (
          (Array.isArray(r.techniques) && r.techniques.some((t) => techSet.has(t)))
          || (Array.isArray(r.groups) && r.groups.some((g) => grpSet.has(g)))
        ));
      } else if (kind === "campaign") {
        bridges.add(BRIDGE_DESCRIPTIONS.campaign);
        const atkSet = new Set();
        const grpSet = new Set();
        for (const cid of kindIds) {
          for (const aid of expandNeighbors(cid, ["attack"])) atkSet.add(aid);
          for (const gid of expandNeighbors(cid, ["group"])) grpSet.add(gid);
        }
        matchers.push((r) => atkSet.has(r.id) || (Array.isArray(r.groups) && r.groups.some((g) => grpSet.has(g))));
      }
    }

    const matched = matchers.length ? rows.filter((r) => matchers.every((fn) => fn(r))) : rows;
    return { rows: matched, bridges: [...bridges], scopeKinds: [...byKind.keys()] };
  }

  function _pivotMonthlySeries(rows) {
    const byMonth = new Map();
    for (const r of rows) {
      if (!r || !r.date || String(r.date).length < 7) continue;
      const ym = String(r.date).slice(0, 7);
      if (!byMonth.has(ym)) byMonth.set(ym, { ym, confirmed: 0, attributed: 0, claimed: 0, speculative: 0 });
      const bucket = byMonth.get(ym);
      const g = String(r.victim_grade || "claimed").toLowerCase();
      if (g in bucket) bucket[g]++;
      else bucket.claimed++;
    }
    return [...byMonth.values()].sort((a, b) => a.ym.localeCompare(b.ym));
  }

  function _pivotVictimText(row, dict) {
    if (row && row.named && row.victim) return String(row.victim);
    const sec = row && row.sector ? dictLabel(row.sector, dict) : "Organization";
    const loc = row && row.country ? countryName(row.country) : "";
    return `Unnamed ${sec}${loc ? " · " + loc : ""} (redacted)`;
  }

  function _renderPivotShelf(scopeIds, scopeMode, index, data, store, onUpdate, combos = _state.combos) {
    const st = store.getState();
    const dict = (data && data.dict) || {};
    const meta = (data && data.meta) || null;
    const allFiltered = store.filterRows();
    const resolved = scopeIds && scopeIds.length
      ? resolveSelectionRows(scopeIds, index, allFiltered, st.showInferred, combos)
      : { rows: allFiltered, bridges: [], scopeKinds: [] };
    const scopedRows = resolved.rows;

    const lenses = [
      ["map", "World Map"],
      ["timeline", "Monthly Trend"],
      ["breakdown", "Top Breakdown"],
      ["matrix", "Coverage Matrix"],
      ["incidents", "Incidents"],
    ];

    const activateLens = (nextLens) => {
      _state.pivotLens = nextLens;
      onUpdate();
    };
    const lensButtons = lenses.map(([key, label]) => {
      const selected = _state.pivotLens === key;
      return el("button", {
        type: "button",
        role: "tab",
        id: `pivot-lens-tab-${key}`,
        class: `pivot-lens-btn${selected ? " is-active" : ""}`,
        "data-lens": key,
        "aria-selected": String(selected),
        "aria-controls": `pivot-lens-panel-${key}`,
        tabindex: selected ? "0" : "-1",
        text: label,
        onclick: () => activateLens(key),
      });
    });
    _wireTablistKeys(lensButtons, (idx) => activateLens(lenses[idx][0]));
    const lensBar = el("div", { class: "pivot-lens-bar segmented", role: "tablist", "aria-label": "Pivot Shelf lenses" }, lensButtons);

    const csvBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm pivot-csv-btn",
      text: "CSV",
      onclick: () => {
        const csv = toCsv(
          ["ID", "Date", "Victim", "Named", "Sector", "Country", "Grade"],
          scopedRows.map((r) => [
            r.named ? r.id : "anonymous",
            r.date || "",
            CKG.victimDisplay(r, dict),
            r.named ? "true" : "false",
            r.sector ? dictLabel(r.sector, dict) : "",
            r.country || "",
            r.victim_grade || "",
          ])
        );
        Viz.downloadCsv("graph-pivot-incidents.csv", csv);
      },
    });

    const pinBtn = el("button", {
      type: "button",
      class: "btn btn-sm pivot-pin-btn",
      text: "+ Pin View",
      onclick: () => {
        const cur = store.getState();
        const scope = {
          floor: cur.floor,
          showInferred: Boolean(cur.showInferred),
          from: cur.from || null,
          to: cur.to || null,
          facets: Object.fromEntries(CKG.FACET_KEYS.map((k) => [k, [...(cur.facets[k] || [])]])),
          flags: Object.assign({}, cur.flags),
        };
        const added = store.addPin({
          id: `pin-graph-${Date.now()}-${cur.pins.length}`,
          title: `Graph · ${lenses.find((l) => l[0] === _state.pivotLens)?.[1] || "View"} (${scopedRows.length} attacks)`,
          mode: "graph",
          subMode: _state.subMode,
          layout: _state.layout,
          lens: _state.pivotLens,
          seedIds: [..._state.seedIds],
          selectedIds: [..._state.selectedIds],
          scope,
          scopeCount: scopedRows.length,
          createdAt: new Date().toISOString(),
        });
        announce(added ? "Pinned Graph view to Pinboard" : "Pinboard limit (12) reached — remove a pin first");
      },
    });

    const clearBtn = scopeMode === "selected"
      ? el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm pivot-clear-btn",
          text: `Clear selection (${scopeIds.length})`,
          onclick: () => {
            _state.selectedIds = [];
            onUpdate();
          },
        })
      : null;

    const bridgeNotice = resolved.bridges.length
      ? el("div", { class: "pivot-bridge-notice", role: "note" },
          el("span", { text: `Bridged: ${resolved.bridges.join(" · ")} — indirect reference projection (OR within same kind, AND across kinds).` })
        )
      : null;

    const lensPanels = lenses.map(([key]) => {
      const isActive = _state.pivotLens === key;
      const body = el("div", {
        id: `pivot-lens-panel-${key}`,
        role: "tabpanel",
        class: "pivot-body",
        "aria-labelledby": `pivot-lens-tab-${key}`,
        hidden: !isActive,
      });
      if (!isActive) return body;

      if (key === "map") {
        const counts = {};
        for (const r of scopedRows) {
          if (r && r.country) counts[r.country] = (counts[r.country] || 0) + 1;
        }
        worldMap(body, {
          title: "Selected Scope Geography",
          world: data && data.world,
          counts,
          selected: st.facets.country || [],
          csvFilename: "graph-pivot-map.csv",
          onCountryClick: (iso2) => store.toggleFacet("country", iso2),
        });
      } else if (key === "timeline") {
        monthlyTimeline(body, {
          title: "Monthly Trend (Selection Scope)",
          months: _pivotMonthlySeries(scopedRows),
          lastDate: meta && meta.last_date,
          csvFilename: "graph-pivot-timeline.csv",
          onMonthClick: (ym) => {
            const end = CKG.monthEndDate(ym);
            if (end) store.setDateRange(`${ym}-01`, end);
          },
        });
      } else if (key === "breakdown") {
        const counts = new Map();
        for (const r of scopedRows) {
          if (!r || !r.sector) continue;
          counts.set(r.sector, (counts.get(r.sector) || 0) + 1);
        }
        const items = [...counts.entries()]
          .map(([k, count]) => ({ key: k, label: dictLabel(k, dict), count }))
          .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
        facetBars(body, {
          title: "Top Sectors (Selection Scope)",
          valueLabel: "Sector",
          items,
          total: scopedRows.length,
          selected: st.facets.sector || [],
          limit: 8,
          csvFilename: "graph-pivot-sectors.csv",
          onBarClick: (sectorKey) => store.toggleFacet("sector", sectorKey),
        });
      } else if (key === "matrix") {
        const secCounts = new Map();
        const grpCounts = new Map();
        const values = {};
        for (const r of scopedRows) {
          if (!r || !r.sector) continue;
          secCounts.set(r.sector, (secCounts.get(r.sector) || 0) + 1);
          for (const g of r.groups || []) {
            grpCounts.set(g, (grpCounts.get(g) || 0) + 1);
            if (!values[g]) values[g] = {};
            values[g][r.sector] = (values[g][r.sector] || 0) + 1;
          }
        }
        const topGroups = [...grpCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k]) => ({ key: k, label: dictLabel(k, dict) }));
        const topSectors = [...secCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k]) => ({ key: k, label: dictLabel(k, dict) }));
        matrix(body, {
          title: "Group × Sector Coverage (Selection Scope)",
          rowLabel: "Group",
          rows: topGroups,
          cols: topSectors,
          values,
          csvFilename: "graph-pivot-matrix.csv",
          onCellClick: (gk, sk) => {
            const cur = store.getState().facets;
            const gList = cur.group || [];
            const sList = cur.sector || [];
            store.setFacetsBatch({
              group: gList.includes(gk) ? gList.filter((x) => x !== gk) : gList.concat(gk),
              sector: sList.includes(sk) ? sList.filter((x) => x !== sk) : sList.concat(sk),
            });
          },
        });
      } else {
        dataTable(body, {
          caption: "Matching incidents in Graph Selection Scope",
          searchable: true,
          pageSize: 10,
          rows: scopedRows,
          initialSort: { key: "date", dir: "desc" },
          columns: [
            { key: "date", label: "Date", sortValue: (r) => r.date || "" },
            {
              key: "victim",
              label: "Victim",
              sortValue: (r) => _pivotVictimText(r, dict),
              render: (r) => el("span", { class: "pivot-victim-cell" },
                el("span", { class: `badge grade-${String(r.victim_grade || "claimed").toLowerCase()}`, text: CKG.gradeGlyph(r.victim_grade) }),
                el("span", { text: ` ${_pivotVictimText(r, dict)}` })
              ),
            },
            { key: "sector", label: "Sector", sortValue: (r) => dictLabel(r.sector, dict), render: (r) => r.sector ? dictLabel(r.sector, dict) : "–" },
            { key: "country", label: "Country", sortValue: (r) => r.country || "", render: (r) => r.country ? countryName(r.country) : "–" },
            { key: "victim_grade", label: "Grade", render: (r) => r.victim_grade || "–" },
          ],
          onRowClick: (r) => store.setInspector({ kind: "attack", id: r.id, label: _pivotVictimText(r, dict) }),
        });
      }
      return body;
    });

    return el("section", { id: "graph-pivot-shelf", class: "pivot-shelf card", "aria-label": "Coupled Pivot Shelf" },
      el("div", { class: "pivot-head" },
        el("div", { class: "pivot-head-info" },
          el("h3", { text: "Pivot Shelf" }),
          el("span", { class: "badge mono", text: `${fmt.format(scopedRows.length)} matching ${scopedRows.length === 1 ? "attack" : "attacks"}` }),
          el("span", { class: "card-note", text: scopeMode === "selected" ? `Scope: ${scopeIds.length} selected node${scopeIds.length === 1 ? "" : "s"}` : "Scope: active focal subgraph (Shift-click nodes to narrow)" })
        ),
        el("div", { class: "pivot-head-actions" }, clearBtn, csvBtn, pinBtn)
      ),
      lensBar,
      bridgeNotice,
      ...lensPanels
    );
  }

  CKG.Network = {
    DEFAULT_MAX_NODES,
    MAX_DOI_HINTS,
    MAX_GRAPH_UNDO,
    MAX_PATH_HOPS,
    MAX_PATH_ROUTES,
    CARD_W,
    CARD_H,
    HUB_TRANSIT_EXCLUDED_KINDS,
    FAMILY_META,
    KIND_META,
    EDGE_VERBS,
    gradeStyle,
    kindMeta,
    zoomTier,
    buildGraphIndex,
    pickDefaultSeeds,
    computeDoiScore,
    buildFocalSubgraph,
    getPredicatePorts,
    createComboSupernode,
    unpackComboSupernode,
    findCausalPaths,
    scorePathfinderRoutes,
    buildPathPresets,
    buildTimeArcsModel,
    resolveSelectionRows,
    layoutCausalLayers,
    layoutForceNeighborhood,
    setSeed,
    setLayout,
    setSubMode,
    getSelection,
    setSelection,
    clearSelection,
    undoGraph,
    redoGraph,
    getUndoDepth,
    getRedoDepth,
    render: renderGraph,
  };

  CKG.registerMode("graph", renderGraph);
})(typeof window !== "undefined" ? window : globalThis);
