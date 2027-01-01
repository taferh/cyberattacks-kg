// Query & AI workbench for Cyberattacks KG:
// 1. Visual Pattern Builder & ADR 0020 SPARQL 1.1 compiler (with Naive Union Leak Diff)
// 2. Live Space Ask client & MCP Endpoint onboarding
// 3. Stateless URL-serialized Pinboard
// Zero build step, zero external dependencies, pure DOM node construction only.
// Registers window.CKG.registerMode("query", renderQueryAi) and exposes window.CKG.QueryAI.
(function (root) {
  "use strict";

  const CKG = root.CKG;
  const Viz = CKG && CKG.Viz;
  if (!CKG || !Viz) {
    throw new Error("site/query-ai.js requires window.CKG and window.CKG.Viz");
  }

  const { el, fmt, gradeRank, countryName, announce, toCsv, safeUrl } = CKG;
  const { dictLabel, dataTable, downloadCsv } = Viz;

  const ONTOLOGY_BASE = "https://taferh.github.io/cyberattack-dashboard/";
  const NS_BASE = ONTOLOGY_BASE + "ns#";
  const VOCAB_BASE = ONTOLOGY_BASE + "vocab/";
  const ID_BASE = ONTOLOGY_BASE + "id/";
  const DEFAULT_SPACE_ORIGIN = "https://htafer-cyberattack-graph.hf.space";
  const DEFAULT_ASK_PAGE = DEFAULT_SPACE_ORIGIN + "/#ask";
  const DEFAULT_MCP_URL = DEFAULT_SPACE_ORIGIN + "/mcp";

  const SUBVIEWS = Object.freeze([
    { id: "builder", label: "Pattern Builder (SPARQL)", desc: "Ontology-guided visual query & ADR 0020 claim graphs" },
    { id: "ask", label: "Ask & MCP", desc: "Live Space agent & Model Context Protocol onboarding" },
    { id: "pinboard", label: "Pinboard", desc: "Stateless URL-serialized investigation widgets" },
  ]);
  const VALID_SUBVIEWS = new Set(SUBVIEWS.map((s) => s.id));

  const ROOT_CLASSES = Object.freeze([
    { id: "Attack", iri: NS_BASE + "Attack", label: "Attack", varName: "attack" },
    { id: "AttackerGroup", iri: NS_BASE + "AttackerGroup", label: "Attacker Group", varName: "group" },
    { id: "Vulnerability", iri: NS_BASE + "Vulnerability", label: "Vulnerability (CVE)", varName: "vuln" },
    { id: "Package", iri: NS_BASE + "Package", label: "Package (OSV)", varName: "pkg" },
    { id: "Technique", iri: NS_BASE + "Technique", label: "Technique (ATT&CK)", varName: "tech" },
    { id: "Mitigation", iri: NS_BASE + "Mitigation", label: "Mitigation (ATT&CK)", varName: "mitigation" },
    { id: "Campaign", iri: NS_BASE + "Campaign", label: "Campaign", varName: "campaign" },
  ]);

  const CLAUSE_MODES = Object.freeze([
    { id: "where", label: "where (required)" },
    { id: "optionally", label: "optionally (OPTIONAL)" },
    { id: "excluding", label: "excluding (NOT EXISTS)" },
  ]);

  // Typed ontology relation catalog aligned with ontology/cyber.ttl and src/cyberkg/space.py
  const RELATIONS = Object.freeze({
    attackedBy: {
      id: "attackedBy", label: "attacked by group", iri: NS_BASE + "attackedBy",
      varName: "group", fromClasses: ["Attack"], claimed: true, dir: "out", kind: "group",
      placeholder: "e.g. group/lockbit or conti",
    },
    rebrandOf: {
      id: "rebrandOf", label: "rebrand of predecessor", iri: NS_BASE + "rebrandOf",
      varName: "predecessor", fromClasses: ["AttackerGroup"], attachVar: "group", claimed: true, dir: "out", kind: "group",
      placeholder: "e.g. group/conti",
    },
    exploits: {
      id: "exploits", label: "exploits CVE", iri: NS_BASE + "exploits",
      varName: "vuln", fromClasses: ["Attack", "AttackerGroup", "Campaign"], claimed: true, dir: "out", kind: "vuln",
      placeholder: "e.g. CVE-2025-1001",
    },
    exploitedBy: {
      id: "exploitedBy", label: "exploited by actor", iri: NS_BASE + "exploits",
      varName: "actor", fromClasses: ["Vulnerability", "Package"], attachVar: "vuln", claimed: true, dir: "in", kind: "group",
      placeholder: "e.g. group/lockbit",
    },
    usesTechnique: {
      id: "usesTechnique", label: "uses technique", iri: NS_BASE + "usesTechnique",
      varName: "tech", fromClasses: ["Attack", "AttackerGroup", "Campaign"], claimed: false, dir: "out", kind: "technique",
      placeholder: "e.g. T1190",
    },
    mitigates: {
      id: "mitigates", label: "mitigates technique", iri: NS_BASE + "mitigates",
      varName: "tech", fromClasses: ["Mitigation"], claimed: false, dir: "out", kind: "technique",
      placeholder: "e.g. T1190",
    },
    mitigatedBy: {
      id: "mitigatedBy", label: "mitigated by", iri: NS_BASE + "mitigates",
      varName: "mitigation", fromClasses: ["Technique", "AttackerGroup"], attachVar: "tech", claimed: false, dir: "in", kind: "mitigation",
      placeholder: "e.g. M1048",
    },
    affectsPackage: {
      id: "affectsPackage", label: "affects package", iri: NS_BASE + "affectsPackage",
      varName: "pkg", fromClasses: ["Vulnerability"], claimed: false, dir: "out", kind: "package",
      placeholder: "e.g. pkg/openssl",
    },
    affectedByVuln: {
      id: "affectedByVuln", label: "affected by CVE", iri: NS_BASE + "affectsPackage",
      varName: "vuln", fromClasses: ["Package"], claimed: false, dir: "in", kind: "vuln",
      placeholder: "e.g. CVE-2025-1001",
    },
    aiRole: {
      id: "aiRole", label: "involves AI role", iri: NS_BASE + "aiRole",
      varName: "aiRole", fromClasses: ["Attack", "Campaign"], claimed: true, dir: "out", kind: "ai_role",
      placeholder: "e.g. weapon, surface, target",
    },
    sector: {
      id: "sector", label: "victim sector", iri: NS_BASE + "sector",
      varName: "sector", fromClasses: ["Attack"], claimed: false, dir: "out", kind: "sector", viaVictim: true,
      placeholder: "e.g. healthcare",
    },
    country: {
      id: "country", label: "victim country", iri: NS_BASE + "country",
      varName: "country", fromClasses: ["Attack"], claimed: false, dir: "out", kind: "country", viaVictim: true,
      placeholder: "e.g. US, DE, GB",
    },
    entryPoint: {
      id: "entryPoint", label: "entry point", iri: NS_BASE + "entryPoint",
      varName: "entry", fromClasses: ["Attack"], claimed: true, dir: "out", kind: "entry",
      placeholder: "e.g. phishing, stolen-credentials",
    },
    partOf: {
      id: "partOf", label: "part of campaign", iri: NS_BASE + "partOf",
      varName: "campaign", fromClasses: ["Attack", "AttackerGroup"], claimed: true, dir: "out", kind: "campaign",
      placeholder: "e.g. campaign id",
    },
    weakness: {
      id: "weakness", label: "has weakness (CWE)", iri: NS_BASE + "weakness",
      varName: "weakness", fromClasses: ["Vulnerability"], claimed: false, dir: "out", kind: "weakness",
      placeholder: "e.g. CWE-89",
    },
  });

  const PRESET_PATTERNS = Object.freeze([
    {
      id: "conti-rebrand",
      label: "Conti rebrand attacks",
      pattern: {
        rootClass: "Attack",
        groupBy: false,
        clauses: [
          { mode: "where", rel: "attackedBy", target: "" },
          { mode: "where", rel: "rebrandOf", target: "group/conti" },
          { mode: "optionally", rel: "sector", target: "" },
        ],
      },
    },
    {
      id: "ai-role-attacks",
      label: "AI-role attacks with grades",
      pattern: {
        rootClass: "Attack",
        groupBy: false,
        clauses: [
          { mode: "where", rel: "aiRole", target: "" },
          { mode: "optionally", rel: "sector", target: "" },
        ],
      },
    },
    {
      id: "unexploited-osv",
      label: "Unexploited OSV packages",
      pattern: {
        rootClass: "Package",
        groupBy: false,
        clauses: [
          { mode: "where", rel: "affectedByVuln", target: "" },
          { mode: "excluding", rel: "exploitedBy", target: "" },
        ],
      },
    },
    {
      id: "group-tech-mit",
      label: "Group → Technique → Mitigation",
      pattern: {
        rootClass: "AttackerGroup",
        groupBy: false,
        clauses: [
          { mode: "where", rel: "usesTechnique", target: "" },
          { mode: "where", rel: "mitigatedBy", target: "" },
        ],
      },
    },
  ]);

  let _activeSubview = "builder";
  let _builderState = _clonePattern(PRESET_PATTERNS[0].pattern);
  let _showLeakDiff = false;
  let _scrolledAskFor = null;

  function _clonePattern(p) {
    return {
      rootClass: (p && p.rootClass) || "Attack",
      groupBy: Boolean(p && p.groupBy),
      clauses: Array.isArray(p && p.clauses)
        ? p.clauses.map((c) => ({
            mode: c.mode === "optionally" || c.mode === "excluding" ? c.mode : "where",
            rel: RELATIONS[c.rel] ? c.rel : "attackedBy",
            target: c.target == null ? "" : String(c.target),
          }))
        : [],
    };
  }

  function _allowedGrades(floor, showInferred) {
    const base = floor === "confirmed"
      ? ["confirmed"]
      : floor === "attributed"
        ? ["confirmed", "attributed"]
        : floor === "all"
          ? ["confirmed", "attributed", "claimed", "speculative"]
          : ["confirmed", "attributed", "claimed"];
    if (showInferred || floor === "all") {
      if (showInferred && !base.includes("inferred")) base.push("inferred");
    }
    return base;
  }

  function _safeSlug(raw) {
    return String(raw || "").trim().replace(/[^A-Za-z0-9._:/\-]/g, "");
  }

  function _stripAnyPrefix(val, prefixes) {
    let s = String(val || "").trim();
    for (const pref of prefixes) {
      if (s.toLowerCase().startsWith(pref)) {
        return s.slice(pref.length);
      }
    }
    return s;
  }

  function _targetTerm(rel, rawTarget) {
    const t = String(rawTarget || "").trim();
    if (!t) return `?${rel.varName}`;
    if (rel.kind === "country") {
      return `"${t.toUpperCase().replace(/[^A-Z0-9\-]/g, "")}"`;
    }
    const clean = _safeSlug(t);
    if (!clean) return `?${rel.varName}`;
    if (/^https?:\/\//.test(clean)) return `<${clean}>`;
    if (rel.kind === "sector") {
      const slug = _stripAnyPrefix(clean, ["sector/"]);
      return `<${VOCAB_BASE}sector/${slug}>`;
    }
    if (rel.kind === "ai_role") {
      const slug = _stripAnyPrefix(clean, ["ai-role/"]);
      return `<${VOCAB_BASE}ai-role/${slug}>`;
    }
    if (rel.kind === "entry") {
      const slug = _stripAnyPrefix(clean, ["entry-point/"]);
      return `<${VOCAB_BASE}entry-point/${slug}>`;
    }
    if (rel.kind === "group") {
      const slug = _stripAnyPrefix(clean, ["group/"]);
      return `<${ID_BASE}group/${slug}>`;
    }
    if (rel.kind === "vuln") {
      const slug = _stripAnyPrefix(clean, ["vulnerability/", "vuln/"]);
      return `<${ID_BASE}vulnerability/${slug}>`;
    }
    if (rel.kind === "package") {
      const slug = _stripAnyPrefix(clean, ["package/", "pkg/"]);
      return `<${ID_BASE}package/${slug}>`;
    }
    if (rel.kind === "technique") {
      const slug = _stripAnyPrefix(clean, ["technique/"]);
      return `<${ID_BASE}technique/${slug}>`;
    }
    if (rel.kind === "mitigation") {
      const slug = _stripAnyPrefix(clean, ["mitigation/"]);
      return `<${ID_BASE}mitigation/${slug}>`;
    }
    if (rel.kind === "weakness") {
      const slug = _stripAnyPrefix(clean, ["weakness/"]);
      return `<${ID_BASE}weakness/${slug}>`;
    }
    if (rel.kind === "campaign") {
      const slug = _stripAnyPrefix(clean, ["campaign/"]);
      return `<${ID_BASE}campaign/${slug}>`;
    }
    return `<${ID_BASE}${clean}>`;
  }

  function _compileSingle(pattern, floor, showInferred, guarded) {
    const p = _clonePattern(pattern);
    const rootMeta = ROOT_CLASSES.find((c) => c.id === p.rootClass) || ROOT_CLASSES[0];
    const rootVar = `?${rootMeta.varName}`;
    const grades = _allowedGrades(floor || "claimed", Boolean(showInferred));
    const gradeFilterExpr = grades.map((g) => `<${VOCAB_BASE}evidence-grade/${g}>`).join(", ");

    const definedVars = new Set([rootMeta.varName]);
    const projVars = [rootVar];
    const claimVars = [];
    const lines = [];
    let claimSeq = 0;

    lines.push(`  ${rootVar} a <${rootMeta.iri}> .`);

    for (const clause of p.clauses) {
      const rel = RELATIONS[clause.rel];
      if (!rel) continue;
      if (rel.attachVar === "group" && rootMeta.id === "Attack" && !definedVars.has("group")) {
        const bridgeTriple = `${rootVar} <${NS_BASE}attackedBy> ?group`;
        if (guarded) {
          claimSeq++;
          const bcv = `?c${claimSeq}`;
          const bgv = `?g${claimSeq}`;
          claimVars.push(bcv);
          lines.push(`  GRAPH ${bcv} { ${bridgeTriple} }`);
          lines.push(`  ${bcv} <${NS_BASE}evidenceGrade> ${bgv} .`);
          lines.push(`  FILTER (${bgv} IN (${gradeFilterExpr}))`);
        } else {
          lines.push(`  ${bridgeTriple} .`);
        }
        definedVars.add("group");
      }
      const subjName = rel.attachVar && definedVars.has(rel.attachVar) ? rel.attachVar : rootMeta.varName;
      const subjVar = `?${subjName}`;
      const hasLiteralTarget = Boolean(String(clause.target || "").trim());
      const objTerm = _targetTerm(rel, clause.target);
      if (!hasLiteralTarget && !projVars.includes(`?${rel.varName}`) && clause.mode !== "excluding") {
        projVars.push(`?${rel.varName}`);
      }
      if (!hasLiteralTarget && clause.mode !== "excluding") {
        definedVars.add(rel.varName);
      }

      let triple;
      if (rel.viaVictim) {
        triple = `${subjVar} <${NS_BASE}victim> ?org_${subjName} . ?org_${subjName} <${rel.iri}> ${objTerm}`;
      } else if (rel.dir === "in") {
        triple = `${objTerm} <${rel.iri}> ${subjVar}`;
      } else {
        triple = `${subjVar} <${rel.iri}> ${objTerm}`;
      }

      if (clause.mode === "excluding") {
        lines.push(`  FILTER NOT EXISTS { ${triple} }`);
        continue;
      }

      if (guarded && rel.claimed && !rel.viaVictim) {
        claimSeq++;
        const cv = `?c${claimSeq}`;
        const gv = `?g${claimSeq}`;
        claimVars.push(cv);
        const body = `GRAPH ${cv} { ${triple} } ${cv} <${NS_BASE}evidenceGrade> ${gv} . FILTER (${gv} IN (${gradeFilterExpr}))`;
        if (clause.mode === "optionally") lines.push(`  OPTIONAL { ${body} }`);
        else {
          lines.push(`  GRAPH ${cv} { ${triple} }`);
          lines.push(`  ${cv} <${NS_BASE}evidenceGrade> ${gv} .`);
          lines.push(`  FILTER (${gv} IN (${gradeFilterExpr}))`);
        }
      } else {
        if (clause.mode === "optionally") lines.push(`  OPTIONAL { ${triple} }`);
        else lines.push(`  ${triple} .`);
      }
    }

    let selectLine;
    let tailLine = "LIMIT 100";
    if (p.groupBy && projVars.length > 1) {
      const groupVars = projVars.slice(1);
      selectLine = `SELECT ${groupVars.join(" ")} (COUNT(DISTINCT ${rootVar}) AS ?count)`;
      tailLine = `GROUP BY ${groupVars.join(" ")} ORDER BY DESC(?count) LIMIT 100`;
    } else if (p.groupBy) {
      selectLine = `SELECT (COUNT(DISTINCT ${rootVar}) AS ?count)`;
      tailLine = "LIMIT 1";
    } else {
      selectLine = `SELECT DISTINCT ${projVars.join(" ")}`;
    }

    return {
      sparql: `${selectLine} WHERE {\n${lines.join("\n")}\n} ${tailLine}`,
      targetVar: rootVar,
      claimVars,
    };
  }

  function compilePattern(pattern, floor = "claimed", showInferred = false) {
    const guarded = _compileSingle(pattern, floor, showInferred, true);
    const naive = _compileSingle(pattern, "all", true, false);
    return {
      sparql: guarded.sparql,
      naiveSparql: naive.sparql,
      targetVar: guarded.targetVar,
      claimVars: guarded.claimVars,
    };
  }

  function _stripPrefix(val, prefix) {
    const s = String(val || "");
    return s.startsWith(prefix) ? s.slice(prefix.length) : s;
  }

  function _normMatch(val, target, prefix) {
    if (!target) return true;
    const t = String(target).trim().toLowerCase();
    if (!t) return true;
    const v = String(val || "").toLowerCase();
    const vt = prefix ? _stripPrefix(t, prefix) : t;
    const vv = prefix ? _stripPrefix(v, prefix) : v;
    return v === t || vv === vt || v.includes(vt);
  }

  function _gradePasses(grade, floor, showInferred) {
    const g = String(grade || "claimed").toLowerCase();
    if (g === "inferred") return Boolean(showInferred);
    if (floor === "all") return true;
    const rank = gradeRank(g);
    if (floor === "confirmed") return rank <= 0;
    if (floor === "attributed") return rank <= 1;
    return rank <= 2; // claimed default
  }

  function _victimDisplay(row, dict) {
    if (CKG.Pulse && typeof CKG.Pulse.victimDisplay === "function") {
      return CKG.Pulse.victimDisplay(row, dict);
    }
    if (row && row.named && row.victim) return String(row.victim);
    const sec = row && row.sector ? dictLabel(row.sector, dict) : "Unknown sector";
    const loc = row && row.country ? countryName(row.country) : "Unknown country";
    return `Anonymous victim · ${sec} · ${loc}`;
  }

  function _evalAttackClauseValues(row, clause, entities, floor, showInferred) {
    const rel = RELATIONS[clause.rel];
    const groupsMeta = (entities && entities.groups) || {};
    const target = String(clause.target || "").trim();
    if (!rel) return { ok: true, values: [] };

    if (rel.id === "attackedBy") {
      const list = Array.isArray(row.groups) ? row.groups : [];
      if (list.length && !_gradePasses(row.group_grade || row.victim_grade, floor, showInferred)) {
        return { ok: false, values: [] };
      }
      const matched = list.filter((g) => _normMatch(g, target, "group/"));
      return { ok: matched.length > 0, values: matched };
    }
    if (rel.id === "rebrandOf") {
      const list = Array.isArray(row.groups) ? row.groups : [];
      const preds = [];
      for (const gid of list) {
        const gm = groupsMeta[gid] || {};
        const rebrands = Array.isArray(gm.rebrand_of) ? gm.rebrand_of : [];
        for (const r of rebrands) {
          if (_normMatch(r, target, "group/")) preds.push(r);
        }
      }
      return { ok: preds.length > 0, values: [...new Set(preds)] };
    }
    if (rel.id === "aiRole") {
      const list = Array.isArray(row.ai_roles) ? row.ai_roles : [];
      if (list.length && !_gradePasses(row.ai_grade || row.victim_grade, floor, showInferred)) {
        return { ok: false, values: [] };
      }
      const matched = list.filter((a) => _normMatch(a, target, "ai-role/"));
      return { ok: matched.length > 0, values: matched };
    }
    if (rel.id === "exploits") {
      const stated = Array.isArray(row.vulns) ? row.vulns : [];
      const inferred = showInferred && Array.isArray(row.vulns_inferred) ? row.vulns_inferred : [];
      const all = [];
      if (_gradePasses(row.vuln_grade || row.victim_grade, floor, showInferred)) {
        for (const v of stated) all.push(v);
      }
      for (const v of inferred) all.push(v);
      const matched = all.filter((v) => _normMatch(v, target, ""));
      return { ok: matched.length > 0, values: [...new Set(matched)] };
    }
    if (rel.id === "sector") {
      const val = row.sector || "";
      const ok = Boolean(val) && _normMatch(val, target, "sector/");
      return { ok, values: ok ? [val] : [] };
    }
    if (rel.id === "country") {
      const val = row.country || "";
      const ok = Boolean(val) && _normMatch(val, target, "");
      return { ok, values: ok ? [val] : [] };
    }
    if (rel.id === "entryPoint") {
      const list = Array.isArray(row.entry) ? row.entry : [];
      const matched = list.filter((e) => _normMatch(e, target, "entry-point/"));
      return { ok: matched.length > 0, values: matched };
    }
    if (rel.id === "usesTechnique") {
      const list = Array.isArray(row.techniques) ? row.techniques : [];
      const matched = list.filter((t) => _normMatch(t, target, ""));
      return { ok: matched.length > 0, values: matched };
    }
    if (rel.id === "partOf") {
      const list = Array.isArray(row.campaigns) ? row.campaigns : [];
      const matched = list.filter((c) => _normMatch(c, target, ""));
      return { ok: matched.length > 0, values: matched };
    }
    return { ok: false, values: [] };
  }

  function _collectExploitedVulns(data, floor, showInferred) {
    const out = new Set();
    const rows = (data && data.rows) || [];
    const groupsMeta = (data && data.entities && data.entities.groups) || {};
    for (const r of rows) {
      if (_gradePasses(r.vuln_grade || r.victim_grade, floor, showInferred)) {
        for (const v of r.vulns || []) out.add(v);
      }
      if (showInferred) {
        for (const v of r.vulns_inferred || []) out.add(v);
      }
    }
    for (const gm of Object.values(groupsMeta)) {
      if (!gm || !gm.cves) continue;
      for (const [vid, grade] of Object.entries(gm.cves)) {
        if (_gradePasses(grade, floor, showInferred)) out.add(vid);
      }
    }
    return out;
  }

  function _assignClauseKeys(clauses) {
    const counts = new Map();
    return clauses.map((c) => {
      if (c.mode === "excluding" || !RELATIONS[c.rel]) return null;
      const n = (counts.get(c.rel) || 0) + 1;
      counts.set(c.rel, n);
      return n === 1 ? c.rel : `${c.rel}_${n}`;
    });
  }

  function evaluatePattern(pattern, data, opts = {}) {
    const p = _clonePattern(pattern);
    const floor = opts.floor || "claimed";
    const showInferred = Boolean(opts.showInferred);
    const dict = (data && data.dict) || {};
    const rows = (data && data.rows) || [];
    const entities = (data && data.entities) || {};

    const clauseKeys = _assignClauseKeys(p.clauses);
    const unboundDims = [];
    for (let i = 0; i < p.clauses.length; i++) {
      const c = p.clauses[i];
      const key = clauseKeys[i];
      if (key && !String(c.target || "").trim()) {
        unboundDims.push({ key, rel: c.rel, label: dictLabel(c.rel) });
      }
    }

    let resultRows = [];
    let columns = [];
    let totalCount = 0;

    if (p.rootClass === "Attack") {
      totalCount = rows.length;
      const extraCols = [];
      for (let i = 0; i < p.clauses.length; i++) {
        const key = clauseKeys[i];
        if (!key) continue;
        const c = p.clauses[i];
        const baseLbl = dictLabel(c.rel);
        extraCols.push({ key, label: key === c.rel ? baseLbl : `${baseLbl} (${key.split("_").pop()})` });
      }
      columns = [
        { key: "victim", label: "Victim" },
        { key: "date", label: "Date" },
        { key: "grade", label: "Grade" },
        ...extraCols,
      ];
      for (const r of rows) {
        if (!_gradePasses(r.victim_grade, floor, showInferred)) continue;
        let ok = true;
        const extras = {};
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const clause = p.clauses[i];
          const res = _evalAttackClauseValues(r, clause, entities, floor, showInferred);
          if (clause.mode === "where" && !res.ok) { ok = false; break; }
          if (clause.mode === "excluding" && res.ok) { ok = false; break; }
          const key = clauseKeys[i];
          if (key) {
            const labels = res.values.map((v) => (clause.rel === "country" ? countryName(v) : dictLabel(v, dict)));
            extras[key] = labels.join(", ");
            multiVals[key] = labels;
          }
        }
        if (!ok) continue;
        resultRows.push(Object.assign({
          id: r.id,
          victim: _victimDisplay(r, dict),
          named: Boolean(r.named),
          date: r.date || "",
          grade: r.victim_grade || "",
          _raw: r,
          _multiVals: multiVals,
        }, extras));
      }
    } else if (p.rootClass === "Package") {
      const pkgs = Object.entries(entities.packages || {});
      const exploitedVulns = _collectExploitedVulns(data, floor, showInferred);
      totalCount = pkgs.length;
      columns = [
        { key: "name", label: "Package" },
        { key: "ecosystem", label: "Ecosystem" },
        { key: "vulns", label: "CVEs" },
      ];
      for (const [pid, pm] of pkgs) {
        const vulns = Array.isArray(pm.vulns) ? pm.vulns : [];
        let ok = true;
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const target = String(c.target || "").trim();
          const key = clauseKeys[i];
          if (c.rel === "affectedByVuln") {
            const matched = vulns.filter((v) => _normMatch(v, target, ""));
            if (c.mode === "where" && !matched.length) ok = false;
            if (c.mode === "excluding" && matched.length) ok = false;
            if (key) multiVals[key] = matched;
          } else if (c.rel === "exploitedBy") {
            const hasExploit = vulns.some((v) => exploitedVulns.has(v));
            if (c.mode === "where" && !hasExploit) ok = false;
            if (c.mode === "excluding" && hasExploit) ok = false;
            if (key) multiVals[key] = hasExploit ? ["Exploited"] : [];
          }
        }
        if (!ok) continue;
        resultRows.push({
          id: pid,
          name: pm.name || dictLabel(pid, dict),
          ecosystem: pm.ecosystem || "",
          vulns: vulns.join(", "),
          _multiVals: multiVals,
        });
      }
    } else if (p.rootClass === "AttackerGroup") {
      const grps = Object.entries(entities.groups || {});
      const techMeta = entities.techniques || {};
      totalCount = grps.length;
      columns = [
        { key: "name", label: "Group" },
        { key: "techniques", label: "Techniques" },
        { key: "mitigations", label: "Mitigations" },
        { key: "rebrandOf", label: "Rebrand Of" },
      ];
      for (const [gid, gm] of grps) {
        const techs = Array.isArray(gm.techniques) ? gm.techniques : [];
        const mits = [];
        for (const tid of techs) {
          for (const mid of (techMeta[tid] && techMeta[tid].mitigations) || []) {
            if (!mits.includes(mid)) mits.push(mid);
          }
        }
        const rebrands = Array.isArray(gm.rebrand_of) ? gm.rebrand_of : [];
        const cves = gm.cves && typeof gm.cves === "object"
          ? Object.entries(gm.cves).filter(([, g]) => _gradePasses(g, floor, showInferred)).map(([v]) => v)
          : [];
        let ok = true;
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const target = String(c.target || "").trim();
          const key = clauseKeys[i];
          let vals = [];
          let matched = false;
          if (c.rel === "usesTechnique") {
            vals = techs.filter((t) => _normMatch(t, target, ""));
            matched = vals.length > 0;
          } else if (c.rel === "mitigatedBy") {
            vals = mits.filter((m) => _normMatch(m, target, ""));
            matched = vals.length > 0;
          } else if (c.rel === "rebrandOf") {
            vals = rebrands.filter((r) => _normMatch(r, target, "group/")).map((r) => dictLabel(r, dict));
            matched = vals.length > 0;
          } else if (c.rel === "exploits") {
            vals = cves.filter((v) => _normMatch(v, target, ""));
            matched = vals.length > 0;
          } else {
            matched = true;
          }
          if (c.mode === "where" && !matched) ok = false;
          if (c.mode === "excluding" && matched) ok = false;
          if (key) multiVals[key] = vals;
        }
        if (!ok) continue;
        resultRows.push({
          id: gid,
          name: gm.name || dictLabel(gid, dict),
          techniques: techs.join(", "),
          mitigations: mits.join(", "),
          rebrandOf: rebrands.map((r) => dictLabel(r, dict)).join(", "),
          _multiVals: multiVals,
        });
      }
    } else if (p.rootClass === "Vulnerability") {
      const vulns = Object.entries(entities.vulns || {});
      const exploitedVulns = _collectExploitedVulns(data, floor, showInferred);
      totalCount = vulns.length;
      columns = [
        { key: "id", label: "CVE" },
        { key: "packages", label: "Packages" },
        { key: "exploited", label: "Exploited" },
      ];
      for (const [vid, vm] of vulns) {
        const pkgs = Array.isArray(vm.packages) ? vm.packages : [];
        const exploited = exploitedVulns.has(vid);
        let ok = true;
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const target = String(c.target || "").trim();
          const key = clauseKeys[i];
          let vals = [];
          let matched = true;
          if (c.rel === "affectsPackage") {
            vals = pkgs.filter((pk) => _normMatch(pk, target, "pkg/")).map((pk) => dictLabel(pk, dict));
            matched = vals.length > 0;
          } else if (c.rel === "exploitedBy") {
            matched = exploited;
            vals = exploited ? ["Yes"] : [];
          } else if (c.rel === "weakness") {
            vals = Array.isArray(vm.cwe) ? vm.cwe.filter((w) => _normMatch(w, target, "")) : [];
            matched = vals.length > 0;
          }
          if (c.mode === "where" && !matched) ok = false;
          if (c.mode === "excluding" && matched) ok = false;
          if (key) multiVals[key] = vals;
        }
        if (!ok) continue;
        resultRows.push({
          id: vid,
          packages: pkgs.map((pk) => dictLabel(pk, dict)).join(", "),
          exploited: exploited ? "Yes" : "No",
          _multiVals: multiVals,
        });
      }
    } else if (p.rootClass === "Technique") {
      const techs = Object.entries(entities.techniques || {});
      totalCount = techs.length;
      columns = [
        { key: "id", label: "Technique" },
        { key: "name", label: "Name" },
        { key: "mitigations", label: "Mitigations" },
      ];
      for (const [tid, tm] of techs) {
        const mits = Array.isArray(tm.mitigations) ? tm.mitigations : [];
        let ok = true;
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const key = clauseKeys[i];
          if (c.rel === "mitigatedBy") {
            const matched = mits.filter((m) => _normMatch(m, c.target, ""));
            if (c.mode === "where" && !matched.length) ok = false;
            if (c.mode === "excluding" && matched.length) ok = false;
            if (key) multiVals[key] = matched;
          }
        }
        if (!ok) continue;
        resultRows.push({ id: tid, name: tm.name || tid, mitigations: mits.join(", "), _multiVals: multiVals });
      }
    } else if (p.rootClass === "Mitigation") {
      const mits = Object.entries(entities.mitigations || {});
      const techMeta = entities.techniques || {};
      totalCount = mits.length;
      columns = [
        { key: "id", label: "Mitigation" },
        { key: "name", label: "Name" },
        { key: "techniques", label: "Mitigates" },
      ];
      for (const [mid, mm] of mits) {
        const covers = Object.entries(techMeta)
          .filter(([, tm]) => Array.isArray(tm.mitigations) && tm.mitigations.includes(mid))
          .map(([tid]) => tid);
        let ok = true;
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const key = clauseKeys[i];
          if (c.rel === "mitigates") {
            const matched = covers.filter((t) => _normMatch(t, c.target, ""));
            if (c.mode === "where" && !matched.length) ok = false;
            if (c.mode === "excluding" && matched.length) ok = false;
            if (key) multiVals[key] = matched;
          }
        }
        if (!ok) continue;
        resultRows.push({ id: mid, name: mm.name || mid, techniques: covers.join(", "), _multiVals: multiVals });
      }
    } else if (p.rootClass === "Campaign") {
      const refCamps = Object.entries((entities && entities.campaigns) || {});
      const propCamps = showInferred && Array.isArray(data && data.campaigns)
        ? data.campaigns.map((c) => [c.id || c.campaign || "proposed", Object.assign({ inferred: true }, c)])
        : [];
      const allCamps = refCamps.concat(propCamps);
      totalCount = allCamps.length;
      const extraCols = [];
      for (let i = 0; i < p.clauses.length; i++) {
        const key = clauseKeys[i];
        if (!key) continue;
        const c = p.clauses[i];
        const baseLbl = dictLabel(c.rel);
        extraCols.push({ key, label: key === c.rel ? baseLbl : `${baseLbl} (${key.split("_").pop()})` });
      }
      columns = [
        { key: "id", label: "Campaign" },
        { key: "name", label: "Name" },
        { key: "grade", label: "Source" },
        ...extraCols,
      ];
      for (const [cid, cm] of allCamps) {
        const cGroups = Array.isArray(cm.groups) ? cm.groups : [];
        const cTechs = Array.isArray(cm.techniques) ? cm.techniques : [];
        const cVulns = Array.isArray(cm.vulns)
          ? cm.vulns
          : (cm.cves && typeof cm.cves === "object"
              ? Object.entries(cm.cves).filter(([, g]) => _gradePasses(g, floor, showInferred)).map(([v]) => v)
              : []);
        const cAi = Array.isArray(cm.ai_roles) ? cm.ai_roles : [];
        let ok = true;
        const extras = {};
        const multiVals = {};
        for (let i = 0; i < p.clauses.length; i++) {
          const c = p.clauses[i];
          const target = String(c.target || "").trim();
          const key = clauseKeys[i];
          let vals = [];
          let matched = false;
          if (c.rel === "usesTechnique") {
            vals = cTechs.filter((t) => _normMatch(t, target, ""));
            matched = vals.length > 0;
          } else if (c.rel === "exploits") {
            vals = cVulns.filter((v) => _normMatch(v, target, ""));
            matched = vals.length > 0;
          } else if (c.rel === "aiRole") {
            vals = cAi.filter((a) => _normMatch(a, target, "ai-role/")).map((a) => dictLabel(a, dict));
            matched = vals.length > 0;
          } else if (c.rel === "attackedBy" || c.rel === "partOf") {
            vals = cGroups.filter((g) => _normMatch(g, target, "group/")).map((g) => dictLabel(g, dict));
            matched = vals.length > 0;
          } else {
            matched = true;
          }
          if (c.mode === "where" && !matched) ok = false;
          if (c.mode === "excluding" && matched) ok = false;
          if (key) {
            extras[key] = vals.join(", ");
            multiVals[key] = vals;
          }
        }
        if (!ok) continue;
        resultRows.push(Object.assign({
          id: cid,
          name: cm.name || dictLabel(cid, dict),
          grade: cm.inferred ? "inferred" : "attributed",
          _multiVals: multiVals,
        }, extras));
      }
    }

    if (p.groupBy) {
      const dims = unboundDims.length
        ? unboundDims
        : [{ key: (columns[1] ? columns[1].key : columns[0].key), label: (columns[1] ? columns[1].label : "Group") }];
      const comboSets = new Map(); // sig -> { valuesObj, ids: Set }
      for (const row of resultRows) {
        const dimArrays = dims.map((d) => {
          const mv = row._multiVals && Array.isArray(row._multiVals[d.key]) ? row._multiVals[d.key] : null;
          if (mv && mv.length) return [...new Set(mv)];
          const fallback = row[d.key];
          if (fallback != null && String(fallback) !== "") return [String(fallback)];
          return ["(none)"];
        });
        // Cartesian product across projected unbound variables to mirror SPARQL bindings.
        let combos = [{}];
        for (let i = 0; i < dims.length; i++) {
          const d = dims[i];
          const vals = dimArrays[i];
          const next = [];
          for (const base of combos) {
            for (const v of vals) {
              next.push(Object.assign({}, base, { [d.key]: v }));
            }
          }
          combos = next;
        }
        for (const combo of combos) {
          const sig = dims.map((d) => String(combo[d.key])).join("\u001f");
          if (!comboSets.has(sig)) comboSets.set(sig, { combo, ids: new Set() });
          comboSets.get(sig).ids.add(row.id);
        }
      }
      const groupedRows = [...comboSets.entries()]
        .map(([sig, entry]) => {
          const displayVal = dims.map((d) => entry.combo[d.key]).join(" · ");
          return Object.assign({ id: sig, value: displayVal, count: entry.ids.size }, entry.combo);
        })
        .sort((a, b) => b.count - a.count || String(a.value).localeCompare(String(b.value)));
      return {
        columns: [
          ...dims.map((d) => ({ key: d.key, label: d.label })),
          { key: "count", label: "COUNT(DISTINCT)", numeric: true },
        ],
        rows: groupedRows,
        totalCount,
        filteredOutCount: Math.max(0, totalCount - resultRows.length),
      };
    }

    return {
      columns,
      rows: resultRows,
      totalCount,
      filteredOutCount: Math.max(0, totalCount - resultRows.length),
    };
  }

  function diffNaiveUnion(pattern, data, opts = {}) {
    const floor = opts.floor || "claimed";
    const showInferred = Boolean(opts.showInferred);
    const strictResult = evaluatePattern(pattern, data, { floor, showInferred });
    const naiveResult = evaluatePattern(pattern, data, { floor: "all", showInferred: true });
    const strictIds = new Set(strictResult.rows.map((r) => r.id));
    const leakedRows = naiveResult.rows
      .filter((r) => !strictIds.has(r.id))
      .map((r) => {
        const copy = Object.assign({}, r);
        delete copy._raw;
        return copy;
      });
    const compiled = compilePattern(pattern, floor, showInferred);
    return {
      strictResult,
      naiveResult,
      leakedCount: leakedRows.length,
      leakedRows,
      sparql: compiled.sparql,
      naiveSparql: compiled.naiveSparql,
    };
  }

  function _resolveSparqlUrl(cfg) {
    const raw = (cfg && cfg.sparql) || "/sparql";
    return CKG.safeEndpointUrl(String(raw).trim()) || "/sparql";
  }

  function _sparqlHandoffUrl(cfg, sparql) {
    const base = _resolveSparqlUrl(cfg);
    return `${base}#q=${encodeURIComponent(sparql)}`;
  }

  function _copyText(text, okMsg) {
    try {
      const nav = (typeof navigator !== "undefined" ? navigator : null) || (root && root.navigator) || null;
      if (nav && nav.clipboard && typeof nav.clipboard.writeText === "function") {
        nav.clipboard.writeText(String(text)).then(
          () => announce(okMsg),
          () => announce(okMsg)
        );
        return;
      }
    } catch {
      // Clipboard unavailable in sandboxed/test contexts.
    }
    announce(okMsg);
  }

  function _snapshotScope(st) {
    return {
      floor: st.floor,
      showInferred: Boolean(st.showInferred),
      from: st.from || null,
      to: st.to || null,
      facets: Object.fromEntries(CKG.FACET_KEYS.map((k) => [k, [...(st.facets[k] || [])]])),
      flags: Object.assign({}, st.flags),
    };
  }

  function _relationsForClass(rootClass) {
    return Object.values(RELATIONS).filter((r) => {
      if (r.fromClasses.includes(rootClass)) return true;
      if (rootClass === "Attack" && r.attachVar === "group") return true;
      if (rootClass === "AttackerGroup" && r.attachVar === "tech") return true;
      if (rootClass === "Package" && r.attachVar === "vuln") return true;
      return false;
    });
  }

  function _renderBuilderView(host, ctx) {
    const { store, cfg } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const st = store.getState();

    const evalRes = evaluatePattern(_builderState, data, { floor: st.floor, showInferred: st.showInferred });
    const diff = diffNaiveUnion(_builderState, data, { floor: st.floor, showInferred: st.showInferred });

    // Presets row
    const presetsRow = el("div", { class: "qb-presets", role: "group", "aria-label": "Starter query patterns" },
      el("span", { class: "scope-label", text: "Starters" }),
      ...PRESET_PATTERNS.map((preset) =>
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm qb-preset-btn",
          text: preset.label,
          onclick: () => {
            _builderState = _clonePattern(preset.pattern);
            _renderBuilderView(host, ctx);
            announce(`Loaded pattern: ${preset.label}`);
          },
        })
      )
    );

    // Root class & Group By controls
    const rootSelect = el("select", {
      id: "qb-root-class",
      class: "qb-select",
      "aria-label": "Root ontology class",
      onchange: (evt) => {
        _builderState.rootClass = evt.target.value;
        const allowed = _relationsForClass(_builderState.rootClass);
        _builderState.clauses = allowed.length
          ? [{ mode: "where", rel: allowed[0].id, target: "" }]
          : [];
        _renderBuilderView(host, ctx);
      },
    },
    ROOT_CLASSES.map((rc) =>
      el("option", { value: rc.id, selected: rc.id === _builderState.rootClass, text: rc.label })
    ));

    const groupByToggle = el("button", {
      type: "button",
      class: `toggle-pill qb-groupby-toggle${_builderState.groupBy ? " is-active" : ""}`,
      "aria-pressed": String(_builderState.groupBy),
      text: "Group By & COUNT(DISTINCT)",
      onclick: () => {
        _builderState.groupBy = !_builderState.groupBy;
        _renderBuilderView(host, ctx);
      },
    });

    const addClauseBtn = el("button", {
      type: "button",
      class: "btn btn-sm qb-add-clause",
      text: "+ Add Clause",
      onclick: () => {
        const allowed = _relationsForClass(_builderState.rootClass);
        _builderState.clauses.push({ mode: "where", rel: (allowed[0] && allowed[0].id) || "attackedBy", target: "" });
        _renderBuilderView(host, ctx);
      },
    });

    const pinBtn = el("button", {
      type: "button",
      class: "btn btn-sm qb-pin-btn",
      text: "+ Pin View",
      onclick: () => {
        const added = store.addPin({
          id: `pin-query-${Date.now()}-${store.getState().pins.length}`,
          title: `Query · ${_builderState.rootClass} (${evalRes.rows.length})`,
          mode: "query",
          subview: "builder",
          lens: "table",
          pattern: _clonePattern(_builderState),
          scope: _snapshotScope(st),
          scopeCount: evalRes.rows.length,
          createdAt: new Date().toISOString(),
        });
        announce(added ? "Pinned query to Pinboard" : "Pinboard limit (12) reached — remove a pin first");
      },
    });

    // Clauses list
    const relOptions = _relationsForClass(_builderState.rootClass);
    const clausesBox = el("div", { class: "qb-clauses", "aria-label": "Pattern clauses" },
      ..._builderState.clauses.map((clause, idx) => {
        const relMeta = RELATIONS[clause.rel] || relOptions[0];
        return el("div", { class: "qb-clause-row", "data-clause-idx": String(idx) },
          el("select", {
            class: "qb-select qb-mode-select",
            "aria-label": `Clause ${idx + 1} mode`,
            onchange: (evt) => {
              _builderState.clauses[idx].mode = evt.target.value;
              _renderBuilderView(host, ctx);
            },
          },
          CLAUSE_MODES.map((m) =>
            el("option", { value: m.id, selected: m.id === clause.mode, text: m.label })
          )),
          el("select", {
            class: "qb-select qb-rel-select",
            "aria-label": `Clause ${idx + 1} relation`,
            onchange: (evt) => {
              _builderState.clauses[idx].rel = evt.target.value;
              _renderBuilderView(host, ctx);
            },
          },
          relOptions.map((ro) =>
            el("option", { value: ro.id, selected: ro.id === clause.rel, text: ro.label })
          )),
          el("input", {
            type: "text",
            class: "qb-input qb-target-input",
            "aria-label": `Clause ${idx + 1} target filter`,
            placeholder: (relMeta && relMeta.placeholder) || "Any value (optional filter)",
            value: clause.target || "",
            onchange: (evt) => {
              _builderState.clauses[idx].target = evt.target.value;
              _renderBuilderView(host, ctx);
            },
          }),
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm qb-remove-clause",
            "aria-label": `Remove clause ${idx + 1}`,
            text: "×",
            onclick: () => {
              _builderState.clauses.splice(idx, 1);
              _renderBuilderView(host, ctx);
            },
          })
        );
      })
    );

    const builderCard = el("section", { class: "card qb-builder-card", "aria-label": "Visual Pattern Builder" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Visual Pattern Builder" }),
          el("p", { class: "card-note", text: `Evaluated live against decoded dataset (${CKG.labelOf(st.floor)} floor${st.showInferred ? " · inferred shown" : ""}).` })
        ),
        el("div", { class: "qb-actions-row" }, addClauseBtn, pinBtn)
      ),
      presetsRow,
      el("div", { class: "qb-root-row" },
        el("label", { class: "qb-field", for: "qb-root-class" },
          el("span", { class: "scope-label", text: "Root Class" }),
          rootSelect
        ),
        groupByToggle
      ),
      clausesBox
    );

    // Compiled SPARQL 1.1 card + Naive Union Leak Diff
    const sparqlHref = _sparqlHandoffUrl(cfg, diff.sparql);
    const traceTarget = _builderState.clauses.find((c) => c.target && String(c.target).trim());
    const traceBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm qb-trace-btn",
      text: "Trace path →",
      onclick: () => {
        if (traceTarget) store.setExtra("pathFrom", String(traceTarget.target).trim());
        store.setMode("graph", "paths");
        announce("Opened Causal Path tracer in Graph");
      },
    });

    const leakToggle = el("button", {
      type: "button",
      class: `btn btn-sm qb-leak-toggle${_showLeakDiff ? " btn-accent" : ""}`,
      "aria-pressed": String(_showLeakDiff),
      text: `Naive Union Leak Diff (${diff.leakedCount})`,
      onclick: () => {
        _showLeakDiff = !_showLeakDiff;
        _renderBuilderView(host, ctx);
      },
    });

    const leakDiffPanel = _showLeakDiff
      ? el("div", { class: "qb-leak-diff", role: "region", "aria-label": "Naive Union Leak Diff comparison" },
          el("div", { class: "qb-leak-summary" },
            el("span", {
              class: `badge ${diff.leakedCount > 0 ? "badge-conflict" : "grade-confirmed"}`,
              text: `${diff.leakedCount} extra unverified ${diff.leakedCount === 1 ? "row" : "rows"} leaked without GRAPH ?claim`,
            }),
            el("span", { class: "card-note", text: `Strict (${st.floor}): ${diff.strictResult.rows.length} · Naive union (all + inferred): ${diff.naiveResult.rows.length}` })
          ),
          el("pre", { class: "qb-code qb-sparql-naive mono", text: diff.naiveSparql })
        )
      : null;

    const sparqlCard = el("section", { class: "card qb-sparql-card", "aria-label": "ADR 0020 SPARQL 1.1 Compiler" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Compiled SPARQL 1.1 (ADR 0020 Claim Graphs)" }),
          el("p", { class: "card-note", text: "Uses strict full angle-bracket IRIs so slashes inside local names never break SPARQL syntax." })
        ),
        el("div", { class: "qb-actions-row" },
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm qb-copy-sparql",
            text: "Copy SPARQL",
            onclick: () => _copyText(diff.sparql, "Copied SPARQL 1.1 query"),
          }),
          el("a", {
            class: "btn btn-sm qb-open-sparql",
            href: sparqlHref,
            target: "_blank",
            rel: "noopener noreferrer",
            text: "Open in Live /sparql ↗",
          }),
          traceBtn,
          leakToggle
        )
      ),
      el("pre", { class: "qb-code qb-sparql mono", text: diff.sparql }),
      leakDiffPanel
    );

    // Live results table
    const tableMount = el("div", { class: "qb-results-table" });
    dataTable(tableMount, {
      caption: `Pattern Builder results for ${_builderState.rootClass}`,
      rows: evalRes.rows,
      pageSize: 20,
      searchable: true,
      searchPlaceholder: "Filter matching rows…",
      columns: evalRes.columns.map((col) => ({
        key: col.key,
        label: col.label,
        numeric: Boolean(col.numeric),
        sortValue: (r) => r[col.key],
        render: (r) => el("span", { text: r[col.key] == null ? "–" : String(r[col.key]) }),
      })),
    });

    const resultsCard = el("section", { class: "card qb-results-card", "aria-label": "Pattern Builder Results" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: `Results (${fmt.format(evalRes.rows.length)})` }),
          el("p", { class: "card-note", text: `Live client-side evaluation honoring ${CKG.labelOf(st.floor)} floor.` })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm qb-export-csv",
          text: "CSV",
          onclick: () => {
            const headers = evalRes.columns.map((c) => c.label);
            const csvRows = evalRes.rows.map((r) => evalRes.columns.map((c) => r[c.key] ?? ""));
            downloadCsv(`cyberkg-pattern-${_builderState.rootClass.toLowerCase()}.csv`, toCsv(headers, csvRows));
          },
        })
      ),
      tableMount
    );

    host.replaceChildren(builderCard, sparqlCard, resultsCard);
  }

  const MCP_PROMPTS = Object.freeze([
    {
      name: "patch_prioritization",
      title: "Patch Prioritization",
      description: "Prioritize CVEs to patch first using exploited vulnerabilities, evidence grades, and ATT&CK mitigations (CQ1–CQ5).",
      args: "sector (optional), product_category (optional)",
      starterText: "Use the patch_prioritization prompt for sector='healthcare' and keep min_grade='claimed'. Separate stated exploitation from inferred leads.",
    },
    {
      name: "actor_profile",
      title: "Actor Profile",
      description: "Profile a threat actor group: aliases/rebrands, targeted sectors/countries, techniques, software, CVEs, and competing claims (CQ6–CQ8).",
      args: "group (required)",
      starterText: "Use the actor_profile prompt for group='LockBit' and surface competing source claims with inspect_conflicts.",
    },
    {
      name: "supply_chain_exposure",
      title: "Supply-Chain Exposure",
      description: "Investigate compromised open-source packages, CI/CD components, and supplier-linked campaigns (CQ9–CQ10).",
      args: "ecosystem (optional), package (optional)",
      starterText: "Use the supply_chain_exposure prompt for ecosystem='PyPI' and trace packages through CVEs to groups and mitigations.",
    },
    {
      name: "ai_role_review",
      title: "AI-Role Review",
      description: "Review attacks involving AI as weapon, unsanctioned agent, target, or attack surface (CQ14, ADR 0044).",
      args: "ai_role (optional), from_year (optional)",
      starterText: "Use the ai_role_review prompt for ai_role='surface' since 2024 while keeping all 4 AI roles distinct.",
    },
  ]);

  function resolveMcpUrl(cfg) {
    const raw = cfg && cfg.sparql ? String(cfg.sparql).trim() : "";
    const checked = raw ? CKG.safeEndpointUrl(raw) : null;
    if (checked && /^https?:\/\//i.test(checked)) {
      const cleaned = checked.replace(/\/sparql\/?$/i, "/mcp");
      if (cleaned !== checked) return safeUrl(cleaned) || DEFAULT_MCP_URL;
      try {
        return safeUrl(new URL(checked).origin + "/mcp") || DEFAULT_MCP_URL;
      } catch {
        return DEFAULT_MCP_URL;
      }
    }
    return DEFAULT_MCP_URL;
  }

  function resolveSpaceOrigin(cfg) {
    const ask = cfg && typeof cfg.ask === "string" ? CKG.safeEndpointUrl(cfg.ask) : null;
    if (ask && /^https?:\/\//i.test(ask)) {
      try { return new URL(ask).origin; } catch { /* ignore */ }
    }
    const sparql = cfg && typeof cfg.sparql === "string" ? CKG.safeEndpointUrl(cfg.sparql) : null;
    if (sparql && /^https?:\/\//i.test(sparql)) {
      try { return new URL(sparql).origin; } catch { /* ignore */ }
    }
    if (ask && ask.startsWith("/")) return "";
    return DEFAULT_SPACE_ORIGIN;
  }

  function buildMcpConfigs(cfg) {
    const mcpUrl = resolveMcpUrl(cfg);
    const remoteObj = {
      mcpServers: {
        "cyberattacks-kg": {
          url: mcpUrl,
          transport: "streamable-http",
        },
      },
    };
    const localObj = {
      mcpServers: {
        "cyberattacks-kg": {
          command: "cyberkg-mcp",
          args: ["--dataset", "htafer/cyberattack-graph"],
        },
      },
    };
    return {
      mcpUrl,
      remoteJson: JSON.stringify(remoteObj, null, 2),
      localJson: JSON.stringify(localObj, null, 2),
    };
  }

  async function probeSpaceHealth(cfg, fetchFn) {
    if (!cfg || cfg.ask === null) {
      return { status: "static", label: "Static Host (GitHub Pages)" };
    }
    const fn = fetchFn || (typeof fetch === "function" ? fetch : null);
    if (!fn) {
      return { status: "offline", label: "Health probe unavailable" };
    }
    const origin = resolveSpaceOrigin(cfg);
    const url = `${origin}/health`;
    try {
      const res = await fn(url, { method: "GET", headers: { Accept: "application/json" } });
      if (res && res.ok) return { status: "online", label: "Space Online" };
      return { status: "waking", label: `Space waking / HTTP ${res ? res.status : "?"}` };
    } catch {
      return { status: "offline", label: "Space sleeping or unreachable" };
    }
  }

  function _normalizeCitations(rawList) {
    if (!Array.isArray(rawList)) return [];
    const out = [];
    for (const item of rawList) {
      if (typeof item === "string") {
        const s = item.trim();
        if (!s) continue;
        const safe = safeUrl(s);
        if (safe) {
          out.push({ title: s, url: safe });
        } else if (
          /^(https?:|javascript:|data:|vbscript:|file:|\/\/)/i.test(s)
          || /\.(onion|i2p)(\/|$|\?|#)/i.test(s)
        ) {
          continue;
        } else {
          out.push({ title: s, url: null, token: true });
        }
        continue;
      }
      if (!item || typeof item !== "object") continue;
      const safe = safeUrl(item.url || item.href || "");
      if (!safe) continue;
      out.push({
        title: String(item.title || item.label || safe),
        url: safe,
      });
    }
    return out;
  }

  async function submitAskQuestion(cfg, question, hfToken, fetchFn) {
    if (!cfg || !cfg.ask) {
      return { ok: false, error: "Live Ask agent is not enabled on this static host." };
    }
    const askUrl = CKG.safeEndpointUrl(String(cfg.ask));
    if (!askUrl) {
      return { ok: false, error: "Unsafe Ask endpoint URL rejected." };
    }
    const q = String(question || "").trim().slice(0, 1000);
    if (!q) return { ok: false, error: "Enter a question first." };
    const fn = fetchFn || (typeof fetch === "function" ? fetch : null);
    if (!fn) return { ok: false, error: "Fetch API unavailable in this browser." };

    const headers = { "Content-Type": "application/json", Accept: "application/json" };
    const tok = String(hfToken || "").trim();
    if (tok) headers["X-HF-Token"] = tok;

    try {
      const res = await fn(askUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({ question: q }),
      });
      const payload = res && typeof res.json === "function" ? await res.json().catch(() => ({})) : {};
      if (!res || !res.ok) {
        return { ok: false, error: (payload && payload.error) || `Request failed (${res ? res.status : "network"})` };
      }
      return {
        ok: true,
        answer: String((payload && payload.answer) || ""),
        citations: _normalizeCitations(payload && payload.citations),
      };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "Network error contacting Ask endpoint." };
    }
  }

  function _renderAskView(host, ctx) {
    const cfg = (ctx && ctx.cfg) || {};
    const fetchFn = (ctx && ctx.fetchFn) || (typeof fetch === "function" ? fetch : null);
    const isStatic = cfg.ask === null;
    const askPageHref = safeUrl(cfg.askPage || DEFAULT_ASK_PAGE) || DEFAULT_ASK_PAGE;
    const loginHref = (cfg.login && (safeUrl(cfg.login) || String(cfg.login).startsWith("/"))) ? cfg.login : "/login";

    const statusBadge = el("span", {
      class: `badge space-status ${isStatic ? "badge-subtle" : "grade-attributed"}`,
      text: isStatic ? "Static Host (GitHub Pages)" : "Checking Space status…",
    });

    const authNote = el("span", { class: "card-note ask-auth-note" });
    const answerBox = el("div", { class: "ask-answer", role: "region", "aria-label": "Ask response", hidden: true });
    const statusMsg = el("p", { class: "card-note ask-status", role: "status", "aria-live": "polite" });

    const refreshHealth = async () => {
      statusBadge.textContent = isStatic ? "Static Host (GitHub Pages)" : "Probing Space health…";
      const h = await probeSpaceHealth(cfg, fetchFn);
      statusBadge.textContent = h.label;
      statusBadge.className = `badge space-status ${h.status === "online" ? "grade-confirmed" : (h.status === "static" ? "badge-subtle" : "grade-claimed")}`;
    };

    const refreshAuth = async () => {
      if (isStatic || !cfg.me || !fetchFn) return;
      try {
        const res = await fetchFn(String(cfg.me), { method: "GET", headers: { Accept: "application/json" } });
        if (!res || !res.ok) return;
        const me = await res.json().catch(() => ({}));
        if (me && me.user) {
          authNote.replaceChildren(el("span", { text: `Signed in as @${String(me.user)}` }));
        } else {
          authNote.replaceChildren(
            el("span", { text: "Invited users: " }),
            el("a", { href: loginHref, text: "sign in with Hugging Face" }),
            el("span", { text: " or provide an ephemeral token below." })
          );
        }
      } catch {
        // Non-blocking when offline or unauthorized.
      }
    };

    const spaceHeader = el("div", { class: "card-head" },
      el("div", null,
        el("h3", { text: "Live Space Ask Agent" }),
        el("p", { class: "card-note", text: "Ask natural-language threat-intelligence questions grounded in claim-graph provenance." })
      ),
      el("div", { class: "qb-actions-row" },
        statusBadge,
        !isStatic
          ? el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm ask-wake-btn",
              text: "Wake / Retry",
              onclick: () => { refreshHealth(); },
            })
          : null
      )
    );

    let askCard;
    if (isStatic) {
      askCard = el("section", { class: "card ask-card", "aria-label": "Live Space Ask Agent" },
        spaceHeader,
        el("p", { class: "card-note", text: "This dashboard is served statically on GitHub Pages, where the live Ask backend is not mounted. Open the live Hugging Face Space to run natural-language queries, or connect an AI assistant via MCP below." }),
        el("div", { class: "qb-actions-row" },
          el("a", {
            class: "btn btn-accent btn-sm ask-static-link",
            href: askPageHref,
            target: "_blank",
            rel: "noopener noreferrer",
            text: "Open Live Ask on Hugging Face Space ↗",
          })
        )
      );
    } else {
      const qInput = el("textarea", {
        id: "ask-question-input",
        class: "ask-question-input",
        rows: "3",
        maxlength: "1000",
        placeholder: "e.g. Which ransomware groups targeted healthcare using known-exploited CVEs in 2025?",
        "aria-label": "Question for the live graph agent",
      });
      const tokenInput = el("input", {
        id: "ask-token-input",
        type: "password",
        class: "ask-token-input",
        autocomplete: "off",
        spellcheck: "false",
        placeholder: "hf_... (optional — sent strictly in X-HF-Token header, never saved)",
        "aria-label": "Ephemeral Hugging Face token",
      });
      const askBtn = el("button", {
        type: "button",
        class: "btn btn-accent ask-submit-btn",
        text: "Ask",
      });

      const handleSubmit = async () => {
        const question = qInput.value;
        const token = tokenInput.value;
        askBtn.disabled = true;
        statusMsg.textContent = "Querying live graph agent…";
        answerBox.hidden = true;
        const result = await submitAskQuestion(cfg, question, token, fetchFn);
        askBtn.disabled = false;
        if (!result.ok) {
          statusMsg.textContent = result.error || "Unable to complete request.";
          return;
        }
        statusMsg.textContent = "Answer ready.";
        const citeNodes = result.citations.length
          ? el("ul", { class: "ask-citations" },
              result.citations.map((c) =>
                el("li", null,
                  c.url
                    ? el("a", { href: c.url, target: "_blank", rel: "noopener noreferrer", text: c.title })
                    : el("span", { class: "badge badge-subtle mono", text: c.title })
                )
              )
            )
          : el("p", { class: "card-note", text: "No external public citations returned." });
        answerBox.replaceChildren(
          el("p", { class: "ask-answer-text", text: result.answer || "(Empty response)" }),
          el("h4", { class: "ask-cite-head", text: "Supporting Citations" }),
          citeNodes
        );
        answerBox.hidden = false;
      };

      askBtn.addEventListener("click", handleSubmit);

      askCard = el("section", { class: "card ask-card", "aria-label": "Live Space Ask Agent" },
        spaceHeader,
        authNote,
        el("label", { class: "qb-field", for: "ask-question-input" },
          el("span", { class: "scope-label", text: "Question (max 1000 chars)" }),
          qInput
        ),
        el("label", { class: "qb-field", for: "ask-token-input" },
          el("span", { class: "scope-label", text: "Ephemeral Hugging Face Token (never stored)" }),
          tokenInput
        ),
        el("div", { class: "qb-actions-row" }, askBtn, statusMsg),
        answerBox
      );

      refreshHealth();
      refreshAuth();
    }

    // MCP Endpoint Onboarding Card
    const mcpConfigs = buildMcpConfigs(cfg);
    const mcpCard = el("section", { class: "card mcp-card", "aria-label": "MCP Endpoint Onboarding" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Model Context Protocol (MCP) Onboarding" }),
          el("p", { class: "card-note", text: `Read-only stateless endpoint resolved to ${mcpConfigs.mcpUrl}` })
        )
      ),
      el("div", { class: "mcp-grid" },
        el("div", { class: "mcp-config-card" },
          el("div", { class: "card-head" },
            el("h4", { text: "Remote Streamable HTTP (POST /mcp)" }),
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm mcp-copy-remote",
              text: "Copy JSON",
              onclick: () => _copyText(mcpConfigs.remoteJson, "Copied remote MCP JSON config"),
            })
          ),
          el("pre", { class: "qb-code mono", text: mcpConfigs.remoteJson })
        ),
        el("div", { class: "mcp-config-card" },
          el("div", { class: "card-head" },
            el("h4", { text: "Zero-config local stdio (cyberkg-mcp)" }),
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm mcp-copy-local",
              text: "Copy JSON",
              onclick: () => _copyText(mcpConfigs.localJson, "Copied local cyberkg-mcp JSON config"),
            })
          ),
          el("pre", { class: "qb-code mono", text: mcpConfigs.localJson })
        )
      ),
      el("div", { class: "mcp-prompts-section" },
        el("h4", { text: "Starter Competency-Question Prompts" }),
        el("div", { class: "mcp-prompts" },
          ...MCP_PROMPTS.map((mp) =>
            el("article", { class: "mcp-prompt-card", "data-prompt": mp.name },
              el("div", { class: "card-head" },
                el("div", null,
                  el("strong", { class: "mono", text: mp.name }),
                  el("span", { class: "card-note", text: ` · ${mp.args}` })
                ),
                el("button", {
                  type: "button",
                  class: "btn btn-ghost btn-sm mcp-copy-prompt",
                  text: "Copy prompt",
                  onclick: () => _copyText(mp.starterText, `Copied ${mp.name} starter prompt`),
                })
              ),
              el("p", { class: "card-note", text: mp.description }),
              el("p", { class: "mcp-starter-text mono", text: mp.starterText })
            )
          )
        )
      )
    );

    host.replaceChildren(askCard, mcpCard);
  }

  const PIN_LENSES = Object.freeze([
    { id: "map", label: "World Map" },
    { id: "timeline", label: "Monthly Trend" },
    { id: "breakdown", label: "Top Breakdown" },
    { id: "matrix", label: "Coverage Matrix" },
    { id: "incidents", label: "Incidents" },
    { id: "table", label: "Query Table" },
  ]);

  const STARTER_PINS = Object.freeze([
    {
      title: "Confirmed Attacks Timeline",
      mode: "pulse",
      lens: "timeline",
      span: 1,
      scope: { floor: "confirmed", showInferred: false },
    },
    {
      title: "Global Geography (Claimed+)",
      mode: "pulse",
      lens: "map",
      span: 1,
      scope: { floor: "claimed", showInferred: false },
    },
    {
      title: "Group × Sector Coverage",
      mode: "graph",
      subview: "layers",
      lens: "matrix",
      span: 2,
      scope: { floor: "claimed", showInferred: false },
    },
    {
      title: "AI-Role Attacks Query",
      mode: "query",
      subview: "builder",
      lens: "table",
      span: 1,
      pattern: PRESET_PATTERNS[1].pattern,
      scope: { floor: "claimed", showInferred: false },
    },
  ]);

  let _editingPinId = null;

  function _pinFilteredRows(pin, allRows, data) {
    const scope = (pin && pin.scope && typeof pin.scope === "object") ? pin.scope : null;
    let scopedRows = allRows;
    if (scope) {
      const temp = CKG.createStore(allRows);
      if (scope.floor) temp.setFloor(scope.floor);
      if (scope.showInferred != null) temp.setShowInferred(Boolean(scope.showInferred));
      if (scope.from || scope.to) temp.setDateRange(scope.from || null, scope.to || null);
      if (scope.facets && typeof scope.facets === "object") {
        for (const k of CKG.FACET_KEYS) {
          if (Array.isArray(scope.facets[k]) && scope.facets[k].length) {
            temp.setFacet(k, scope.facets[k]);
          }
        }
      }
      if (scope.flags && typeof scope.flags === "object") {
        for (const fk of CKG.FLAG_KEYS) {
          if (scope.flags[fk]) temp.setFlag(fk, true);
        }
      }
      scopedRows = temp.filterRows();
    }
    if (pin && pin.mode === "graph" && CKG.Network && typeof CKG.Network.resolveSelectionRows === "function") {
      const selIds = (Array.isArray(pin.selectedIds) && pin.selectedIds.length)
        ? pin.selectedIds
        : (Array.isArray(pin.seedIds) && pin.seedIds.length ? pin.seedIds : null);
      if (selIds && selIds.length) {
        const showInf = Boolean(scope && scope.showInferred);
        const idx = CKG.Network.buildGraphIndex(data || { rows: scopedRows }, { rows: scopedRows, showInferred: showInf });
        return CKG.Network.resolveSelectionRows(selIds, idx, scopedRows, showInf).rows;
      }
    }
    return scopedRows;
  }

  function _buildMonthlySeriesForPin(rows) {
    const byMonth = new Map();
    for (const r of rows) {
      if (!r || !r.date || String(r.date).length < 7) continue;
      const ym = String(r.date).slice(0, 7);
      if (!byMonth.has(ym)) byMonth.set(ym, { ym, confirmed: 0, attributed: 0, claimed: 0, speculative: 0 });
      const b = byMonth.get(ym);
      const g = String(r.victim_grade || "claimed").toLowerCase();
      if (g in b) b[g]++;
      else b.claimed++;
    }
    return [...byMonth.values()].sort((a, b) => a.ym.localeCompare(b.ym));
  }

  function _pinCsvPayload(pin, rows, data) {
    const dict = (data && data.dict) || {};
    if (pin.lens === "table" && pin.pattern) {
      const scope = pin.scope || {};
      const res = evaluatePattern(pin.pattern, data, { floor: scope.floor || "claimed", showInferred: Boolean(scope.showInferred) });
      return {
        headers: res.columns.map((c) => c.label),
        rows: res.rows.map((r) => res.columns.map((c) => r[c.key] ?? "")),
      };
    }
    return {
      headers: ["ID", "Date", "Victim", "Named", "Sector", "Country", "Grade"],
      rows: rows.map((r) => [
        r.named ? r.id : "anonymous",
        r.date || "",
        _victimDisplay(r, dict),
        r.named ? "true" : "false",
        r.sector ? dictLabel(r.sector, dict) : "",
        r.country || "",
        r.victim_grade || "",
      ]),
    };
  }

  function _renderPinVizBody(host, pin, rows, data, store) {
    const dict = (data && data.dict) || {};
    const meta = (data && data.meta) || null;
    const lens = pin.lens || (pin.pattern ? "table" : "breakdown");

    if (lens === "map") {
      const counts = {};
      for (const r of rows) {
        if (r && r.country) counts[r.country] = (counts[r.country] || 0) + 1;
      }
      Viz.worldMap(host, {
        world: data && data.world,
        counts,
        selected: [],
        onCountryClick: (iso2) => store.toggleFacet("country", iso2),
      });
    } else if (lens === "timeline") {
      Viz.monthlyTimeline(host, {
        months: _buildMonthlySeriesForPin(rows),
        lastDate: meta && meta.last_date,
        onMonthClick: (ym) => {
          const end = CKG.monthEndDate(ym);
          if (end) store.setDateRange(`${ym}-01`, end);
        },
      });
    } else if (lens === "matrix") {
      const secCounts = new Map();
      const grpCounts = new Map();
      const values = {};
      for (const r of rows) {
        if (!r || !r.sector) continue;
        secCounts.set(r.sector, (secCounts.get(r.sector) || 0) + 1);
        for (const g of r.groups || []) {
          grpCounts.set(g, (grpCounts.get(g) || 0) + 1);
          if (!values[g]) values[g] = {};
          values[g][r.sector] = (values[g][r.sector] || 0) + 1;
        }
      }
      const topGroups = [...grpCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([key]) => ({ key, label: dictLabel(key, dict) }));
      const topSectors = [...secCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([key]) => ({ key, label: dictLabel(key, dict) }));
      Viz.matrix(host, {
        rowLabel: "Group",
        rows: topGroups,
        cols: topSectors,
        values,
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
    } else if (lens === "incidents") {
      dataTable(host, {
        caption: pin.title || "Pinned incidents",
        rows,
        pageSize: 8,
        searchable: false,
        initialSort: { key: "date", dir: "desc" },
        columns: [
          { key: "date", label: "Date", sortValue: (r) => r.date || "" },
          {
            key: "victim",
            label: "Victim",
            sortValue: (r) => _victimDisplay(r, dict),
            render: (r) => el("span", { class: "pin-victim-cell" },
              el("span", { class: `badge grade-${String(r.victim_grade || "claimed").toLowerCase()}`, text: CKG.gradeGlyph(r.victim_grade) }),
              el("span", { text: ` ${_victimDisplay(r, dict)}` })
            ),
          },
          { key: "sector", label: "Sector", sortValue: (r) => dictLabel(r.sector, dict), render: (r) => r.sector ? dictLabel(r.sector, dict) : "–" },
          { key: "victim_grade", label: "Grade", render: (r) => r.victim_grade || "–" },
        ],
      });
    } else if (lens === "table" && pin.pattern) {
      const scope = pin.scope || {};
      const res = evaluatePattern(pin.pattern, data, {
        floor: scope.floor || "claimed",
        showInferred: Boolean(scope.showInferred),
      });
      dataTable(host, {
        caption: pin.title || "Pinned query",
        rows: res.rows,
        pageSize: 8,
        searchable: false,
        columns: res.columns.map((c) => ({
          key: c.key,
          label: c.label,
          numeric: Boolean(c.numeric),
          sortValue: (r) => r[c.key],
          render: (r) => el("span", { text: r[c.key] == null ? "–" : String(r[c.key]) }),
        })),
      });
    } else {
      const counts = new Map();
      for (const r of rows) {
        if (!r || !r.sector) continue;
        counts.set(r.sector, (counts.get(r.sector) || 0) + 1);
      }
      const items = [...counts.entries()]
        .map(([key, count]) => ({ key, label: dictLabel(key, dict), count }))
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
      Viz.facetBars(host, {
        valueLabel: "Sector",
        items,
        total: rows.length,
        limit: 6,
        onBarClick: (sec) => store.toggleFacet("sector", sec),
      });
    }
  }

  function _restorePinScope(pin, store) {
    const scope = (pin && pin.scope && typeof pin.scope === "object") ? pin.scope : null;
    // Always reset pre-existing facets, flags, and date range before applying saved scope.
    const nextFacets = Object.fromEntries(CKG.FACET_KEYS.map((k) => [k, []]));
    if (scope && scope.facets && typeof scope.facets === "object") {
      for (const k of CKG.FACET_KEYS) {
        nextFacets[k] = Array.isArray(scope.facets[k]) ? [...scope.facets[k]] : [];
      }
    }
    store.setFacetsBatch(nextFacets);
    for (const fk of CKG.FLAG_KEYS) {
      store.setFlag(fk, Boolean(scope && scope.flags && scope.flags[fk]));
    }
    if (scope) {
      if (scope.floor) store.setFloor(scope.floor);
      if (scope.showInferred != null) store.setShowInferred(Boolean(scope.showInferred));
      store.setDateRange(scope.from || null, scope.to || null);
    } else {
      store.setDateRange(null, null);
    }
    if (pin && pin.pattern) {
      _builderState = _clonePattern(pin.pattern);
    }
    if (pin && pin.mode === "graph" && CKG.Network) {
      if (Array.isArray(pin.seedIds) && pin.seedIds.length && typeof CKG.Network.setSeed === "function") {
        CKG.Network.setSeed(pin.seedIds);
      }
      if (Array.isArray(pin.selectedIds) && typeof CKG.Network.setSelection === "function") {
        CKG.Network.setSelection(pin.selectedIds);
      }
      if (pin.layout && typeof CKG.Network.setLayout === "function") {
        CKG.Network.setLayout(pin.layout);
      }
      if (pin.subMode && typeof CKG.Network.setSubMode === "function") {
        CKG.Network.setSubMode(pin.subMode);
      }
    }
    const targetMode = (pin && pin.mode) || "pulse";
    const targetSub = (pin && (pin.subview || pin.subMode)) || null;
    store.setMode(targetMode, targetSub);
    announce(`Restored scope for ${pin.title || "pinned widget"}`);
  }

  function _renderPinboardView(host, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const allRows = store.getRows();
    const st = store.getState();
    const pins = st.pins || [];

    const shareUrl = () => {
      const frag = store.toFragment() || "#mode=query&sub=pinboard";
      const base = (typeof location !== "undefined" && location.href)
        ? location.href.split("#")[0]
        : "";
      return base + frag;
    };

    const toolbar = el("div", { class: "card pinboard-toolbar" },
      el("div", { class: "pinboard-toolbar-inner" },
        el("div", { class: "pinboard-status-wrap" },
          el("h3", { text: "Stateless URL Pinboard" }),
          el("span", { class: "badge mono pin-count-badge", text: `${pins.length} / ${CKG.MAX_PINS} pinned` })
        ),
        el("div", { class: "qb-actions-row" },
          el("button", {
            type: "button",
            class: "btn btn-sm pin-copy-share",
            text: "Copy Share Link",
            onclick: () => _copyText(shareUrl(), "Copied Pinboard share link"),
          }),
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm pin-clear-all",
            disabled: pins.length === 0,
            text: "Clear Pinboard",
            onclick: () => {
              _editingPinId = null;
              store.clearPins();
              announce("Cleared Pinboard");
              _renderPinboardView(host, ctx);
            },
          })
        )
      ),
      el("p", { class: "card-note", text: "All pinned widgets are encoded directly into the URL #fragment (unpadded RFC 4648 §5 base64url JSON) — zero server storage." })
    );

    if (!pins.length) {
      const emptyCard = el("section", { class: "card pinboard-empty", "aria-label": "Empty Pinboard" },
        el("p", { class: "empty-state", text: "Your Pinboard is empty. Use + Pin View in Pulse, Defend, Graph, or Pattern Builder — or start with a suggestion below:" }),
        el("div", { class: "pin-starters" },
          ...STARTER_PINS.map((sp, idx) =>
            el("button", {
              type: "button",
              class: "btn btn-sm pin-starter-btn",
              text: `+ ${sp.title}`,
              onclick: () => {
                const added = store.addPin({
                  id: `pin-starter-${idx}-${Date.now()}`,
                  title: sp.title,
                  mode: sp.mode,
                  subview: sp.subview || null,
                  lens: sp.lens,
                  span: sp.span || 1,
                  pattern: sp.pattern ? _clonePattern(sp.pattern) : undefined,
                  scope: Object.assign({}, sp.scope),
                  createdAt: new Date().toISOString(),
                });
                announce(added ? `Added starter pin: ${sp.title}` : "Pinboard limit (12) reached");
                _renderPinboardView(host, ctx);
              },
            })
          )
        )
      );
      host.replaceChildren(toolbar, emptyCard);
      return;
    }

    const cards = pins.map((pin) => {
      const pinRows = _pinFilteredRows(pin, allRows, data);
      const isSpan2 = Number(pin.span) === 2;
      const isEditing = _editingPinId === pin.id;

      let titleNode;
      if (isEditing) {
        const input = el("input", {
          type: "text",
          class: "qb-input pin-rename-input",
          value: pin.title || "Pinned view",
          "aria-label": "Rename pinned widget",
        });
        const save = () => {
          const nextTitle = String(input.value || "").trim() || "Pinned view";
          _editingPinId = null;
          store.updatePin(pin.id, { title: nextTitle });
          announce(`Renamed pin to ${nextTitle}`);
          _renderPinboardView(host, ctx);
        };
        input.addEventListener("keydown", (evt) => {
          if (evt.key === "Enter") {
            evt.preventDefault();
            save();
          } else if (evt.key === "Escape") {
            evt.preventDefault();
            _editingPinId = null;
            _renderPinboardView(host, ctx);
          }
        });
        titleNode = el("div", { class: "pin-rename-row" },
          input,
          el("button", { type: "button", class: "btn btn-sm pin-rename-save", text: "Save", onclick: save })
        );
      } else {
        titleNode = el("div", { class: "pin-title-row" },
          el("h4", { class: "pin-title", text: pin.title || "Pinned view" }),
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm pin-rename-btn",
            "aria-label": `Rename ${pin.title || "pinned widget"}`,
            text: "✎",
            onclick: () => {
              _editingPinId = pin.id;
              _renderPinboardView(host, ctx);
            },
          })
        );
      }

      const lensSel = el("select", {
        class: "qb-select pin-lens-select",
        "aria-label": `Switch lens for ${pin.title || "pinned widget"}`,
        onchange: (evt) => {
          store.updatePin(pin.id, { lens: evt.target.value });
          _renderPinboardView(host, ctx);
        },
      },
      PIN_LENSES.filter((l) => l.id !== "table" || Boolean(pin.pattern)).map((l) =>
        el("option", { value: l.id, selected: (pin.lens || (pin.pattern ? "table" : "breakdown")) === l.id, text: l.label })
      ));

      const widthBtn = el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm pin-width-btn",
        "aria-pressed": String(isSpan2),
        text: isSpan2 ? "2×" : "1×",
        onclick: () => {
          store.updatePin(pin.id, { span: isSpan2 ? 1 : 2 });
          _renderPinboardView(host, ctx);
        },
      });

      const csvBtn = el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm pin-csv-btn",
        text: "CSV",
        onclick: () => {
          const payload = _pinCsvPayload(pin, pinRows, data);
          downloadCsv(`cyberkg-pin-${pin.id}.csv`, toCsv(payload.headers, payload.rows));
        },
      });

      const restoreBtn = el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm pin-restore-btn",
        text: "Restore Scope ↗",
        onclick: () => _restorePinScope(pin, store),
      });

      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm pin-remove-btn",
        "aria-label": `Remove ${pin.title || "pinned widget"}`,
        text: "×",
        onclick: () => {
          if (_editingPinId === pin.id) _editingPinId = null;
          store.removePin(pin.id);
          announce(`Removed pin: ${pin.title || pin.id}`);
          _renderPinboardView(host, ctx);
        },
      });

      const body = el("div", { class: "pin-card-body" });
      _renderPinVizBody(body, pin, pinRows, data, store);

      return el("article", { class: `card pin-card${isSpan2 ? " pin-span-2" : ""}`, "data-pin-id": pin.id },
        el("div", { class: "pin-card-head" },
          titleNode,
          el("div", { class: "pin-card-controls" }, lensSel, widthBtn, csvBtn, restoreBtn, removeBtn)
        ),
        body
      );
    });

    const grid = el("div", { class: "pinboard-grid" }, cards);
    host.replaceChildren(toolbar, grid);
  }

  function _resolveSubview(store) {
    const st = store.getState();
    if (st.subview && VALID_SUBVIEWS.has(st.subview)) {
      _activeSubview = st.subview;
      return st.subview;
    }
    return _activeSubview || "builder";
  }

  function _buildSubtabs(activeId, store) {
    const buttons = [];
    const activate = (nextId) => {
      _activeSubview = nextId;
      store.setMode("query", nextId);
      announce(`Switched Query & AI view to ${(SUBVIEWS.find((s) => s.id === nextId) || {}).label || nextId}`);
    };

    SUBVIEWS.forEach((sv, idx) => {
      const selected = sv.id === activeId;
      const btn = el("button", {
        type: "button",
        role: "tab",
        id: `qa-subtab-${sv.id}`,
        class: "qa-subtab",
        "data-subview": sv.id,
        "aria-selected": String(selected),
        "aria-controls": `qa-subpanel-${sv.id}`,
        tabindex: selected ? "0" : "-1",
      },
      el("span", { class: "qa-subtab-label", text: sv.label }));

      btn.addEventListener("click", () => activate(sv.id));
      btn.addEventListener("keydown", (evt) => {
        if (evt.key === "ArrowRight") {
          evt.preventDefault();
          buttons[(idx + 1) % buttons.length].focus();
        } else if (evt.key === "ArrowLeft") {
          evt.preventDefault();
          buttons[(idx - 1 + buttons.length) % buttons.length].focus();
        } else if (evt.key === "Home") {
          evt.preventDefault();
          buttons[0].focus();
        } else if (evt.key === "End") {
          evt.preventDefault();
          buttons[buttons.length - 1].focus();
        } else if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          activate(sv.id);
        }
      });
      buttons.push(btn);
    });

    return el("div", { class: "qa-subtabs", role: "tablist", "aria-label": "Query and AI views" }, buttons);
  }

  function renderQueryAi(container, ctx) {
    if (!container || !ctx || !ctx.store) return;
    const activeId = _resolveSubview(ctx.store);
    const st = ctx.store.getState();

    const header = el("div", { class: "section-header" },
      el("div", null,
        el("h2", { text: "Query & AI Workbench" }),
        el("p", { class: "section-sub", text: `Compile ADR 0020 SPARQL 1.1 claim-graph queries, connect via MCP or Space Ask, and manage up to ${CKG.MAX_PINS} stateless URL pins.` })
      )
    );

    const subtabs = _buildSubtabs(activeId, ctx.store);
    const subpanels = SUBVIEWS.map((sv) => {
      const isActive = sv.id === activeId;
      const panelEl = el("div", {
        id: `qa-subpanel-${sv.id}`,
        role: "tabpanel",
        class: "qa-subpanel",
        "aria-labelledby": `qa-subtab-${sv.id}`,
        hidden: !isActive,
      });
      if (isActive) {
        if (sv.id === "ask") _renderAskView(panelEl, ctx);
        else if (sv.id === "pinboard") _renderPinboardView(panelEl, ctx);
        else _renderBuilderView(panelEl, ctx);
      }
      return panelEl;
    });

    container.replaceChildren(header, subtabs, ...subpanels);

    if (activeId === "ask" && st.subview === "ask" && _scrolledAskFor !== ctx.store) {
      _scrolledAskFor = ctx.store;
      if (typeof container.scrollIntoView === "function") {
        container.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  }

  CKG.QueryAI = {
    ONTOLOGY_BASE,
    DEFAULT_SPACE_ORIGIN,
    DEFAULT_ASK_PAGE,
    DEFAULT_MCP_URL,
    SUBVIEWS,
    ROOT_CLASSES,
    CLAUSE_MODES,
    RELATIONS,
    PRESET_PATTERNS,
    MCP_PROMPTS,
    PIN_LENSES,
    STARTER_PINS,
    compilePattern,
    evaluatePattern,
    diffNaiveUnion,
    resolveMcpUrl,
    resolveSpaceOrigin,
    buildMcpConfigs,
    probeSpaceHealth,
    submitAskQuestion,
    render: renderQueryAi,
  };

  CKG.registerMode("query", renderQueryAi);
})(typeof window !== "undefined" ? window : globalThis);
