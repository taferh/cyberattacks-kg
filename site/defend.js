// DevSecOps Competency-Question Defend workbench (CQ1 through CQ14) for Cyberattacks KG.
// Zero build step, zero external dependencies, pure DOM node construction (no unsafe markup strings).
// Registers with window.CKG.registerMode("defend", ...).
(function (root) {
  "use strict";

  const CKG = root.CKG;
  const Viz = CKG && CKG.Viz;
  if (!CKG || !Viz) {
    throw new Error("site/defend.js requires window.CKG and window.CKG.Viz");
  }

  const { el, fmt, pct, toCsv, daysBetween, announce, countryName } = CKG;
  const { dictLabel, facetBars, dataTable, downloadCsv } = Viz;

  const SUBVIEWS = Object.freeze([
    { id: "patch", label: "Patch & Supply Chain", cqs: "CQ1–CQ5, CQ10" },
    { id: "actors", label: "Actors, Lineage & Mitigations", cqs: "CQ6–CQ9, CQ11" },
    { id: "ai", label: "AI & Autonomy", cqs: "CQ14" },
    { id: "impact", label: "Impact & Leak-Site Reality", cqs: "CQ12, CQ13" },
  ]);

  const VALID_SUBVIEWS = new Set(SUBVIEWS.map((s) => s.id));

  const _expandedProofs = new Set();
  let _selectedEco = "all";
  let _pkgQuery = "";
  let _activeSubview = "patch";

  function _victimDisplay(row, dict) {
    if (CKG.Pulse && typeof CKG.Pulse.victimDisplay === "function") {
      return CKG.Pulse.victimDisplay(row, dict);
    }
    if (row && row.named && row.victim) return String(row.victim);
    const parts = [
      row && row.sector ? dictLabel(row.sector, dict) : "Unknown sector",
      row && row.country ? countryName(row.country) : "Unknown country",
      row && row.size ? dictLabel(row.size, dict) : "Unknown size",
    ];
    return `Anonymous victim · ${parts.join(" · ")}`;
  }

  function _gradeBadge(grade) {
    if (CKG.Pulse && typeof CKG.Pulse.gradeBadge === "function") {
      return CKG.Pulse.gradeBadge(grade);
    }
    if (!grade) return null;
    const g = String(grade).toLowerCase();
    return el("span", { class: `badge grade-${g}`, text: CKG.labelOf(g) });
  }

  function _resolveSubview(store) {
    const st = store.getState();
    if (st.subview && VALID_SUBVIEWS.has(st.subview)) {
      _activeSubview = st.subview;
      return st.subview;
    }
    return _activeSubview || "patch";
  }

  function _speedBucket(days) {
    if (days == null || !Number.isFinite(days)) return "Unknown";
    if (days <= 7) return "≤ 0–7d";
    if (days <= 30) return "8–30d";
    if (days <= 90) return "31–90d";
    if (days <= 365) return "91–365d";
    return "> 1y";
  }

  const SPEED_BUCKET_ORDER = Object.freeze(["≤ 0–7d", "8–30d", "31–90d", "91–365d", "> 1y", "Unknown"]);

  function _severityClass(severity) {
    const s = String(severity || "").toUpperCase();
    if (s === "CRITICAL") return "cve-badge-critical";
    if (s === "HIGH") return "cve-badge-high";
    if (s === "MEDIUM") return "cve-badge-medium";
    if (s === "LOW") return "cve-badge-low";
    return "badge-subtle";
  }

  function _formatEpss(epss) {
    if (epss == null || !Number.isFinite(Number(epss))) return "–";
    return `${(Number(epss) * 100).toFixed(1)}%`;
  }

  function _computeCveStats(rows, entities) {
    const vulns = (entities && entities.vulns) || {};
    const groupsMeta = (entities && entities.groups) || {};
    const categories = (entities && entities.categories) || {};
    const packages = (entities && entities.packages) || {};

    const activeGroupSet = new Set();
    for (const r of rows) {
      if (Array.isArray(r.groups)) {
        for (const g of r.groups) activeGroupSet.add(g);
      }
    }

    const statsMap = new Map();
    const ensure = (vid) => {
      if (!statsMap.has(vid)) {
        const meta = vulns[vid] || {};
        statsMap.set(vid, {
          id: vid,
          cve: meta.cve || vid,
          meta,
          statedAttacks: [],
          inferredAttacks: [],
          activeGroups: new Map(), // gid -> grade
          allGroups: new Map(),    // gid -> grade
          earliestAttackDate: null,
          earliestExploitGroupAttackDate: null,
          categoryLabel: meta.category
            ? (categories[meta.category] || dictLabel(meta.category, null))
            : "Uncategorized",
          packages: Array.isArray(meta.packages)
            ? meta.packages.map((pid) => ({ id: pid, ...(packages[pid] || {}) }))
            : [],
        });
      }
      return statsMap.get(vid);
    };

    for (const vid of Object.keys(vulns)) ensure(vid);

    for (const [gid, g] of Object.entries(groupsMeta)) {
      if (!g || !g.cves || typeof g.cves !== "object") continue;
      for (const [vid, grade] of Object.entries(g.cves)) {
        const st = ensure(vid);
        st.allGroups.set(gid, grade || "claimed");
        if (activeGroupSet.has(gid)) {
          st.activeGroups.set(gid, grade || "claimed");
        }
      }
    }

    for (const r of rows) {
      const statedList = Array.isArray(r.vulns) ? r.vulns : [];
      const statedSet = new Set(statedList);
      for (const vid of statedList) {
        const st = ensure(vid);
        st.statedAttacks.push(r);
        if (Array.isArray(r.groups)) {
          for (const g of r.groups) {
            if (!st.activeGroups.has(g)) st.activeGroups.set(g, r.group_grade || "claimed");
            if (!st.allGroups.has(g)) st.allGroups.set(g, r.group_grade || "claimed");
          }
        }
        if (r.date && (!st.earliestAttackDate || r.date < st.earliestAttackDate)) {
          st.earliestAttackDate = r.date;
        }
      }
      if (Array.isArray(r.vulns_inferred)) {
        for (const vid of r.vulns_inferred) {
          if (statedSet.has(vid)) continue;
          const st = ensure(vid);
          st.inferredAttacks.push(r);
        }
      }
    }

    for (const r of rows) {
      if (!r.date || !Array.isArray(r.groups)) continue;
      for (const gid of r.groups) {
        const g = groupsMeta[gid];
        if (!g || !g.cves) continue;
        for (const vid of Object.keys(g.cves)) {
          const st = statsMap.get(vid);
          if (!st) continue;
          if (!st.earliestExploitGroupAttackDate || r.date < st.earliestExploitGroupAttackDate) {
            st.earliestExploitGroupAttackDate = r.date;
          }
        }
      }
    }

    const list = [];
    for (const st of statsMap.values()) {
      const pub = st.meta.published || null;
      const kev = st.meta.kev || null;
      const targetDate = kev || st.earliestAttackDate || st.earliestExploitGroupAttackDate || null;
      const targetKind = kev ? "KEV" : (st.earliestAttackDate ? "attack" : (st.earliestExploitGroupAttackDate ? "group" : null));
      let speedDays = null;
      if (pub && targetDate) {
        const d = daysBetween(pub, targetDate);
        if (d != null && Number.isFinite(d)) speedDays = d;
      }
      st.speedDays = speedDays;
      st.speedTargetKind = targetKind;
      st.speedBucket = _speedBucket(speedDays);
      const toOptNum = (v) => {
        if (v == null || (typeof v === "string" && v.trim() === "")) return null;
        const n = Number(v);
        return Number.isFinite(n) ? n : null;
      };
      st.epssNum = toOptNum(st.meta.epss);
      st.cvssNum = toOptNum(st.meta.cvss);
      const speedBonus = speedDays != null && speedDays <= 7 ? 30 : (speedDays != null && speedDays <= 30 ? 15 : 0);
      st.score = (st.statedAttacks.length * 1000)
        + (st.activeGroups.size * 200)
        + (st.meta.kev ? 80 : 0)
        + (st.meta.ransomware ? 60 : 0)
        + (st.meta.automatable ? 45 : 0)
        + speedBonus
        + ((st.epssNum || 0) * 40)
        + ((st.cvssNum || 0) * 2);
      list.push(st);
    }

    list.sort((a, b) => b.score - a.score || b.statedAttacks.length - a.statedAttacks.length || (b.epssNum || -1) - (a.epssNum || -1) || a.cve.localeCompare(b.cve));
    return list;
  }

  function _renderProofDrawer(st, dict, showInferred, store) {
    const groupItems = [...st.activeGroups.entries()].map(([gid, grade]) => {
      const label = dictLabel(gid, dict);
      return el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm proof-entity-btn",
        onclick: () => store.setInspector({ kind: "group", id: gid, label }),
      },
        el("span", { text: label }),
        _gradeBadge(grade)
      );
    });

    const attackNodes = st.statedAttacks.slice(0, 6).map((r) => {
      const label = _victimDisplay(r, dict);
      return el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm proof-entity-btn",
        onclick: () => store.setInspector({ kind: "attack", id: r.id, label }),
      },
        el("span", { text: label }),
        _gradeBadge(r.victim_grade)
      );
    });

    const inferredAttackNodes = showInferred
      ? st.inferredAttacks.slice(0, 6).map((r) => {
          const label = _victimDisplay(r, dict);
          return el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm proof-entity-btn proof-inferred-btn",
            onclick: () => store.setInspector({ kind: "attack", id: r.id, label }),
          },
            el("span", { text: label }),
            el("span", { class: "badge grade-inferred", text: "◇ inferred" })
          );
        })
      : [];

    const pkgNodes = st.packages.map((p) =>
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm proof-entity-btn",
        text: p.name || p.id,
        onclick: () => store.setInspector({ kind: "package", id: p.id, label: p.name || p.id }),
      })
    );

    const catLabel = st.categoryLabel || "Uncategorized";
    const hops = el("div", { class: "proof-hops" },
      el("div", { class: "proof-hop" },
        el("span", { class: "proof-hop-label", text: "Hop 1 · Exploiting Groups" }),
        el("div", { class: "proof-hop-items" },
          groupItems.length ? groupItems : el("span", { class: "card-note", text: "No active groups in current scope." })
        )
      ),
      el("span", { class: "proof-arrow", "aria-hidden": "true", text: "→" }),
      el("div", { class: "proof-hop" },
        el("span", { class: "proof-hop-label", text: "Hop 2 · Attacks / Claims" }),
        el("div", { class: "proof-hop-items" },
          attackNodes.length ? attackNodes : el("span", { class: "card-note", text: "No stated attacks in current scope." }),
          inferredAttackNodes
        )
      ),
      el("span", { class: "proof-arrow", "aria-hidden": "true", text: "→" }),
      el("div", { class: "proof-hop" },
        el("span", { class: "proof-hop-label", text: "Hop 3 · CVE → Category / Package" }),
        el("div", { class: "proof-hop-items" },
          el("span", { class: "badge mono", text: st.cve }),
          el("span", { class: "badge badge-subtle", text: catLabel }),
          ...pkgNodes
        )
      )
    );

    const actions = el("div", { class: "proof-actions" },
      el("button", {
        type: "button",
        class: "btn btn-sm",
        "data-action": "open-inspector",
        text: "Open CVE Dossier",
        onclick: () => store.setInspector({ kind: "vuln", id: st.id, label: st.cve }),
      }),
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm",
        "data-action": "trace-path",
        text: "Trace Path in Graph",
        onclick: () => {
          store.setExtra("pathFrom", st.id);
          store.setMode("graph", "paths");
          announce(`Tracing path from ${st.cve} in Graph`);
        },
      })
    );

    return el("tr", { class: "proof-drawer-row", "data-proof-for": st.cve },
      el("td", { colspan: String(showInferred ? 10 : 9) },
        el("div", { class: "proof-drawer", "data-cve": st.cve, role: "region", "aria-label": `3-hop causal proof for ${st.cve}` },
          el("div", { class: "proof-drawer-head" },
            el("strong", { text: `3-Hop Causal Proof: ${st.cve}` }),
            el("span", { class: "card-note", text: st.meta.name || "Linked through group exploitation claims, attacks, and affected products." })
          ),
          hops,
          actions
        )
      )
    );
  }

  function _renderPatchView(host, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const entities = data.entities || {};
    const st = store.getState();
    const rows = store.filterRows();
    const showInferred = Boolean(st.showInferred);

    const cveList = _computeCveStats(rows, entities);
    const priorityList = cveList.slice(0, 50);

    const openVuln = (vid, label) => store.setInspector({ kind: "vuln", id: vid, label: label || vid });

    // 1. Priority CVE Triage Table (CQ1, CQ5)
    const triageBody = el("tbody");
    const renderTriageRows = () => {
      const trs = [];
      for (const item of priorityList) {
        const isExpanded = _expandedProofs.has(item.cve);
        const speedText = item.speedDays != null
          ? `${item.speedDays}d${item.speedTargetKind ? " → " + item.speedTargetKind : ""}`
          : "–";
        const productText = [item.meta.vendor, item.meta.product].filter(Boolean).join(" ") || "–";

        const badges = [];
        if (item.meta.kev) badges.push(el("span", { class: "badge cve-badge-kev", text: `✓ KEV (${item.meta.kev})` }));
        if (item.meta.ransomware) badges.push(el("span", { class: "badge cve-badge-ransomware", text: "⚠ Ransomware" }));
        if (item.meta.automatable) badges.push(el("span", { class: "badge cve-badge-auto", text: "Automatable" }));

        const cells = [
          el("td", null,
            el("button", {
              type: "button",
              class: "stream-open-btn mono",
              "data-open-vuln": item.id,
              text: item.cve,
              onclick: () => openVuln(item.id, item.cve),
            })
          ),
          el("td", null,
            el("div", { class: "defend-cell-stack" },
              el("span", { text: productText }),
              el("span", { class: "card-note", text: item.categoryLabel })
            )
          ),
          el("td", { class: "n num", text: fmt.format(item.activeGroups.size) }),
          el("td", { class: "n num", text: fmt.format(item.statedAttacks.length) }),
        ];

        if (showInferred) {
          cells.push(
            el("td", { class: "n num defend-inferred-cell" },
              el("span", { class: "badge grade-inferred num", text: `◇ ${fmt.format(item.inferredAttacks.length)}` })
            )
          );
        }

        cells.push(
          el("td", null,
            badges.length
              ? el("div", { class: "defend-badge-row" }, badges)
              : el("span", { class: "card-note", text: "Not in KEV" })
          ),
          el("td", { class: "n num", text: _formatEpss(item.epssNum) }),
          el("td", { class: "n" },
            item.cvssNum != null
              ? el("span", { class: `badge num ${_severityClass(item.meta.severity)}`, text: `${item.cvssNum}${item.meta.severity ? " " + item.meta.severity : ""}` })
              : el("span", { class: "card-note", text: "–" })
          ),
          el("td", { class: "n mono", text: speedText }),
          el("td", null,
            el("button", {
              type: "button",
              class: "btn btn-ghost btn-sm proof-toggle-btn",
              "aria-expanded": String(isExpanded),
              "data-cve": item.cve,
              text: isExpanded ? "Hide proof" : "Why? (3 hops)",
              onclick: () => {
                if (_expandedProofs.has(item.cve)) _expandedProofs.delete(item.cve);
                else _expandedProofs.add(item.cve);
                renderTriageRows();
              },
            })
          )
        );

        const rowAttrs = {
          "data-cve": item.cve,
          "data-stated": String(item.statedAttacks.length),
          "data-groups": String(item.activeGroups.size),
        };
        if (showInferred) rowAttrs["data-inferred"] = String(item.inferredAttacks.length);
        trs.push(el("tr", rowAttrs, cells));

        if (isExpanded) {
          trs.push(_renderProofDrawer(item, dict, showInferred, store));
        }
      }

      if (!trs.length) {
        trs.push(el("tr", null, el("td", { colspan: String(showInferred ? 10 : 9), class: "viz-empty-cell", text: "No vulnerabilities loaded for the current scope." })));
      }
      triageBody.replaceChildren(...trs);
    };

    const headCells = [
      el("th", { scope: "col", "data-col": "cve", text: "CVE" }),
      el("th", { scope: "col", "data-col": "product", text: "Product / Category" }),
      el("th", { scope: "col", "data-col": "groups", class: "n", text: "Active Groups" }),
      el("th", { scope: "col", "data-col": "stated", class: "n", text: "Stated Attacks" }),
    ];
    if (showInferred) {
      headCells.push(el("th", { scope: "col", "data-col": "inferred", class: "n", text: "◇ Inferred Possible" }));
    }
    headCells.push(
      el("th", { scope: "col", "data-col": "status", text: "KEV & Flags" }),
      el("th", { scope: "col", "data-col": "epss", class: "n", text: "EPSS 30d" }),
      el("th", { scope: "col", "data-col": "cvss", class: "n", text: "CVSS" }),
      el("th", { scope: "col", "data-col": "speed", class: "n", text: "Pub → Exploit" }),
      el("th", { scope: "col", "data-col": "proof", text: "Causal Proof" })
    );

    renderTriageRows();

    const triageCard = el("section", { class: "card", "data-section": "priority-cves", "aria-label": "Priority CVE Triage" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Priority CVE Triage (CQ1, CQ5)" }),
          el("p", { class: "card-note", text: `Showing ${fmt.format(priorityList.length)} of ${fmt.format(cveList.length)} CVEs (CSV exports all ${fmt.format(cveList.length)}). Ranked by stated attacks, active exploiting groups, CISA KEV, ransomware, automatable flag, exploit speed, EPSS, and CVSS. Inferred links are counted strictly apart.` })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm",
          text: "CSV",
          onclick: () => {
            const headers = ["CVE", "Product", "Category", "Active Groups", "Stated Attacks", ...(showInferred ? ["Inferred Possible"] : []), "KEV", "Ransomware", "Automatable", "EPSS %", "CVSS", "Severity", "Speed Days"];
            const csvRows = cveList.map((item) => [
              item.cve,
              [item.meta.vendor, item.meta.product].filter(Boolean).join(" "),
              item.categoryLabel,
              item.activeGroups.size,
              item.statedAttacks.length,
              ...(showInferred ? [item.inferredAttacks.length] : []),
              item.meta.kev || "",
              item.meta.ransomware ? "true" : "false",
              item.meta.automatable ? "true" : "false",
              _formatEpss(item.epssNum),
              item.cvssNum != null ? item.cvssNum : "",
              item.meta.severity || "",
              item.speedDays != null ? item.speedDays : "",
            ]);
            Viz.downloadCsv("cyberkg-priority-cves.csv", toCsv(headers, csvRows));
          },
        })
      ),
      el("div", { class: "table-wrap" },
        el("table", { class: "data cve-triage-table" },
          el("caption", { class: "sr-only", text: "Priority CVE triage ranked by exploitation and severity" }),
          el("thead", null, el("tr", null, headCells)),
          triageBody
        )
      )
    );

    // 2. Proactive High-EPSS Non-KEV Watchlist (CQ4)
    const watchlist = cveList
      .filter((item) => !item.meta.kev && item.epssNum != null && item.epssNum >= 0.5)
      .sort((a, b) => b.epssNum - a.epssNum || a.cve.localeCompare(b.cve));

    const watchlistCard = el("section", { class: "card", "data-section": "epss-watchlist", "aria-label": "High-EPSS Non-KEV Watchlist" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Proactive High-EPSS Non-KEV Watchlist (CQ4)" }),
          el("p", { class: "card-note", text: "CVEs with EPSS ≥ 50% exploitation probability not yet listed in CISA KEV." })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm",
          text: "CSV",
          onclick: () => {
            const csv = toCsv(
              ["CVE", "Product", "Category", "EPSS %", "CVSS", "Severity", "Published"],
              watchlist.map((w) => [w.cve, [w.meta.vendor, w.meta.product].filter(Boolean).join(" "), w.categoryLabel, _formatEpss(w.epssNum), w.cvssNum ?? "", w.meta.severity || "", w.meta.published || ""])
            );
            Viz.downloadCsv("cyberkg-epss-watchlist.csv", csv);
          },
        })
      ),
      watchlist.length
        ? el("div", { class: "table-wrap" },
            el("table", { class: "data watchlist-table" },
              el("caption", { class: "sr-only", text: "High-EPSS vulnerabilities not yet in CISA KEV" }),
              el("thead", null,
                el("tr", null,
                  el("th", { scope: "col", text: "CVE" }),
                  el("th", { scope: "col", text: "Product / Category" }),
                  el("th", { scope: "col", class: "n", text: "EPSS 30d" }),
                  el("th", { scope: "col", class: "n", text: "CVSS" }),
                  el("th", { scope: "col", text: "Published" })
                )
              ),
              el("tbody", null,
                watchlist.map((w) =>
                  el("tr", { "data-cve": w.cve },
                    el("td", null,
                      el("button", {
                        type: "button",
                        class: "stream-open-btn mono",
                        text: w.cve,
                        onclick: () => openVuln(w.id, w.cve),
                      })
                    ),
                    el("td", null,
                      el("span", { text: [w.meta.vendor, w.meta.product].filter(Boolean).join(" ") || "–" }),
                      el("span", { class: "card-note", text: ` · ${w.categoryLabel}` })
                    ),
                    el("td", { class: "n num", text: _formatEpss(w.epssNum) }),
                    el("td", { class: "n" },
                      w.cvssNum != null
                        ? el("span", { class: `badge num ${_severityClass(w.meta.severity)}`, text: `${w.cvssNum}` })
                        : el("span", { class: "card-note", text: "–" })
                    ),
                    el("td", { class: "mono card-note", text: w.meta.published || "Unknown" })
                  )
                )
              )
            )
          )
        : el("div", { class: "empty-state", text: "No non-KEV CVEs with EPSS ≥ 50% in the current dataset." })
    );

    // 3. Product Category Exposure & Exploitation Speed (CQ2, CQ3)
    const catCounts = new Map();
    const speedCounts = new Map(SPEED_BUCKET_ORDER.map((b) => [b, 0]));
    for (const item of cveList) {
      const catKey = item.meta.category || "uncategorized";
      const weight = item.statedAttacks.length > 0 ? item.statedAttacks.length : (item.activeGroups.size > 0 || item.meta.kev ? 1 : 0);
      if (weight > 0) {
        const cur = catCounts.get(catKey) || { key: catKey, label: item.categoryLabel, count: 0 };
        cur.count += weight;
        catCounts.set(catKey, cur);
      }
      speedCounts.set(item.speedBucket, (speedCounts.get(item.speedBucket) || 0) + 1);
    }

    const catItems = [...catCounts.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
    const speedItems = SPEED_BUCKET_ORDER.map((b) => ({ key: b, label: b, count: speedCounts.get(b) || 0 }));

    const catCard = el("div", { class: "card", "data-section": "category-exposure" });
    facetBars(catCard, {
      title: "Targeted Product Categories (CQ3)",
      note: "Weighted by stated attacks (or reference KEV/group exposure when unlinked to attacks).",
      valueLabel: "Product Category",
      items: catItems,
      limit: 10,
      csvFilename: "cyberkg-product-categories.csv",
      onBarClick: (catKey) => {
        if (catKey && catKey !== "uncategorized") {
          store.setInspector({ kind: "category", id: catKey, label: (entities.categories && entities.categories[catKey]) || dictLabel(catKey, null) });
        }
      },
    });

    const speedCard = el("div", { class: "card", "data-section": "exploitation-speed" });
    facetBars(speedCard, {
      title: "Publication-to-Exploitation Speed (CQ2)",
      note: "Days from CVE published date to CISA KEV addition or earliest observed attack.",
      valueLabel: "Speed Bucket",
      items: speedItems,
      total: cveList.length,
      limit: 10,
      csvFilename: "cyberkg-exploitation-speed.csv",
    });

    const middleGrid = el("div", { class: "grid grid-2" }, catCard, speedCard);

    // 4. OSV Open-Source Package Exposure (CQ10)
    const pkgMap = (entities && entities.packages) || {};
    const allPackages = Object.entries(pkgMap).map(([pid, p]) => ({
      id: pid,
      name: p.name || pid,
      purl: p.purl || "",
      ecosystem: p.ecosystem || "Unknown",
      advisories: Array.isArray(p.advisories) ? p.advisories : [],
      malicious: Boolean(p.malicious),
      vulns: Array.isArray(p.vulns) ? p.vulns : [],
    })).sort((a, b) => (b.malicious ? 1 : 0) - (a.malicious ? 1 : 0) || a.name.localeCompare(b.name));

    const ecosystems = [...new Set(allPackages.map((p) => p.ecosystem))].sort((a, b) => a.localeCompare(b));
    if (_selectedEco !== "all" && !ecosystems.includes(_selectedEco)) _selectedEco = "all";

    const pkgTableHost = el("div", { class: "osv-table-host" });
    const ecoBar = el("div", { class: "eco-pills", role: "group", "aria-label": "Package ecosystem filter" });

    let pkgTableCtrl = null;
    const getFilteredPackages = () => _selectedEco === "all"
      ? allPackages
      : allPackages.filter((p) => p.ecosystem === _selectedEco);

    const renderEcoBar = () => {
      const pills = [
        el("button", {
          type: "button",
          class: `eco-pill${_selectedEco === "all" ? " is-selected" : ""}`,
          "data-eco": "all",
          "aria-pressed": String(_selectedEco === "all"),
          text: `All (${fmt.format(allPackages.length)})`,
          onclick: () => {
            _selectedEco = "all";
            renderEcoBar();
            if (pkgTableCtrl) pkgTableCtrl.setRows(getFilteredPackages());
          },
        }),
        ...ecosystems.map((eco) => {
          const count = allPackages.filter((p) => p.ecosystem === eco).length;
          const isSel = _selectedEco === eco;
          return el("button", {
            type: "button",
            class: `eco-pill${isSel ? " is-selected" : ""}`,
            "data-eco": eco,
            "aria-pressed": String(isSel),
            text: `${eco} (${fmt.format(count)})`,
            onclick: () => {
              _selectedEco = eco;
              renderEcoBar();
              if (pkgTableCtrl) pkgTableCtrl.setRows(getFilteredPackages());
            },
          });
        }),
      ];
      ecoBar.replaceChildren(...pills);
    };

    renderEcoBar();
    pkgTableCtrl = dataTable(pkgTableHost, {
      caption: "OSV open-source package exposure",
      rows: getFilteredPackages(),
      pageSize: 20,
      searchable: true,
      initialQuery: _pkgQuery,
      searchPlaceholder: "Search package name, PURL, ecosystem, advisory, CVE…",
      onStateChange: (next) => { _pkgQuery = next.query || ""; },
      searchText: (p) => [p.name, p.purl, p.ecosystem, ...p.advisories, ...p.vulns].join(" "),
      columns: [
        {
          key: "name",
          label: "Package",
          sortValue: (p) => p.name,
          render: (p) => el("div", { class: "defend-cell-stack" },
            el("button", {
              type: "button",
              class: "stream-open-btn mono",
              text: p.name,
              onclick: () => store.setInspector({ kind: "package", id: p.id, label: p.name }),
            }),
            p.malicious
              ? el("span", { class: "badge badge-conflict cve-badge-malicious", text: "⚠ Malicious Package" })
              : null
          ),
        },
        {
          key: "ecosystem",
          label: "Ecosystem",
          sortValue: (p) => p.ecosystem,
          render: (p) => el("span", { class: "badge badge-subtle", text: p.ecosystem }),
        },
        {
          key: "purl",
          label: "PURL",
          sortValue: (p) => p.purl,
          render: (p) => el("span", { class: "mono card-note", text: p.purl || "–" }),
        },
        {
          key: "advisories",
          label: "Advisories",
          sortValue: (p) => p.advisories.join(", "),
          render: (p) => el("span", { class: "mono", text: p.advisories.length ? p.advisories.join(", ") : "–" }),
        },
        {
          key: "vulns",
          label: "Linked CVEs",
          sortable: false,
          render: (p) => p.vulns.length
            ? el("div", { class: "defend-badge-row" },
                p.vulns.map((vid) =>
                  el("button", {
                    type: "button",
                    class: "btn btn-ghost btn-sm mono",
                    "data-open-vuln": vid,
                    text: vid,
                    onclick: () => openVuln(vid, vid),
                  })
                )
              )
            : el("span", { class: "card-note", text: "–" }),
        },
      ],
    });

    const pkgCard = el("section", { class: "card", "data-section": "osv-packages", "aria-label": "OSV Open-Source Package Exposure" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "OSV Open-Source Package Exposure (CQ10)" }),
          el("p", { class: "card-note", text: "Compromised dependencies and malicious packages linked from OSV and GitHub Advisories." })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm pkg-export-csv",
          text: "CSV",
          onclick: () => {
            const visible = getFilteredPackages();
            const csv = toCsv(
              ["Package", "Ecosystem", "PURL", "Malicious", "Advisories", "Linked CVEs"],
              visible.map((p) => [p.name, p.ecosystem, p.purl, p.malicious ? "true" : "false", p.advisories.join("; "), p.vulns.join("; ")])
            );
            Viz.downloadCsv("cyberkg-osv-packages.csv", csv);
          },
        })
      ),
      ecoBar,
      pkgTableHost
    );

    host.replaceChildren(triageCard, watchlistCard, middleGrid, pkgCard);
  }

  function _anchorDate(rows, meta) {
    if (meta && meta.last_date) return String(meta.last_date).slice(0, 10);
    let maxD = null;
    for (const r of rows) {
      if (r.date && (!maxD || r.date > maxD)) maxD = r.date.slice(0, 10);
    }
    return maxD;
  }

  function _computeMomentum90(rows, anchorIso) {
    if (!anchorIso) return { recent: 0, prior: 0, label: "–", sub: "No dated anchor" };
    let recent = 0;
    let prior = 0;
    for (const r of rows) {
      if (!r.date) continue;
      const diff = daysBetween(r.date.slice(0, 10), anchorIso);
      if (diff == null || diff < 0) continue;
      if (diff < 90) recent++;
      else if (diff < 180) prior++;
    }
    if (prior === 0) {
      return {
        recent,
        prior,
        label: recent > 0 ? "new" : "0%",
        sub: `${fmt.format(recent)} vs ${fmt.format(prior)} prior 90d`,
      };
    }
    const delta = Math.round(((recent - prior) / prior) * 100);
    const arrow = delta > 0 ? "↑ +" : (delta < 0 ? "↓ " : "→ ");
    return {
      recent,
      prior,
      label: `${arrow}${delta}%`,
      sub: `${fmt.format(recent)} vs ${fmt.format(prior)} prior 90d`,
    };
  }

  function _renderActorsView(host, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const meta = data.meta || null;
    const entities = data.entities || {};
    const groupsMeta = entities.groups || {};
    const techMeta = entities.techniques || {};
    const mitMeta = entities.mitigations || {};
    const refCampaigns = entities.campaigns || {};
    const inferredCampaigns = Array.isArray(data.campaigns) ? data.campaigns : [];
    const st = store.getState();
    const showInferred = Boolean(st.showInferred);
    const rows = store.filterRows();
    const anchorIso = _anchorDate(rows, meta);

    const openGroup = (gid, label) => store.setInspector({ kind: "group", id: gid, label: label || dictLabel(gid, dict) });
    const openMit = (mid, label) => store.setInspector({ kind: "mitigation", id: mid, label: label || mid });
    const openTech = (tid, label) => store.setInspector({ kind: "technique", id: tid, label: label || tid });
    const openCamp = (cid, label) => store.setInspector({ kind: "campaign", id: cid, label: label || cid });

    // 1. Active Attacker-Group Leaderboard (CQ6, CQ8, CQ11)
    const groupStats = new Map();
    const entryOverall = new Map();
    const techAttackCounts = new Map();

    for (const r of rows) {
      const rEntries = Array.isArray(r.entry) ? r.entry : [];
      for (const e of rEntries) {
        if (e) entryOverall.set(e, (entryOverall.get(e) || 0) + 1);
      }
      const rTechs = Array.isArray(r.techniques) ? r.techniques : [];
      for (const t of rTechs) {
        if (t) techAttackCounts.set(t, (techAttackCounts.get(t) || 0) + 1);
      }
      const rGroups = Array.isArray(r.groups) ? r.groups : [];
      for (const gid of rGroups) {
        if (!groupStats.has(gid)) {
          const gm = groupsMeta[gid] || {};
          groupStats.set(gid, {
            id: gid,
            name: gm.name || dictLabel(gid, dict),
            state: gm.state || "Unknown",
            rebrandOf: Array.isArray(gm.rebrand_of) ? gm.rebrand_of : [],
            refTechniques: Array.isArray(gm.techniques) ? gm.techniques : [],
            rows: [],
            entries: new Map(),
          });
        }
        const gs = groupStats.get(gid);
        gs.rows.push(r);
        for (const e of rEntries) {
          if (e) gs.entries.set(e, (gs.entries.get(e) || 0) + 1);
        }
      }
    }

    const actorsList = [...groupStats.values()].map((gs) => {
      const mom = _computeMomentum90(gs.rows, anchorIso);
      const entryParts = [...gs.entries.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([k, n]) => ({ key: k, label: dictLabel(k, dict), count: n }));
      return { ...gs, count: gs.rows.length, momentum: mom, entryParts };
    }).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

    const actorsTable = el("table", { class: "data actors-table" },
      el("caption", { class: "sr-only", text: "Active attacker groups ranked by filtered attacks" }),
      el("thead", null,
        el("tr", null,
          el("th", { scope: "col", text: "Group" }),
          el("th", { scope: "col", class: "n", text: "Attacks" }),
          el("th", { scope: "col", class: "n", text: "90d Momentum" }),
          el("th", { scope: "col", text: "State" }),
          el("th", { scope: "col", text: "Lineage (rebrand_of)" }),
          el("th", { scope: "col", text: "Entry Methods" })
        )
      ),
      el("tbody", null,
        actorsList.length
          ? actorsList.map((gs) =>
              el("tr", { "data-group": gs.id, "data-attacks": String(gs.count) },
                el("td", null,
                  el("button", {
                    type: "button",
                    class: "stream-open-btn",
                    "data-open-group": gs.id,
                    text: gs.name,
                    onclick: () => openGroup(gs.id, gs.name),
                  })
                ),
                el("td", { class: "n num", text: fmt.format(gs.count) }),
                el("td", { class: "n" },
                  el("div", { class: "defend-cell-stack defend-align-end" },
                    el("span", { class: "mono", text: gs.momentum.label }),
                    el("span", { class: "card-note num", text: gs.momentum.sub })
                  )
                ),
                el("td", { text: gs.state }),
                el("td", null,
                  gs.rebrandOf.length
                    ? el("div", { class: "defend-badge-row" },
                        gs.rebrandOf.map((prevId) => {
                          const prevName = (groupsMeta[prevId] && groupsMeta[prevId].name) || dictLabel(prevId, dict);
                          return el("button", {
                            type: "button",
                            class: "btn btn-ghost btn-sm lineage-badge",
                            "data-open-group": prevId,
                            text: `↳ ${prevName}`,
                            onclick: () => openGroup(prevId, prevName),
                          });
                        })
                      )
                    : el("span", { class: "card-note", text: "–" })
                ),
                el("td", null,
                  gs.entryParts.length
                    ? el("span", { class: "defend-entry-summary", text: gs.entryParts.map((ep) => `${ep.label}: ${ep.count}`).join(" · ") })
                    : el("span", { class: "card-note", text: "Unknown" })
                )
              )
            )
          : [el("tr", null, el("td", { colspan: "6", class: "viz-empty-cell", text: "No attributed attacker groups match the current scope." }))]
      )
    );

    const actorsCard = el("section", { class: "card", "data-section": "actors-leaderboard", "aria-label": "Active Attacker-Group Leaderboard" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Active Attacker-Group Leaderboard (CQ6, CQ8, CQ11)" }),
          el("p", { class: "card-note", text: `Ranked by matching attacks${anchorIso ? ` · 90-day momentum anchored to ${anchorIso}` : ""}. Click any rebrand lineage badge to inspect the predecessor group.` })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm actors-export-csv",
          text: "CSV",
          onclick: () => {
            const csv = toCsv(
              ["Group", "Attacks", "90d Momentum", "Recent 90d", "Prior 90d", "State", "Rebrand Of", "Entry Methods"],
              actorsList.map((gs) => [
                gs.name,
                gs.count,
                gs.momentum.label,
                gs.momentum.recent,
                gs.momentum.prior,
                gs.state,
                gs.rebrandOf.map((p) => (groupsMeta[p] && groupsMeta[p].name) || dictLabel(p, dict)).join("; "),
                gs.entryParts.map((ep) => `${ep.label}:${ep.count}`).join("; "),
              ])
            );
            Viz.downloadCsv("cyberkg-active-groups.csv", csv);
          },
        })
      ),
      el("div", { class: "table-wrap" }, actorsTable)
    );

    // CQ11 Entry Points overall breakdown
    const entryItems = [...entryOverall.entries()]
      .map(([key, count]) => ({ key, label: dictLabel(key, dict), count }))
      .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
    const entryCard = el("div", { class: "card", "data-section": "entry-points" });
    facetBars(entryCard, {
      title: "Initial Access: Credentials vs Vulnerabilities (CQ11)",
      note: "Entry methods recorded on matching attacks.",
      valueLabel: "Entry Point",
      items: entryItems,
      total: rows.length,
      limit: 8,
      csvFilename: "cyberkg-entry-points.csv",
      onBarClick: (key) => {
        store.toggleFacet("entry", key);
        announce(`Toggled entry point filter ${dictLabel(key, dict)}`);
      },
    });

    // 2. Ranked ATT&CK Mitigations (CQ7)
    const activeTechSet = new Set(techAttackCounts.keys());
    const techGroupsMap = new Map();
    for (const gs of actorsList) {
      for (const tid of gs.refTechniques) {
        activeTechSet.add(tid);
        if (!techGroupsMap.has(tid)) techGroupsMap.set(tid, new Set());
        techGroupsMap.get(tid).add(gs.id);
      }
    }
    for (const r of rows) {
      if (!Array.isArray(r.techniques) || !Array.isArray(r.groups)) continue;
      for (const tid of r.techniques) {
        if (!techGroupsMap.has(tid)) techGroupsMap.set(tid, new Set());
        for (const gid of r.groups) techGroupsMap.get(tid).add(gid);
      }
    }

    const mitStats = new Map();
    for (const tid of activeTechSet) {
      const tm = techMeta[tid];
      if (!tm || !Array.isArray(tm.mitigations)) continue;
      const gset = techGroupsMap.get(tid) || new Set();
      const atkCount = techAttackCounts.get(tid) || 0;
      for (const mid of tm.mitigations) {
        if (!mitStats.has(mid)) {
          const mm = mitMeta[mid] || {};
          mitStats.set(mid, {
            id: mid,
            code: mm.id || mid,
            name: mm.name || mid,
            groups: new Set(),
            techniques: new Set(),
            attackWeight: 0,
          });
        }
        const ms = mitStats.get(mid);
        ms.techniques.add(tid);
        for (const gid of gset) ms.groups.add(gid);
        ms.attackWeight += atkCount;
      }
    }

    const mitList = [...mitStats.values()].sort((a, b) =>
      b.groups.size - a.groups.size || b.techniques.size - a.techniques.size || b.attackWeight - a.attackWeight || a.code.localeCompare(b.code)
    );

    const mitCard = el("section", { class: "card", "data-section": "ranked-mitigations", "aria-label": "Ranked ATT&CK Mitigations" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Ranked ATT&CK Mitigations (CQ7)" }),
          el("p", { class: "card-note", text: "Caveat: mapping ≠ proof of full protection. Rankings count active filtered groups and techniques covered by ATT&CK mitigation links." })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm",
          text: "CSV",
          onclick: () => {
            const csv = toCsv(
              ["Mitigation ID", "Name", "Active Groups", "Techniques Covered", "Direct Attack Count"],
              mitList.map((m) => [m.code, m.name, m.groups.size, m.techniques.size, m.attackWeight])
            );
            Viz.downloadCsv("cyberkg-mitigations.csv", csv);
          },
        })
      ),
      mitList.length
        ? el("div", { class: "table-wrap" },
            el("table", { class: "data mitigations-table" },
              el("caption", { class: "sr-only", text: "ATT&CK mitigations ranked by active group and technique coverage" }),
              el("thead", null,
                el("tr", null,
                  el("th", { scope: "col", text: "Mitigation" }),
                  el("th", { scope: "col", class: "n", text: "Active Groups" }),
                  el("th", { scope: "col", class: "n", text: "Techniques" }),
                  el("th", { scope: "col", class: "n", text: "Direct Attacks" })
                )
              ),
              el("tbody", null,
                mitList.slice(0, 25).map((m) =>
                  el("tr", { "data-mitigation": m.id },
                    el("td", null,
                      el("button", {
                        type: "button",
                        class: "stream-open-btn",
                        "data-open-mitigation": m.id,
                        text: `${m.code}${m.name && m.name !== m.code ? " · " + m.name : ""}`,
                        onclick: () => openMit(m.id, `${m.code} · ${m.name}`),
                      })
                    ),
                    el("td", { class: "n num", text: fmt.format(m.groups.size) }),
                    el("td", { class: "n num", text: fmt.format(m.techniques.size) }),
                    el("td", { class: "n num", text: fmt.format(m.attackWeight) })
                  )
                )
              )
            )
          )
        : el("div", { class: "empty-state", text: "No ATT&CK mitigations map to active techniques in the current scope." })
    );

    const actorsMidGrid = el("div", { class: "grid grid-2" }, entryCard, mitCard);

    // 3. Ordered Technique x Mitigation Matrix (CQ7) — explicitly preserving unscored != 0
    const orderedTechs = [...activeTechSet]
      .filter((tid) => techMeta[tid])
      .sort((a, b) => (techAttackCounts.get(b) || 0) - (techAttackCounts.get(a) || 0) || a.localeCompare(b))
      .slice(0, 15);
    const orderedMits = mitList.slice(0, 12);

    const matValues = {};
    for (const tid of orderedTechs) {
      const tm = techMeta[tid] || {};
      const mappedSet = new Set(Array.isArray(tm.mitigations) ? tm.mitigations : []);
      const atkCount = techAttackCounts.get(tid) || 0;
      matValues[tid] = {};
      for (const m of orderedMits) {
        // Explicit null for unmapped pairs (unscored), numeric >= 0 for mapped pairs (0 distinct from unscored).
        matValues[tid][m.id] = mappedSet.has(m.id) ? atkCount : null;
      }
    }

    const matrixCard = el("div", { class: "card", "data-section": "tech-mit-matrix" });
    Viz.matrix(matrixCard, {
      title: "Technique × Mitigation Coverage Matrix (CQ7)",
      note: "Ordered by active attack count. Dashed ‘–’ cells are unscored (no ATT&CK mapping); ‘0’ means mapped via active group reference data with zero direct filtered attacks.",
      rowLabel: "Technique",
      rows: orderedTechs.map((tid) => {
        const tm = techMeta[tid] || {};
        return { key: tid, label: `${tm.id || tid}${tm.name ? " · " + tm.name : ""}` };
      }),
      cols: orderedMits.map((m) => ({ key: m.id, label: m.code })),
      values: matValues,
      csvFilename: "cyberkg-tech-mit-matrix.csv",
      onCellClick: (tid) => openTech(tid, (techMeta[tid] && techMeta[tid].name) ? `${tid} · ${techMeta[tid].name}` : tid),
    });

    // 4. Campaign Waves (CQ9): Strictly separated MITRE reference vs inferred campaigns.json
    const allRowsForCamp = store.getRows();
    const isFiltered = rows.length < allRowsForCamp.length;
    const filteredRowIds = new Set(rows.map((r) => r.id));
    const countRowsForCamp = (list, cid, rawId) => {
      let n = 0;
      for (const r of list) {
        if (Array.isArray(r.campaigns) && (r.campaigns.includes(cid) || (rawId && r.campaigns.includes(rawId)))) n++;
      }
      return n;
    };
    const refEntries = Object.entries(refCampaigns).sort((a, b) => a[0].localeCompare(b[0]));
    const refCard = el("section", { class: "card campaign-ref", "aria-label": "MITRE Reference Campaigns" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: `MITRE Reference Campaigns (${fmt.format(refEntries.length)})` }),
          el("p", { class: "card-note", text: "Published ATT&CK campaign records (C-IDs). Never mixed with rule-proposed waves." })
        )
      ),
      refEntries.length
        ? el("div", { class: "campaign-list" },
            refEntries.map(([cid, c]) => {
              const totalRefAtk = countRowsForCamp(allRowsForCamp, cid, c.id);
              const filteredRefAtk = countRowsForCamp(rows, cid, c.id);
              return el("article", { class: "campaign-item", "data-campaign": cid },
                el("div", { class: "campaign-item-head" },
                  el("button", {
                    type: "button",
                    class: "stream-open-btn",
                    "data-open-campaign": cid,
                    text: `${c.id ? c.id + " · " : ""}${c.name || dictLabel(cid, dict)}`,
                    onclick: () => openCamp(cid, c.name || cid),
                  }),
                  (c.first || c.last)
                    ? el("span", { class: "mono card-note", text: `${c.first || "?"} – ${c.last || "?"}` })
                    : null
                ),
                el("div", { class: "defend-badge-row" },
                  totalRefAtk > 0
                    ? el("span", { class: "badge badge-subtle num", text: isFiltered ? `${fmt.format(filteredRefAtk)} / ${fmt.format(totalRefAtk)} attacks` : `${fmt.format(filteredRefAtk)} attacks` })
                    : null,
                  Array.isArray(c.groups) && c.groups.length
                    ? el("span", { class: "badge badge-subtle", text: `Groups: ${c.groups.map((g) => (groupsMeta[g] && groupsMeta[g].name) || dictLabel(g, dict)).join(", ")}` })
                    : null,
                  c.cves && Object.keys(c.cves).length
                    ? el("span", { class: "badge badge-subtle mono", text: `CVEs: ${Object.keys(c.cves).join(", ")}` })
                    : null,
                  Array.isArray(c.techniques) && c.techniques.length
                    ? el("span", { class: "badge badge-subtle num", text: `${c.techniques.length} techniques` })
                    : null
                )
              );
            })
          )
        : el("div", { class: "empty-state", text: "No MITRE reference campaigns in the current dataset." })
    );

    const infDetailsAttrs = {
      class: "card campaign-inferred",
      "aria-label": "Rule-Proposed Campaign Waves (Inferred)",
    };
    if (showInferred) infDetailsAttrs.open = true;

    const infCard = el("details", infDetailsAttrs,
      el("summary", { class: "campaign-inferred-summary" },
        el("span", { class: "badge grade-inferred", text: "◇ inferred" }),
        el("strong", { text: `Rule-Proposed Waves (${fmt.format(inferredCampaigns.length)})` }),
        el("span", { class: "card-note", text: showInferred ? "Expanded because Inferred Leads is on." : "Collapsed by default — toggle Inferred Leads to expand." })
      ),
      inferredCampaigns.length
        ? el("div", { class: "campaign-list" },
            inferredCampaigns.map((c) => {
              const cid = c.id || c.campaign || "";
              const rules = Array.isArray(c.rules) ? c.rules : (c.rule ? [c.rule] : []);
              const atkArr = Array.isArray(c.attacks) ? c.attacks : null;
              const totalWaveAtk = atkArr ? atkArr.length : 0;
              const filteredWaveAtk = atkArr ? atkArr.filter((aid) => filteredRowIds.has(aid)).length : 0;
              return el("article", { class: "campaign-item is-inferred", "data-campaign": cid },
                el("div", { class: "campaign-item-head" },
                  el("button", {
                    type: "button",
                    class: "stream-open-btn",
                    "data-open-campaign": cid,
                    text: c.name || dictLabel(cid, dict),
                    onclick: () => openCamp(cid, c.name || cid),
                  }),
                  el("span", { class: "badge grade-inferred", text: "◇ inferred" })
                ),
                el("div", { class: "defend-badge-row" },
                  atkArr
                    ? el("span", { class: "badge badge-subtle num", text: isFiltered ? `${fmt.format(filteredWaveAtk)} / ${fmt.format(totalWaveAtk)} attacks` : `${fmt.format(filteredWaveAtk)} attacks` })
                    : null,
                  ...rules.map((r) => el("span", { class: "badge badge-subtle mono", text: r }))
                )
              );
            })
          )
        : el("div", { class: "empty-state", text: "No rule-proposed campaign waves generated." })
    );

    const campaignSplit = el("div", { class: "campaign-split", "data-section": "campaign-waves" }, refCard, infCard);

    host.replaceChildren(actorsCard, actorsMidGrid, matrixCard, campaignSplit);
  }

  const AI_ROLES = Object.freeze([
    { id: "ai-role/weapon", short: "weapon", label: "Weapon", desc: "AI used offensively by an attacker to accelerate, scale, or automate an attack." },
    { id: "ai-role/unsanctioned-agent", short: "unsanctioned-agent", label: "Unsanctioned Agent", desc: "Defender-side or third-party AI agent acting beyond intended authorization or policy." },
    { id: "ai-role/target", short: "target", label: "Target", desc: "AI model, training pipeline, weights, or lab targeted for theft or disruption." },
    { id: "ai-role/surface", short: "surface", label: "Attack Surface", desc: "AI integration, prompt interface, MCP tool, or plugin abused as the entry path." },
  ]);

  let _selectedAiRole = null;

  function _normalizeAiRole(raw) {
    if (!raw) return null;
    const s = String(raw).trim().toLowerCase();
    if (s.startsWith("ai-role/")) return s;
    return `ai-role/${s}`;
  }

  function _normalizeHumanRole(raw) {
    if (!raw) return "Unknown";
    const s = String(raw).trim().toLowerCase().replace(/^human-role\//, "");
    if (s === "autonomous") return "Autonomous";
    if (s === "on-the-loop") return "On the loop";
    if (s === "in-the-loop") return "In the loop";
    return CKG.labelOf(s);
  }

  function _aiAgentBand(raw) {
    if (raw == null || raw === "") return "Unknown";
    if (typeof raw === "number" && Number.isFinite(raw)) {
      if (raw <= 0) return "None";
      if (raw === 1) return "Single";
      if (raw <= 5) return "Small team (2–5)";
      return "Swarm (6+)";
    }
    const s = String(raw).trim().toLowerCase().replace(/^agent-count\//, "");
    if (s === "swarm") return "Swarm";
    if (s === "single") return "Single";
    if (s === "tool-only") return "Tool-only";
    if (s === "none") return "None";
    return "Unknown";
  }

  function _isMeaningfulAiToken(raw, prefix) {
    if (raw == null) return false;
    const s = String(raw).trim().toLowerCase();
    if (!s) return false;
    const bare = prefix ? s.replace(new RegExp(`^${prefix}`), "") : s;
    return bare !== "" && bare !== "none" && bare !== "unknown";
  }

  function _renderAiView(host, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const rows = store.filterRows();

    const roleMap = new Map(AI_ROLES.map((r) => [r.id, []]));
    const aiRows = [];
    for (const r of rows) {
      const roles = Array.isArray(r.ai_roles) ? [...new Set(r.ai_roles.map(_normalizeAiRole).filter(Boolean))] : [];
      const hasHumanRole = _isMeaningfulAiToken(r.human_role, "human-role/");
      const hasAiAgents = typeof r.ai_agents === "number"
        ? Number.isFinite(r.ai_agents) && r.ai_agents > 0
        : _isMeaningfulAiToken(r.ai_agents, "agent-count/");
      const hasAiMeta = roles.length > 0 || hasHumanRole || hasAiAgents || (Array.isArray(r.swarm) && r.swarm.length > 0);
      if (!hasAiMeta) continue;
      aiRows.push({ row: r, roles });
      for (const role of roles) {
        if (roleMap.has(role)) roleMap.get(role).push(r);
      }
    }

    const caveatBanner = el("div", { class: "card defend-caveat-banner", role: "note" },
      el("strong", { text: "Epistemic caveat: " }),
      el("span", { text: "Reports not mentioning AI mean unknown, not zero AI involvement. Incidents are segregated across the 4 distinct ADR 0044 AI roles and never collapsed into an untyped total without the split." })
    );

    const roleGrid = el("div", { class: "ai-role-grid", role: "group", "aria-label": "ADR 0044 AI role categories" });
    const cardsHost = el("div", { class: "ai-evidence-grid" });
    const filterNote = el("span", { class: "card-note" });
    const humanCard = el("div", { class: "card", "data-section": "ai-human-role" });
    const agentCard = el("div", { class: "card", "data-section": "ai-agent-bands" });
    const swarmCard = el("div", { class: "card", "data-section": "ai-swarm-signs" });

    const getVisibleAiRows = () => (_selectedAiRole
      ? aiRows.filter((item) => item.roles.includes(_selectedAiRole))
      : aiRows);

    const renderBreakdowns = () => {
      const visible = getVisibleAiRows();
      const humanCounts = new Map();
      const agentCounts = new Map();
      const swarmCounts = new Map();
      for (const { row } of visible) {
        const hr = _normalizeHumanRole(row.human_role);
        humanCounts.set(hr, (humanCounts.get(hr) || 0) + 1);
        const ab = _aiAgentBand(row.ai_agents);
        agentCounts.set(ab, (agentCounts.get(ab) || 0) + 1);
        if (Array.isArray(row.swarm)) {
          for (const s of row.swarm) {
            if (!s) continue;
            const label = CKG.labelOf(s);
            swarmCounts.set(label, (swarmCounts.get(label) || 0) + 1);
          }
        }
      }

      facetBars(humanCard, {
        title: "Human Oversight (human_role)",
        valueLabel: "Human Role",
        items: [...humanCounts.entries()].map(([k, count]) => ({ key: k, label: k, count })).sort((a, b) => b.count - a.count),
        total: visible.length,
        csvFilename: "cyberkg-ai-human-role.csv",
      });

      facetBars(agentCard, {
        title: "Agent Scale Bands (ai_agents)",
        valueLabel: "Agent Band",
        items: [...agentCounts.entries()].map(([k, count]) => ({ key: k, label: k, count })).sort((a, b) => b.count - a.count),
        total: visible.length,
        csvFilename: "cyberkg-ai-agent-bands.csv",
      });

      facetBars(swarmCard, {
        title: "Swarm Indicators (swarm[])",
        valueLabel: "Swarm Sign",
        items: [...swarmCounts.entries()].map(([k, count]) => ({ key: k, label: k, count })).sort((a, b) => b.count - a.count),
        total: visible.length,
        emptyText: "No swarm indicators reported in matching AI incidents.",
        csvFilename: "cyberkg-ai-swarm-signs.csv",
      });
    };

    const renderEvidenceCards = () => {
      const visible = getVisibleAiRows();
      const roleMeta = AI_ROLES.find((x) => x.id === _selectedAiRole);
      filterNote.textContent = roleMeta
        ? `Showing ${fmt.format(visible.length)} incidents tagged ${roleMeta.label} — click the active card again to clear.`
        : `Showing ${fmt.format(visible.length)} AI-involved incidents across all 4 roles.`;

      if (!visible.length) {
        cardsHost.replaceChildren(el("div", { class: "empty-state", text: "No AI-involved incidents match the current scope and role selection." }));
        return;
      }

      cardsHost.replaceChildren(
        ...visible.map(({ row, roles }) => {
          const title = _victimDisplay(row, dict);
          const roleBadges = roles.map((rid) => {
            const rm = AI_ROLES.find((x) => x.id === rid);
            return el("span", { class: `badge ai-role-badge ai-role-${rm ? rm.short : "other"}`, text: rm ? rm.label : CKG.labelOf(rid) });
          });
          return el("button", {
            type: "button",
            class: "ai-evidence-card",
            "data-attack-id": row.id,
            onclick: () => store.setInspector({ kind: "attack", id: row.id, label: title }),
          },
            el("div", { class: "ai-evidence-head" },
              el("strong", { class: "ai-evidence-title", text: title }),
              el("span", { class: "mono card-note", text: row.date || "Undated" })
            ),
            el("div", { class: "defend-badge-row" },
              ...roleBadges,
              _gradeBadge(row.ai_grade || row.victim_grade),
              _isMeaningfulAiToken(row.human_role, "human-role/") ? el("span", { class: "badge badge-subtle", text: _normalizeHumanRole(row.human_role) }) : null,
              (typeof row.ai_agents === "number" ? row.ai_agents > 0 : _isMeaningfulAiToken(row.ai_agents, "agent-count/"))
                ? el("span", { class: "badge badge-subtle", text: `Agents: ${_aiAgentBand(row.ai_agents)}` })
                : null
            ),
            Array.isArray(row.swarm) && row.swarm.length
              ? el("div", { class: "defend-badge-row" },
                  row.swarm.map((s) => el("span", { class: "badge badge-subtle", text: `Swarm: ${CKG.labelOf(s)}` }))
                )
              : null
          );
        })
      );
    };

    const renderRoleGrid = () => {
      roleGrid.replaceChildren(
        ...AI_ROLES.map((role) => {
          const count = (roleMap.get(role.id) || []).length;
          const isSel = _selectedAiRole === role.id;
          return el("button", {
            type: "button",
            class: `kpi-card ai-role-card${isSel ? " is-selected" : ""}`,
            "data-ai-role": role.id,
            "data-count": String(count),
            "aria-pressed": String(isSel),
            onclick: () => {
              _selectedAiRole = isSel ? null : role.id;
              renderRoleGrid();
              renderBreakdowns();
              renderEvidenceCards();
              announce(_selectedAiRole ? `Filtered AI evidence to ${role.label}` : "Cleared AI role filter");
            },
          },
            el("span", { class: "kpi-label", text: role.id }),
            el("span", { class: "ai-role-card-title", text: role.label }),
            el("span", { class: "kpi-value", text: fmt.format(count) }),
            el("span", { class: "kpi-meta", text: role.desc })
          );
        })
      );
    };

    renderRoleGrid();
    renderBreakdowns();
    renderEvidenceCards();

    const breakdownGrid = el("div", { class: "grid grid-3" }, humanCard, agentCard, swarmCard);

    const evidenceSection = el("section", { class: "card", "data-section": "ai-evidence", "aria-label": "AI Incident Evidence Cards" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "AI & Autonomy Incident Evidence (CQ14)" }),
          filterNote
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm ai-export-csv",
          text: "CSV",
          onclick: () => {
            const visible = _selectedAiRole ? aiRows.filter((i) => i.roles.includes(_selectedAiRole)) : aiRows;
            const csv = toCsv(
              ["ID", "Date", "Victim", "Named", "AI Roles", "Human Role", "AI Agents", "Swarm", "AI Grade"],
              visible.map(({ row, roles }) => [
                row.named ? row.id : "anonymous",
                row.date || "",
                _victimDisplay(row, dict),
                row.named ? "true" : "false",
                roles.join("; "),
                _normalizeHumanRole(row.human_role),
                _aiAgentBand(row.ai_agents),
                Array.isArray(row.swarm) ? row.swarm.join("; ") : "",
                row.ai_grade || "",
              ])
            );
            Viz.downloadCsv("cyberkg-ai-incidents.csv", csv);
          },
        })
      ),
      cardsHost
    );

    host.replaceChildren(caveatBanner, roleGrid, breakdownGrid, evidenceSection);
  }

  const RECORD_BUCKETS = Object.freeze(["0", "1–999", "1k–9.9k", "10k–99.9k", "100k–999.9k", "≥ 1M"]);
  const DOWNTIME_BUCKETS = Object.freeze(["0d", "1–3d", "4–7d", "8–14d", "15–30d", "> 30d"]);
  const USD_BUCKETS = Object.freeze(["$0", "< $100k", "$100k–$999k", "$1M–$9.9M", "≥ $10M"]);

  function _bucketRecords(n) {
    if (n <= 0) return "0";
    if (n < 1000) return "1–999";
    if (n < 10000) return "1k–9.9k";
    if (n < 100000) return "10k–99.9k";
    if (n < 1000000) return "100k–999.9k";
    return "≥ 1M";
  }

  function _bucketDowntime(n) {
    if (n <= 0) return "0d";
    if (n <= 3) return "1–3d";
    if (n <= 7) return "4–7d";
    if (n <= 14) return "8–14d";
    if (n <= 30) return "15–30d";
    return "> 30d";
  }

  function _bucketUsd(n) {
    if (n <= 0) return "$0";
    if (n < 100000) return "< $100k";
    if (n < 1000000) return "$100k–$999k";
    if (n < 10000000) return "$1M–$9.9M";
    return "≥ $10M";
  }

  function _formatUsd(n) {
    if (n == null || !Number.isFinite(n)) return "–";
    return "$" + fmt.format(Math.round(n));
  }

  function _formatDays(n) {
    if (n == null || !Number.isFinite(n)) return "–";
    return `${fmt.format(Math.round(n))}d`;
  }

  function _renderImpactMetricCard(spec, rows) {
    const values = [];
    const bucketCounts = new Map(spec.order.map((b) => [b, 0]));
    for (const r of rows) {
      const v = spec.extract(r);
      if (v == null || !Number.isFinite(v)) continue;
      values.push(v);
      const b = spec.bucket(v);
      bucketCounts.set(b, (bucketCounts.get(b) || 0) + 1);
    }

    const med = CKG.median(values);
    const maxVal = values.length ? Math.max(...values) : null;
    const total = rows.length;
    const reported = values.length;

    const statsStrip = el("dl", { class: "impact-stats" },
      el("div", { class: "impact-stat" },
        el("dt", { text: "Reported" }),
        el("dd", { class: "num", text: `${fmt.format(reported)} / ${fmt.format(total)}` })
      ),
      el("div", { class: "impact-stat" },
        el("dt", { text: "Completeness" }),
        el("dd", { class: "num", text: pct(reported, total) })
      ),
      el("div", { class: "impact-stat" },
        el("dt", { text: "Median" }),
        el("dd", { class: "num", text: med != null ? spec.format(med) : "–" })
      ),
      el("div", { class: "impact-stat" },
        el("dt", { text: "Max" }),
        el("dd", { class: "num", text: maxVal != null ? spec.format(maxVal) : "–" })
      )
    );

    const barsMount = el("div", { class: "impact-bars-mount" });
    facetBars(barsMount, {
      title: spec.title,
      note: `${fmt.format(total - reported)} of ${fmt.format(total)} matching attacks do not report ${spec.shortLabel} (unknown ≠ zero).`,
      valueLabel: spec.shortLabel,
      items: spec.order.map((b) => ({ key: b, label: b, count: bucketCounts.get(b) || 0 })),
      total: reported,
      emptyText: `No matching attacks report ${spec.shortLabel}.`,
      csvFilename: `cyberkg-impact-${spec.id}.csv`,
    });

    return el("section", {
      class: "card impact-metric-card",
      "data-metric": spec.id,
      "data-reported": String(reported),
      "aria-label": spec.title,
    },
      barsMount,
      statsStrip
    );
  }

  function _renderImpactView(host, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const rows = store.filterRows();
    const allRows = store.getRows();
    const rowById = new Map(allRows.map((r) => [r.id, r]));

    const metricSpecs = [
      {
        id: "records",
        title: "Records Leaked (CQ12)",
        shortLabel: "Records",
        order: RECORD_BUCKETS,
        extract: (r) => (typeof r.records === "number" && Number.isFinite(r.records) ? r.records : null),
        bucket: _bucketRecords,
        format: (n) => fmt.format(Math.round(n)),
      },
      {
        id: "downtime_days",
        title: "Operational Downtime Days (CQ12)",
        shortLabel: "Downtime",
        order: DOWNTIME_BUCKETS,
        extract: (r) => (typeof r.downtime_days === "number" && Number.isFinite(r.downtime_days) ? r.downtime_days : null),
        bucket: _bucketDowntime,
        format: _formatDays,
      },
      {
        id: "ransom_usd",
        title: "Ransom Demanded (USD)",
        shortLabel: "Ransom Demanded",
        order: USD_BUCKETS,
        extract: (r) => (typeof r.ransom_usd === "number" && Number.isFinite(r.ransom_usd) ? r.ransom_usd : null),
        bucket: _bucketUsd,
        format: _formatUsd,
      },
      {
        id: "ransom_paid_usd",
        title: "Ransom Paid (USD)",
        shortLabel: "Ransom Paid",
        order: USD_BUCKETS,
        extract: (r) => (typeof r.ransom_paid_usd === "number" && Number.isFinite(r.ransom_paid_usd) ? r.ransom_paid_usd : null),
        bucket: _bucketUsd,
        format: _formatUsd,
      },
      {
        id: "disclosure_lag",
        title: "Disclosure Lag (attack date → disclosed)",
        shortLabel: "Disclosure Lag",
        order: SPEED_BUCKET_ORDER,
        extract: (r) => {
          if (!r.date || !r.disclosed) return null;
          const d = daysBetween(r.date, r.disclosed);
          return d != null && Number.isFinite(d) && d >= 0 ? d : null;
        },
        bucket: _speedBucket,
        format: _formatDays,
      },
    ];

    const metricsGrid = el("div", { class: "grid grid-2 impact-metrics-grid" },
      ...metricSpecs.map((spec) => _renderImpactMetricCard(spec, rows))
    );

    // Leak-Site-to-Regulator Confirmation (CQ13, later_reported)
    const leakRows = rows.filter((r) =>
      r.date_kind === "listed" || (Array.isArray(r.source_kinds) && r.source_kinds.some((k) => String(k).includes("leak-site")))
    );
    const confirmedLeaks = leakRows.filter((r) => Array.isArray(r.later_reported) && r.later_reported.length > 0);
    const confirmGroupCounts = new Map();
    const delayCounts = new Map(SPEED_BUCKET_ORDER.map((b) => [b, 0]));
    const delayValues = [];

    for (const r of confirmedLeaks) {
      if (Array.isArray(r.groups)) {
        for (const gid of r.groups) {
          confirmGroupCounts.set(gid, (confirmGroupCounts.get(gid) || 0) + 1);
        }
      }
      let bestDelay = null;
      for (const targetId of r.later_reported) {
        const target = rowById.get(targetId);
        const endDate = target ? (target.disclosed || target.date) : null;
        if (r.date && endDate) {
          const d = daysBetween(r.date, endDate);
          if (d != null && Number.isFinite(d) && d >= 0) {
            if (bestDelay == null || d < bestDelay) bestDelay = d;
          }
        }
      }
      if (bestDelay == null && r.date && r.disclosed) {
        const d = daysBetween(r.date, r.disclosed);
        if (d != null && Number.isFinite(d) && d >= 0) bestDelay = d;
      }
      if (bestDelay != null) delayValues.push(bestDelay);
      const bucket = _speedBucket(bestDelay);
      delayCounts.set(bucket, (delayCounts.get(bucket) || 0) + 1);
    }

    const confirmGroupsCard = el("div", { class: "card", "data-section": "confirm-groups" });
    facetBars(confirmGroupsCard, {
      title: "Confirmed Leak-Site Claims by Group",
      valueLabel: "Group",
      items: [...confirmGroupCounts.entries()]
        .map(([gid, count]) => ({ key: gid, label: dictLabel(gid, dict), count }))
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label)),
      total: confirmedLeaks.length,
      emptyText: "No leak-site claims confirmed by later regulator notices in current scope.",
      csvFilename: "cyberkg-confirmed-leak-groups.csv",
      onBarClick: (gid) => store.setInspector({ kind: "group", id: gid, label: dictLabel(gid, dict) }),
    });

    const confirmDelayCard = el("div", { class: "card", "data-section": "confirm-delay" });
    facetBars(confirmDelayCard, {
      title: "Confirmation Delay Distribution",
      note: delayValues.length ? `Median confirmation delay: ${_formatDays(CKG.median(delayValues))} (n=${fmt.format(delayValues.length)})` : "Dates unavailable to compute confirmation delay.",
      valueLabel: "Delay Bucket",
      items: SPEED_BUCKET_ORDER.map((b) => ({ key: b, label: b, count: delayCounts.get(b) || 0 })),
      total: confirmedLeaks.length,
      csvFilename: "cyberkg-confirmation-delay.csv",
    });

    const leakSection = el("section", {
      class: "card leak-confirmation-card",
      "data-section": "leak-confirmation",
      "data-leak-total": String(leakRows.length),
      "data-leak-confirmed": String(confirmedLeaks.length),
      "aria-label": "Leak-Site-to-Regulator Confirmation",
    },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Leak-Site-to-Regulator Confirmation (CQ13)" }),
          el("p", { class: "card-note", text: "Tracks leak-site posts linked via the inferred later_reported rule to subsequent regulator breach notices." })
        ),
        el("span", { class: "badge grade-inferred", text: "◇ inferred · later_reported" })
      ),
      el("div", { class: "defend-caveat-banner", role: "note" },
        el("strong", { text: "Reporting-bias & inference caveat: " }),
        el("span", { text: "Links use the inferred later_reported rule. Regulator confirmation draws primarily from US healthcare (HHS OCR breach portal); unconfirmed claims in other sectors or countries reflect missing public regulator feeds, not proof a claim is false." })
      ),
      el("dl", { class: "impact-stats" },
        el("div", { class: "impact-stat" },
          el("dt", { text: "Leak-Site Claims" }),
          el("dd", { class: "num", text: fmt.format(leakRows.length) })
        ),
        el("div", { class: "impact-stat" },
          el("dt", { text: "Later Confirmed" }),
          el("dd", { class: "num", text: fmt.format(confirmedLeaks.length) })
        ),
        el("div", { class: "impact-stat" },
          el("dt", { text: "Confirmation Rate" }),
          el("dd", { class: "num", text: pct(confirmedLeaks.length, leakRows.length) })
        ),
        el("div", { class: "impact-stat" },
          el("dt", { text: "Median Delay" }),
          el("dd", { class: "num", text: delayValues.length ? _formatDays(CKG.median(delayValues)) : "–" })
        )
      ),
      el("div", { class: "grid grid-2" }, confirmGroupsCard, confirmDelayCard)
    );

    host.replaceChildren(metricsGrid, leakSection);
  }

  function _buildSubtabs(activeId, store) {
    const buttons = [];
    const activate = (nextId) => {
      _activeSubview = nextId;
      store.setMode("defend", nextId);
      announce(`Switched Defend view to ${(SUBVIEWS.find((s) => s.id === nextId) || {}).label || nextId}`);
    };

    SUBVIEWS.forEach((sv, idx) => {
      const selected = sv.id === activeId;
      const btn = el("button", {
        type: "button",
        role: "tab",
        id: `defend-subtab-${sv.id}`,
        class: "defend-subtab",
        "data-subview": sv.id,
        "aria-selected": String(selected),
        "aria-controls": `defend-subpanel-${sv.id}`,
        tabindex: selected ? "0" : "-1",
      },
        el("span", { class: "defend-subtab-label", text: sv.label }),
        el("span", { class: "defend-subtab-cqs mono", text: sv.cqs })
      );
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

    return el("div", { class: "defend-subtabs", role: "tablist", "aria-label": "Defend competency views" }, buttons);
  }

  const PLAYBOOK_MAP = Object.freeze({
    exposure: "actors",
    vuln: "patch",
    ai: "ai",
  });
  const _lastPlaybookByStore = new WeakMap();

  function renderDefend(container, ctx) {
    if (!container || !ctx || !ctx.store) return;
    const stInit = ctx.store.getState();
    const playbook = stInit.extra && stInit.extra.playbook ? String(stInit.extra.playbook).toLowerCase() : null;
    if (playbook && _lastPlaybookByStore.get(ctx.store) !== playbook) {
      _lastPlaybookByStore.set(ctx.store, playbook);
      if (playbook === "connect") {
        ctx.store.setMode("graph", "paths");
        return;
      }
      if (Object.prototype.hasOwnProperty.call(PLAYBOOK_MAP, playbook)) {
        _activeSubview = PLAYBOOK_MAP[playbook];
        ctx.store.setMode("defend", _activeSubview);
      }
    }

    const activeId = _resolveSubview(ctx.store);
    const rows = ctx.store.filterRows();
    const st = ctx.store.getState();

    const activeMeta = SUBVIEWS.find((s) => s.id === activeId) || SUBVIEWS[0];
    const defendPinBtn = el("button", {
      type: "button",
      class: "btn btn-sm defend-pin-btn",
      text: "+ Pin View",
      onclick: () => {
        const cur = ctx.store.getState();
        const scope = {
          floor: cur.floor,
          showInferred: Boolean(cur.showInferred),
          from: cur.from || null,
          to: cur.to || null,
          facets: Object.fromEntries(CKG.FACET_KEYS.map((k) => [k, [...(cur.facets[k] || [])]])),
          flags: Object.assign({}, cur.flags),
        };
        const added = ctx.store.addPin({
          id: `pin-defend-${Date.now()}-${cur.pins.length}`,
          title: `Defend · ${activeMeta.label} (${rows.length})`,
          mode: "defend",
          subview: activeId,
          lens: activeId === "impact" ? "timeline" : "breakdown",
          scope,
          scopeCount: rows.length,
          createdAt: new Date().toISOString(),
        });
        announce(added ? "Pinned Defend view to Pinboard" : "Pinboard limit (12) reached — remove a pin first");
      },
    });
    const header = el("div", { class: "section-header" },
      el("div", null,
        el("h2", { text: "Defend Workbench" }),
        el("p", { class: "section-sub", text: `Task-focused competency questions (CQ1–CQ14) scoped to ${fmt.format(rows.length)} attacks (${CKG.labelOf(st.floor)} floor${st.showInferred ? " · inferred leads shown" : " · inferred leads hidden"}).` })
      ),
      el("div", { class: "section-header-actions" }, defendPinBtn)
    );

    const subtabs = _buildSubtabs(activeId, ctx.store);
    const subpanels = SUBVIEWS.map((sv) => {
      const isActive = sv.id === activeId;
      const panelEl = el("div", {
        id: `defend-subpanel-${sv.id}`,
        role: "tabpanel",
        class: "defend-subpanel",
        "aria-labelledby": `defend-subtab-${sv.id}`,
        hidden: !isActive,
      });
      if (isActive) {
        if (sv.id === "patch") _renderPatchView(panelEl, ctx);
        else if (sv.id === "actors") _renderActorsView(panelEl, ctx);
        else if (sv.id === "ai") _renderAiView(panelEl, ctx);
        else _renderImpactView(panelEl, ctx);
      }
      return panelEl;
    });

    container.replaceChildren(header, subtabs, ...subpanels);
  }

  CKG.Defend = {
    SUBVIEWS,
    render: renderDefend,
  };

  CKG.registerMode("defend", renderDefend);
})(typeof window !== "undefined" ? window : globalThis);
