// Situational Pulse workspace and persistent Inspector Dossier for Cyberattacks KG.
// Zero build step, zero external dependencies, strict DOM node construction (no unsafe markup strings).
// Registers with window.CKG.registerMode("pulse", ...) and window.CKG.registerInspector(...).
(function (root) {
  "use strict";

  const CKG = root.CKG;
  const Viz = CKG && CKG.Viz;
  if (!CKG || !Viz) {
    throw new Error("site/pulse-inspector.js requires window.CKG and window.CKG.Viz");
  }

  const { el, fmt, pct, regionOf, countryName, REGION_NAMES, announce, daysBetween, safeLogoUrl } = CKG;
  const { dictLabel, worldMap, monthlyTimeline, facetBars, dataTable } = Viz;

  const GRADE_GLYPHS = Object.freeze({
    confirmed: "●",
    attributed: "▲",
    claimed: "■",
    speculative: "○",
    inferred: "◇",
  });

  function _gradeBadge(grade) {
    if (!grade) return null;
    const g = String(grade).toLowerCase();
    const glyph = GRADE_GLYPHS[g] || "·";
    return el("span", { class: `badge grade-${g}`, text: `${glyph} ${CKG.labelOf(g)}` });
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

  function _monthBounds(ym) {
    const m = /^(\d{4})-(\d{2})$/.exec(String(ym || ""));
    if (!m) return [null, null];
    const year = Number(m[1]);
    const month = Number(m[2]);
    const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
    return [`${ym}-01`, `${ym}-${String(lastDay).padStart(2, "0")}`];
  }

  function _countFacet(rows, getter, dict, isCountry = false) {
    const map = new Map();
    for (const r of rows) {
      const vals = getter(r);
      const seen = new Set();
      for (const v of vals) {
        if (!v || seen.has(v)) continue;
        seen.add(v);
        map.set(v, (map.get(v) || 0) + 1);
      }
    }
    return [...map.entries()]
      .map(([key, count]) => ({
        key,
        label: isCountry ? countryName(key) : dictLabel(key, dict),
        count,
      }))
      .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  }

  function _buildMonthlySeries(rows) {
    const byMonth = new Map();
    for (const r of rows) {
      if (!r.date || r.date.length < 7) continue;
      const ym = r.date.slice(0, 7);
      if (!byMonth.has(ym)) {
        byMonth.set(ym, { ym, confirmed: 0, attributed: 0, claimed: 0, speculative: 0 });
      }
      const bucket = byMonth.get(ym);
      const g = r.victim_grade;
      if (g === "confirmed" || g === "attributed" || g === "claimed" || g === "speculative") {
        bucket[g]++;
      } else {
        bucket.claimed++;
      }
    }
    return [...byMonth.values()].sort((a, b) => a.ym.localeCompare(b.ym));
  }

  function _rowsIgnoringFacet(store, excludedFacet) {
    const allRows = store.getRows();
    const st = store.getState();
    const tempStore = CKG.createStore(allRows);
    tempStore.setFloor(st.floor);
    tempStore.setShowInferred(st.showInferred);
    tempStore.setDateRange(st.from, st.to);
    for (const fk of CKG.FLAG_KEYS) tempStore.setFlag(fk, st.flags[fk]);
    for (const k of CKG.FACET_KEYS) {
      if (k === excludedFacet) continue;
      if (st.facets[k].length) tempStore.setFacet(k, st.facets[k]);
    }
    return tempStore.filterRows();
  }

  function _computeRegionCounts(store) {
    const base = _rowsIgnoringFacet(store, "region");
    const counts = { all: base.length };
    for (const rk of Object.keys(REGION_NAMES)) counts[rk] = 0;
    for (const r of base) {
      const reg = regionOf(r.country);
      if (reg && Object.prototype.hasOwnProperty.call(counts, reg)) counts[reg]++;
    }
    return counts;
  }

  function _renderCompleteness(meta, totalRows) {
    const known = (meta && meta.known) || {};
    const denom = (meta && meta.attacks) || totalRows || 0;
    const fields = [
      ["sector", "Sector"],
      ["country", "Country"],
      ["groups", "Groups"],
      ["vulns", "Vulnerabilities"],
      ["records", "Records"],
      ["ai_roles", "AI roles"],
      ["disclosed", "Disclosure date"],
    ];
    const items = fields.map(([key, label]) => {
      const n = Number(known[key] || 0);
      return el("span", { class: "completeness-item" },
        el("span", { class: "completeness-label", text: label }),
        el("span", { class: "completeness-val num", text: `${fmt.format(n)} (${pct(n, denom)})` })
      );
    });
    const before2020 = meta && meta.before_2020_left_out != null ? Number(meta.before_2020_left_out) : null;
    const caveats = [];
    if (before2020 != null) {
      caveats.push(`${fmt.format(before2020)} pre-2020 attacks excluded from dashboard views (ADR 0002).`);
    }
    caveats.push("date_kind indicates whether each date is the actual attack date, leak-site listed date, disclosure date, or discovery date.");

    return el("section", { class: "card pulse-completeness", "aria-label": "Dataset completeness and caveats" },
      el("div", { class: "card-head" },
        el("h3", { text: "Dataset completeness & caveats" }),
        el("span", { class: "card-note num", text: `Base: ${fmt.format(denom)} published attacks` })
      ),
      el("div", { class: "completeness-grid" }, items),
      el("p", { class: "card-note", text: caveats.join(" ") })
    );
  }

  function _renderPulse(container, ctx) {
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const meta = data.meta || null;
    const vulnsMeta = (data.entities && data.entities.vulns) || {};
    const st = store.getState();
    const rows = store.filterRows();
    const anchorIso = _anchorDate(rows, meta);
    const momentum = _computeMomentum90(rows, anchorIso);

    let confirmedCount = 0;
    let claimedCount = 0;
    let kevCount = 0;
    let aiCount = 0;
    let disputedCount = 0;

    for (const r of rows) {
      if (r.victim_grade === "confirmed") confirmedCount++;
      if (r.victim_grade === "claimed") claimedCount++;
      if (Array.isArray(r.vulns) && r.vulns.some((v) => vulnsMeta[v] && vulnsMeta[v].kev)) kevCount++;
      if (Array.isArray(r.ai_roles) && r.ai_roles.length > 0) aiCount++;
      if (Array.isArray(r.disputed) && r.disputed.length > 0) disputedCount++;
    }

    // 1. Header
    const pulsePinBtn = el("button", {
      type: "button",
      class: "btn btn-sm pulse-pin-btn",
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
          id: `pin-pulse-${Date.now()}-${cur.pins.length}`,
          title: `Pulse · ${CKG.labelOf(cur.floor)} (${rows.length} attacks)`,
          mode: "pulse",
          lens: "timeline",
          scope,
          scopeCount: rows.length,
          createdAt: new Date().toISOString(),
        });
        announce(added ? "Pinned Pulse view to Pinboard" : "Pinboard limit (12) reached — remove a pin first");
      },
    });
    const header = el("div", { class: "section-header" },
      el("div", null,
        el("h2", { text: "Situational Pulse" }),
        el("p", { class: "section-sub", text: "Cross-filtered overview across geography, evidence-graded timeline, and threat breakdowns." })
      ),
      el("div", { class: "section-header-actions" },
        anchorIso ? el("span", { class: "card-note num", text: `Anchor date: ${anchorIso}` }) : null,
        pulsePinBtn
      )
    );

    // 2. KPI Summary Strip (6 crisp cards)
    const disputedActive = Boolean(st.flags.disputedOnly);
    const kpiStrip = el("div", { class: "kpi-grid pulse-kpi-grid" },
      el("div", { class: "kpi-card pulse-kpi", "data-kpi": "matching" },
        el("span", { class: "kpi-label", text: "Matching Attacks" }),
        el("span", { class: "kpi-value", text: fmt.format(rows.length) }),
        el("span", { class: "kpi-meta", text: `Evidence floor: ${CKG.labelOf(st.floor)}` })
      ),
      el("div", { class: "kpi-card pulse-kpi", "data-kpi": "momentum" },
        el("span", { class: "kpi-label", text: "90-Day Momentum" }),
        el("span", { class: "kpi-value", text: momentum.label }),
        el("span", { class: "kpi-meta", text: momentum.sub })
      ),
      el("div", { class: "kpi-card pulse-kpi", "data-kpi": "split" },
        el("span", { class: "kpi-label", text: "Confirmed vs Claimed" }),
        el("div", { class: "kpi-split-badges" },
          el("span", { class: "badge grade-confirmed num", text: `● Confirmed ${fmt.format(confirmedCount)}` }),
          el("span", { class: "badge grade-claimed num", text: `■ Claimed ${fmt.format(claimedCount)}` })
        ),
        el("span", { class: "kpi-meta", text: `${pct(confirmedCount, rows.length)} confirmed share` })
      ),
      el("div", { class: "kpi-card pulse-kpi", "data-kpi": "kev" },
        el("span", { class: "kpi-label", text: "Exploited KEV" }),
        el("span", { class: "kpi-value", text: fmt.format(kevCount) }),
        el("span", { class: "kpi-meta", text: "Attacks naming a CISA KEV CVE" })
      ),
      el("div", { class: "kpi-card pulse-kpi", "data-kpi": "ai" },
        el("span", { class: "kpi-label", text: "AI-Involved" }),
        el("span", { class: "kpi-value", text: fmt.format(aiCount) }),
        el("span", { class: "kpi-meta", text: "Attacks with recorded AI roles" })
      ),
      el("button", {
        type: "button",
        class: `kpi-card pulse-kpi pulse-kpi-toggle${disputedActive ? " is-active" : ""}`,
        "data-kpi": "disputed",
        "aria-pressed": String(disputedActive),
        onclick: () => {
          const next = !store.getState().flags.disputedOnly;
          store.setFlag("disputedOnly", next);
          announce(next ? "Filtered to disputed attacks only" : "Cleared disputed-only filter");
        },
      },
        el("span", { class: "kpi-label", text: "Disputed Attacks" }),
        el("span", { class: "kpi-value", text: fmt.format(disputedCount) }),
        el("span", { class: "kpi-meta", text: disputedActive ? "Active filter — click to clear" : "⚠ Conflicting claims — click to filter" })
      )
    );

    // 3. UN Region selector pills
    const regCounts = _computeRegionCounts(store);
    const activeRegions = st.facets.region || [];
    const regionBar = el("div", { class: "region-pills", role: "group", "aria-label": "UN M49 region filter" },
      el("button", {
        type: "button",
        class: `region-pill${activeRegions.length === 0 ? " is-selected" : ""}`,
        "data-region": "all",
        "aria-pressed": String(activeRegions.length === 0),
        onclick: () => {
          store.setFacet("region", []);
          announce(`Showing whole world — ${fmt.format(store.filterRows().length)} attacks match`);
        },
      },
        el("span", { text: "Whole world" }),
        el("span", { class: "floor-count", text: fmt.format(regCounts.all || 0) })
      ),
      ...Object.entries(REGION_NAMES).map(([rkey, rlabel]) => {
        const isSel = activeRegions.includes(rkey);
        return el("button", {
          type: "button",
          class: `region-pill${isSel ? " is-selected" : ""}`,
          "data-region": rkey,
          "aria-pressed": String(isSel),
          onclick: () => {
            store.toggleFacet("region", rkey);
            announce(`Toggled region ${rlabel} — ${fmt.format(store.filterRows().length)} attacks match`);
          },
        },
          el("span", { text: rlabel }),
          el("span", { class: "floor-count", text: fmt.format(regCounts[rkey] || 0) })
        );
      })
    );

    // 4. Coordinated visual grid (World map + Monthly timeline)
    const mapRows = st.facets.country && st.facets.country.length ? _rowsIgnoringFacet(store, "country") : rows;
    const mapCountryCounts = {};
    for (const r of mapRows) {
      if (r.country) mapCountryCounts[r.country] = (mapCountryCounts[r.country] || 0) + 1;
    }
    const mapCard = el("div", { class: "card", "data-chart": "world-map" });
    worldMap(mapCard, {
      title: "Geography of matching attacks",
      note: "Hover for count; click or press Enter to filter by country.",
      world: data.world || null,
      counts: mapCountryCounts,
      selected: st.facets.country || [],
      csvFilename: "cyberkg-countries.csv",
      onCountryClick: (iso2) => {
        store.toggleFacet("country", iso2);
        announce(`Toggled country ${countryName(iso2)} — ${fmt.format(store.filterRows().length)} attacks match`);
      },
    });

    const months = _buildMonthlySeries(rows);
    const selectedMonth = st.from && st.to && st.from.slice(0, 7) === st.to.slice(0, 7) ? st.from.slice(0, 7) : null;
    const tlCard = el("div", { class: "card", "data-chart": "timeline" });
    monthlyTimeline(tlCard, {
      title: "Monthly attacks by evidence grade",
      note: "Click a bar to zoom the date window to that month. Latest incomplete month is hatched.",
      months,
      selectedMonth,
      lastDate: meta && meta.last_date ? meta.last_date : null,
      csvFilename: "cyberkg-monthly.csv",
      onMonthClick: (ym) => {
        const cur = store.getState();
        const [lo, hi] = _monthBounds(ym);
        if (cur.from === lo && cur.to === hi) {
          store.setDateRange(null, null);
          announce(`Cleared month window ${ym} — ${fmt.format(store.filterRows().length)} attacks match`);
        } else {
          store.setDateRange(lo, hi);
          announce(`Filtered date window to ${ym} — ${fmt.format(store.filterRows().length)} attacks match`);
        }
      },
    });

    const visualGrid = el("div", { class: "grid grid-2 pulse-visual-grid" }, mapCard, tlCard);

    // 5. Interactive Top Breakdowns (each ignores its own facet so OR-within-facet stays selectable)
    const breakdownSpecs = [
      { facet: "sector", title: "Top Sectors", getter: (r) => (r.sector ? [r.sector] : []), valueLabel: "Sector" },
      { facet: "group", title: "Top Attacker Groups", getter: (r) => (Array.isArray(r.groups) ? r.groups : []), valueLabel: "Group" },
      { facet: "type", title: "Attack Types", getter: (r) => (Array.isArray(r.types) ? r.types : []), valueLabel: "Type" },
      { facet: "entry", title: "Entry Points", getter: (r) => (Array.isArray(r.entry) ? r.entry : []), valueLabel: "Entry Point" },
      { facet: "source_kind", title: "Source Kinds", getter: (r) => (Array.isArray(r.source_kinds) ? r.source_kinds : []), valueLabel: "Source Kind" },
    ];

    const breakdownGrid = el("div", { class: "grid grid-3 pulse-breakdown-grid" },
      ...breakdownSpecs.map((spec) => {
        const card = el("div", { class: "card", "data-breakdown": spec.facet });
        const hasSelf = st.facets[spec.facet] && st.facets[spec.facet].length > 0;
        const baseRows = hasSelf ? _rowsIgnoringFacet(store, spec.facet) : rows;
        const items = _countFacet(baseRows, spec.getter, dict, false);
        facetBars(card, {
          title: spec.title,
          valueLabel: spec.valueLabel,
          items,
          total: baseRows.length,
          limit: 8,
          selected: st.facets[spec.facet] || [],
          csvFilename: `cyberkg-${spec.facet}.csv`,
          onBarClick: (key) => {
            store.toggleFacet(spec.facet, key);
            announce(`Toggled ${spec.valueLabel} ${dictLabel(key, dict)} — ${fmt.format(store.filterRows().length)} attacks match`);
          },
        });
        return card;
      })
    );

    // 6. Incident Stream (searchable, paginated 25/page, strictly redacted anonymous victims)
    const streamCard = _renderIncidentStream(rows, dict, store, ctx.cfg || {});

    // 7. Completeness & caveats strip
    const completeness = _renderCompleteness(meta, rows.length);

    container.replaceChildren(
      header,
      kpiStrip,
      regionBar,
      visualGrid,
      breakdownGrid,
      streamCard,
      completeness
    );
  }

  let _streamState = { query: "", sortKey: "date", sortDir: "desc", page: 0 };

  function _victimDisplay(row, dict) {
    if (row && row.named && row.victim) return String(row.victim);
    const parts = [
      row && row.sector ? dictLabel(row.sector, dict) : "Unknown sector",
      row && row.country ? countryName(row.country) : "Unknown country",
      row && row.size ? dictLabel(row.size, dict) : "Unknown size",
    ];
    return `Anonymous victim · ${parts.join(" · ")}`;
  }

  function _renderIncidentStream(rows, dict, store, cfg) {
    const tableHost = el("div", { class: "pulse-stream-table" });
    const openAttack = (row) => {
      const label = _victimDisplay(row, dict);
      store.setInspector({ kind: "attack", id: row.id, label });
    };

    dataTable(tableHost, {
      caption: "Matching cyberattack incidents",
      rows,
      pageSize: 25,
      searchable: true,
      initialQuery: _streamState.query,
      initialSort: { key: _streamState.sortKey, dir: _streamState.sortDir },
      searchPlaceholder: "Search named victims, groups, sectors, types…",
      onStateChange: (next) => { _streamState = next; },
      onRowClick: openAttack,
      // Strictly exclude row.victim for anonymous rows so redacted names are never searchable.
      searchText: (r) => {
        const parts = [
          _victimDisplay(r, dict),
          r.date || "",
          r.date_kind || "",
          r.sector ? dictLabel(r.sector, dict) : "",
          r.country ? countryName(r.country) : "",
          ...(Array.isArray(r.groups) ? r.groups.map((g) => dictLabel(g, dict)) : []),
          ...(Array.isArray(r.types) ? r.types.map((t) => dictLabel(t, dict)) : []),
        ];
        return parts.join(" ");
      },
      columns: [
        {
          key: "date",
          label: "Date",
          sortValue: (r) => r.date || "",
          render: (r) => el("div", { class: "stream-date-cell" },
            el("span", { class: "mono", text: r.date || "Undated" }),
            r.date_kind ? el("span", { class: "badge badge-subtle", text: r.date_kind }) : null
          ),
        },
        {
          key: "victim",
          label: "Victim",
          sortValue: (r) => _victimDisplay(r, dict),
          render: (r) => {
            const label = _victimDisplay(r, dict);
            const logoUrl = r.named && r.logo ? safeLogoUrl(r.logo, cfg) : null;
            return el("div", { class: "stream-victim-cell" },
              el("div", { class: "stream-victim-main" },
                logoUrl
                  ? el("img", { class: "victim-logo", src: logoUrl, alt: "", width: "20", height: "20", loading: "lazy" })
                  : null,
                el("button", {
                  type: "button",
                  class: "stream-open-btn",
                  text: label,
                  onclick: () => openAttack(r),
                })
              ),
              el("div", { class: "stream-victim-badges" },
                _gradeBadge(r.victim_grade),
                Array.isArray(r.later_reported) && r.later_reported.length > 0
                  ? el("span", { class: "badge badge-regulator grade-confirmed", text: "✓ Regulator-confirmed" })
                  : null,
                Array.isArray(r.disputed) && r.disputed.length > 0
                  ? el("span", { class: "badge badge-conflict", text: "⚠ Disputed" })
                  : null
              )
            );
          },
        },
        {
          key: "groups",
          label: "Groups",
          sortValue: (r) => (Array.isArray(r.groups) ? r.groups.map((g) => dictLabel(g, dict)).join(", ") : ""),
          render: (r) => (Array.isArray(r.groups) && r.groups.length
            ? el("span", { text: r.groups.map((g) => dictLabel(g, dict)).join(", ") })
            : el("span", { class: "card-note", text: "–" })),
        },
        {
          key: "types",
          label: "Types",
          sortValue: (r) => (Array.isArray(r.types) ? r.types.map((t) => dictLabel(t, dict)).join(", ") : ""),
          render: (r) => (Array.isArray(r.types) && r.types.length
            ? el("span", { text: r.types.map((t) => dictLabel(t, dict)).join(", ") })
            : el("span", { class: "card-note", text: "–" })),
        },
      ],
    });

    return el("section", { class: "card pulse-stream", "aria-label": "Incident Stream" },
      el("div", { class: "card-head" },
        el("div", null,
          el("h3", { text: "Incident Stream" }),
          el("p", { class: "card-note", text: "Select any row to open its provenance-graded Inspector Dossier. Anonymous victims are redacted." })
        ),
        el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm",
          text: "CSV",
          onclick: () => {
            const headers = ["ID", "Date", "Date Kind", "Victim", "Named", "Grade", "Groups", "Types", "Disputed"];
            const csvRows = rows.map((r) => [
              r.named ? r.id : "anonymous",
              r.date || "",
              r.date_kind || "",
              _victimDisplay(r, dict),
              r.named ? "true" : "false",
              r.victim_grade || "",
              (r.groups || []).map((g) => dictLabel(g, dict)).join("; "),
              (r.types || []).map((t) => dictLabel(t, dict)).join("; "),
              (r.disputed || []).join("; "),
            ]);
            Viz.downloadCsv("cyberkg-incidents.csv", CKG.toCsv(headers, csvRows));
          },
        })
      ),
      tableHost
    );
  }

  // ------------------------------------------------------------------ Persistent Inspector Dossier

  const { safeUrl } = CKG;
  let _insReqToken = 0;

  function _normalizeClaim(raw, sources) {
    if (!raw || typeof raw !== "object") return null;
    const isUnpacked = "srcname" in raw || "sourceKind" in raw || ("grade" in raw && !("g" in raw));
    if (isUnpacked) {
      return {
        p: raw.p || "",
        o: raw.o != null ? String(raw.o) : "",
        oname: raw.oname || null,
        grade: raw.grade || raw.g || null,
        speaker: raw.speaker || null,
        srcname: raw.srcname || "Source",
        sourceKind: raw.sourceKind || null,
        url: safeUrl(raw.url || ""),
        quote: raw.quote || null,
        date: raw.date || null,
        rule: raw.rule || null,
      };
    }
    const src = (sources && raw.s && sources[raw.s]) || {};
    return {
      p: raw.p || "",
      o: raw.o != null ? String(raw.o) : "",
      oname: raw.oname || null,
      grade: raw.g || null,
      speaker: raw.sp || null,
      srcname: src.name || raw.s || "Source",
      sourceKind: src.kind || null,
      url: safeUrl(raw.r || src.url || ""),
      quote: raw.q || null,
      date: raw.d || null,
      rule: raw.rule || null,
    };
  }

  function _resolveEntityKind(id, entities) {
    if (!entities || !id) return "entity";
    for (const [bucket, kind] of [
      ["groups", "group"],
      ["vulns", "vuln"],
      ["packages", "package"],
      ["techniques", "technique"],
      ["mitigations", "mitigation"],
      ["software", "software"],
      ["campaigns", "campaign"],
      ["weaknesses", "weakness"],
      ["categories", "category"],
    ]) {
      if (entities[bucket] && Object.prototype.hasOwnProperty.call(entities[bucket], id)) return kind;
    }
    return "entity";
  }

  function _claimValueLabel(claim, dict, isAnonymousVictim) {
    if (isAnonymousVictim && claim.p === "victim") return "Anonymous victim (redacted)";
    if (claim.oname) return String(claim.oname);
    return dictLabel(claim.o, dict);
  }

  function _renderClaimLink(claim, isAnonymousVictim) {
    if (isAnonymousVictim) return el("span", { class: "card-note", text: "Withheld (anonymous)" });
    const url = safeUrl(claim.url);
    if (!url) return el("span", { class: "card-note", text: "–" });
    return el("a", {
      href: url,
      target: "_blank",
      rel: "noopener noreferrer",
      class: "claim-ext-link",
      text: "Open source",
    });
  }

  function _findDisputedPredicates(claims, explicitDisputed) {
    const byPred = new Map();
    for (const c of claims) {
      if (!byPred.has(c.p)) byPred.set(c.p, []);
      byPred.get(c.p).push(c);
    }
    const disputed = new Map();
    const explicitSet = new Set(Array.isArray(explicitDisputed) ? explicitDisputed : []);
    for (const [pred, list] of byPred.entries()) {
      const distinctVals = new Set(list.map((c) => c.o));
      if (distinctVals.size > 1 || (explicitSet.has(pred) && list.length > 0)) {
        disputed.set(pred, list);
      }
    }
    return disputed;
  }

  function _renderAchMatrix(disputedMap, dict, isAnonymousVictim) {
    if (!disputedMap || disputedMap.size === 0) return null;
    const sections = [];
    for (const [pred, list] of disputedMap.entries()) {
      const byValue = new Map();
      for (const c of list) {
        const key = String(c.o);
        if (!byValue.has(key)) byValue.set(key, []);
        byValue.get(key).push(c);
      }
      const valueEntries = [...byValue.entries()].sort((a, b) => a[0].localeCompare(b[0]));
      const groupBodies = valueEntries.map(([valKey, valClaims]) => {
        const ordered = [...valClaims].sort((a, b) => CKG.gradeRank(a.grade) - CKG.gradeRank(b.grade));
        const valLabel = _claimValueLabel(ordered[0], dict, isAnonymousVictim);
        const countLabel = ordered.length === 1 ? "1 source" : `${fmt.format(ordered.length)} agreeing sources`;
        return el("tbody", { class: "ach-value-group", "data-value": valKey },
          el("tr", { class: "ach-value-header" },
            el("th", { scope: "colgroup", colspan: "8" },
              el("div", { class: "ach-value-head-inner" },
                el("span", { class: "mono", text: valLabel }),
                el("span", { class: "badge badge-subtle num", text: countLabel })
              )
            )
          ),
          ...ordered.map((c) =>
            el("tr", null,
              el("td", { text: c.srcname || "Source" }),
              el("td", { text: c.sourceKind ? dictLabel(c.sourceKind, dict) : "–" }),
              el("td", null, _gradeBadge(c.grade) || el("span", { text: "–" })),
              el("td", { text: c.speaker || "–" }),
              el("td", { class: "mono", text: c.date || "–" }),
              el("td", { class: "mono", text: c.rule || "–" }),
              el("td", { class: "claim-quote-cell", text: isAnonymousVictim ? "Withheld for anonymity" : (c.quote || "–") }),
              el("td", null, _renderClaimLink(c, isAnonymousVictim))
            )
          )
        );
      });
      const table = el("table", { class: "data ach-table" },
        el("thead", null,
          el("tr", null,
            el("th", { scope: "col", text: "Source" }),
            el("th", { scope: "col", text: "Source Kind" }),
            el("th", { scope: "col", text: "Evidence Grade" }),
            el("th", { scope: "col", text: "Speaker" }),
            el("th", { scope: "col", text: "Date" }),
            el("th", { scope: "col", text: "Rule" }),
            el("th", { scope: "col", text: "Verbatim Quote" }),
            el("th", { scope: "col", text: "Link" })
          )
        ),
        ...groupBodies
      );
      sections.push(
        el("div", { class: "ach-group", "data-predicate": pred },
          el("div", { class: "ach-group-head" },
            el("span", { class: "badge badge-conflict", text: "⚠ Disputed" }),
            el("strong", { class: "mono", text: pred }),
            el("span", { class: "card-note", text: `${valueEntries.length} distinct values across ${list.length} claims` })
          ),
          el("div", { class: "table-wrap" }, table)
        )
      );
    }
    return el("section", { class: "dossier-section ach-matrix", "aria-label": "Disputed Claim Comparison" },
      el("h4", { text: "ACH Disputed Claim Comparison" }),
      el("p", { class: "card-note", text: "Sources disagree on the value below. Compare evidence grades, speakers, and quotes side by side." }),
      ...sections
    );
  }

  function _renderClaimCard(claim, dict, isAnonymousVictim, isInferred) {
    return el("article", { class: `claim-card${isInferred ? " is-inferred" : ""}` },
      el("div", { class: "claim-card-head" },
        el("span", { class: "mono claim-pred", text: claim.p }),
        el("span", { class: "claim-val", text: _claimValueLabel(claim, dict, isAnonymousVictim) }),
        isInferred
          ? el("span", { class: "badge grade-inferred", text: `◇ inferred · ${claim.rule || "rule"}` })
          : _gradeBadge(claim.grade)
      ),
      el("div", { class: "claim-meta" },
        el("span", { text: claim.srcname || "Source" }),
        claim.sourceKind ? el("span", { class: "badge badge-subtle", text: dictLabel(claim.sourceKind, dict) }) : null,
        claim.speaker ? el("span", { class: "card-note", text: `Speaker: ${claim.speaker}` }) : null,
        claim.date ? el("span", { class: "mono card-note", text: claim.date }) : null,
        claim.rule && !isInferred ? el("span", { class: "mono card-note", text: `Rule: ${claim.rule}` }) : null,
        _renderClaimLink(claim, isAnonymousVictim)
      ),
      (!isAnonymousVictim && claim.quote)
        ? el("blockquote", { class: "claim-quote", text: claim.quote })
        : null
    );
  }

  function _renderProvClaims(claims, dict, isAnonymousVictim) {
    const stated = [];
    const inferred = [];
    for (const c of claims) {
      if (c.grade === "inferred") inferred.push(c);
      else stated.push(c);
    }
    return el("div", { class: "dossier-claims-wrap" },
      el("section", { class: "dossier-section claims-stated", "aria-label": "Stated source claims" },
        el("h4", { text: `Stated Source Claims (${fmt.format(stated.length)})` }),
        stated.length
          ? el("div", { class: "claim-list" }, stated.map((c) => _renderClaimCard(c, dict, isAnonymousVictim, false)))
          : el("p", { class: "card-note", text: "No stated source claims available for this item." })
      ),
      el("section", { class: "dossier-section claims-inferred", "aria-label": "Rule-inferred claims" },
        el("h4", { text: `◇ Rule-Inferred Claims (${fmt.format(inferred.length)})` }),
        inferred.length
          ? el("div", { class: "claim-list" }, inferred.map((c) => _renderClaimCard(c, dict, isAnonymousVictim, true)))
          : el("p", { class: "card-note", text: "No rule-inferred claims recorded for this item." })
      )
    );
  }

  function _pivotActions(target, store, row = null) {
    const id = target.id || target.from || "";
    const kind = target.kind;
    const facetMap = { group: "group", vuln: "vuln", sector: "sector", country: "country" };
    const filterFacet = facetMap[kind] || null;

    const addFilter = () => {
      if (filterFacet && id) {
        store.toggleFacet(filterFacet, id);
        announce(`Toggled ${filterFacet} filter for ${id}`);
      } else if (kind === "attack" && row && row.sector) {
        store.toggleFacet("sector", row.sector);
        announce(`Filtered scope to sector ${row.sector}`);
      }
    };

    const copyLink = async () => {
      const prevIns = store.getState().inspectorTarget;
      if (!prevIns || prevIns.id !== target.id || prevIns.kind !== target.kind) {
        store.setInspector(target);
      }
      const frag = store.toFragment();
      const base = (typeof location !== "undefined" && location.href)
        ? location.href.split("#")[0]
        : "";
      const fullUrl = base + (frag || "");
      try {
        if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(fullUrl);
          announce("Copied dossier link to clipboard");
          return;
        }
      } catch {
        // Clipboard unavailable in restricted contexts.
      }
      announce(`Share link ready: ${frag}`);
    };

    return el("div", { class: "dossier-pivots", role: "group", "aria-label": "Pivot actions" },
      (filterFacet || (kind === "attack" && row && row.sector))
        ? el("button", {
            type: "button",
            class: "btn btn-sm",
            "data-pivot": "filter",
            text: "Add to Filter Scope",
            onclick: addFilter,
          })
        : null,
      el("button", {
        type: "button",
        class: "btn btn-sm",
        "data-pivot": "graph",
        text: "Focus in Graph",
        onclick: () => {
          store.setExtra("focus", id);
          store.setMode("graph", "layers");
          announce(`Focused ${id} in Graph view`);
        },
      }),
      el("button", {
        type: "button",
        class: "btn btn-sm",
        "data-pivot": "path",
        text: "Trace Path From Here",
        onclick: () => {
          store.setExtra("pathFrom", id);
          store.setMode("graph", "paths");
          announce(`Seeding path trace from ${id}`);
        },
      }),
      el("button", {
        type: "button",
        class: "btn btn-ghost btn-sm",
        "data-pivot": "copy",
        text: "Copy Link",
        onclick: copyLink,
      })
    );
  }

  function _kvRow(label, value) {
    if (value == null || value === "" || (Array.isArray(value) && !value.length)) return null;
    const content = Array.isArray(value) ? value.join(", ") : String(value);
    return el("div", { class: "dossier-kv" },
      el("dt", { text: label }),
      el("dd", { text: content })
    );
  }

  function _renderEntitySummary(kind, id, data, store) {
    const entities = (data && data.entities) || {};
    const dict = (data && data.dict) || {};
    const pillButton = (itemKind, itemId, text) => el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm dossier-link-pill",
      text,
      onclick: () => store.setInspector({ kind: itemKind, id: itemId, label: text }),
    });

    if (kind === "group") {
      const g = (entities.groups && entities.groups[id]) || {};
      const cves = g.cves ? Object.keys(g.cves) : [];
      return el("section", { class: "dossier-section" },
        el("h3", { text: g.name || dictLabel(id, dict) }),
        el("dl", { class: "dossier-dl" },
          _kvRow("Aliases", g.aliases),
          _kvRow("Suspected State", g.state),
          _kvRow("Activity Span", (g.first || g.last) ? `${g.first || "?"} – ${g.last || "?"}` : null)
        ),
        Array.isArray(g.rebrand_of) && g.rebrand_of.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: "Rebrand of" }),
              g.rebrand_of.map((prev) => pillButton("group", prev, dictLabel(prev, dict)))
            )
          : null,
        Array.isArray(g.techniques) && g.techniques.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: `Techniques (${g.techniques.length})` }),
              g.techniques.slice(0, 12).map((t) => pillButton("technique", t, t))
            )
          : null,
        Array.isArray(g.software) && g.software.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: `Software (${g.software.length})` }),
              g.software.slice(0, 12).map((s) => pillButton("software", s, (entities.software && entities.software[s] && entities.software[s].name) || s))
            )
          : null,
        cves.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: `CVEs (${cves.length})` }),
              cves.slice(0, 12).map((v) => pillButton("vuln", v, v))
            )
          : null
      );
    }

    if (kind === "vuln") {
      const v = (entities.vulns && entities.vulns[id]) || {};
      const cweLabels = Array.isArray(v.cwe)
        ? v.cwe.map((w) => (entities.weaknesses && entities.weaknesses[w]) || w)
        : [];
      const catLabel = v.category && entities.categories ? (entities.categories[v.category] || dictLabel(v.category, dict)) : (v.category ? dictLabel(v.category, dict) : null);
      return el("section", { class: "dossier-section" },
        el("h3", { class: "mono", text: v.cve || id }),
        v.name ? el("p", { class: "section-sub", text: v.name }) : null,
        el("div", { class: "dossier-badges" },
          v.cvss != null ? el("span", { class: "badge num", text: `CVSS ${v.cvss}` }) : null,
          v.severity ? el("span", { class: "badge", text: v.severity }) : null,
          v.kev ? el("span", { class: "badge grade-confirmed", text: `KEV since ${v.kev}` }) : null,
          v.ransomware ? el("span", { class: "badge badge-conflict", text: "Ransomware-linked" }) : null,
          v.automatable ? el("span", { class: "badge", text: "Automatable" }) : null
        ),
        el("dl", { class: "dossier-dl" },
          _kvRow("EPSS", v.epss != null ? String(v.epss) : null),
          _kvRow("Vendor", v.vendor),
          _kvRow("Product", v.product),
          _kvRow("Category", catLabel),
          _kvRow("Weaknesses (CWE)", cweLabels)
        ),
        Array.isArray(v.packages) && v.packages.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: "Affected Packages" }),
              v.packages.map((p) => pillButton("package", p, (entities.packages && entities.packages[p] && entities.packages[p].name) || p))
            )
          : null
      );
    }

    if (kind === "package") {
      const p = (entities.packages && entities.packages[id]) || {};
      return el("section", { class: "dossier-section" },
        el("h3", { text: p.name || dictLabel(id, dict) }),
        el("div", { class: "dossier-badges" },
          p.ecosystem ? el("span", { class: "badge", text: p.ecosystem }) : null,
          p.malicious ? el("span", { class: "badge badge-conflict", text: "⚠ Malicious package" }) : null
        ),
        el("dl", { class: "dossier-dl" },
          _kvRow("PURL", p.purl),
          _kvRow("Advisories", p.advisories)
        ),
        Array.isArray(p.vulns) && p.vulns.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: "Linked CVEs" }),
              p.vulns.map((v) => pillButton("vuln", v, v))
            )
          : null
      );
    }

    if (kind === "technique") {
      const t = (entities.techniques && entities.techniques[id]) || {};
      return el("section", { class: "dossier-section" },
        el("h3", { text: `${t.id || id}${t.name ? " · " + t.name : ""}` }),
        el("dl", { class: "dossier-dl" }, _kvRow("Tactics", t.tactics)),
        Array.isArray(t.mitigations) && t.mitigations.length
          ? el("div", { class: "dossier-chip-group" },
              el("span", { class: "kpi-label", text: "Mitigations" }),
              t.mitigations.map((m) => pillButton("mitigation", m, (entities.mitigations && entities.mitigations[m] && entities.mitigations[m].name) || m))
            )
          : null
      );
    }

    if (kind === "mitigation") {
      const m = (entities.mitigations && entities.mitigations[id]) || {};
      return el("section", { class: "dossier-section" },
        el("h3", { text: `${m.id || id}${m.name ? " · " + m.name : ""}` })
      );
    }

    if (kind === "software") {
      const s = (entities.software && entities.software[id]) || {};
      return el("section", { class: "dossier-section" },
        el("h3", { text: s.name || id }),
        el("dl", { class: "dossier-dl" },
          _kvRow("Kind", s.kind),
          _kvRow("MITRE ID", s.id),
          _kvRow("Categories", s.categories)
        )
      );
    }

    if (kind === "campaign") {
      const ref = entities.campaigns && entities.campaigns[id];
      const prop = Array.isArray(data.campaigns) ? data.campaigns.find((c) => c.id === id) : null;
      const c = ref || prop || {};
      return el("section", { class: "dossier-section" },
        el("h3", { text: c.name || dictLabel(id, dict) }),
        el("dl", { class: "dossier-dl" },
          _kvRow("First Seen", c.first),
          _kvRow("Last Seen", c.last),
          _kvRow("Groups", c.groups),
          _kvRow("Rules", c.rules),
          _kvRow("Attacks", Array.isArray(c.attacks) ? `${c.attacks.length} linked` : null)
        )
      );
    }

    if (kind === "weakness") {
      return el("section", { class: "dossier-section" },
        el("h3", { text: (entities.weaknesses && entities.weaknesses[id]) || id })
      );
    }

    if (kind === "category") {
      return el("section", { class: "dossier-section" },
        el("h3", { text: (entities.categories && entities.categories[id]) || dictLabel(id, dict) })
      );
    }

    return el("section", { class: "dossier-section" },
      el("h3", { text: dictLabel(id, dict) })
    );
  }

  async function renderInspectorAsync(container, target, ctx) {
    if (!target || !container) return;
    const reqId = ++_insReqToken;
    const { store } = ctx;
    const data = ctx.getData ? ctx.getData() : {};
    const dict = data.dict || {};
    const cfg = ctx.cfg || data.cfg || {};
    const meta = data.meta || null;

    if (target.kind === "edge") {
      const claims = (Array.isArray(target.claims) ? target.claims : [])
        .map((c) => _normalizeClaim(c, null))
        .filter(Boolean);
      const disputedMap = _findDisputedPredicates(claims, []);
      container.replaceChildren(
        el("div", { class: "dossier-head" },
          el("span", { class: "kpi-label", text: "Relationship Edge" }),
          el("h3", { class: "mono", text: `${target.from || "?"} → ${target.predicate || "?"} → ${target.to || "?"}` })
        ),
        _pivotActions(target, store),
        _renderAchMatrix(disputedMap, dict, false),
        _renderProvClaims(claims, dict, false)
      );
      return;
    }

    if (target.kind === "attack") {
      const row = store.getRows().find((r) => r.id === target.id) || null;
      const isAnon = !row || !row.named;
      const title = row ? _victimDisplay(row, dict) : (target.label || target.id);
      const logoUrl = row && row.named && row.logo ? safeLogoUrl(row.logo, cfg) : null;
      const showClaimedCaveat = Boolean(row && (row.victim_grade === "claimed" || row.victim_grade === "speculative"));

      const head = el("div", { class: "dossier-head" },
        el("span", { class: "kpi-label", text: isAnon ? "Anonymous Attack (Redacted)" : "Attack Dossier" }),
        el("div", { class: "dossier-title-row" },
          logoUrl ? el("img", { class: "victim-logo victim-logo-lg", src: logoUrl, alt: "", width: "28", height: "28" }) : null,
          el("h3", { text: title })
        ),
        row
          ? el("div", { class: "dossier-badges" },
              _gradeBadge(row.victim_grade),
              row.date ? el("span", { class: "badge mono", text: `${row.date}${row.date_kind ? " · " + row.date_kind : ""}` }) : null,
              Array.isArray(row.later_reported) && row.later_reported.length > 0
                ? el("span", { class: "badge badge-regulator grade-confirmed", text: "✓ Regulator-confirmed" })
                : null,
              Array.isArray(row.disputed) && row.disputed.length > 0
                ? el("span", { class: "badge badge-conflict", text: "⚠ Disputed" })
                : null
            )
          : null
      );

      const caveat = showClaimedCaveat
        ? el("div", {
            class: "dossier-caveat",
            role: "note",
            text: "Not confirmed: the attackers claim this, usually on their leak site. Such claims are sometimes false, recycled or exaggerated.",
          })
        : null;

      const summary = row
        ? el("dl", { class: "dossier-dl" },
            _kvRow("Sector", row.sector ? dictLabel(row.sector, dict) : null),
            _kvRow("Country", row.country ? countryName(row.country) : null),
            _kvRow("Groups", Array.isArray(row.groups) ? row.groups.map((g) => dictLabel(g, dict)) : null),
            _kvRow("Attack Types", Array.isArray(row.types) ? row.types.map((t) => dictLabel(t, dict)) : null),
            _kvRow("CVEs (stated)", row.vulns),
            _kvRow("CVEs (inferred)", row.vulns_inferred)
          )
        : null;

      const claimsMount = el("div", { class: "dossier-claims-mount" },
        el("p", { class: "card-note dossier-loading", text: "Loading claim provenance shard…" })
      );

      container.replaceChildren(
        ...[head, caveat, _pivotActions(target, store, row), summary, claimsMount].filter(Boolean)
      );

      let claims = [];
      try {
        const loaded = await CKG.loadAttackClaims(target.id, cfg, meta);
        if (reqId !== _insReqToken) return;
        claims = (Array.isArray(loaded) ? loaded : []).map((c) => _normalizeClaim(c, null)).filter(Boolean);
      } catch {
        if (reqId !== _insReqToken) return;
        claimsMount.replaceChildren(
          el("div", { class: "empty-state", text: "Claim provenance shard is unavailable right now." })
        );
        return;
      }

      const disputedMap = _findDisputedPredicates(claims, row && row.disputed);
      const parts = [];
      const achEl = _renderAchMatrix(disputedMap, dict, isAnon);
      if (achEl) parts.push(achEl);
      parts.push(_renderProvClaims(claims, dict, isAnon));
      claimsMount.replaceChildren(...parts);
      return;
    }

    // Entity dossier (group, vuln, package, technique, mitigation, software, campaign, weakness, category)
    const kind = target.kind === "entity" ? _resolveEntityKind(target.id, data.entities) : target.kind;
    const claimsMount = el("div", { class: "dossier-claims-mount" },
      el("p", { class: "card-note dossier-loading", text: "Loading entity claim provenance…" })
    );

    container.replaceChildren(
      el("div", { class: "dossier-head" },
        el("span", { class: "kpi-label", text: `${CKG.labelOf(kind)} Dossier` })
      ),
      _renderEntitySummary(kind, target.id, data, store),
      _pivotActions(Object.assign({}, target, { kind }), store),
      claimsMount
    );

    let claims = [];
    try {
      const payload = await CKG.loadEntityClaims(cfg);
      if (reqId !== _insReqToken) return;
      const rawList = (payload && payload.entities && payload.entities[target.id]) || [];
      const sources = (payload && payload.sources) || null;
      claims = rawList.map((c) => _normalizeClaim(c, sources)).filter(Boolean);
    } catch {
      if (reqId !== _insReqToken) return;
      claimsMount.replaceChildren(
        el("div", { class: "empty-state", text: "Entity claims file is unavailable right now." })
      );
      return;
    }

    const disputedMap = _findDisputedPredicates(claims, []);
    const parts = [];
    const achEl = _renderAchMatrix(disputedMap, dict, false);
    if (achEl) parts.push(achEl);
    parts.push(_renderProvClaims(claims, dict, false));
    claimsMount.replaceChildren(...parts);
  }

  let _lastRenderedKey = null;
  function renderInspector(container, target, ctx) {
    if (!target) {
      _lastRenderedKey = null;
      return;
    }
    const data = ctx && ctx.getData ? ctx.getData() : {};
    const rowsLen = ctx && ctx.store ? ctx.store.getRows().length : 0;
    const hasMeta = Boolean(data && data.meta);
    const key = JSON.stringify({ k: target.kind, id: target.id, f: target.from, t: target.to, p: target.predicate, rowsLen, hasMeta });
    if (key === _lastRenderedKey && container.childNodes && container.childNodes.length > 0) return;
    _lastRenderedKey = key;
    renderInspectorAsync(container, target, ctx);
  }

  CKG.Pulse = {
    render: _renderPulse,
    gradeBadge: _gradeBadge,
    victimDisplay: _victimDisplay,
  };

  CKG.Inspector = {
    render: renderInspector,
    renderAsync: renderInspectorAsync,
  };

  CKG.registerMode("pulse", _renderPulse);
  CKG.registerInspector(renderInspector);
})(typeof window !== "undefined" ? window : globalThis);
