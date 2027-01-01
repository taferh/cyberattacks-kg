// Shared accessible visualization primitives for Cyberattacks KG (Chartability v2, WCAG 2.2 SC 1.4.1 / 1.4.11).
// Zero build step, zero external dependencies, strict DOM node construction (no unsafe markup strings).
// Exposes window.CKG.Viz.
(function (root) {
  "use strict";

  const CKG = root.CKG;
  if (!CKG) {
    throw new Error("site/viz.js requires window.CKG from core.js");
  }

  const { el, svgEl, fmt, pct, toCsv, countryName, labelOf, escText } = CKG;

  const STACK_GRADES = Object.freeze([
    { key: "confirmed", label: "Confirmed", color: "var(--grade-confirmed)", glyph: "●" },
    { key: "attributed", label: "Attributed", color: "var(--grade-attributed)", glyph: "▲" },
    { key: "claimed", label: "Claimed", color: "var(--grade-claimed)", glyph: "■" },
    { key: "speculative", label: "Speculative", color: "var(--grade-speculative)", glyph: "○" },
  ]);

  const SEQ_VARS = Object.freeze([
    "var(--seq-0)",
    "var(--seq-1)",
    "var(--seq-2)",
    "var(--seq-3)",
    "var(--seq-4)",
    "var(--seq-5)",
    "var(--seq-6)",
    "var(--seq-7)",
  ]);

  let _patternSeq = 0;

  function dictLabel(key, dict) {
    if (key == null || key === "") return "Unknown";
    const k = String(key);
    if (dict && Object.prototype.hasOwnProperty.call(dict, k) && dict[k] != null) {
      const entry = dict[k];
      if (typeof entry === "object" && entry.name) return String(entry.name);
      if (typeof entry === "string" && entry) return entry;
    }
    return labelOf(k, null);
  }

  function _seqBucket(value, maxValue) {
    if (!value || value <= 0 || !maxValue || maxValue <= 0) return 0;
    const ratio = Math.sqrt(Math.min(1, value / maxValue));
    return Math.min(SEQ_VARS.length - 1, Math.max(1, Math.ceil(ratio * (SEQ_VARS.length - 1))));
  }

  function _seqColor(value, maxValue) {
    return SEQ_VARS[_seqBucket(value, maxValue)];
  }

  function _daysInMonth(ym) {
    const m = /^(\d{4})-(\d{2})$/.exec(String(ym || ""));
    if (!m) return 31;
    const year = Number(m[1]);
    const month = Number(m[2]);
    return new Date(Date.UTC(year, month, 0)).getUTCDate();
  }

  function isPartialMonth(ym, opts = {}) {
    if (!ym) return false;
    if (opts.partialMonth && opts.partialMonth === ym) return true;
    const todayYm = opts.today
      ? String(opts.today).slice(0, 7)
      : new Date().toISOString().slice(0, 7);
    if (ym === todayYm) return true;
    if (opts.lastDate && typeof opts.lastDate === "string" && opts.lastDate.slice(0, 7) === ym) {
      const day = Number(opts.lastDate.slice(8, 10));
      if (day > 0 && day < _daysInMonth(ym)) return true;
    }
    return false;
  }

  function _tipEl() {
    return typeof document !== "undefined" ? document.getElementById("tip") : null;
  }

  function showTip(text, evt) {
    const tip = _tipEl();
    if (!tip) return;
    tip.textContent = escText(text);
    tip.hidden = false;
    if (evt && typeof evt.clientX === "number" && typeof evt.clientY === "number") {
      const w = typeof window !== "undefined" ? window.innerWidth || 1280 : 1280;
      const h = typeof window !== "undefined" ? window.innerHeight || 800 : 800;
      const x = Math.min(w - 280, Math.max(12, evt.clientX + 14));
      const y = Math.min(h - 90, Math.max(12, evt.clientY + 14));
      tip.style.setProperty("left", x + "px");
      tip.style.setProperty("top", y + "px");
    }
  }

  function hideTip() {
    const tip = _tipEl();
    if (!tip) return;
    tip.hidden = true;
    tip.textContent = "";
  }

  function downloadCsv(filename, csvText) {
    try {
      if (typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) return;
      const blob = new Blob([csvText], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: filename || "export.csv" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => {
        try { URL.revokeObjectURL(url); } catch { /* ignore */ }
      }, 250);
    } catch {
      // Download unavailable in headless test runtimes.
    }
  }

  function _bindAction(node, ariaLabel, onActivate, pressed = null) {
    if (ariaLabel != null) node.setAttribute("aria-label", escText(ariaLabel));
    if (typeof onActivate === "function") {
      node.setAttribute("role", "button");
      node.setAttribute("tabindex", "0");
      if (pressed !== null) node.setAttribute("aria-pressed", String(Boolean(pressed)));
      node.addEventListener("click", (evt) => onActivate(evt));
      node.addEventListener("keydown", (evt) => {
        if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          onActivate(evt);
        }
      });
    }
    return node;
  }

  function _buildVizHeader(opts, getCsvPayload) {
    const hasTitle = Boolean(opts.title || opts.note);
    const showCsv = Boolean(getCsvPayload && (opts.csvFilename || opts.onExportCsv));
    if (!hasTitle && !showCsv) return null;

    const exportBtn = showCsv
      ? el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm viz-export-csv",
          "aria-label": `Export ${opts.title || "chart data"} as CSV`,
          text: "CSV",
          onclick: () => {
            const payload = getCsvPayload();
            const csv = toCsv(payload.headers, payload.rows);
            if (typeof opts.onExportCsv === "function") {
              opts.onExportCsv(csv, opts.csvFilename || "export.csv");
            } else {
              downloadCsv(opts.csvFilename || "export.csv", csv);
            }
          },
        })
      : null;

    return el("div", { class: "card-head viz-head" },
      el("div", { class: "viz-head-text" },
        opts.title ? el("h3", { class: "viz-title", text: opts.title }) : null,
        opts.note ? el("p", { class: "card-note viz-note", text: opts.note }) : null
      ),
      exportBtn
    );
  }

  function _buildTableFallback(caption, headers, rows) {
    const thead = el("thead", null,
      el("tr", null, headers.map((h) => el("th", { scope: "col", class: h.numeric ? "n" : null, text: h.label })))
    );
    const tbody = el("tbody", null,
      rows.length
        ? rows.map((r) => el("tr", null, r.map((cell, idx) => el("td", { class: headers[idx] && headers[idx].numeric ? "n" : null, text: cell }))))
        : [el("tr", null, el("td", { colspan: String(headers.length), class: "viz-empty-cell", text: "No matching rows." }))]
    );
    return el("details", { class: "viz-table-fallback" },
      el("summary", { text: "View data table" }),
      el("div", { class: "table-wrap" },
        el("table", { class: "data" },
          caption ? el("caption", { class: "sr-only", text: caption }) : null,
          thead,
          tbody
        )
      )
    );
  }

  // ------------------------------------------------------------------ worldMap

  function worldMap(container, opts = {}) {
    const world = opts.world;
    const counts = opts.counts || {};
    const selectedSet = new Set(Array.isArray(opts.selected) ? opts.selected : []);
    const onCountryClick = opts.onCountryClick;

    const entries = Object.entries(counts)
      .filter(([code, n]) => code && Number(n) > 0)
      .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
    const maxCount = entries.length ? Number(entries[0][1]) : 0;

    const header = _buildVizHeader(opts, () => ({
      headers: ["ISO2", "Country", "Attacks"],
      rows: entries.map(([code, n]) => [code, countryName(code), n]),
    }));

    const nodes = [];
    if (header) nodes.push(header);

    if (!world || !world.countries) {
      nodes.push(el("div", { class: "empty-state", text: opts.emptyText || "World map geometry unavailable." }));
      nodes.push(_buildTableFallback(opts.title || "Attacks by country",
        [{ label: "Country" }, { label: "ISO2" }, { label: "Attacks", numeric: true }],
        entries.map(([c, n]) => [countryName(c), c, fmt.format(n)])));
      container.replaceChildren(...nodes);
      return;
    }

    const viewBox = world.viewBox || "0 0 960 440";
    const svg = svgEl("svg", {
      class: "viz-svg viz-world-map",
      viewBox,
      role: "img",
      "aria-label": opts.title || "World choropleth of matching attacks",
    });

    if (Array.isArray(world.other)) {
      const otherGroup = svgEl("g", { class: "map-other", "aria-hidden": "true" });
      for (const d of world.other) {
        otherGroup.appendChild(svgEl("path", { d, fill: "var(--bg-elevated)", stroke: "var(--border-subtle)", "stroke-width": "0.5" }));
      }
      svg.appendChild(otherGroup);
    }

    const countriesGroup = svgEl("g", { class: "map-countries" });
    for (const [iso2, d] of Object.entries(world.countries)) {
      const count = Number(counts[iso2] || 0);
      const isSelected = selectedSet.has(iso2);
      const name = countryName(iso2);
      const label = `${name} (${iso2}): ${fmt.format(count)} ${count === 1 ? "attack" : "attacks"}${isSelected ? " (selected)" : ""}`;
      const path = svgEl("path", {
        d,
        class: isSelected ? "map-country is-selected" : "map-country",
        "data-country": iso2,
        "data-count": String(count),
        "data-selected": isSelected ? "true" : "false",
        fill: _seqColor(count, maxCount),
        stroke: isSelected ? "var(--accent)" : "var(--border-default)",
        "stroke-width": isSelected ? "2.2" : "0.6",
        "stroke-dasharray": isSelected ? "4 2" : null,
      });
      _bindAction(path, label, onCountryClick ? () => onCountryClick(iso2) : null, isSelected);
      path.addEventListener("mouseenter", (evt) => showTip(`${name} (${iso2}): ${fmt.format(count)} attacks`, evt));
      path.addEventListener("mousemove", (evt) => showTip(`${name} (${iso2}): ${fmt.format(count)} attacks`, evt));
      path.addEventListener("mouseleave", hideTip);
      path.appendChild(svgEl("title", { text: label }));
      countriesGroup.appendChild(path);
    }
    svg.appendChild(countriesGroup);

    const swatchRamp = el("div", { class: "viz-ramp", "aria-hidden": "true" },
      SEQ_VARS.slice(0, 6).map((v) => el("span", { class: "viz-ramp-swatch", style: { background: v } }))
    );

    const legend = el("div", { class: "viz-legend" },
      el("span", { class: "viz-legend-label num", text: "0" }),
      swatchRamp,
      el("span", { class: "viz-legend-label num", text: fmt.format(maxCount) }),
      selectedSet.size
        ? el("span", { class: "badge viz-selected-cue", text: `Selected (dashed border): ${[...selectedSet].map((c) => countryName(c)).join(", ")}` })
        : el("span", { class: "card-note", text: "Click or press Enter on a country to filter." })
    );

    nodes.push(el("div", { class: "viz-svg-wrap" }, svg));
    nodes.push(legend);
    nodes.push(_buildTableFallback(
      opts.title || "Attacks by country",
      [{ label: "Country" }, { label: "ISO2" }, { label: "Attacks", numeric: true }],
      entries.map(([c, n]) => [countryName(c), c, fmt.format(n)])
    ));
    container.replaceChildren(...nodes);
  }

  // ------------------------------------------------------------------ monthlyTimeline

  function monthlyTimeline(container, opts = {}) {
    const months = Array.isArray(opts.months) ? opts.months : [];
    const onMonthClick = opts.onMonthClick;

    const header = _buildVizHeader(opts, () => ({
      headers: ["Month", "Confirmed", "Attributed", "Claimed", "Speculative", "Total", "Status"],
      rows: months.map((m) => {
        const total = STACK_GRADES.reduce((s, g) => s + Number(m[g.key] || 0), 0);
        const partial = isPartialMonth(m.ym, opts);
        return [m.ym, m.confirmed || 0, m.attributed || 0, m.claimed || 0, m.speculative || 0, total, partial ? "in progress" : "complete"];
      }),
    }));

    const nodes = [];
    if (header) nodes.push(header);

    if (!months.length) {
      nodes.push(el("div", { class: "empty-state", text: opts.emptyText || "No dated attacks match the current scope." }));
      container.replaceChildren(...nodes);
      return;
    }

    const patternId = `ckg-hatch-${++_patternSeq}`;
    const W = 720;
    const H = 220;
    const padL = 44;
    const padR = 26;
    const padT = 18;
    const padB = 34;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;

    const totals = months.map((m) => STACK_GRADES.reduce((s, g) => s + Number(m[g.key] || 0), 0));
    const maxTotal = Math.max(1, ...totals);
    const hasPartial = months.some((m) => isPartialMonth(m.ym, opts));

    const svg = svgEl("svg", {
      class: "viz-svg viz-timeline",
      viewBox: `0 0 ${W} ${H}`,
      role: "img",
      "aria-label": opts.title || "Monthly attacks stacked by evidence grade",
    });

    const defs = svgEl("defs", null,
      svgEl("pattern", {
        id: patternId,
        width: "8",
        height: "8",
        patternUnits: "userSpaceOnUse",
        patternTransform: "rotate(45)",
      },
        svgEl("line", {
          x1: "0", y1: "0", x2: "0", y2: "8",
          stroke: "var(--bg-canvas)",
          "stroke-width": "2.4",
          "stroke-opacity": "0.65",
        })
      )
    );
    svg.appendChild(defs);

    // Y gridlines and >=12px labels
    const ticks = [0, Math.round(maxTotal / 2), maxTotal];
    const seenTicks = new Set();
    for (const tick of ticks) {
      if (seenTicks.has(tick)) continue;
      seenTicks.add(tick);
      const y = padT + innerH - (tick / maxTotal) * innerH;
      svg.appendChild(svgEl("line", {
        x1: String(padL), x2: String(W - padR),
        y1: String(y.toFixed(1)), y2: String(y.toFixed(1)),
        stroke: "var(--border-subtle)", "stroke-width": "1",
      }));
      svg.appendChild(svgEl("text", {
        x: String(padL - 8), y: String((y + 4).toFixed(1)),
        "text-anchor": "end", "font-size": "12",
        fill: "var(--text-muted)", class: "mono",
        text: fmt.format(tick),
      }));
    }

    const step = innerW / months.length;
    const barW = Math.max(4, Math.min(28, step * 0.72));
    const labelEvery = Math.max(1, Math.ceil(months.length / 8));

    months.forEach((m, idx) => {
      const total = totals[idx];
      const partial = isPartialMonth(m.ym, opts);
      const cx = padL + idx * step + step / 2;
      const x = cx - barW / 2;
      const isSelected = Boolean(opts.selectedMonth && opts.selectedMonth === m.ym);

      const summary = `${m.ym}${partial ? " (in progress)" : ""}: ${fmt.format(total)} attacks — `
        + STACK_GRADES.map((g) => `${g.label} ${fmt.format(m[g.key] || 0)}`).join(", ");

      const group = svgEl("g", {
        class: `tl-bar-group${partial ? " is-partial" : ""}${isSelected ? " is-selected" : ""}`,
        "data-month": m.ym,
        "data-total": String(total),
        "data-partial": partial ? "true" : "false",
      });
      _bindAction(group, summary, onMonthClick ? () => onMonthClick(m.ym) : null, isSelected ? true : null);

      // Transparent full-column hit target
      group.appendChild(svgEl("rect", {
        x: String((padL + idx * step).toFixed(1)),
        y: String(padT),
        width: String(step.toFixed(1)),
        height: String(innerH),
        fill: "transparent",
      }));

      let curY = padT + innerH;
      for (const g of STACK_GRADES) {
        const val = Number(m[g.key] || 0);
        if (val <= 0) continue;
        const h = Math.max(1, (val / maxTotal) * innerH);
        curY -= h;
        group.appendChild(svgEl("rect", {
          x: String(x.toFixed(1)),
          y: String(curY.toFixed(1)),
          width: String(barW.toFixed(1)),
          height: String(h.toFixed(1)),
          fill: g.color,
          rx: "1",
        }));
      }

      if (partial && total > 0) {
        const totalH = (padT + innerH) - curY;
        group.appendChild(svgEl("rect", {
          x: String(x.toFixed(1)),
          y: String(curY.toFixed(1)),
          width: String(barW.toFixed(1)),
          height: String(Math.max(2, totalH).toFixed(1)),
          fill: `url(#${patternId})`,
          stroke: "var(--text-primary)",
          "stroke-width": "1.6",
          "stroke-dasharray": "4 3",
          rx: "1",
        }));
      } else if (isSelected && total > 0) {
        const totalH = (padT + innerH) - curY;
        group.appendChild(svgEl("rect", {
          x: String((x - 1).toFixed(1)),
          y: String((curY - 1).toFixed(1)),
          width: String((barW + 2).toFixed(1)),
          height: String((totalH + 2).toFixed(1)),
          fill: "none",
          stroke: "var(--accent)",
          "stroke-width": "2",
          rx: "1",
        }));
      }

      group.addEventListener("mouseenter", (evt) => showTip(summary, evt));
      group.addEventListener("mousemove", (evt) => showTip(summary, evt));
      group.addEventListener("mouseleave", hideTip);
      svg.appendChild(group);

      const isLast = idx === months.length - 1;
      const lastCx = padL + (months.length - 1) * step + step / 2;
      const farEnoughFromLast = (lastCx - cx) >= 72;
      if (isLast || (idx % labelEvery === 0 && farEnoughFromLast)) {
        svg.appendChild(svgEl("text", {
          x: String((isLast ? Math.min(W - 6, cx + barW / 2) : cx).toFixed(1)),
          y: String(H - 10),
          "text-anchor": isLast ? "end" : "middle",
          "font-size": "12",
          fill: "var(--text-muted)",
          class: "mono",
          text: m.ym,
        }));
      }
    });

    const legend = el("div", { class: "viz-legend" },
      STACK_GRADES.map((g) =>
        el("span", { class: "viz-legend-item" },
          el("span", { class: `viz-swatch viz-swatch-${g.key}`, style: { background: g.color }, "aria-hidden": "true" }),
          el("span", { text: `${g.glyph} ${g.label}` })
        )
      ),
      hasPartial
        ? el("span", { class: "viz-legend-item viz-legend-partial" },
            el("span", { class: "viz-swatch viz-swatch-partial", "aria-hidden": "true" }),
            el("span", { text: "Hatched dashed bar = in progress (partial month)" })
          )
        : null
    );

    nodes.push(el("div", { class: "viz-svg-wrap" }, svg));
    nodes.push(legend);
    nodes.push(_buildTableFallback(
      opts.title || "Monthly attacks by evidence grade",
      [
        { label: "Month" },
        { label: "Confirmed", numeric: true },
        { label: "Attributed", numeric: true },
        { label: "Claimed", numeric: true },
        { label: "Speculative", numeric: true },
        { label: "Total", numeric: true },
        { label: "Status" },
      ],
      months.map((m) => {
        const total = STACK_GRADES.reduce((s, g) => s + Number(m[g.key] || 0), 0);
        return [
          m.ym,
          fmt.format(m.confirmed || 0),
          fmt.format(m.attributed || 0),
          fmt.format(m.claimed || 0),
          fmt.format(m.speculative || 0),
          fmt.format(total),
          isPartialMonth(m.ym, opts) ? "in progress" : "complete",
        ];
      })
    ));
    container.replaceChildren(...nodes);
  }

  // ------------------------------------------------------------------ facetBars

  function facetBars(container, opts = {}) {
    const items = Array.isArray(opts.items) ? opts.items : [];
    const total = Number(opts.total != null ? opts.total : items.reduce((s, i) => s + Number(i.count || 0), 0));
    const maxVal = Math.max(1, ...items.map((i) => Number(i.count || 0)));
    const selectedSet = new Set(Array.isArray(opts.selected) ? opts.selected : []);
    const limit = opts.limit && opts.limit > 0 ? opts.limit : items.length;
    let expanded = Boolean(opts.expanded);

    const header = _buildVizHeader(opts, () => ({
      headers: [opts.valueLabel || "Item", "Count", "Share %"],
      rows: items.map((item) => [item.label || item.key, Number(item.count || 0), pct(Number(item.count || 0), total)]),
    }));

    const listWrap = el("div", { class: "viz-bars" });
    const moreWrap = el("div", { class: "viz-more-wrap" });

    const renderList = () => {
      const visible = expanded ? items : items.slice(0, limit);
      if (!visible.length) {
        listWrap.replaceChildren(el("div", { class: "empty-state", text: opts.emptyText || "No items match the current scope." }));
        moreWrap.replaceChildren();
        return;
      }

      const rows = visible.map((item) => {
        const count = Number(item.count || 0);
        const share = pct(count, total);
        const isSelected = selectedSet.has(item.key);
        const widthPct = Math.max(2, Math.round((100 * count) / maxVal));
        const btn = el("button", {
          type: "button",
          class: isSelected ? "viz-bar-row is-selected" : "viz-bar-row",
          "data-key": item.key,
          "data-selected": isSelected ? "true" : "false",
          "aria-pressed": String(isSelected),
          "aria-label": `${item.label || item.key}: ${fmt.format(count)} (${share})${isSelected ? ", selected" : ""}`,
          onclick: () => { if (typeof opts.onBarClick === "function") opts.onBarClick(item.key); },
          onkeydown: (evt) => {
            if (evt.key === " ") {
              evt.preventDefault();
              if (typeof opts.onBarClick === "function") opts.onBarClick(item.key);
            }
          },
        },
          el("span", { class: "viz-bar-label" },
            isSelected ? el("span", { class: "viz-bar-check", "aria-hidden": "true", text: "✓ " }) : null,
            el("span", { text: item.label || item.key })
          ),
          el("span", { class: "viz-bar-track", "aria-hidden": "true" },
            el("span", { class: "viz-bar-fill", style: { width: widthPct + "%" } })
          ),
          el("span", { class: "viz-bar-stat num", text: `${fmt.format(count)} · ${share}` })
        );
        return btn;
      });
      listWrap.replaceChildren(...rows);

      if (items.length > limit) {
        moreWrap.replaceChildren(
          el("button", {
            type: "button",
            class: "btn btn-ghost btn-sm viz-show-more",
            text: expanded ? `Show top ${limit}` : `Show all ${fmt.format(items.length)}`,
            onclick: () => {
              expanded = !expanded;
              renderList();
            },
          })
        );
      } else {
        moreWrap.replaceChildren();
      }
    };

    renderList();

    const nodes = [];
    if (header) nodes.push(header);
    nodes.push(listWrap);
    nodes.push(moreWrap);
    nodes.push(_buildTableFallback(
      opts.title || "Ranked breakdown",
      [{ label: opts.valueLabel || "Item" }, { label: "Count", numeric: true }, { label: "Share", numeric: true }],
      items.map((item) => [item.label || item.key, fmt.format(item.count || 0), pct(Number(item.count || 0), total)])
    ));
    container.replaceChildren(...nodes);
  }

  // ------------------------------------------------------------------ matrix

  function matrix(container, opts = {}) {
    const rows = Array.isArray(opts.rows) ? opts.rows : [];
    const cols = Array.isArray(opts.cols) ? opts.cols : [];
    const values = opts.values || {};
    const onCellClick = opts.onCellClick;
    const formatValue = typeof opts.formatValue === "function" ? opts.formatValue : (v) => fmt.format(v);

    let maxVal = 0;
    for (const r of rows) {
      const rmap = values[r.key] || {};
      for (const c of cols) {
        const v = rmap[c.key];
        if (typeof v === "number" && v > maxVal) maxVal = v;
      }
    }

    const header = _buildVizHeader(opts, () => ({
      headers: ["Row", ...cols.map((c) => c.label || c.key)],
      rows: rows.map((r) => {
        const rmap = values[r.key] || {};
        return [
          r.label || r.key,
          ...cols.map((c) => {
            const v = Object.prototype.hasOwnProperty.call(rmap, c.key) ? rmap[c.key] : null;
            return v === null || v === undefined ? "unscored" : v;
          }),
        ];
      }),
    }));

    const nodes = [];
    if (header) nodes.push(header);

    if (!rows.length || !cols.length) {
      nodes.push(el("div", { class: "empty-state", text: opts.emptyText || "No matrix intersections match the current scope." }));
      container.replaceChildren(...nodes);
      return;
    }

    const table = el("table", { class: "viz-matrix" },
      el("thead", null,
        el("tr", null,
          el("th", { scope: "col", class: "viz-matrix-corner", text: opts.rowLabel || "" }),
          cols.map((c) => el("th", { scope: "col", class: "viz-matrix-col", text: c.label || c.key }))
        )
      ),
      el("tbody", null,
        rows.map((r) => {
          const rmap = values[r.key] || {};
          return el("tr", null,
            el("th", { scope: "row", class: "viz-matrix-row", text: r.label || r.key }),
            cols.map((c) => {
              const hasKey = Object.prototype.hasOwnProperty.call(rmap, c.key);
              const val = hasKey ? rmap[c.key] : null;
              const isUnscored = val === null || val === undefined;
              const isZero = !isUnscored && Number(val) === 0;
              const state = isUnscored ? "unscored" : (isZero ? "zero" : "value");
              const isSelected = Boolean(opts.selectedCell && opts.selectedCell[0] === r.key && opts.selectedCell[1] === c.key);
              const display = isUnscored ? "–" : formatValue(val);
              const desc = isUnscored
                ? `${r.label || r.key} × ${c.label || c.key}: unscored (no observation)`
                : `${r.label || r.key} × ${c.label || c.key}: ${display}`;
              const seqBucket = isUnscored ? null : _seqBucket(Number(val), maxVal);
              const bg = isUnscored ? null : SEQ_VARS[seqBucket];
              const cellBtn = el("button", {
                type: "button",
                class: `viz-matrix-cell is-${state}${isSelected ? " is-selected" : ""}`,
                "data-row": r.key,
                "data-col": c.key,
                "data-state": state,
                "data-seq": seqBucket !== null ? String(seqBucket) : null,
                "aria-label": desc,
                "aria-pressed": isSelected ? "true" : null,
                style: bg ? { background: bg } : null,
                text: display,
                onclick: () => { if (typeof onCellClick === "function") onCellClick(r.key, c.key); },
                onkeydown: (evt) => {
                  if (evt.key === "Enter" || evt.key === " ") {
                    evt.preventDefault();
                    if (typeof onCellClick === "function") onCellClick(r.key, c.key);
                  }
                },
              });
              return el("td", { class: "viz-matrix-td" }, cellBtn);
            })
          );
        })
      )
    );

    const legend = el("div", { class: "viz-legend" },
      el("span", { class: "viz-legend-item" },
        el("span", { class: "viz-swatch viz-swatch-unscored", "aria-hidden": "true" }),
        el("span", { text: "– Unscored / no observation" })
      ),
      el("span", { class: "viz-legend-item" },
        el("span", { class: "viz-swatch", style: { background: SEQ_VARS[0] }, "aria-hidden": "true" }),
        el("span", { text: "0 observed" })
      ),
      el("span", { class: "viz-legend-item" },
        el("span", { class: "viz-swatch", style: { background: SEQ_VARS[6] }, "aria-hidden": "true" }),
        el("span", { text: `Max: ${formatValue(maxVal)}` })
      )
    );

    nodes.push(el("div", { class: "table-wrap" }, table));
    nodes.push(legend);
    nodes.push(_buildTableFallback(
      opts.title || "Matrix values",
      [{ label: opts.rowLabel || "Row" }, ...cols.map((c) => ({ label: c.label || c.key, numeric: true }))],
      rows.map((r) => {
        const rmap = values[r.key] || {};
        return [
          r.label || r.key,
          ...cols.map((c) => {
            const v = Object.prototype.hasOwnProperty.call(rmap, c.key) ? rmap[c.key] : null;
            return v === null || v === undefined ? "unscored" : formatValue(v);
          }),
        ];
      })
    ));
    container.replaceChildren(...nodes);
  }

  // ------------------------------------------------------------------ dataTable

  function dataTable(container, opts = {}) {
    const columns = Array.isArray(opts.columns) ? opts.columns : [];
    const pageSize = Math.max(1, Number(opts.pageSize || 25));
    let allRows = Array.isArray(opts.rows) ? opts.rows : [];
    let query = opts.initialQuery || "";
    let sortKey = (opts.initialSort && opts.initialSort.key) || null;
    let sortDir = (opts.initialSort && opts.initialSort.dir) || "desc";
    let page = 0;

    const searchInput = opts.searchable
      ? el("input", {
          type: "search",
          class: "viz-table-search",
          placeholder: opts.searchPlaceholder || "Filter rows…",
          "aria-label": opts.searchPlaceholder || "Filter table rows",
          value: query,
        })
      : null;

    const countBadge = el("span", { class: "card-note num viz-table-count" });
    const toolbar = (opts.searchable || opts.toolbarExtra)
      ? el("div", { class: "viz-table-toolbar" },
          searchInput,
          countBadge,
          opts.toolbarExtra || null
        )
      : null;

    const thead = el("thead");
    const tbody = el("tbody");
    const table = el("table", { class: "data viz-data-table" },
      opts.caption ? el("caption", { class: "sr-only", text: opts.caption }) : null,
      thead,
      tbody
    );
    const pager = el("div", { class: "viz-pager" });

    const getFiltered = () => {
      const q = query.trim().toLowerCase();
      let list = allRows;
      if (q) {
        const toText = typeof opts.searchText === "function"
          ? opts.searchText
          : (r) => columns.map((c) => {
              const v = typeof c.sortValue === "function" ? c.sortValue(r) : r[c.key];
              return v == null ? "" : String(v);
            }).join(" ");
        list = list.filter((r) => String(toText(r) || "").toLowerCase().includes(q));
      }
      if (sortKey) {
        const col = columns.find((c) => c.key === sortKey);
        if (col) {
          const getter = typeof col.sortValue === "function" ? col.sortValue : (r) => r[col.key];
          const dir = sortDir === "asc" ? 1 : -1;
          list = [...list].sort((a, b) => {
            const va = getter(a);
            const vb = getter(b);
            if (va == null && vb == null) return 0;
            if (va == null) return 1;
            if (vb == null) return -1;
            if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
            return String(va).localeCompare(String(vb)) * dir;
          });
        }
      }
      return list;
    };

    const headerRefs = columns.map((col) => {
      const th = el("th", {
        scope: "col",
        "data-col": col.key,
        class: col.numeric ? "n" : null,
      });
      if (col.sortable === false) {
        th.textContent = col.label;
        return { col, th, btn: null };
      }
      const btn = el("button", {
        type: "button",
        class: "viz-sort-btn",
        text: col.label,
        onclick: () => {
          if (sortKey === col.key) sortDir = sortDir === "asc" ? "desc" : "asc";
          else {
            sortKey = col.key;
            sortDir = "asc";
          }
          page = 0;
          renderHead();
          renderBody();
          if (typeof opts.onStateChange === "function") opts.onStateChange({ query, sortKey, sortDir, page });
        },
      });
      th.appendChild(btn);
      return { col, th, btn };
    });
    thead.replaceChildren(el("tr", null, headerRefs.map((h) => h.th)));

    const renderHead = () => {
      for (const { col, th, btn } of headerRefs) {
        if (col.sortable === false) continue;
        const isSorted = sortKey === col.key;
        th.setAttribute("aria-sort", isSorted ? (sortDir === "asc" ? "ascending" : "descending") : "none");
        if (btn) btn.textContent = col.label + (isSorted ? (sortDir === "asc" ? " ▲" : " ▼") : "");
      }
    };

    const renderBody = () => {
      const filtered = getFiltered();
      const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
      if (page >= totalPages) page = totalPages - 1;
      if (page < 0) page = 0;
      const start = page * pageSize;
      const slice = filtered.slice(start, start + pageSize);

      if (countBadge) {
        countBadge.textContent = `${fmt.format(filtered.length)} ${filtered.length === 1 ? "row" : "rows"}`;
      }

      if (!slice.length) {
        tbody.replaceChildren(
          el("tr", null,
            el("td", { colspan: String(Math.max(1, columns.length)), class: "viz-empty-cell", text: opts.emptyText || "No matching records." })
          )
        );
      } else {
        tbody.replaceChildren(
          ...slice.map((row) => {
            const tr = el("tr", {
              class: opts.onRowClick ? "is-clickable" : null,
              "data-row-id": row && row.id != null ? String(row.id) : null,
              tabindex: opts.onRowClick ? "0" : null,
              onclick: opts.onRowClick
                ? (evt) => {
                    // Do not hijack clicks on buttons/links inside the row.
                    const t = evt.target;
                    if (t && typeof t.closest === "function" && t.closest("button, a")) return;
                    opts.onRowClick(row);
                  }
                : null,
              onkeydown: opts.onRowClick
                ? (evt) => {
                    if (evt.target !== tr) return;
                    if (evt.key === "Enter" || evt.key === " ") {
                      if (evt.key === " ") evt.preventDefault();
                      opts.onRowClick(row);
                    }
                  }
                : null,
            },
              columns.map((col) => {
                const content = typeof col.render === "function" ? col.render(row) : row[col.key];
                return el("td", { class: col.numeric ? "n" : null }, content);
              })
            );
            return tr;
          })
        );
      }

      if (totalPages > 1) {
        const prevBtn = el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm viz-page-prev",
          disabled: page === 0,
          text: "Previous",
          onclick: () => {
            page = Math.max(0, page - 1);
            renderBody();
            if (typeof opts.onStateChange === "function") opts.onStateChange({ query, sortKey, sortDir, page });
          },
        });
        const nextBtn = el("button", {
          type: "button",
          class: "btn btn-ghost btn-sm viz-page-next",
          disabled: page >= totalPages - 1,
          text: "Next",
          onclick: () => {
            page = Math.min(totalPages - 1, page + 1);
            renderBody();
            if (typeof opts.onStateChange === "function") opts.onStateChange({ query, sortKey, sortDir, page });
          },
        });
        pager.replaceChildren(
          prevBtn,
          el("span", { class: "card-note num", text: `Page ${fmt.format(page + 1)} of ${fmt.format(totalPages)} (${fmt.format(start + 1)}–${fmt.format(Math.min(filtered.length, start + pageSize))} of ${fmt.format(filtered.length)})` }),
          nextBtn
        );
        pager.hidden = false;
      } else {
        pager.replaceChildren();
        pager.hidden = true;
      }
    };

    if (searchInput) {
      searchInput.addEventListener("input", () => {
        query = searchInput.value || "";
        page = 0;
        renderBody();
        if (typeof opts.onStateChange === "function") opts.onStateChange({ query, sortKey, sortDir, page });
      });
    }

    renderHead();
    renderBody();

    const parts = [];
    if (toolbar) parts.push(toolbar);
    parts.push(el("div", { class: "table-wrap" }, table));
    parts.push(pager);
    container.replaceChildren(...parts);

    return {
      setRows(nextRows) {
        allRows = Array.isArray(nextRows) ? nextRows : [];
        renderBody();
      },
      getState: () => ({ query, sortKey, sortDir, page }),
      render: () => { renderHead(); renderBody(); },
    };
  }

  CKG.Viz = {
    STACK_GRADES,
    dictLabel,
    isPartialMonth,
    showTip,
    hideTip,
    downloadCsv,
    worldMap,
    monthlyTimeline,
    facetBars,
    matrix,
    dataTable,
  };
})(typeof window !== "undefined" ? window : globalThis);
