// Actionable layered Exposure-to-Defence knowledge graph (ADR 0046).
// Pure plain JavaScript + SVG, zero build step, zero external libraries, zero innerHTML.
// Reuses the shared ADR 0037 visual vocabulary (family hues, glyphs, and evidence line styles) from graph.js
// and style.css. Needs common.js and graph.js. All text is inserted via textContent.
"use strict";

const AG_FALLBACK_FAMILY = {
  attack: "event",
  entry: "exposure",
  product: "exposure",
  region: "context",
  type: "behaviour",
  context: "context",
};

const AG_FALLBACK_GLYPH = {
  attack: "A",
  entry: "En",
  product: "Pr",
  region: "Re",
  type: "Ty",
  context: "Co",
};

const AG_FALLBACK_LABEL = {
  attack: "Attack",
  entry: "Entry point",
  product: "Product",
  region: "Region",
  type: "Attack type",
  context: "Context",
};

const agClip = (s, n = 24) => {
  const txt = String(s || "");
  return txt.length > n ? txt.slice(0, n - 1) + "…" : txt;
};

function agFamily(node) {
  if (node.family) return node.family;
  if (typeof KG !== "undefined" && KG.FAMILY && KG.FAMILY[node.kind]) return KG.FAMILY[node.kind];
  return AG_FALLBACK_FAMILY[node.kind] || "behaviour";
}

function agGlyph(node) {
  if (node.glyph) return node.glyph;
  if (typeof KG !== "undefined" && KG.glyph && KG.KINDS && KG.KINDS[node.kind]) return KG.glyph(node.kind, node.key);
  return AG_FALLBACK_GLYPH[node.kind] || "?";
}

function agKindLabel(node) {
  if (node.kindLabel) return node.kindLabel;
  if (typeof KG !== "undefined" && KG.KINDS && KG.KINDS[node.kind]) return KG.KINDS[node.kind].label;
  return AG_FALLBACK_LABEL[node.kind] || node.kind || "Entity";
}

class ActionGraph {
  constructor(box, { onSelectNode = () => {}, onSelectEdge = () => {}, label = "Actionable exposure-to-defence knowledge graph" } = {}) {
    Object.assign(this, {
      box,
      onSelectNode,
      onSelectEdge,
      label,
      columns: [],
      nodes: new Map(),
      edges: new Map(),
      outEdges: new Map(),
      inEdges: new Map(),
      selectedNode: null,
      selectedEdge: null,
      hoveredNode: null,
      svg: null,
      W: 1080,
      H: 480,
    });
  }

  // Render a structured left-to-right multi-column causal graph.
  // columns: [{ id, title, subtitle?, nodes: [{ id, kind, key, label, sub?, family?, glyph?, data? }] }]
  // edges:   [{ id?, from, to, rel, grade?, weight?, data? }]
  setGraph({ columns = [], edges = [], emptyMessage = "No connected paths match the current filters." } = {}) {
    this.columns = [];
    this.nodes.clear();
    this.edges.clear();
    this.outEdges.clear();
    this.inEdges.clear();
    this.selectedNode = null;
    this.selectedEdge = null;
    this.hoveredNode = null;

    const nonEmptyCols = columns.filter((c) => c && Array.isArray(c.nodes));
    let totalNodes = 0;

    nonEmptyCols.forEach((col, colIdx) => {
      const seenInCol = new Set();
      const placed = [];
      for (const raw of col.nodes) {
        if (!raw || !raw.id || seenInCol.has(raw.id) || this.nodes.has(raw.id)) continue;
        seenInCol.add(raw.id);
        const nd = {
          ...raw,
          col: colIdx,
          family: agFamily(raw),
          glyph: agGlyph(raw),
          kindLabel: agKindLabel(raw),
          x: 0,
          y: 0,
          w: 0,
          h: 0,
          g: null,
        };
        this.nodes.set(nd.id, nd);
        this.outEdges.set(nd.id, []);
        this.inEdges.set(nd.id, []);
        placed.push(nd);
        totalNodes++;
      }
      this.columns.push({ id: col.id || `col-${colIdx}`, title: col.title || "", subtitle: col.subtitle || "", nodes: placed });
    });

    if (!totalNodes) {
      this.svg = null;
      this.box.replaceChildren(el("p", { class: "empty ag-empty", text: emptyMessage }));
      return this;
    }

    for (const raw of edges) {
      if (!raw || !this.nodes.has(raw.from) || !this.nodes.has(raw.to) || raw.from === raw.to) continue;
      const rel = raw.rel || "";
      const eid = raw.id || `${raw.from}~${raw.to}~${rel}`;
      if (this.edges.has(eid)) continue;
      const edge = {
        ...raw,
        id: eid,
        a: raw.from,
        b: raw.to,
        rel,
        grade: raw.grade || null,
        weight: raw.weight || 1,
        g: null,
        path: null,
        hit: null,
        text: null,
      };
      this.edges.set(eid, edge);
      this.outEdges.get(edge.from).push(edge);
      this.inEdges.get(edge.to).push(edge);
    }

    this._layoutAndRender();
    return this;
  }

  // Return [fromNode, edge, toNode] triples for the accessible list view (#gv-list)
  outline() {
    return [...this.edges.values()].map((e) => [this.nodes.get(e.from), e, this.nodes.get(e.to)]);
  }

  // Compute multi-hop upstream and downstream causal chains passing through nodeId.
  // Separate backward and forward BFS keeps paths causally faithful without bleeding sideways to siblings.
  connectedContext(nodeId) {
    const start = this.nodes.get(nodeId);
    if (!start) return null;

    const upNodes = new Set();
    const downNodes = new Set();
    const hitEdges = new Set();

    // Upstream traversal (follow incoming edges back toward column 0)
    const upQ = [nodeId];
    const upSeen = new Set([nodeId]);
    while (upQ.length) {
      const cur = upQ.shift();
      for (const e of this.inEdges.get(cur) || []) {
        hitEdges.add(e.id);
        if (!upSeen.has(e.from)) {
          upSeen.add(e.from);
          upNodes.add(e.from);
          upQ.push(e.from);
        }
      }
    }

    // Downstream traversal (follow outgoing edges forward toward final column)
    const downQ = [nodeId];
    const downSeen = new Set([nodeId]);
    while (downQ.length) {
      const cur = downQ.shift();
      for (const e of this.outEdges.get(cur) || []) {
        hitEdges.add(e.id);
        if (!downSeen.has(e.to)) {
          downSeen.add(e.to);
          downNodes.add(e.to);
          downQ.push(e.to);
        }
      }
    }

    const allNodeIds = new Set([nodeId, ...upNodes, ...downNodes]);
    const byColumn = new Map();
    for (const nid of allNodeIds) {
      const nd = this.nodes.get(nid);
      if (!byColumn.has(nd.col)) byColumn.set(nd.col, []);
      byColumn.get(nd.col).push(nd);
    }

    return {
      node: start,
      nodeIds: allNodeIds,
      edgeIds: hitEdges,
      upstream: [...upNodes].map((id) => this.nodes.get(id)),
      downstream: [...downNodes].map((id) => this.nodes.get(id)),
      nodes: [...allNodeIds].map((id) => this.nodes.get(id)),
      edges: [...hitEdges].map((id) => this.edges.get(id)),
      byColumn,
    };
  }

  selectNode(nodeId, { quiet = false } = {}) {
    if (!nodeId || !this.nodes.has(nodeId)) {
      this.clearSelection({ quiet });
      return null;
    }
    this.selectedNode = nodeId;
    this.selectedEdge = null;
    const ctx = this.connectedContext(nodeId);
    this._applyHighlight();
    if (!quiet) this.onSelectNode(ctx.node, ctx);
    return ctx;
  }

  selectEdge(edgeId, { quiet = false } = {}) {
    const edge = edgeId && this.edges.has(edgeId) ? this.edges.get(edgeId) : null;
    if (!edge) {
      this.clearSelection({ quiet });
      return null;
    }
    this.selectedNode = null;
    this.selectedEdge = edge.id;
    this._applyHighlight();
    const fromNode = this.nodes.get(edge.from);
    const toNode = this.nodes.get(edge.to);
    if (!quiet) this.onSelectEdge(edge, fromNode, toNode);
    return edge;
  }

  clearSelection({ quiet = false } = {}) {
    this.selectedNode = null;
    this.selectedEdge = null;
    this.hoveredNode = null;
    this._applyHighlight();
    if (!quiet) this.onSelectNode(null, null);
  }

  _hoverNode(nodeId) {
    this.hoveredNode = nodeId && this.nodes.has(nodeId) ? nodeId : null;
    this._applyHighlight();
  }

  _applyHighlight() {
    const activeNodeId = this.hoveredNode || this.selectedNode;
    if (activeNodeId) {
      const ctx = this.connectedContext(activeNodeId);
      for (const nd of this.nodes.values()) {
        if (!nd.g) continue;
        const on = ctx.nodeIds.has(nd.id);
        nd.g.classList.toggle("on", on);
        nd.g.classList.toggle("sel", nd.id === this.selectedNode);
        nd.g.classList.toggle("dim", !on);
      }
      for (const e of this.edges.values()) {
        if (!e.g) continue;
        const on = ctx.edgeIds.has(e.id);
        e.g.classList.toggle("on", on);
        e.g.classList.toggle("sel", false);
        e.g.classList.toggle("dim", !on);
        if (e.path) e.path.setAttribute("marker-end", on ? "url(#ag-arrow-on)" : "url(#ag-arrow)");
      }
      return;
    }

    if (this.selectedEdge && this.edges.has(this.selectedEdge)) {
      const edge = this.edges.get(this.selectedEdge);
      const ends = new Set([edge.from, edge.to]);
      for (const nd of this.nodes.values()) {
        if (!nd.g) continue;
        nd.g.classList.toggle("on", ends.has(nd.id));
        nd.g.classList.toggle("sel", ends.has(nd.id));
        nd.g.classList.toggle("dim", !ends.has(nd.id));
      }
      for (const e of this.edges.values()) {
        if (!e.g) continue;
        const isSel = e.id === edge.id;
        e.g.classList.toggle("on", isSel);
        e.g.classList.toggle("sel", isSel);
        e.g.classList.toggle("dim", !isSel);
        if (e.path) e.path.setAttribute("marker-end", isSel ? "url(#ag-arrow-sel)" : "url(#ag-arrow)");
      }
      return;
    }

    for (const nd of this.nodes.values()) {
      if (!nd.g) continue;
      nd.g.classList.remove("on", "sel", "dim");
    }
    for (const e of this.edges.values()) {
      if (!e.g) continue;
      e.g.classList.remove("on", "sel", "dim");
      if (e.path) e.path.setAttribute("marker-end", "url(#ag-arrow)");
    }
  }

  _layoutAndRender() {
    const colCount = Math.max(1, this.columns.length);
    const padX = 16;
    const headH = 44;
    const padBottom = 18;
    const cardH = 54;
    const rowGap = 11;
    const cardW = colCount >= 5 ? 186 : colCount === 4 ? 214 : colCount === 3 ? 248 : 280;
    const colGap = colCount >= 5 ? 42 : colCount === 4 ? 54 : colCount === 3 ? 72 : 96;

    const maxRows = Math.max(1, ...this.columns.map((c) => c.nodes.length));
    const stackH = maxRows * cardH + Math.max(0, maxRows - 1) * rowGap;
    this.W = padX * 2 + colCount * cardW + Math.max(0, colCount - 1) * colGap;
    this.H = Math.max(320, headH + stackH + padBottom);

    const svg = el("svg:svg", {
      class: "ag",
      viewBox: `0 0 ${this.W} ${this.H}`,
      width: "100%",
      role: "group",
      "aria-label": this.label,
    });

    const arrow = (id, cls) => el("svg:marker", {
      id,
      viewBox: "0 0 10 10",
      refX: 8.5,
      refY: 5,
      markerWidth: 6,
      markerHeight: 6,
      orient: "auto",
    }, el("svg:path", { d: "M0,1.2L9,5L0,8.8z", class: cls }));

    svg.append(el("svg:defs", {},
      arrow("ag-arrow", "ag-arrow"),
      arrow("ag-arrow-on", "ag-arrow on"),
      arrow("ag-arrow-sel", "ag-arrow sel")));

    const gCols = el("svg:g", { class: "ag-cols" });
    const gEdges = el("svg:g", { class: "ag-edges" });
    const gNodes = el("svg:g", { class: "ag-nodes" });

    // Position columns & cards
    this.columns.forEach((col, ci) => {
      const colX = padX + ci * (cardW + colGap);
      gCols.append(
        el("svg:rect", {
          class: "ag-col-bg",
          x: colX - 6,
          y: 8,
          width: cardW + 12,
          height: this.H - 16,
          rx: 10,
        }),
        el("svg:text", {
          class: "ag-col-head",
          x: colX + 4,
          y: 26,
          text: col.title,
        }));
      if (col.subtitle) {
        gCols.append(el("svg:text", {
          class: "ag-col-sub",
          x: colX + cardW - 4,
          y: 26,
          "text-anchor": "end",
          text: col.subtitle,
        }));
      }

      const n = col.nodes.length;
      const myStackH = n * cardH + Math.max(0, n - 1) * rowGap;
      const availH = this.H - headH - padBottom;
      const yStart = headH + Math.max(0, (availH - myStackH) / 2);

      col.nodes.forEach((nd, ri) => {
        nd.x = colX;
        nd.y = yStart + ri * (cardH + rowGap);
        nd.w = cardW;
        nd.h = cardH;
      });
    });

    // Draw edges behind cards so labels and cards always stay crisp
    const maxWeight = Math.max(1, ...[...this.edges.values()].map((e) => e.weight || 1));
    for (const edge of this.edges.values()) {
      const a = this.nodes.get(edge.from);
      const b = this.nodes.get(edge.to);
      if (!a || !b) continue;

      const forward = a.col <= b.col;
      const x1 = forward ? a.x + a.w : a.x;
      const y1 = a.y + a.h / 2;
      const x2 = forward ? b.x - 2 : b.x + b.w + 2;
      const y2 = b.y + b.h / 2;
      const span = Math.abs(b.col - a.col);
      let d;
      if (span <= 1) {
        const cx = (x1 + x2) / 2;
        d = `M${x1.toFixed(1)},${y1.toFixed(1)} C${cx.toFixed(1)},${y1.toFixed(1)} ${cx.toFixed(1)},${y2.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
      } else {
        // Gentle arc for edges that span across intermediate columns
        const bend = ((y1 + y2) / 2) - Math.min(28, 12 * span);
        const cx1 = x1 + (x2 - x1) * 0.32;
        const cx2 = x1 + (x2 - x1) * 0.68;
        d = `M${x1.toFixed(1)},${y1.toFixed(1)} C${cx1.toFixed(1)},${bend.toFixed(1)} ${cx2.toFixed(1)},${bend.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
      }

      const cls = "ag-link" + (edge.grade ? " " + edge.grade : "") + (span > 1 ? " is-span" : "");
      const desc = `${a.label} ${edge.rel || "linked to"} ${b.label}`;
      const sw = (1.5 + 1.4 * Math.sqrt((edge.weight || 1) / maxWeight)).toFixed(2);

      edge.hit = el("svg:path", { class: "ag-edge-hit", d, "stroke-width": 14 });
      edge.path = el("svg:path", { class: "ag-edge", d, "stroke-width": sw, "marker-end": "url(#ag-arrow)" });
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2 - 5;
      edge.text = el("svg:text", { class: "ag-rel", x: mx.toFixed(1), y: my.toFixed(1), "text-anchor": "middle", text: edge.rel || "" });

      edge.g = el("svg:g", {
        class: cls,
        tabindex: "0",
        role: "button",
        "data-edge-id": edge.id,
        "aria-label": `${desc} (${edge.grade || "stated"}) — click for supporting claims`,
      },
        el("svg:title", { text: `${desc}${edge.grade ? ` (${edge.grade})` : ""} · click for claim provenance` }),
        edge.hit,
        edge.path,
        edge.text);

      this._bindEdgeEvents(edge, a, b);
      gEdges.append(edge.g);
    }

    // Draw node cards
    for (const col of this.columns) {
      for (const nd of col.nodes) {
        const gw = Math.max(20, Math.round(10 + 6.4 * nd.glyph.length));
        const labelChars = Math.max(12, Math.floor((nd.w - gw - 24) / 6.7));
        const subChars = Math.max(16, Math.floor((nd.w - 22) / 5.9));
        const g = el("svg:g", {
          class: `ag-node fam-${nd.family}`,
          transform: `translate(${nd.x.toFixed(1)},${nd.y.toFixed(1)})`,
          tabindex: "0",
          role: "button",
          "data-node-id": nd.id,
          "aria-label": `${nd.kindLabel}: ${nd.label}${nd.sub ? " (" + nd.sub + ")" : ""}`,
        });

        g.append(
          el("svg:title", { text: `${nd.kindLabel}: ${nd.label}${nd.sub ? " — " + nd.sub : ""}` }),
          el("svg:rect", { class: "ag-card", x: 0, y: 0, width: nd.w, height: nd.h, rx: 9 }),
          el("svg:rect", { class: "ag-accent", x: 1.5, y: 5, width: 3.5, height: nd.h - 10, rx: 2 }),
          el("svg:rect", { class: "ag-glyph-bg", x: 11, y: 9, width: gw, height: 18, rx: 9 }),
          el("svg:text", {
            class: "ag-glyph",
            x: (11 + gw / 2).toFixed(1),
            y: 21.5,
            "text-anchor": "middle",
            "font-size": nd.glyph.length > 2 ? 8.5 : 10,
            text: nd.glyph,
          }),
          el("svg:text", {
            class: "ag-label",
            x: 17 + gw,
            y: 22,
            text: agClip(nd.label, labelChars),
          }));

        if (nd.sub) {
          g.append(el("svg:text", {
            class: "ag-sub",
            x: 12,
            y: 42,
            text: agClip(nd.sub, subChars),
          }));
        }

        this._bindNodeEvents(g, nd);
        nd.g = g;
        gNodes.append(g);
      }
    }

    svg.append(gCols, gEdges, gNodes);
    svg.addEventListener("click", (e) => {
      if (!e.target.closest || !e.target.closest(".ag-node, .ag-link")) this.clearSelection();
    });

    this.svg = svg;
    this.box.replaceChildren(svg);
  }

  _bindNodeEvents(g, nd) {
    g.addEventListener("pointerenter", () => this._hoverNode(nd.id));
    g.addEventListener("pointerleave", () => {
      if (typeof hideTip === "function") hideTip();
      this._hoverNode(null);
    });
    g.addEventListener("pointermove", (e) => {
      if (typeof showTip === "function") showTip(e, nd.label, `${nd.kindLabel}${nd.sub ? " · " + nd.sub : ""}`, "Click for action brief and connected paths");
    });
    g.addEventListener("focus", () => this._hoverNode(nd.id));
    g.addEventListener("blur", () => {
      if (typeof hideTip === "function") hideTip();
      this._hoverNode(null);
    });
    g.addEventListener("click", (e) => {
      e.stopPropagation();
      if (typeof hideTip === "function") hideTip();
      this.selectNode(nd.id);
    });
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        e.stopPropagation();
        this.selectNode(nd.id);
      }
    });
  }

  _bindEdgeEvents(edge, a, b) {
    edge.g.addEventListener("pointermove", (e) => {
      if (typeof showTip === "function") {
        showTip(e, `${edge.rel || "linked"} (${edge.grade || "stated"})`, `${a.label} → ${b.label}`, "Click to inspect supporting claims");
      }
    });
    edge.g.addEventListener("pointerleave", () => {
      if (typeof hideTip === "function") hideTip();
    });
    edge.g.addEventListener("click", (e) => {
      e.stopPropagation();
      if (typeof hideTip === "function") hideTip();
      this.selectEdge(edge.id);
    });
    edge.g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        e.stopPropagation();
        this.selectEdge(edge.id);
      }
    });
  }
}
