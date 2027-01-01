// The knowledge graph as a picture you grow (ADR 0037): start from one thing, see its neighbours grouped by link,
// open more on demand ("search, show context, expand on demand"). Large neighbour lists fold into one "+N more" node,
// the line style says how strong the evidence for a link is, and a path mode shows how two things are connected.
// Plain SVG, laid out by d3-force (vendor/). Needs common.js and graph.js. Names go in as text, never as HTML.
"use strict";

// neighbours shown per kind of link (4 when a node has many kinds), and how many a "+N more" node adds per click:
// the canvas stays in the tens of nodes, where node-link pictures still read well (Yoghourdjian et al. 2020)
const GV = { PER_LINK: 7, PER_LINK_BUSY: 4, MORE_STEP: 10 };
const GV_LOD = { OVERVIEW_MAX: 0.65, DETAIL_MIN: 1.35 };
const GV_FAM_LABEL = { threat: "Threats", exposure: "Exposure", defence: "Defence", behaviour: "Behaviour", context: "Context" };
const gvId = (kind, key) => kind + "|" + key;
const gvShort = (s, n = 24) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

class GraphView {
  constructor(box, { onSelect = () => {}, onSelectEdge = () => {}, height = 600, label = "The knowledge graph" } = {}) {
    Object.assign(this, { box, onSelect, onSelectEdge, W: 1000, H: height, nodes: new Map(), links: new Map(), selected: null, selectedEdge: null,
      view: { x: 0, y: 0, k: 1 }, mode: "explore", history: [], _animRaf: null, _lod: "medium", _miniBounds: null, _miniCollapsed: false });
    this.svg = el("svg:svg", { class: "gv lod-medium", viewBox: `0 0 ${this.W} ${this.H}`, role: "group", "aria-label": label, "data-lod": "medium" });
    this.gLinks = el("svg:g", { class: "gv-links" });
    this.gNodes = el("svg:g", { class: "gv-nodes" });
    this.gClusters = el("svg:g", { class: "gv-clusters", "aria-hidden": "true" });
    this.root = el("svg:g", {}, this.gLinks, this.gNodes, this.gClusters);
    const arrow = (id, cls) => el("svg:marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
      el("svg:path", { d: "M0,1L9,5L0,9z", class: cls }));
    this.svg.append(el("svg:defs", {}, arrow("gv-arrow", "gv-arrow"), arrow("gv-arrow-on", "gv-arrow on")), this.root);

    this.hudEl = el("div", { class: "gv-zoom-hud", "aria-live": "polite", text: "100% · Titles" });
    this.miniEdges = el("svg:g", { class: "gv-mini-edges" });
    this.miniNodes = el("svg:g", { class: "gv-mini-nodes" });
    this.miniVp = el("svg:rect", { class: "gv-mini-vp", x: 0, y: 0, width: 160, height: 100 });
    this.miniSvg = el("svg:svg", { class: "gv-mini-svg", viewBox: "0 0 160 100", role: "img", "aria-label": "Viewport radar" },
      this.miniEdges, this.miniNodes, this.miniVp);
    const miniFitBtn = el("button", { type: "button", class: "gv-mini-btn", title: "Fit graph to screen", "aria-label": "Fit graph to screen", text: "Fit",
      onclick: (e) => { e.stopPropagation(); this.fit({ animate: true }); } });
    const miniToggleBtn = el("button", { type: "button", class: "gv-mini-btn", title: "Hide minimap", "aria-label": "Toggle minimap", text: "−",
      onclick: (e) => {
        e.stopPropagation();
        this._miniCollapsed = !this._miniCollapsed;
        this.miniWrap.classList.toggle("collapsed", this._miniCollapsed);
        miniToggleBtn.textContent = this._miniCollapsed ? "+" : "−";
        miniToggleBtn.setAttribute("title", this._miniCollapsed ? "Show minimap" : "Hide minimap");
      } });
    this.miniWrap = el("div", { class: "gv-minimap empty", role: "region", "aria-label": "Graph minimap" },
      el("div", { class: "gv-mini-head" }, el("span", { class: "gv-mini-title", text: "Map" }), el("span", { class: "gv-mini-actions" }, miniFitBtn, miniToggleBtn)),
      this.miniSvg);

    box.replaceChildren(this.svg, this.hudEl, this.miniWrap);
    this._panZoom();
    this._initMinimapEvents();
    // draw in the frame's own pixels, so nothing is letterboxed
    const size = () => { const w = Math.round(box.clientWidth) || 1000; if (w !== this.W) { this.W = w; this.svg.setAttribute("viewBox", `0 0 ${this.W} ${this.H}`); this._updateMinimapViewport(); } };
    size();
    if (typeof ResizeObserver === "function") new ResizeObserver(size).observe(box);
  }

  // ------------------------------------------------------------ what is shown

  clear() {
    this._cancelAnim();
    this.nodes.clear(); this.links.clear(); this.selected = null; this.selectedEdge = null;
    this.gLinks.replaceChildren(); this.gNodes.replaceChildren(); this.gClusters.replaceChildren();
    this.view = { x: 0, y: 0, k: 1 }; this._transform();
    this._updateMinimap();
  }
  snapshot() {
    return { nodes: [...this.nodes.values()].map((n) => ({ ...n, g: null, labelEl: null, metaEl: null, actEl: null, actTxt: null, items: n.items && n.items.slice() })),
      links: [...this.links.values()].map((l) => ({ ...l, g: null, hit: null, line: null, text: null })), selected: this.selected, selectedEdge: this.selectedEdge, mode: this.mode };
  }
  remember() { this.history.push(this.snapshot()); if (this.history.length > 30) this.history.shift(); }
  undo() {
    const s = this.history.pop();
    if (!s) return false;
    this.clear(); this.mode = s.mode;
    for (const n of s.nodes) this.nodes.set(n.id, n);
    for (const l of s.links) this.links.set(l.id, l);
    this._render();
    if (s.selectedEdge && this.links.has(s.selectedEdge)) this.selectEdge(s.selectedEdge, true);
    else this.select(s.selected, true);
    this._kick(0.3);
    return true;
  }

  // start again from one thing: it, and its neighbours
  focus(kind, key) {
    this.remember(); this.clear(); this.mode = "explore"; this.moving = null; this.refit = true;
    const n = this._add(kind, key, this.W / 2, this.H / 2);
    this.expand(n.id, false);
    this.select(n.id);
    this._kick(1, true);
  }

  // show the neighbours of a node: up to PER_LINK per kind of link, the rest folded into a "+N more" node
  expand(id, remember = true) {
    const n = this.nodes.get(id);
    if (!n || n.kind === "more") return;
    if (remember) { this.remember(); this._freeze(); }
    n.expanded = true;
    const blocks = KG.links(n.kind, n.key);
    // new neighbours fan out away from what is already on screen; the more kinds of link, the fewer of each
    const others = [...this.nodes.values()].filter((o) => o.id !== n.id);
    const cx = others.length ? others.reduce((s, o) => s + o.x, 0) / others.length : n.x, cy = others.length ? others.reduce((s, o) => s + o.y, 0) / others.length : n.y;
    const away = Math.atan2(n.y - cy, n.x - cx), fan = others.length ? Math.PI * 1.2 : 2 * Math.PI;
    const per = blocks.length > 3 ? GV.PER_LINK_BUSY : GV.PER_LINK;
    blocks.forEach((b, bi) => {
      const angle = others.length ? away - fan / 2 + fan * (bi + 0.5) / blocks.length : (2 * Math.PI * bi) / Math.max(1, blocks.length);
      const items = b.items.filter(([k]) => k);
      const show = items.slice(0, per), rest = items.slice(per);
      const slots = show.length + (rest.length ? 1 : 0);
      const step = others.length ? Math.min(0.22, fan / blocks.length / (slots + 1)) : (2 * Math.PI) / Math.max(1, slots);
      show.forEach(([k, grade, w], j) => this._neighbour(n, b.kind, k, KG.verb(b.title), grade, w, angle + (j - (slots - 1) / 2) * step));
      if (rest.length) this._more(n, b, rest, angle + (show.length - (slots - 1) / 2) * step);
    });
    this._render(); this._kick(0.8);
  }

  // open the next few of a "+N more" node
  more(id) {
    const m = this.nodes.get(id);
    if (!m || m.kind !== "more") return;
    this.remember(); this._freeze();
    const parent = this.nodes.get(m.parent), take = m.items.splice(0, GV.MORE_STEP);
    take.forEach(([k, grade, w], j) => this._neighbour(parent, m.itemKind, k, m.rel, grade, w, Math.atan2(m.y - parent.y, m.x - parent.x) + (j - take.length / 2) * 0.12, m));
    if (!m.items.length) this._drop(id); else m.label = `${fmt.format(m.items.length)} more ${KG.KINDS[m.itemKind].plural}`;
    this._render(); this._kick(0.6);
  }

  // add one neighbour of a node (picked from a list) and select it
  reveal(fromId, kind, key, rel, grade) {
    const from = this.nodes.get(fromId);
    if (!from) return this.focus(kind, key);
    this.remember(); this._freeze();
    this._neighbour(from, kind, key, rel, grade, 1, Math.random() * 2 * Math.PI);
    this._render(); this.select(gvId(kind, key)); this._kick(0.5);
  }

  hide(id) {
    if (!this.nodes.has(id)) return;
    this.remember();
    this._drop(id);
    // anything left with no link to the rest goes too, unless it is the only thing left
    for (const [nid] of this.nodes) if (![...this.links.values()].some((l) => l.a === nid || l.b === nid) && this.nodes.size > 1) this._drop(nid);
    if (this.selected === id) this.select(null);
    this._render(); this._kick(0.3);
  }

  // how is A connected to B: the paths side by side, A on the left, B on the right
  showPaths(paths) {
    this.remember(); this.clear(); this.mode = "paths"; this.moving = null; this.refit = true;
    const rows = paths.length, x0 = 90, x1 = this.W - 90;
    paths.forEach((path, r) => {
      const y = this.H / 2 + (r - (rows - 1) / 2) * Math.min(150, (this.H - 120) / Math.max(1, rows));
      path.forEach((step, i) => {
        const x = x0 + ((x1 - x0) * i) / Math.max(1, path.length - 1);
        const n = this.nodes.get(gvId(step.kind, step.key)) || this._add(step.kind, step.key, x, y);
        if (i === 0 || i === path.length - 1) { n.fx = i ? x1 : x0; n.fy = this.H / 2; }
        if (i) this._link(gvId(path[i - 1].kind, path[i - 1].key), n.id, step.rel, step.grade, 1);
      });
    });
    this._render(); this.select(null); this._kick(0.5);
  }

  select(id, quiet = false) {
    this.selected = id && this.nodes.has(id) ? id : null;
    this.selectedEdge = null;
    const near = new Set([this.selected]);
    for (const l of this.links.values()) if (l.a === this.selected || l.b === this.selected) { near.add(l.a); near.add(l.b); }
    for (const n of this.nodes.values()) n.g && n.g.classList.toggle("dim", !!this.selected && !near.has(n.id));
    for (const n of this.nodes.values()) n.g && n.g.classList.toggle("sel", n.id === this.selected);
    const crowded = this.nodes.size > 35;
    for (const n of this.nodes.values()) n.g && n.g.classList.toggle("quiet", crowded && !near.has(n.id) && !n.expanded && n.kind !== "more");
    const named = new Set();
    for (const l of this.links.values()) {
      const on = this.mode === "paths" || l.a === this.selected || l.b === this.selected;
      const key = (l.a === this.selected ? ">" : "<") + l.rel;
      const label = on && !l.more && (this.mode === "paths" || !named.has(key));
      if (label) named.add(key);
      l.g.classList.remove("sel");
      l.g.classList.toggle("on", on);
      l.g.classList.toggle("named", label);
      l.g.classList.toggle("dim", !!this.selected && !on);
      l.line.setAttribute("marker-end", l.more ? "" : on ? "url(#gv-arrow-on)" : "url(#gv-arrow)");
    }
    this._updateMinimap();
    if (!quiet) { const n = this.nodes.get(this.selected); this.onSelect(n ? n.kind : null, n ? n.key : null, n); }
  }

  // Clickable edge selection: highlights the edge and both endpoints, and reports provenance to the side panel
  selectEdge(edgeId, quiet = false) {
    const link = edgeId && this.links.has(edgeId) ? this.links.get(edgeId) : null;
    if (!link || link.more) { this.select(null, quiet); return; }
    this.selected = null;
    this.selectedEdge = link.id;
    const ends = new Set([link.a, link.b]);
    for (const n of this.nodes.values()) {
      if (!n.g) continue;
      n.g.classList.toggle("dim", !ends.has(n.id));
      n.g.classList.toggle("sel", ends.has(n.id));
      n.g.classList.toggle("quiet", false);
    }
    for (const l of this.links.values()) {
      const isSel = l.id === link.id;
      l.g.classList.toggle("sel", isSel);
      l.g.classList.toggle("on", isSel);
      l.g.classList.toggle("named", isSel || this.mode === "paths");
      l.g.classList.toggle("dim", !isSel);
      l.line.setAttribute("marker-end", l.more ? "" : isSel ? "url(#gv-arrow-on)" : "url(#gv-arrow)");
    }
    if (!quiet) this.onSelectEdge(link, this.nodes.get(link.a), this.nodes.get(link.b));
  }

  _cancelAnim() {
    if (this._animRaf && typeof cancelAnimationFrame === "function") cancelAnimationFrame(this._animRaf);
    this._animRaf = null;
  }
  _reducedMotion() {
    return typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  }
  _animateTo(target, duration = 260) {
    this._cancelAnim();
    const goal = { x: target.x, y: target.y, k: Math.max(0.25, Math.min(3.2, target.k)) };
    if (!duration || duration <= 0 || this._reducedMotion() || typeof requestAnimationFrame !== "function") {
      this.view = goal;
      this._transform();
      return;
    }
    const start = { ...this.view };
    const now = () => (typeof performance !== "undefined" && performance.now ? performance.now() : Date.now());
    const t0 = now();
    const step = (ts) => {
      const elapsed = Math.max(0, (ts != null ? ts : now()) - t0);
      const t = Math.min(1, elapsed / duration);
      const e = 1 - Math.pow(1 - t, 3);
      this.view = {
        x: start.x + (goal.x - start.x) * e,
        y: start.y + (goal.y - start.y) * e,
        k: start.k + (goal.k - start.k) * e,
      };
      this._transform();
      if (t < 1) this._animRaf = requestAnimationFrame(step);
      else this._animRaf = null;
    };
    this._animRaf = requestAnimationFrame(step);
  }
  fit({ animate = true } = {}) {
    const ns = [...this.nodes.values()];
    if (!ns.length) return;
    const xs = ns.map((n) => n.x), ys = ns.map((n) => n.y), pad = 70;
    const x0 = Math.min(...xs) - pad, x1 = Math.max(...xs) + pad, y0 = Math.min(...ys) - pad, y1 = Math.max(...ys) + pad;
    const spanX = Math.max(120, x1 - x0), spanY = Math.max(120, y1 - y0);
    const k = Math.max(0.25, Math.min(1.6, this.W / spanX, this.H / spanY));
    const target = { k, x: this.W / 2 - k * (x0 + x1) / 2, y: this.H / 2 - k * (y0 + y1) / 2 };
    this._animateTo(target, animate ? 260 : 0);
  }
  resetView() { this.fit({ animate: true }); }
  focusNode(id, { k = 1.45, animate = true } = {}) {
    const n = this.nodes.get(id);
    if (!n) return false;
    const tk = Math.max(this.view.k, Math.min(3.2, k));
    this.select(id);
    this._animateTo({ k: tk, x: this.W / 2 - n.x * tk, y: this.H / 2 - n.y * tk }, animate ? 320 : 0);
    if (n.g && n.g.classList) {
      n.g.classList.add("pulse");
      if (typeof setTimeout === "function") setTimeout(() => { n.g && n.g.classList.remove("pulse"); }, 700);
    }
    return true;
  }
  _inView() {
    const { x, y, k } = this.view;
    return [...this.nodes.values()].every((n) => n.x * k + x > 20 && n.x * k + x < this.W - 20 && n.y * k + y > 20 && n.y * k + y < this.H - 20);
  }
  zoom(f, anchor = null, { animate = true } = {}) {
    const k = Math.max(0.25, Math.min(3.2, this.view.k * f));
    const a = anchor || { sx: this.W / 2, sy: this.H / 2 };
    const ratio = k / this.view.k;
    const target = { k, x: a.sx - (a.sx - this.view.x) * ratio, y: a.sy - (a.sy - this.view.y) * ratio };
    this._animateTo(target, animate ? 180 : 0);
  }
  release() {
    if (this.mode === "paths") return;
    this.moving = null;
    for (const n of this.nodes.values()) { n.fx = n.fy = null; n.pinned = n.held = false; }
    this._kick(0.5);
  }

  // what is on screen, as text: for the list view beside the picture
  outline() {
    return [...this.links.values()].map((l) => [this.nodes.get(l.a), l, this.nodes.get(l.b)]);
  }

  // ------------------------------------------------------------ building blocks

  _freeze() { this.moving = new Set(); this.before = new Set(this.nodes.keys()); }

  _add(kind, key, x, y) {
    const id = kind === "more" ? key : gvId(kind, key);
    if (this.nodes.has(id)) return this.nodes.get(id);
    const deg = kind === "more" ? 0 : KG.degree(kind, key);
    const n = { id, kind, key, x, y, vx: 0, vy: 0, fx: null, fy: null, deg, expanded: false,
      r: kind === "more" ? 12 : 10 + Math.min(10, 2.2 * Math.log2(1 + deg)), label: kind === "more" ? "" : KG.name(kind, key) };
    this.nodes.set(id, n);
    if (this.moving) this.moving.add(id);
    return n;
  }
  _neighbour(from, kind, key, rel, grade, weight, angle, via) {
    const d = 150 + Math.random() * 40;
    const n = this.nodes.get(gvId(kind, key)) || this._add(kind, key, (via || from).x + d * Math.cos(angle), (via || from).y + d * Math.sin(angle));
    this._link(from.id, n.id, rel, grade, weight);
  }
  _more(from, block, rest, angle) {
    const id = `more|${from.id}|${block.title}`;
    const m = this._add("more", id, from.x + 150 * Math.cos(angle), from.y + 150 * Math.sin(angle));
    Object.assign(m, { parent: from.id, itemKind: block.kind, rel: KG.verb(block.title), items: rest.slice(),
      label: `${fmt.format(rest.length)} more ${KG.KINDS[block.kind].plural}` });
    this._link(from.id, id, "", null, 1, true);
  }
  _link(a, b, rel, grade, weight, more = false) {
    if (rel && rel.startsWith("← ")) { [a, b] = [b, a]; rel = rel.slice(2); }
    const id = [a, b].sort().join("~") + "~" + rel;
    if (this.links.has(id) || a === b) return;
    this.links.set(id, { id, a, b, rel, grade, weight, more });
  }
  _drop(id) {
    const n = this.nodes.get(id);
    if (n && n.g) n.g.remove();
    this.nodes.delete(id);
    for (const [lid, l] of this.links) if (l.a === id || l.b === id) { l.g && l.g.remove(); this.links.delete(lid); }
  }

  // ------------------------------------------------------------ drawing

  _render() {
    for (const l of this.links.values()) {
      if (l.g) continue;
      const cls = "gv-link" + (l.more ? " more" : "") + (l.grade ? " " + l.grade : "");
      const na = this.nodes.get(l.a), nb = this.nodes.get(l.b);
      const edgeDesc = `${na ? na.label : l.a} ${l.rel || "linked to"} ${nb ? nb.label : l.b}`;
      l.hit = l.more ? null : el("svg:line", { class: "gv-edge-hit" });
      l.line = el("svg:line", { class: "gv-edge", "marker-end": l.more ? null : "url(#gv-arrow)" });
      l.text = el("svg:text", { class: "gv-rel", "text-anchor": "middle", text: l.rel || "" });
      l.g = el("svg:g", l.more ? { class: cls } : { class: cls, tabindex: "0", role: "button",
        "aria-label": `${edgeDesc} (${l.grade || "stated"}) — click for supporting claims` }, l.hit, l.line, l.text);
      l.g.append(el("svg:title", { text: `${edgeDesc}${l.grade ? ` (${l.grade})` : ""} · click for evidence` }));
      if (!l.more) this._edgeEvents(l);
      this.gLinks.append(l.g);
    }
    for (const n of this.nodes.values()) {
      if (n.g) {
        if (n.labelEl) n.labelEl.textContent = gvShort(n.label, 26);
        if (n.actTxt) n.actTxt.textContent = n.expanded ? "Dossier ↗" : "+ Expand";
        continue;
      }
      const fam = n.kind === "more" ? "more" : KG.FAMILY[n.kind];
      const g = el("svg:g", { class: `gv-node fam-${fam}`, tabindex: "0", role: "button",
        "aria-label": n.kind === "more" ? n.label : `${KG.KINDS[n.kind].label}: ${n.label}` });
      const glyph = n.kind === "more" ? "+" : KG.glyph(n.kind, n.key);
      g.append(n.kind === "more" ? el("svg:rect", { class: "shape", x: -16, y: -11, width: 32, height: 22, rx: 11 }) : el("svg:circle", { class: "shape", r: n.r }),
        el("svg:circle", { class: "ring", r: n.kind === "more" ? 0 : n.r + 4 }),
        el("svg:text", { class: "glyph", "text-anchor": "middle", dy: "0.35em", "font-size": glyph.length > 2 ? 8 : 10, text: glyph }));
      n.labelEl = el("svg:text", { class: "label", "text-anchor": "middle", y: (n.kind === "more" ? 11 : n.r) + 14, text: gvShort(n.label, 26) });
      g.append(n.labelEl);
      if (n.kind !== "more") {
        const vuln = n.kind === "vuln" && KG.ent && KG.ent.vulns && KG.ent.vulns[n.key];
        const metaText = vuln && vuln.cvss != null ? `CVE · CVSS ${vuln.cvss}` : `${KG.KINDS[n.kind].label} · ${fmt.format(n.deg)} links`;
        n.metaEl = el("svg:text", { class: "meta-sub", "text-anchor": "middle", y: n.r + 25, text: gvShort(metaText, 28) });
        n.actTxt = el("svg:text", { class: "node-act-txt", "text-anchor": "middle", dy: "0.35em", text: n.expanded ? "Dossier ↗" : "+ Expand" });
        n.actEl = el("svg:g", { class: "node-act", transform: `translate(0,${n.r + 36})` },
          el("svg:rect", { class: "node-act-bg", x: -34, y: -8, width: 68, height: 16, rx: 8 }),
          n.actTxt);
        n.actEl.addEventListener("pointerdown", (e) => { e.stopPropagation(); hideTip(); });
        n.actEl.addEventListener("click", (e) => {
          e.stopPropagation();
          hideTip();
          if (!n.expanded) this.expand(n.id);
          else if (typeof WS !== "undefined" && WS.openDossier) WS.openDossier(n.kind, n.key);
        });
        g.append(n.metaEl, n.actEl);
      }
      hover(g, n.kind === "more" ? "Click to show more" : `${fmt.format(n.deg)} links · double-click to show them`,
        n.kind === "more" ? n.label : `${KG.KINDS[n.kind].label}: ${n.label}`);
      this._nodeEvents(g, n);
      n.g = g;
      this.gNodes.append(g);
    }
    for (const n of this.nodes.values()) {
      n.g.classList.toggle("open", n.expanded);
      if (n.actTxt) n.actTxt.textContent = n.expanded ? "Dossier ↗" : "+ Expand";
    }
    if (this.selectedEdge && this.links.has(this.selectedEdge)) this.selectEdge(this.selectedEdge, true);
    else this.select(this.selected, true);
    this._draw();
  }
  _draw() {
    for (const l of this.links.values()) {
      const a = this.nodes.get(l.a), b = this.nodes.get(l.b);
      if (!a || !b) continue;
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, ra = a.r + 2, rb = (b.kind === "more" ? 17 : b.r) + 5;
      const x1 = a.x + dx * ra / d, y1 = a.y + dy * ra / d, x2 = b.x - dx * rb / d, y2 = b.y - dy * rb / d;
      l.line.setAttribute("x1", x1); l.line.setAttribute("y1", y1);
      l.line.setAttribute("x2", x2); l.line.setAttribute("y2", y2);
      if (l.hit) { l.hit.setAttribute("x1", x1); l.hit.setAttribute("y1", y1); l.hit.setAttribute("x2", x2); l.hit.setAttribute("y2", y2); }
      l.text.setAttribute("x", (a.x + b.x) / 2); l.text.setAttribute("y", (a.y + b.y) / 2 - 4);
    }
    for (const n of this.nodes.values()) n.g.setAttribute("transform", `translate(${n.x.toFixed(1)},${n.y.toFixed(1)})`);
    this._updateMinimap();
    if (this._lod === "overview") this._renderClusters();
  }

  // ------------------------------------------------------------ layout: d3-force (ADR 0037)
  // Many-body repulsion, links as springs, collision that leaves room for labels, and a weak pull to the centre.
  // The layout stays put as the picture grows: nodes already on screen are held while the new ones settle
  // (the reader's mental map), until "Release". With reduced motion, the layout is computed without animation.

  _sim() {
    if (this.sim) return this.sim;
    this.sim = d3.forceSimulation([])
      .force("link", d3.forceLink([]).id((n) => n.id)
        .distance((l) => this.mode === "paths" ? 150 : l.l.more ? 140 : 155).strength((l) => l.l.more ? 0.45 : 0.35))
      .force("charge", d3.forceManyBody().strength((n) => n.kind === "more" ? -320 : -460).distanceMax(700))
      .force("collide", d3.forceCollide((n) => (n.kind === "more" ? 36 : n.r) + 26).iterations(3))
      .force("x", d3.forceX(() => this.W / 2).strength(0.025))
      .force("y", d3.forceY(() => this.H / 2).strength(0.045))
      .alphaDecay(0.03)
      .on("tick", () => this._draw())
      .on("end", () => { if (!this.dragging) { if (this.refit || !this._inView()) this.fit({ animate: true }); this.refit = false; } })
      .stop();
    return this.sim;
  }
  _kick(a, settle = false) {
    const sim = this._sim();
    const nodes = [...this.nodes.values()];
    for (const n of nodes) {
      const hold = this.moving && !this.moving.has(n.id) && !n.pinned && this.mode !== "paths";
      if (hold) { n.fx = n.x; n.fy = n.y; n.held = true; }
      else if (n.held) { n.fx = n.fy = null; n.held = false; }
    }
    sim.nodes(nodes);
    sim.force("link").links([...this.links.values()].filter((l) => this.nodes.has(l.a) && this.nodes.has(l.b)).map((l) => ({ source: l.a, target: l.b, l })));
    sim.force("x").x(this.W / 2); sim.force("y").y(this.H / 2);
    sim.alpha(Math.max(sim.alpha(), a));
    if (this._reducedMotion()) {
      sim.stop();
      while (sim.alpha() > sim.alphaMin()) sim.tick();
      this._draw(); this.fit({ animate: false }); this.refit = false;
    } else {
      if (settle) {
        sim.stop();
        for (let i = 0; i < 60 && sim.alpha() > sim.alphaMin(); i++) sim.tick();
        this._draw();
        if (this.refit) { this.fit({ animate: false }); this.refit = false; }
      }
      sim.restart();
    }
  }

  // ------------------------------------------------------------ semantic zoom & minimap

  _updateLod() {
    const k = this.view.k;
    const lod = k < GV_LOD.OVERVIEW_MAX ? "overview" : k >= GV_LOD.DETAIL_MIN ? "detail" : "medium";
    this._lod = lod;
    this.svg.setAttribute("data-lod", lod);
    this.svg.classList.toggle("lod-overview", lod === "overview");
    this.svg.classList.toggle("lod-medium", lod === "medium");
    this.svg.classList.toggle("lod-detail", lod === "detail");
    const lbl = lod === "overview" ? "Clusters" : lod === "detail" ? "Details" : "Titles";
    if (this.hudEl) this.hudEl.textContent = `${Math.round(k * 100)}% · ${lbl}`;
    if (lod === "overview") this._renderClusters();
    else this.gClusters.replaceChildren();
  }
  _renderClusters() {
    const groups = new Map();
    for (const n of this.nodes.values()) {
      if (n.kind === "more") continue;
      const fam = KG.FAMILY[n.kind] || "context";
      let g = groups.get(fam);
      if (!g) { g = { sx: 0, sy: 0, count: 0 }; groups.set(fam, g); }
      g.sx += n.x; g.sy += n.y; g.count++;
    }
    const inv = Math.min(2.6, Math.max(1, 1 / Math.max(0.25, this.view.k)));
    const pills = [];
    for (const [fam, g] of groups) {
      if (!g.count) continue;
      const cx = g.sx / g.count, cy = g.sy / g.count;
      const text = `${GV_FAM_LABEL[fam] || fam} (${g.count})`;
      const pw = Math.max(76, text.length * 7.2 + 16);
      pills.push(el("svg:g", { class: `gv-cluster fam-${fam}`, transform: `translate(${cx.toFixed(1)},${cy.toFixed(1)}) scale(${inv.toFixed(2)})` },
        el("svg:rect", { x: -pw / 2, y: -12, width: pw, height: 24, rx: 12 }),
        el("svg:text", { "text-anchor": "middle", dy: "0.35em", text })));
    }
    this.gClusters.replaceChildren(...pills);
  }
  _updateMinimap() {
    if (!this.miniWrap || !this.miniNodes || !this.miniEdges) return;
    const ns = [...this.nodes.values()];
    if (!ns.length) {
      this.miniWrap.classList.add("empty");
      this.miniEdges.replaceChildren();
      this.miniNodes.replaceChildren();
      this._miniBounds = null;
      return;
    }
    this.miniWrap.classList.remove("empty");
    const wx0 = -this.view.x / this.view.k, wy0 = -this.view.y / this.view.k;
    const wx1 = wx0 + this.W / this.view.k, wy1 = wy0 + this.H / this.view.k;
    let minX = Math.min(...ns.map((n) => n.x), wx0) - 60;
    let maxX = Math.max(...ns.map((n) => n.x), wx1) + 60;
    let minY = Math.min(...ns.map((n) => n.y), wy0) - 60;
    let maxY = Math.max(...ns.map((n) => n.y), wy1) + 60;
    const spanX = Math.max(120, maxX - minX), spanY = Math.max(120, maxY - minY);
    const mw = 160, mh = 100, pad = 6;
    const s = Math.min((mw - pad * 2) / spanX, (mh - pad * 2) / spanY);
    const ox = (mw - spanX * s) / 2, oy = (mh - spanY * s) / 2;
    this._miniBounds = { minX, minY, s, ox, oy };
    const mx = (x) => ox + (x - minX) * s;
    const my = (y) => oy + (y - minY) * s;
    const edgeEls = [];
    for (const l of this.links.values()) {
      const a = this.nodes.get(l.a), b = this.nodes.get(l.b);
      if (!a || !b) continue;
      edgeEls.push(el("svg:line", { x1: mx(a.x).toFixed(1), y1: my(a.y).toFixed(1), x2: mx(b.x).toFixed(1), y2: my(b.y).toFixed(1) }));
    }
    this.miniEdges.replaceChildren(...edgeEls);
    const dotEls = ns.map((n) => {
      const fam = n.kind === "more" ? "more" : KG.FAMILY[n.kind];
      return el("svg:circle", {
        class: `gv-mini-dot fam-${fam}` + (n.id === this.selected ? " sel" : ""),
        cx: mx(n.x).toFixed(1), cy: my(n.y).toFixed(1), r: n.id === this.selected ? 3.5 : n.kind === "more" ? 1.8 : 2.6,
      });
    });
    this.miniNodes.replaceChildren(...dotEls);
    this._updateMinimapViewport();
  }
  _updateMinimapViewport() {
    if (!this._miniBounds || !this.miniVp) return;
    const { minX, minY, s, ox, oy } = this._miniBounds;
    const wx0 = -this.view.x / this.view.k, wy0 = -this.view.y / this.view.k;
    const ww = this.W / this.view.k, wh = this.H / this.view.k;
    let x = ox + (wx0 - minX) * s;
    let y = oy + (wy0 - minY) * s;
    let w = Math.max(8, ww * s);
    let h = Math.max(6, wh * s);
    x = Math.max(0, Math.min(160 - w, x));
    y = Math.max(0, Math.min(100 - h, y));
    w = Math.min(160, w);
    h = Math.min(100, h);
    this.miniVp.setAttribute("x", x.toFixed(1));
    this.miniVp.setAttribute("y", y.toFixed(1));
    this.miniVp.setAttribute("width", w.toFixed(1));
    this.miniVp.setAttribute("height", h.toFixed(1));
  }
  _initMinimapEvents() {
    if (!this.miniSvg) return;
    const panToEvent = (e) => {
      if (!this._miniBounds) return;
      const rect = typeof this.miniSvg.getBoundingClientRect === "function"
        ? this.miniSvg.getBoundingClientRect()
        : { left: 0, top: 0, width: 160, height: 100 };
      const rw = rect.width || 160, rh = rect.height || 100;
      const mx = ((e.clientX || 0) - rect.left) * (160 / rw);
      const my = ((e.clientY || 0) - rect.top) * (100 / rh);
      const { minX, minY, s, ox, oy } = this._miniBounds;
      const wx = minX + (mx - ox) / s;
      const wy = minY + (my - oy) / s;
      this.view.x = this.W / 2 - wx * this.view.k;
      this.view.y = this.H / 2 - wy * this.view.k;
      this._transform();
    };
    this.miniSvg.addEventListener("pointerdown", (e) => {
      e.stopPropagation();
      this._cancelAnim();
      if (this.miniSvg.setPointerCapture && e.pointerId != null) this.miniSvg.setPointerCapture(e.pointerId);
      panToEvent(e);
      const move = (ev) => panToEvent(ev);
      const up = () => {
        this.miniSvg.removeEventListener("pointermove", move);
        this.miniSvg.removeEventListener("pointerup", up);
      };
      this.miniSvg.addEventListener("pointermove", move);
      this.miniSvg.addEventListener("pointerup", up);
    });
  }

  // ------------------------------------------------------------ interaction

  _point(evt) {
    const m = this.svg.getScreenCTM();
    const x = (evt.clientX - m.e) / m.a, y = (evt.clientY - m.f) / m.d;
    return { x: (x - this.view.x) / this.view.k, y: (y - this.view.y) / this.view.k, sx: x, sy: y };
  }
  _transform() {
    this.root.setAttribute("transform", `translate(${this.view.x},${this.view.y}) scale(${this.view.k})`);
    this._updateLod();
    this._updateMinimapViewport();
  }
  _nodeEvents(g, n) {
    let moved = false;
    g.addEventListener("pointerdown", (e) => {
      e.stopPropagation(); hideTip(); this._cancelAnim();
      moved = false; this.dragging = n;
      g.setPointerCapture(e.pointerId);
      const start = this._point(e), ox = n.x, oy = n.y;
      const move = (ev) => {
        const p = this._point(ev);
        if (Math.abs(p.x - start.x) + Math.abs(p.y - start.y) > 3) moved = true;
        if (moved) { n.fx = n.x = ox + p.x - start.x; n.fy = n.y = oy + p.y - start.y; n.pinned = true; n.held = false; this._kick(0.1); this._draw(); }
      };
      const up = () => { g.removeEventListener("pointermove", move); g.removeEventListener("pointerup", up); this.dragging = null; };
      g.addEventListener("pointermove", move); g.addEventListener("pointerup", up);
    });
    g.addEventListener("click", () => { if (moved) return; if (n.kind === "more") this.more(n.id); else this.select(n.id); });
    g.addEventListener("dblclick", (e) => { e.preventDefault(); if (n.kind !== "more") this.expand(n.id); });
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); if (n.kind === "more") this.more(n.id); else this.select(n.id); }
      else if (e.key === "+" || e.key === "e") { if (n.kind !== "more") this.expand(n.id); }
      else if (e.key === "Delete" || e.key === "Backspace") this.hide(n.id);
    });
  }
  _edgeEvents(l) {
    const na = () => this.nodes.get(l.a), nb = () => this.nodes.get(l.b);
    l.g.addEventListener("pointerdown", (e) => { e.stopPropagation(); hideTip(); });
    l.g.addEventListener("pointermove", (e) => {
      const a = na(), b = nb();
      showTip(e, `${l.rel || "linked"} (${l.grade || "stated"})`, `${a ? a.label : l.a} → ${b ? b.label : l.b}`, "Click to inspect supporting claims");
    });
    l.g.addEventListener("pointerleave", hideTip);
    l.g.addEventListener("click", (e) => { e.stopPropagation(); hideTip(); this.selectEdge(l.id); });
    l.g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); this.selectEdge(l.id); } });
  }
  _panZoom() {
    this.svg.addEventListener("pointerdown", (e) => {
      if (e.target.closest(".gv-node, .gv-link:not(.more)")) return;
      this._cancelAnim();
      const s = this._point(e), v = { ...this.view };
      this.svg.setPointerCapture(e.pointerId);
      this.svg.classList.add("panning");
      const move = (ev) => { const p = this._point(ev); this.view.x = v.x + p.sx - s.sx; this.view.y = v.y + p.sy - s.sy; this._transform(); };
      const up = () => { this.svg.removeEventListener("pointermove", move); this.svg.removeEventListener("pointerup", up); this.svg.classList.remove("panning"); };
      this.svg.addEventListener("pointermove", move); this.svg.addEventListener("pointerup", up);
    });
    // zoom with ctrl/⌘ + wheel or a pinch anchored to the cursor; a plain wheel scrolls the page as usual
    this.svg.addEventListener("wheel", (e) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const p = this._point(e);
      this.zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, { sx: p.sx, sy: p.sy }, { animate: false });
    }, { passive: false });
    this.svg.addEventListener("click", (e) => { if (!e.target.closest(".gv-node, .gv-link:not(.more)")) this.select(null); });
  }
}
