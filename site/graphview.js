// The knowledge graph as a picture you grow (ADR 0037): start from one thing, see its neighbours grouped by link,
// open more on demand ("search, show context, expand on demand"). Large neighbour lists fold into one "+N more" node,
// the line style says how strong the evidence for a link is, and a path mode shows how two things are connected.
// Plain SVG, laid out by d3-force (vendor/). Needs common.js and graph.js. Names go in as text, never as HTML.
"use strict";

// neighbours shown per kind of link (4 when a node has many kinds), and how many a "+N more" node adds per click:
// the canvas stays in the tens of nodes, where node-link pictures still read well (Yoghourdjian et al. 2020)
const GV = { PER_LINK: 7, PER_LINK_BUSY: 4, MORE_STEP: 10 };
const gvId = (kind, key) => kind + "|" + key;
const gvShort = (s, n = 24) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

class GraphView {
  constructor(box, { onSelect = () => {}, onSelectEdge = () => {}, height = 600, label = "The knowledge graph" } = {}) {
    Object.assign(this, { box, onSelect, onSelectEdge, W: 1000, H: height, nodes: new Map(), links: new Map(), selected: null, selectedEdge: null,
      view: { x: 0, y: 0, k: 1 }, mode: "explore", history: [] });
    this.svg = el("svg:svg", { class: "gv", viewBox: `0 0 ${this.W} ${this.H}`, role: "group", "aria-label": label });
    this.gLinks = el("svg:g", { class: "gv-links" });
    this.gNodes = el("svg:g", { class: "gv-nodes" });
    this.root = el("svg:g", {}, this.gLinks, this.gNodes);
    const arrow = (id, cls) => el("svg:marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
      el("svg:path", { d: "M0,1L9,5L0,9z", class: cls }));
    this.svg.append(el("svg:defs", {}, arrow("gv-arrow", "gv-arrow"), arrow("gv-arrow-on", "gv-arrow on")), this.root);
    box.replaceChildren(this.svg);
    this._panZoom();
    // draw in the frame's own pixels, so nothing is letterboxed
    const size = () => { const w = Math.round(box.clientWidth) || 1000; if (w !== this.W) { this.W = w; this.svg.setAttribute("viewBox", `0 0 ${this.W} ${this.H}`); } };
    size();
    if (window.ResizeObserver) new ResizeObserver(size).observe(box);
  }

  // ------------------------------------------------------------ what is shown

  clear() {
    this.nodes.clear(); this.links.clear(); this.selected = null; this.selectedEdge = null;
    this.gLinks.replaceChildren(); this.gNodes.replaceChildren();
    this.view = { x: 0, y: 0, k: 1 }; this._transform();
  }
  snapshot() {
    return { nodes: [...this.nodes.values()].map((n) => ({ ...n, g: null, labelEl: null, items: n.items && n.items.slice() })),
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

  fit() {
    const ns = [...this.nodes.values()];
    if (!ns.length) return;
    const xs = ns.map((n) => n.x), ys = ns.map((n) => n.y), pad = 70;
    const x0 = Math.min(...xs) - pad, x1 = Math.max(...xs) + pad, y0 = Math.min(...ys) - pad, y1 = Math.max(...ys) + pad;
    const k = Math.min(1.6, this.W / (x1 - x0), this.H / (y1 - y0));
    this.view = { k, x: this.W / 2 - k * (x0 + x1) / 2, y: this.H / 2 - k * (y0 + y1) / 2 };
    this._transform();
  }
  _inView() {
    const { x, y, k } = this.view;
    return [...this.nodes.values()].every((n) => n.x * k + x > 20 && n.x * k + x < this.W - 20 && n.y * k + y > 20 && n.y * k + y < this.H - 20);
  }
  zoom(f) {
    const k = Math.max(0.25, Math.min(3, this.view.k * f));
    this.view.x = this.W / 2 - (this.W / 2 - this.view.x) * (k / this.view.k);
    this.view.y = this.H / 2 - (this.H / 2 - this.view.y) * (k / this.view.k);
    this.view.k = k; this._transform();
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
      if (n.g) { n.labelEl && (n.labelEl.textContent = gvShort(n.label, 26)); continue; }
      const fam = n.kind === "more" ? "more" : KG.FAMILY[n.kind];
      const g = el("svg:g", { class: `gv-node fam-${fam}`, tabindex: "0", role: "button",
        "aria-label": n.kind === "more" ? n.label : `${KG.KINDS[n.kind].label}: ${n.label}` });
      const glyph = n.kind === "more" ? "+" : KG.glyph(n.kind, n.key);
      g.append(n.kind === "more" ? el("svg:rect", { class: "shape", x: -16, y: -11, width: 32, height: 22, rx: 11 }) : el("svg:circle", { class: "shape", r: n.r }),
        el("svg:circle", { class: "ring", r: n.kind === "more" ? 0 : n.r + 4 }),
        el("svg:text", { class: "glyph", "text-anchor": "middle", dy: "0.35em", "font-size": glyph.length > 2 ? 8 : 10, text: glyph }));
      n.labelEl = el("svg:text", { class: "label", "text-anchor": "middle", y: (n.kind === "more" ? 11 : n.r) + 14, text: gvShort(n.label, 26) });
      g.append(n.labelEl);
      hover(g, n.kind === "more" ? "Click to show more" : `${fmt.format(n.deg)} links · double-click to show them`,
        n.kind === "more" ? n.label : `${KG.KINDS[n.kind].label}: ${n.label}`);
      this._nodeEvents(g, n);
      n.g = g;
      this.gNodes.append(g);
    }
    for (const n of this.nodes.values()) n.g.classList.toggle("open", n.expanded);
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
      .on("end", () => { if (!this.dragging) { if (this.refit || !this._inView()) this.fit(); this.refit = false; } })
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
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      sim.stop();
      while (sim.alpha() > sim.alphaMin()) sim.tick();
      this._draw(); this.fit(); this.refit = false;
    } else {
      if (settle) {
        sim.stop();
        for (let i = 0; i < 60 && sim.alpha() > sim.alphaMin(); i++) sim.tick();
        this._draw();
        if (this.refit) { this.fit(); this.refit = false; }
      }
      sim.restart();
    }
  }

  // ------------------------------------------------------------ interaction

  _point(evt) {
    const m = this.svg.getScreenCTM();
    const x = (evt.clientX - m.e) / m.a, y = (evt.clientY - m.f) / m.d;
    return { x: (x - this.view.x) / this.view.k, y: (y - this.view.y) / this.view.k, sx: x, sy: y };
  }
  _transform() { this.root.setAttribute("transform", `translate(${this.view.x},${this.view.y}) scale(${this.view.k})`); }
  _nodeEvents(g, n) {
    let moved = false;
    g.addEventListener("pointerdown", (e) => {
      e.stopPropagation(); hideTip();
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
      const s = this._point(e), v = { ...this.view };
      this.svg.setPointerCapture(e.pointerId);
      this.svg.classList.add("panning");
      const move = (ev) => { const p = this._point(ev); this.view.x = v.x + p.sx - s.sx; this.view.y = v.y + p.sy - s.sy; this._transform(); };
      const up = () => { this.svg.removeEventListener("pointermove", move); this.svg.removeEventListener("pointerup", up); this.svg.classList.remove("panning"); };
      this.svg.addEventListener("pointermove", move); this.svg.addEventListener("pointerup", up);
    });
    // zoom with ctrl/⌘ + wheel or a pinch; a plain wheel scrolls the page as usual
    this.svg.addEventListener("wheel", (e) => { if (!e.ctrlKey && !e.metaKey) return; e.preventDefault(); this.zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15); }, { passive: false });
    this.svg.addEventListener("click", (e) => { if (!e.target.closest(".gv-node, .gv-link:not(.more)")) this.select(null); });
  }
}
