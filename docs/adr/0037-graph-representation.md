# 0037: How the graph is drawn: expand on demand, matrices and parallel sets, d3-force for layout

- Status: accepted
- Date: 2026-12-21

## Context

The first graph picture drew too much at once and read as a hairball: every node of a kind, colour doing all the
work, no sense of evidence. The owner asked how graph data is best shown and which library fits. The knowledge
graph has about 350,000 claims; a reader needs a few dozen of them at a time, and the right ones.

What the research says (sources in the list below):

- Start from one thing and grow the picture: search, show context, expand on demand, ranked by how interesting each
  neighbour is (van Ham and Perer 2009). Fold the rest into a "+N more" node, as commercial link-analysis tools do.
- Keep the canvas to tens of nodes: finding a path in a node-link picture fails past about 50 to 100 nodes
  (Yoghourdjian et al. 2020). Past about 20 nodes a matrix answers most questions better than node-link, except
  following paths (Ghoniem et al. 2004; Okoe et al. 2019), and a matrix is only readable when its rows and columns
  are ordered (Behrisch et al. 2016).
- Keep the layout stable while the picture grows, so the reader's mental map survives (Misue et al. 1995); give an
  undo.
- Show uncertainty with a separate visual variable, such as dashes, not with colour (MacEachren et al. 2012; Guo et
  al. 2015). Threat-intelligence tools draw inferred links dashed.
- Never colour alone; graphics need 3:1 contrast (WCAG 1.4.1, 1.4.11). Few labels. A keyboard path and a list or
  table of what is drawn (Chartability).
- To explain how two things connect, list a few short ranked paths with a hop limit (RelFinder), then draw them.
- A Sankey sums flows between neighbouring axes and loses the path; parallel sets that keep each whole path do not.

## Decision

1. **The explorer's graph grows on demand.** It opens on one entity (Healthcare), shows its strongest links, at
   most 7 per kind of link (4 when a node has more than 3 kinds) with a "+N more" node for the rest, and grows when
   the reader expands a node. Nodes already shown stay where they are; new ones fan out away from them. Back undoes
   up to 30 steps. Dragging pins a node; Release lets go. The side panel lists every link of the selected node, and
   a list below the canvas shows what is drawn as a table.
2. **"Connect it to" lists paths first.** Up to three short paths (at most five hops), cheapest first. Hubs cost
   more, links backed by many attacks cost less, and a path that reuses another's middle nodes is penalised, so the
   three differ. The list comes first; the paths are then drawn left to right.
3. **One visual vocabulary.** Five families. The three that tell the story have hues: attackers `#e76624`, weak
   points `#338ced`, defences `#00a888`, checked together for colour-vision deficiency on the dark surface.
   How they operate and victims are neutral greys. A glyph (G, CVE, T, M, Se, country code…) and a label always
   carry the kind. Line style carries evidence: solid for stated or attributed, dashed for claimed, dotted for
   speculative, dash-dot for inferred by a rule. The same glyphs mark the path steps above each dashboard section.
4. **The dashboard uses the form that fits the question, not a node-link picture.**
   - Mitigations against the ways in: a technique × mitigation matrix, rows and columns ordered by attacks, a cell
     filled where ATT&CK maps the mitigation. It is not called coverage: a mapping is not proof of protection.
   - Sector → group → product category: parallel sets computed per attack path, with the unit stated (attack
     paths; an attack on two paths counts on each).
5. **Library: d3-force under our own SVG view.** d3-force 3.0.1 (ISC, about 4 KB gzipped with its three small
   dependencies) is vendored in `site/vendor/` with its licence, so the site keeps no build step. It does the
   layout; everything the reader sees and does is ours, which the vocabulary above needs.

   Considered: Cytoscape.js (MIT, 135 KB, good, but fcose has not been released since 2023 and the styling we need is
   no easier); Reactodia (LGPL, 199 KB plus React and a build step; built for RDF exploration, but heavy for a
   static site and its look would need overriding); Sigma.js with graphology (MIT, WebGL, for thousands of nodes,
   which we deliberately do not draw); vis-network and G6 (larger, no gain here). Cosmograph is excluded for its
   non-commercial licence; KeyLines, Ogma and yFiles are commercial.

## Consequences

- The graph never shows the whole data; the matrix, parallel sets and tables carry the aggregate questions.
- Adding a kind of entity means giving it a family and a glyph in `graph.js`, nothing else.
- Upgrading d3-force means replacing four files in `site/vendor/`.

## Sources

- F. van Ham, A. Perer. Search, Show Context, Expand on Demand. IEEE TVCG 15(6), 2009.
- V. Yoghourdjian et al. Scalability of Network Visualisation from a Cognitive Load Perspective. IEEE TVCG 27(2), 2021 (VIS 2020).
- M. Ghoniem, J.-D. Fekete, P. Castagliola. A Comparison of the Readability of Graphs Using Node-Link and Matrix-Based Representations. InfoVis 2004.
- M. Okoe, R. Jianu, S. Kobourov. Node-Link or Adjacency Matrices: Old Question, New Insights. IEEE TVCG 25(10), 2019.
- M. Behrisch et al. Matrix Reordering Methods for Table and Network Visualization. Computer Graphics Forum 35(3), 2016.
- K. Misue et al. Layout Adjustment and the Mental Map. Journal of Visual Languages and Computing 6(2), 1995.
- A. MacEachren et al. Visual Semiotics and Uncertainty Visualization. IEEE TVCG 18(12), 2012.
- H. Guo, J. Huang, D. Laidlaw. Representing Uncertainty in Graph Edges. IEEE TVCG 21(10), 2015.
- R. Kosara, F. Bendix, H. Hauser. Parallel Sets. IEEE TVCG 12(4), 2006.
- P. Heim et al. RelFinder: Revealing Relationships in RDF Knowledge Bases. SAMT 2009.
- W3C. WCAG 2.2, success criteria 1.4.1 and 1.4.11. Chartability (F. Elavsky).
