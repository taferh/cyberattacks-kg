# 0048: Graph Workspace (360° dossiers, multi-hop path finder, visual SPARQL builder), inline dashboard proofs, and /sparql workbench

- Status: accepted
- Date: 2026-12-30

## Context

ADR 0046 made the left-to-right layered Exposure-to-Defence graph (`ActionGraph`) the default view of
`site/explore.html`, and ADR 0047 introduced conflict adjudication, 5-hop cross-class paths, OSV package
advisories (CQ10), and group `rebrandOf` lineage (CQ8). Feedback from real exploration surfaced four UX gaps:

1. Users coming from the dashboard charts (`site/index.html`) still could not tell *why* a graph database was
   needed for a ranked CVE or group row without leaving the table.
2. Multi-hop path finding inside a fixed column canvas obscured edge direction, weakest-link evidence grades,
   and honest "no path" graph boundaries (and risked false bridges through broad taxonomy nodes such as
   `category`, `country`, or `vendor`).
3. Analysts wanting ad-hoc cross-class queries needed a visual query builder without deploying an unmaintained
   AngularJS 1 tool like VSB (`leipert/vsb`), which sends schema-introspection bursts against rate-limited
   endpoints (`SPARQL_PER_MINUTE=30`) and silently drops `GRAPH ?claim` named graphs (ADR 0020).
4. The live `/sparql` HTTP endpoint in `src/cyberkg/space.py` lacked CORS `OPTIONS` preflight headers and
   returned CORS headers inconsistently on error responses, and its HTML form offered no interactive workbench.

## Decision

1. **Upgrade `site/explore.html` into a four-tab Graph Workspace (`site/workspace.js`):**
   - **1 · 360° Entity Dossiers:** Searchable sidebar and per-entity view surfacing the live Attack Claim &
     Conflict Ledger (`views/claims/`), group `rebrandOf` lineage, vulnerability exploitation timelines, and
     one-click jumps to the Path Finder or Layered Graph.
   - **2 · Multi-Hop Path Finder:** Live client-side BFS (up to 5 hops, up to 3 diverse routes) over the full
     filtered graph (`entities.json`, `claims/entities.json`, and top named victims + all AI/CVE victims), using
     plain-English bidirectional verbs, a multi-route subway SVG with weakest-link callouts, vertical numbered
     step chains, and a reachable-frontier "No path" boundary. Broad taxonomy hubs (`category`, `country`,
     `vendor`) are excluded from intermediate transit hops to prevent false guilt-by-category bridges.
   - **3 · Visual Query Builder (SPARQL):** A Sparnatural-style SHACL-guided recursive sentence tree (`where` /
     `optionally` / `excluding (NOT)`) with `GROUP BY` / `COUNT(DISTINCT)` support, a dual-mode SPARQL 1.1
     compiler comparing **ADR 0020 `GRAPH ?claim`** against a **Naive Union Graph** (showing leaked weaker
     claims), strict `<https://...>` angle-bracket IRIs so `/` in local names never breaks SPARQL syntax, live
     client-side evaluation over the active slice, `Trace path →` handoff to the Path Finder, and
     `Open in /sparql →` with `SpaceWake`.
   - **4 · Layered Graph & Model Map:** Preserves the existing `ActionGraph`, `d3-force` free graph, and
     data-model table builder inside `#panel-ws-canvas` with all existing DOM IDs intact.
2. **Surface inline `"Why? (3 hops)"` causal proof chains on `site/index.html`:**
   Upgrade the priority CVE (`c-patch`) and active group entry (`c-groups-in`) tables with expandable 3-hop
   proof drawers (plus async quote lookups from static entity claims) and deep links to `explore.html#ws=...`.
   Add a direct `Open Visual Query Builder →` button to the dashboard SPARQL card.
3. **Upgrade `/sparql` in `src/cyberkg/space.py`:**
   Add `CORS_SPARQL` headers on `OPTIONS /sparql` (`204`) and on all non-empty query responses (`200`, `400`,
   `413`, `429`, `502`). Replace the bare HTML form with a zero-dependency dark-themed interactive **SPARQL
   Workbench** supporting `#q=` URL hash preload, guided builder chips, 4 example queries, `GRAPH ?c` vs naive
   union toggle, Copy, and CSV download — all rendered strictly with DOM nodes (`textContent`, zero
   `.innerHTML`).

## Consequences

- Visitors see the multi-hop graph advantage directly inside dashboard tables via `"Why? (3 hops)"` before
  switching to `explore.html`.
- `site/workspace.js` is self-contained inside a single `WS` IIFE (no global scope collisions, zero external
  dependencies, zero `.innerHTML`), keeping the static GitHub Pages build step at zero.
- Browser-based tools can call `/sparql` cross-origin with proper preflight and error-path CORS headers.
- Existing playbooks, `d3-force` ego graph, URL hashes (`#playbook=`, `#mode=free`, `#path=`, `#e=`), and all
  competency-question charts remain intact.
