# 0050: Clean-slate single-shell investigative workbench

The previous two-page interface (`index.html` and `explore.html`) grew to ten separate tabs plus an embedded data-model table builder, scattering related defender questions, graph exploration, path finding, and claim provenance across disconnected views. On branch `feat/clean-slate-ui`, we replace all prior UI layouts with a single-shell, zero-build investigative workbench organized around four task-matched modes (`Pulse`, `Defend`, `Graph`, `Query & AI`), a global command/entity omnibox (`⌘K` / `/`), a persistent **Epistemic Scope Bar** (**Evidence Floor** defaulting to `claimed`, strictly orthogonal to an explicit **Inferred Leads** toggle), and a persistent non-modal **Inspector Dossier** drawer carrying ACH-style **Disputed Claim** comparison and sharded verbatim claim provenance.

## Considered Options

- **ADR 0034 (Explorer model map & second HTML page)** — dropped; splitting macro dashboards and graph/table exploration across two HTML documents broke analytical context. A thin redirect shim at `site/explore.html` preserves legacy deep links while forwarding into the single shell.
- **ADR 0037 (v1 force-directed graph representation rules)** — superseded; its primary-source empirical thresholds (node-link readability ceiling, matrix vs. node-link task matching, mental-map preservation, non-color certainty encoding) are retained and strengthened via Guo et al. (2015), OpenCTI conventions, and Chartability v2, while its two-page implementation coupling is retired.
- **ADR 0046 (Layered ActionGraph as a separate default explorer mode)** — superseded; `ActionGraph` and the free-form `d3-force` graph are unified into one `Graph` workspace that switches cleanly among `Causal Layers`, `Force Neighborhood`, and `Adjacency Matrix` over the same **Selection Scope**, coupled to a **Pivot Shelf**.
- **Keeping v1 UI layouts from ADRs 0048 and 0049** — rejected for the UI layer on this branch; ADRs 0048 and 0049 remain in `docs/adr/` solely for their active backend contracts (`/sparql` CORS + interactive Workbench in `space.py`, and the zero-`rdflib` dual-adapter **MCP Endpoint** in `mcp_server.py` / `mcp_adapters.py` / `space.py`).
- **Frontend framework with bundler (React/Vite)** — rejected to keep deployment zero-build across GitHub Pages and the Hugging Face Space container, preserving existing CI checks and zero-`.innerHTML` DOM construction.

## Consequences

- Graph edges encode epistemic certainty with **stroke dash pattern/grain and badge glyphs** (never hue + lightness alone, avoiding Guo et al. 2015 interference) and meet WCAG 2.2 SC 1.4.1 and SC 1.4.11 (`≥ 3:1` non-text contrast) plus Chartability v2 (`≥ 12px` labels, synchronized tabular fallbacks, `role="status"` announcements).
- Dense graphs above the empirical cognitive-load budget (`> 50` nodes) surface live counters and offer **Group by Type** folding or **Adjacency Matrix** / tabular fallbacks instead of rendering unreadable hairballs.
- All user-pinned views live inside a stateless URL-fragment **Pinboard** (`base64url`, up to 12 **Pinned Widgets**) requiring zero server accounts or database state.
- `main` remains completely untouched until this branch is reviewed and merged.
