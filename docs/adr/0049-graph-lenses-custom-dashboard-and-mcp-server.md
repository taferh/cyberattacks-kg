# 0049: Graph-driven visualization Lenses, stateless Custom Dashboard, and dual-adapter MCP Endpoint

Users exploring the graph cannot generate charts or the world map directly from their selected nodes or visual queries, cannot assemble a personalised shareable dashboard without server accounts, and cannot connect external AI clients directly to the provenance-graded knowledge graph. We will derive five **Lenses** (World Map, Monthly Trend, Top Breakdown, Coverage Matrix, and Attack Table) from any **Selection Scope** via one shared client-side SVG engine reused by the landing dashboard, store a **Custom Dashboard** of up to 12 **Pinned Widgets** as unpadded `base64url` JSON in the URL fragment (`#ws=dashboard&w=...`), and expose a single zero-`rdflib` read-only **MCP Endpoint** supporting both remote stateless Streamable HTTP (`/mcp` over QLever) and local `stdio` (`cyberkg-mcp` over published Hugging Face dataset views).

## Considered Options

- **Separate chart renderers per page** — rejected because diverging chart code between the landing dashboard and the explorer risks inconsistent evidence-grade handling, missing current-month-in-progress markers, and duplicate SVG bugs.
- **Server-persisted dashboards or `localStorage` only** — rejected because server storage adds accounts and database ops contrary to public zero-account access (ADR 0024), and `localStorage` alone cannot be shared via a link. Unpadded `base64url` in the `#` fragment stays client-side (RFC 3986 §3.5), avoids HTTP length limits, and works on GitHub Pages.
- **Third-party MCP SDK or `rdflib`-coupled server** — rejected because the Space container and lightweight local environments run on standard-library Python without `rdflib`; implementing the stateless `2025-11-25` / `2025-06-18` / `2025-03-26` JSON-RPC 2.0 contract directly keeps dependencies minimal while supporting `readOnlyHint: true`, `structuredContent`, `Origin` DNS-rebinding checks (`403`), `MCP-Protocol-Version` validation (`400`), and `405` + `Allow: POST, OPTIONS` on unsupported HTTP methods.
- **MCP `2026-07-28` modern-only mode (`server/discover`, MRTR)** — deferred because current MCP clients still predominantly negotiate the `2025-xx-xx` initialization handshake; the core message handler stays isolated so a dual-era shim can be added later without changing adapters.

## Consequences

- Indirect reference entities (`Package`, `Weakness`, `Software`, `Technique`, `Mitigation`, `MITRE Campaign`) project onto incident-level **Lenses** with an explicit provenance notice explaining the bridge path, keeping inferred relationships clearly labelled (ADR 0017, ADR 0038).
- **Custom Dashboard** share URLs stay compact (capped at 12 widgets, targeting ~2 KB) and contain zero secrets or private victim names (ADR 0021, ADR 0035).
- External AI clients can query live QLever via `/mcp` or offline dataset snapshots via `cyberkg-mcp` with identical read-only enforcement, evidence-grade filtering, `.onion`/`.i2p` redaction, and `suggested_views` hints linking back to visual **Lenses**.
