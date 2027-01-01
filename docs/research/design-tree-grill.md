# Design-Tree Interview Log (`grill-with-docs`)

**Context:** Graph-driven visualization lenses, shareable custom dashboard, and read-only MCP endpoint for `cyberattacks-kg`.
**Authority:** Delegated autonomous decisions grounded in primary-source findings (`docs/research/mcp-and-graph-lenses.md`) and existing repository ADRs (`ADR 0020`, `ADR 0021`, `ADR 0022`, `ADR 0035`, `ADR 0036`, `ADR 0037`, `ADR 0038`, `ADR 0046`, `ADR 0048`).
**Domain artifacts updated inline:** `GLOSSARY.md` (5 terms), `docs/adr/0049-graph-lenses-custom-dashboard-and-mcp-server.md`.

---

## Round 1 — Root Architecture (Frontier: Q1, Q2, Q3)

❓ **Q1** - **One unified Selection Scope → Lens projection model across all views?**:
Should dashboard visualizations (World Map, Monthly Trend, Top Breakdown, Coverage Matrix, Attack Table) be generated directly from any graph selection (Layered Graph, Free Graph single/multi-select) or Visual Query Builder query via a single shared client-side SVG chart module reused by the landing dashboard, instead of maintaining separate chart code per page?

➡️ **Decision (Yes):** Extract shared SVG primitives (`monthName`, `lineSeries`, `worldMap`) plus the projection & lens engine into one shared module (`site/charts.js`) consumed by both `site/index.html` and `site/explore.html`. Ensures visual, evidence-grade, and current-month-in-progress parity with zero build step. *(Glossary term resolved: **Selection Scope**, **Lens**.)*

---

❓ **Q2** - **Stateless URL-fragment Custom Dashboard vs accounts/database?**:
Users want personalised dashboard combinations without waiting on server infrastructure or creating accounts. Should a **Custom Dashboard** (`5 · My Dashboard` in `explore.html`) store its **Pinned Widgets** in an unpadded `base64url` (RFC 4648 §5) JSON payload inside the URL fragment (`#ws=dashboard&w=...`), with no server-side database or `localStorage` lock-in?

➡️ **Decision (Yes):** Stateless URL-fragment serialization (`#ws=dashboard&w=...`, capped at 12 widgets with compact keys targeting ~2 KB). Fragments are never sent to the origin server (RFC 3986 §3.5), work identically on GitHub Pages, survive copy-paste sharing, and honour zero-account public access (ADR 0024). *(Glossary term resolved: **Pinned Widget**, **Custom Dashboard**.)*

---

❓ **Q3** - **Dual-adapter read-only MCP Endpoint (remote HTTP + local stdio)?**:
Should the project expose a single read-only **MCP Endpoint** implementation backed by two interchangeable adapters — a live QLever adapter served over Streamable HTTP on the Hugging Face Space (`/mcp`) and a local dataset adapter (`cyberkg-mcp` over `stdio`) reading the published Hugging Face dataset views (with optional remote SPARQL fallback) — using Python standard library only (no `rdflib` dependency)?

➡️ **Decision (Yes):** Dual-adapter read-only core (`QleverAdapter` + `DatasetAdapter`) with zero `rdflib` imports at runtime so local users can query offline/lightweight dataset snapshots and AI clients can hit the live Space `/mcp` endpoint without extra installs. *(Glossary term resolved: **MCP Endpoint**.)*

---

## Round 2 — Projection Semantics & Lens Eligibility (Frontier unlocked by Q1: Q4, Q5)

❓ **Q4** - **Multi-node Selection Scope boolean algebra & indirect entity projection**:
When a user selects multiple nodes on the graph (Shift-click or marquee box), how should they combine, and what happens when a user selects a non-incident reference entity (such as an OSV `Package`, `Weakness`, `Software`, `Technique`, `Mitigation`, or `MITRE Campaign`) that does not sit directly on every `Attack` row?

➡️ **Decision (Yes):** Follow Shneiderman (1996) §4 conjunct-of-disjuncts semantics: **OR within the same entity kind**, **AND across distinct entity kinds**. Project indirect reference entities through the knowledge graph links (`Package` → `Vulnerability`, `Weakness`/`Category`/`Vendor` → `Vulnerability`, `Software` → `Attacker group`, `Technique` → `Attack` / `Attacker group`, `Mitigation` → `Technique` → `Attacker group`, `MITRE Campaign` → `CVE`/`Attacker group`/`Victim`) and display an explicit indirect-projection provenance notice naming the bridge path (honouring ADR 0017 and ADR 0038).

---

❓ **Q5** - **Exact set of Lenses and dimensional eligibility rules**:
Which **Lenses** should be offered automatically for any projected **Selection Scope**, and how do they avoid misleading or empty charts?

➡️ **Decision (Yes):** Offer five Lenses whenever the projected attacks support their dimensions:
1. **World Map** (when `country` data exists and `world.json` is loaded) — choropleth reusing `worldMap`.
2. **Monthly Trend** (when `date` data exists) — SVG line series with open marker for the current month in progress.
3. **Top Breakdown** — horizontal bars picking a non-trivial default dimension (skipping a dimension already narrowed to a single value by the scope).
4. **Coverage Matrix** (when ≥ 2 categorical dimensions have multiple values) — 2D sequential heatmap (defaulting to Group × Sector).
5. **Attack Table** (always available) — rows honouring anonymous victim masking (ADR 0021), `"claimed"` badges (ADR 0035), and click-to-open static claim provenance.

---

## Round 3 — MCP Protocol Contract & Tool Surface (Frontier unlocked by Q3: Q6, Q7)

❓ **Q6** - **MCP Streamable HTTP protocol revision & stateless security contract**:
Given the `2026-07-28` specification break documented in `docs/research/mcp-and-graph-lenses.md`, which wire contract should `/mcp` and `stdio` implement for broad compatibility with current MCP clients?

➡️ **Decision (Yes):** Implement the widely deployed stateless **`2025-11-25` / `2025-06-18` / `2025-03-26` JSON-RPC 2.0** contract with stateless JSON response mode (`POST` requests → `200 application/json`; `POST` notifications → `202 Accepted` empty body; `GET`/`DELETE` → `405 Method Not Allowed` with `Allow: POST, OPTIONS` per RFC 9110 §15.5.6; `OPTIONS` → `204` CORS allowing `Accept, Content-Type, Mcp-Session-Id, MCP-Protocol-Version`). Validate `Origin` header (`403 Forbidden` if malformed or non-HTTP/HTTPS scheme to mitigate DNS rebinding while permitting browser origins like `https://taferh.github.io` and omitting `Origin` for CLI clients). Validate `MCP-Protocol-Version` (`400 Bad Request` if unsupported; default `2025-03-26` if absent). Enforce the existing per-IP `SPARQL_PER_MINUTE` rate limit (`429`). Keep `2026-07-28` `server/discover` / MRTR out of scope for v1 (documented cleanly in Spec Out of Scope).

---

❓ **Q7** - **Tool surface, annotations, structured output, resources, and prompts**:
How many tools, resources, and prompts should the **MCP Endpoint** expose, and how should read-only safety and provenance be represented?

➡️ **Decision (Yes):** Expose **7 deterministic, read-only tools** in `tools/list`, each carrying `annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }`, returning both serialized JSON in `content` (`TextContent`) and machine-readable `structuredContent` (per `2025-06-18`+):
- `search_entities`, `get_entity_dossier`, `find_paths`, `aggregate_attacks` (returning `suggested_views` hints mapping results to frontend **Lenses**), `inspect_conflicts`, `get_schema`, `query_sparql`.
- Protocol errors (unknown tool, bad params) return JSON-RPC `-32602`; invalid SPARQL/write attempts (`INSERT`/`DELETE`/`SERVICE`/etc.) and domain validation errors return tool execution errors (`isError: true`) so AI clients can self-correct (SEP-1303).
- **4 Resources / Templates:** `cyberkg://ontology/summary`, `cyberkg://competency-questions` (with embedded CQ1–CQ14 fallback), `cyberkg://meta`, `cyberkg://vocabulary/{scheme}`.
- **4 Defender Prompts:** structured investigation prompts covering patch prioritisation (CQ1–CQ5), threat actor profiling (CQ6–CQ8), supply-chain exposure (CQ10), and AI-role incident review (CQ14).
- All outputs honour ADR 0021 / ADR 0035 (anonymous victims un-named, no `.onion`/`.i2p` URLs) and ADR 0038 (default evidence floor `"claimed"`).

---

## Round 4 — Custom Dashboard Lifecycle & Filter Reactivity (Frontier unlocked by Q2 & Q5: Q8)

❓ **Q8** - **Widget lifecycle, filter sync, and sharing UX on `5 · My Dashboard`**:
How should users compose, reorder, modify, share, and filter their **Custom Dashboard** without losing context?

➡️ **Decision (Yes):**
- Pin directly from either Tab 4's Graph Lens Dock (`#gv-lens-dock`) or Tab 3's Visual Query Builder Lens bar.
- Badge count on the tab label shows live widget count (`5 · My Dashboard (N)`).
- Each **Pinned Widget** supports inline **Lens** switching, `1×`/`2×` width toggle, move left/right (reorder), remove (`×`), plus global `Clear all` and starter presets when empty.
- Global top filters (`From`, `To`, `Region`, `Evidence`) immediately re-project every **Pinned Widget** so the whole dashboard stays coherent.
- `Copy Shareable Dashboard Link` encodes compact `{ v: 1, w: [{ t, s, l, d, w }] }` JSON (max 12 widgets) into `#ws=dashboard&w=<base64url>` (unpadded RFC 4648 §5) and writes it to clipboard and `location.hash`.

---

## Frontier Status
**Empty.** Every root and dependent design decision is resolved, grounded in primary sources, and ready for `GLOSSARY.md`, `ADR 0049`, `/to-spec`, and `/to-tickets`.
