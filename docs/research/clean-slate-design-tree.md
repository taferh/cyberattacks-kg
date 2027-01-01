# Clean-Slate UI/UX Design Tree (`grill-with-docs`)

**Branch:** `feat/clean-slate-ui`  
**Date:** 2027-01-01  
**Governing sources:**
- Stored data contract: [`src/cyberkg/views.py`](../../src/cyberkg/views.py) (**33 columns** in `attacks.json` format 2, `entities.json`, `campaigns.json`, `meta.json`, 64-shard `claims/<00..3f>.json`, `claims/entities.json`), `ontology/cyber.ttl`, `docs/competency-questions.md` (CQ1–CQ14), `src/cyberkg/space.py`, and `src/cyberkg/mcp_server.py`.
- Primary-source research: [`docs/research/clean-slate-ui-ux.md`](clean-slate-ui-ux.md).
- Standing delegation: user instructed us to design from scratch forgetting all previously delivered UI/UX, trust best practices, and walk every step of the workflow without skipping rounds.

Every decision below is resolved in dependency order (`Round 1 → Round 4`) until the design frontier is empty.

---

## Round 1 — Root Architecture & Epistemic Model (From Stored Data)

❓ **Q1 — Single Cohesive Investigative Workbench vs. Multi-Page Split**: Should the clean-slate UI unify every task inside a single application shell (`site/index.html`) structured around four primary analytical modes (`Pulse`, `Defend`, `Graph`, `Query & AI`) plus a persistent Global Omnibox (`⌘K` / `/`), persistent Epistemic Scope Bar, and persistent non-modal right-hand **Inspector Dossier** drawer — keeping `site/explore.html` strictly as a lightweight hash-preserving redirect shim and `site/methods.html` as the harmonized methodology doc?

➡️ Yes. Object-centric CTI workbenches (Palantir Foundry Object Explorer, Neo4j Bloom) eliminate cross-page context loss by keeping one global command/entity palette, one active scope, and one slide-over inspector across all lenses. Keeping a tiny redirect shim avoids breaking existing external links and `/sparql` workbench links while completely retiring the old two-page, ten-tab layout.

**Decision:** Accepted. Single-shell workbench with 4 manual-activation APG Tabs (`Pulse`, `Defend`, `Graph`, `Query & AI`), global Omnibox (`⌘K` / `/`), persistent **Epistemic Scope Bar**, and persistent `<aside>` **Inspector Dossier**.

---

❓ **Q2 — Zero-Build Vanilla Runtime & Preserved Backend Contracts**: Should the clean-slate UI remain pure zero-build Vanilla HTML5 + Vanilla CSS + modular Vanilla ES scripts (`"use strict"`, zero `.innerHTML`), preserving only the external runtime contracts (`site/config.js` `window.CYBERKG`, `site/world.json`, and vendored `site/vendor/d3-*.min.js` for physics layout)?

➡️ Yes. GitHub Pages and the Hugging Face Docker Space serve `site/` directly with no Node build step, and CI enforces zero `.innerHTML` across `site/` and `src/cyberkg/`.

**Decision:** Accepted. Six focused Vanilla JS modules (`core.js`, `viz.js`, `pulse-inspector.js`, `defend.js`, `network.js`, `query-ai.js`), one CSS design system (`style.css`), semantic HTML5 shell (`index.html`), redirect shim (`explore.html`), and styled `methods.html`.

---

❓ **Q3 — Epistemic Scope Model (Evidence Floor vs. Inferred Leads)**: Should **Evidence Floor** (`Confirmed`, `Attributed+`, `Claimed+` [default], `All [+Speculative]`) display live attack counts for each floor and remain strictly orthogonal to a separate **Inferred Leads** toggle controlling `vulns_inferred`, proposed `campaigns.json` waves, and `later_reported` rule roll-ups?

➡️ Yes. ADR 0006, ADR 0017, ADR 0035, and ADR 0038 mandate that `"Claimed or better"` is the default floor and rule-derived inferences never silently merge into stated facts.

**Decision:** Accepted. Segmented **Evidence Floor** control defaulting to `claimed`, plus explicit independent **Inferred Leads** toggle (`off` by default for mixed-table totals, clearly separated and wand-badged whenever shown).

---

## Round 2 — Workspace Semantics (Mapped to 33 Columns & CQ1–CQ14)

❓ **Q4 — `Pulse` Cross-Filtering Algebra & Situational Overview**: Should `Pulse` implement Heer & Shneiderman coordinated cross-filtering (OR within multi-select values of one facet, AND across facets) across `from`, `to`, `region`, `country`, `sector`, `group`, `type`, `entry`, `vuln`, `ai_role`, `source_kind`, `named_only`, `disputed_only`, and `confirmed_leak_only` — synchronizing KPI cards (with 90-day momentum delta and confirmed-vs-claimed split), Choropleth World Map (`world.json`), Evidence-Stacked Monthly Timeline (current partial month visually hatched/dashed as in-progress), Top Facet Breakdowns, and paginated Incident Stream in `< 100 ms` over decoded Format 2 rows?

➡️ Yes. Coordinated multiple views make macro distributions immediately explorable and show `meta.json` completeness and `date_kind` caveats adjacent to each chart (Chartability v2).

**Decision:** Accepted. Every interactive map country, timeline bar, breakdown bar, and facet chip mutates the shared **Filter Scope** and announces updated counts via `role="status"`.

---

❓ **Q5 — `Defend` Competency-Question Sub-Views (CQ1–CQ14)**: Should `Defend` organize every competency question in `docs/competency-questions.md` into four task-focused sub-views sharing the global **Filter Scope**:
1. **Patch & Supply Chain (`CQ1–CQ5, CQ10`)**: Priority CVE triage table with inline expandable 3-hop **Causal Proof** chains (`Group → Attack/Claim → CVE`), Proactive `EPSS ≥ 50%` non-KEV Watchlist (`CQ4`), Product Category Exposure & Publication-to-Exploitation Speed (`CQ2, CQ3`), and OSV Open-Source Package Exposure (`CQ10`: ecosystem filter, `purl`, advisories, malicious package flags).
2. **Actors, Lineage & Mitigations (`CQ6–CQ9, CQ11`)**: Active Attacker Group leaderboard (90-day surge, suspected state, `rebrandOf` lineage badges, entry vectors), Ranked ATT&CK Mitigations (`CQ7`) + ordered **Technique × Mitigation Matrix** (explicitly keeping *unobserved/unscored* visually distinct from `0` per ATT&CK Navigator), and Campaign Waves (`CQ9`: MITRE `C-` campaigns segregated from `inferred` proposed waves).
3. **AI & Autonomy (`CQ14`)**: Separate counts and evidence cards across the four ADR 0044 **AI roles** (`weapon`, `unsanctioned-agent`, `target`, `surface`), `human_role`, `ai_agents`, and `swarm` signs.
4. **Impact & Leak-Site Reality (`CQ12, CQ13`)**: Empirical distributions for `records`, `downtime_days`, `ransom_usd`, `ransom_paid_usd`, disclosure lag (`date → disclosed`), and leak-site-to-regulator confirmation (`later_reported`) rate & delay?

➡️ Yes. Every sub-view answers a distinct defender decision, pairs charts with synchronized tabular fallbacks, and links every entity and incident straight to the **Inspector Dossier** or `Graph`.

**Decision:** Accepted.

---

❓ **Q6 — Unified `Graph` Canvas, DOI Budget, Causal Paths & Pivot Shelf**: Should `Graph` replace separate graph tools with **one** Degree-of-Interest SVG environment governed by empirical readability ceilings (`≤ 50` nodes target; auto-offer *Group by Type* folding or Matrix/Table fallback when exceeded, per Yoghourdjian et al. 2020/2021) supporting:
- **Focal Neighborhood Mode**: *Search → Show Context → Expand on Demand* (van Ham & Perer 2009), top `3–4` DOI-ranked expansion hints, `+`/`−` incremental expand/collapse badges, `+N more` overflow nodes, and 30-step Undo/Redo.
- **Causal Path Mode (`Connect A → B`)**: Multi-route client-side BFS up to **5 hops** (up to **3 diverse routes**), excluding broad taxonomy hubs (`country`, `product-category`, `vendor`, `size-band`) from intermediate transit hops to prevent false guilt-by-category bridges; renders canvas routes, plain-English bidirectional step chains, **weakest-link evidence grade**, and an honest **reachable-frontier notice** when no path exists.
- **Three Task-Matched Structural Layouts**: `Causal Layers` (left-to-right deterministic model-order columns for ego/path clarity per Ehlers et al. 2024 & Domrös et al. 2024), `Force Neighborhood` (pinned mental-map `d3-force`), and `Adjacency Matrix` (for dense comparison per Ghoniem et al. 2004).
- **Navigation & Coupled Pivot Shelf**: Pan/zoom, **semantic zoom** (glyph → label + badge → full metadata), corner minimap, Fit-to-Screen, hover 1-hop spotlight, Shift-click / Shift-drag marquee multi-select, collapsible accessible Node/Edge Table, and a **Pivot Shelf** projecting the active graph selection onto Map, Timeline, Breakdown, Matrix, or Incident Stream (with explicit bridge notices for indirect reference entities)?

➡️ Yes. Combining node-link, layered, and matrix views over the same active subgraph matches every empirical study in our research report without fragmenting user context.

**Decision:** Accepted.

---

## Round 3 — Provenance Inspector, Querying, Pinboard & AI Handoff

❓ **Q7 — Persistent `Inspector Dossier` & ACH-Style Conflict Adjudication**: Should clicking any Attack, Entity, or Graph Edge across `Pulse`, `Defend`, `Graph`, or `Query & AI` open a non-modal right-hand **Inspector Dossier** drawer that lazy-loads `views/claims/<fnv1a_64>.json` (FNV-1a 32-bit mod `meta.claim_shards`) or `views/claims/entities.json`, memoizes shards, and renders:
- A top **Disputed Claim Comparison** ACH-style matrix whenever `disputed[]` is non-empty (rows = competing distinct values; columns = source, `source_kind`, `evidence_grade`, speaker, verbatim quote, date, rule, external link) instead of hiding conflicts behind a single value;
- Grouped claims using W3C PROV-O semantics (`wasQuotedFrom`, `hadPrimarySource`, `atTime`, `hadPlan`), keeping rule-inferred claims visibly separated from stated source claims;
- Strict anonymous-victim protection (`!row.named` hides victim name, logo, and identifying quotes) and `.onion`/`.i2p` suppression;
- 1-click pivot buttons (`Add to Filter Scope`, `Focus in Graph`, `Trace Path From Here`)?

➡️ Yes. Separating `source_kind` × `evidence_grade` (OpenCTI Admiralty analogue) and exposing competing claims side-by-side (Heuer 1999 ACH) directly fulfills the core epistemic thesis of the project.

**Decision:** Accepted.

---

❓ **Q8 — `Query & AI` Visual Pattern Compiler, Space Integration & Stateless `Pinboard`**: Should `Query & AI` (supporting the `#ask` anchor) combine:
1. An ontology-guided **Visual Pattern Builder** (`Match <Class>` + `where` / `optionally` / `excluding (NOT)` clauses + optional `GROUP BY` count) executing live in-browser AND compiling valid SPARQL 1.1 with ADR 0020 `GRAPH ?claim` named-graph filters (strict `<https://...>` angle-bracket IRIs) alongside a 1-click **Naive Union Leak Diff** quantifying extra weaker rows leaked when named graphs are ignored;
2. Live Hugging Face Space health/wake probe, `/api/ask` natural-language client (OAuth `/api/me` + `/login` or ephemeral `X-HF-Token`, never stored), and copy-paste **MCP Endpoint** onboarding (`/mcp` Streamable HTTP + zero-arg `cyberkg-mcp` stdio + 4 competency prompts);
3. Stateless **Pinboard** storing up to **12 pinned views** (`Pulse`, `Defend`, `Graph` Pivot Shelf, `Query` results) as compact unpadded RFC 4648 §5 `base64url` JSON in the URL `#fragment`, with inline title rename, `1×`/`2×` span, Lens/axis switching, formula-safe CSV export, and `Restore Scope ↗`?

➡️ Yes. Users get instant offline analytics, transparent ADR 0020 query education, AI/MCP interoperability, and zero-account shareable dashboards in one cohesive mode.

**Decision:** Accepted.

---

## Round 4 — Visual Design System, Accessibility & Security Invariants

❓ **Q9 — Function-Driven Visual System, Non-Color Encodings & WCAG 2.2 AA**: Should the design system adopt a refined **Warm Obsidian** analytical dark default (`--bg-canvas: hsl(220, 18%, 8%)`, `--bg-panel: hsl(220, 16%, 11%)`, `--bg-elevated: hsl(220, 14%, 15%)`, hairline neutral borders, tabular monospace numerals, crisp sans typography) plus a **Paper Light** toggle (`[data-theme="light"]`), obeying every `web-app-development`, **WCAG 2.2**, and **Chartability v2** rule:
- Zero purple/violet on dark, zero glowing borders, zero gradient headline text, zero grid-line backgrounds, zero icon-stuffed bento boxes;
- Non-interfering graph edge encodings (Guo et al. 2015): **hue** strictly for semantic family or conflict alert (never paired with lightness alone for certainty); **stroke dash pattern/grain + glyph** for evidence grade (`solid` = confirmed/attributed, `dotted` = claimed/speculative, `dashed + badge` = inferred);
- Minimum **`12px`** font size across all SVG labels, axes, and badges; `≥ 4.5:1` text contrast and `≥ 3:1` non-text contrast for marks, borders, and focus rings;
- Full W3C APG semantics (`tablist`/`tab`/`tabpanel` manual activation, modal `dialog` + `combobox` for Omnibox with `aria-activedescendant`, `Escape` focus restoration, scoped `/` and `⌘K` shortcuts that never hijack typing, synchronized tabular fallbacks, `role="status"` announcements, and `prefers-reduced-motion`)?

➡️ Yes. This satisfies both empirical visualization research and legal/WCAG accessibility standards while delivering a calm, crisp, high-signal analytical aesthetic.

**Decision:** Accepted.

---

❓ **Q10 — Hard Security & Publication Invariants**: Should automated CI checks and UI helpers enforce:
- Zero `.innerHTML` anywhere in `site/` or `src/cyberkg/` (strictly `createElement`, `createElementNS`, `textContent`, `replaceChildren`);
- Strict external link allowlist (`http:`/`https:` only) rejecting `.onion`, `.i2p`, and `javascript:`;
- Anonymous victim protection (`!row.named` never exposes raw victim names, logos, or identifying quotes);
- Formula-safe RFC 4180 CSV export prefixing `'` to cells whose raw or leading-whitespace-trimmed value starts with `=`, `+`, `-`, `@`, `\t`, or `\r`?

➡️ Yes. These invariants are non-negotiable security and publication guarantees (ADR 0021, ADR 0035, CI fast checks).

**Decision:** Accepted.

---

## Frontier Check

All 10 design decisions across all 4 rounds are resolved with zero open questions remaining. Proceeding to update `GLOSSARY.md` and `docs/adr/0050-clean-slate-investigative-workbench.md`, publish the Spec Issue (`/to-spec`), slice into vertical tracer-bullet tickets (`/to-tickets`), and implement via strict vertical Red → Green TDD.
