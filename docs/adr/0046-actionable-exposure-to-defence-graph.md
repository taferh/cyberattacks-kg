# 0046: Actionable layered Exposure-to-Defence graph and guided playbooks as the default explorer view

- Status: accepted
- Date: 2026-12-29

## Context

ADR 0037 replaced the initial hairball with an expand-on-demand `d3-force` ego graph in `site/explore.html`.
Although that kept node counts in the tens, real use showed that a spring-directed radial star around one
starting entity still feels unactionable:

- Screen position carries no causal meaning in a force-directed layout, so readers have to scan scattered
  circles to find vulnerabilities, techniques, and mitigations.
- Landing on one entity with a blank search box asks the reader to know what to expand before seeing any
  defensive takeaway.

A DevSecOps engineer or executive opening the graph wants an immediate answer to "am I exposed, what do I
fix first, and what evidence backs that link?" (`docs/competency-questions.md`, CQ1–CQ14).

## Decision

1. **Default `explore.html` to a structured left-to-right layered graph (`ActionGraph`, `site/actiongraph.js`).**
   Columns carry fixed causal meaning from left to right (for example: Context → Active Groups → Weak Points
   and CVEs → Techniques → Mitigations ranked by how many active threat paths they interrupt). Hovering or
   clicking any node highlights only its connected multi-hop paths across all columns, and the side panel
   summarises the concrete action together with clickable static claim provenance (`views/claims/`).
2. **Provide four one-click guided investigation playbooks tied to the competency questions:**
   - **Exposure Brief** (default, CQ1, CQ3, CQ6, CQ7, CQ11): Sector and Region → Groups → CVEs / Entry Points → Techniques → Mitigations.
   - **Vulnerability Blast Radius** (CQ1, CQ2, CQ5): Product / Category → CVE (with CVSS, EPSS, KEV patch window) → Groups & Campaigns → Exposed Sectors & Mitigations.
   - **AI Attack Surface** (CQ14): AI Roles (`weapon`, `unsanctioned-agent`, `target`, `surface`) → Techniques / Mechanisms → Sectors → Notable clickable incidents.
   - **Find Connection** (CQ8, CQ9): Ranked left-to-right shortest paths between two entities, seeded with preset pairs so visitors never face an empty input.
3. **Keep the free-form `d3-force` ego graph (`site/graphview.js`) behind a one-click "Free graph" toggle.**
   Analysts who want to pin, drag, and expand arbitrary neighbourhoods can switch modes at any time or jump
   from any node in the layered view straight into the free graph.
4. **Preserve the shared visual vocabulary (ADR 0037).** Family hues, glyphs, and line styles (solid for
   stated/attributed, dashed for claimed, dash-dot for inferred) stay identical across the dashboard, the
   layered graph, and the free graph.

## Consequences

- Opening `explore.html` immediately presents a prioritised defensive action strip and a readable causal
  chain instead of floating circles.
- Every link in both layered and free modes opens static claim provenance without touching the sleeping
  Hugging Face Space.
- Zero build step and zero new external libraries: `ActionGraph` is plain SVG and JavaScript.
