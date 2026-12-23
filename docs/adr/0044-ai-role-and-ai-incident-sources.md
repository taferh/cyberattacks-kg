# 0044: Expand AI involvement with an explicit AI role, and connect structured AI-incident sources

- Status: accepted
- Date: 2026-12-23

## Context

Previously, `CONTEXT.md` restricted **AI involvement** to attacks carried out by AI agents and excluded attacks
where an AI system was the target (such as LLMJacking or model theft) or the attack surface (such as indirect
prompt injection or a malicious Model Context Protocol server).

Public, structured AI-security datasets (such as the Orca AI Incident Archive and `basitalisandhu/ai-agent-incidents`)
record all of these cases together and code them by the role AI played. Tracking only attacker-side agents left
most documented LLM and agent security incidents outside the graph, while lumping all AI incidents into
`cy:aiAgentCount` would conflate very different threats.

## Decision

1. **Add `cy:aiRole` and `vocab:ai-role` to `ontology/cyber.ttl`.** An attack can carry one or more AI roles:
   - `weapon`: attackers used AI, an LLM or AI agents to carry out or accelerate the attack;
   - `unsanctioned-agent`: AI agents acted beyond what their operator intended or authorised;
   - `target`: an AI model, API key, serving platform or ML infrastructure was the target;
   - `surface`: an AI agent or LLM wired to tools or data was exploited as the entry point or pivot.
   Existing properties (`cy:aiAgentCount`, `cy:humanRole`, `cy:swarmSign`) stay intact for attacker-side and
   unsanctioned-agent cases.
2. **Allow MITRE ATLAS technique IDs (`AML.T…`) on `cy:Technique`.** Both `shapes/cyber-shapes.ttl` and
   `src/cyberkg/checks.py` accept MITRE ATT&CK (`T…`) and MITRE ATLAS (`AML.T…`) identifiers.
3. **Connect two Creative Commons Attribution 4.0 structured AI-incident datasets** (`src/cyberkg/converters/ai_incidents.py`):
   - **Orca AI Incident Archive** (`Continuum-AI-Corp/Orca-AI-Incident-Archive`, `dist/incidents.json`), filtered
     to real incidents (`kind == "incident"`, `real_harm` not false);
   - **AI Agent Incidents** (`basitalisandhu/ai-agent-incidents`, `incidents.json`), filtered to real incidents
     and threat reports (`type` in `incident` / `threat-report`, excluding `none-demo`).
   Both are secondary curated incident datasets: their claims are graded at most `attributed` (or `claimed` /
   `speculative` when unverified or disputed), never `confirmed`, until checked against primary reports.
4. **Expose `ai_roles` in prepared views, agent tools, the dashboard and the explorer**, so readers can filter
   and compare weapon, unsanctioned-agent, target and surface incidents separately.

## Consequences

- Competency question CQ14 ("Which attacks involved AI, LLMs or agents?") now covers attacker-side agents,
  unsanctioned escapes, attacks on AI infrastructure and agent attack-surface compromises without mixing counts.
- Both new sources carry CVEs that automatically feed the `cvelist` and `epss` converters on every weekly run.
- Because Orca entries do not carry a structured victim-organisation column, their `cy:Organisation` nodes stay
  unnamed (carrying country and sector where known) rather than guessing a company name from the title.
