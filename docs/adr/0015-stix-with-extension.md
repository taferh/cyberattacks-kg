# 0015: STIX 2.1 as the core ontology, with a documented extension

- Status: accepted
- Date: 2026-12-18

## Context

The blog thesis needs an explicit ontology (ADR 0013). STIX 2.1 is the main standard for exchanging threat
intelligence, and MITRE publishes ATT&CK in it. It covers attacker groups, campaigns, techniques,
vulnerabilities, organisations and sources, but its `incident` object is only a placeholder, and it has no
type for claims with quotes and evidence grades, directing party, AI involvement or attack type.

## Decision

- The ontology is STIX 2.1, using its standard objects wherever they fit:
  attacker group → `intrusion-set` / `threat-actor`, campaign → `campaign`, technique → `attack-pattern`,
  vulnerability → `vulnerability`, organisation → `identity`, source → `report`.
- A documented STIX 2.1 extension (an extension definition) adds what the standard lacks:
  a full **attack** (extending `incident`), **claim** (quote, evidence grade, model and prompt version),
  **directing party**, **AI involvement** (agent count, human role, swarm signs) and **attack type**.
- STIX is used for the ontology and for import and export. Queries run against a graph database loaded
  from it (choice still open).

## Consequences

- MITRE ATT&CK and vulnerability data can be imported as they are published.
- Other analysts can load the data into their own STIX tools; the extension must be published with it.
- The AI involvement extension may be worth proposing to the STIX community on its own.
- STIX JSON is verbose; a mapping from STIX to the graph database must be maintained.
