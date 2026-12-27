# 0013: The blog post argues that a knowledge graph combined with AI adds value

- Status: accepted (how the value is shown is still open)
- Date: 2026-12-18

## Context

The blog post is written from the v1 dashboard (ADR 0008, ADR 0009). The operator wants it to argue a
point beyond the findings themselves.

## Decision

The blog post's thesis is that an ontology / knowledge graph combined with AI gives more insight into
cyberattacks than AI alone or a plain database alone.

## Consequences

- The data model (source, claim, attack, campaign, organisation, attacker group, vulnerability, technique)
  should be expressed as an explicit ontology and stored as a knowledge graph, not only as tables.
- The thesis needs a baseline and a measurement, or it is only an assertion. Open: what it is compared against and how.
- Open: whether to build on an existing ontology for this domain (for example STIX 2.1, in which MITRE ATT&CK
  is published) or define the project's own.
