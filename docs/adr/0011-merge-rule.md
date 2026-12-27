# 0011: When two reports describe the same attack

- Status: accepted
- Date: 2026-12-18

## Context

Attacks are the unit the dashboard counts, and claims from all sources about one intrusion attach to one
attack (ADR 0007). Missed merges count an attack twice; wrong merges hide repeat victims.

## Decision

Claims from two sources are merged onto the same attack only when all three hold:

1. **Same victim**: both resolve to the same organisation record. Organisations are matched primarily by
   web domain and secondarily by name and country. A victim is recorded at the level the source names it
   (for example a subsidiary) and linked to its parent organisation.
2. **Close in time**: their attack, discovery or disclosure dates fall within 60 days of each other.
3. **No conflict**: they do not contradict each other, for example by naming different attacker groups
   with no known rebrand or affiliate link between them.

Matches that meet some but not all conditions are not merged automatically. They go to a **review queue**.
Every merge is reversible: claims keep their link to their source, and an attack is a grouping of claims.

## Consequences

- An organisation register (domain, names, country, parent) is needed before merging can work.
- The same organisation hit twice more than 60 days apart is two attacks.
- Counts can be shown at subsidiary level or rolled up to the parent.
- The v1 accuracy check (ADR 0009) measures wrong and missed merges against this rule.
