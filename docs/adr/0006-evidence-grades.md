# 0006: Grade the evidence for each claim

- Status: accepted (proposed in the grilling session as option B; the operator raised no objection)
- Date: 2026-12-17

## Context

Public reporting mixes confirmed facts with vendor marketing and speculation, especially about AI.
For AI agent swarms, a strict rule (statements only) records very few cases and a loose rule (any mention)
records mostly noise. One reported swarm case (PaperCut, August 2026) rests on a single news outlet.

## Decision

Each claim about an attack (attacker, entry point, AI involvement and so on) carries an evidence grade:

- **Confirmed**: stated by the victim, the AI provider or operator, a forensic investigator or a government agency.
- **Attributed**: a credible threat-intelligence report says so and gives reasons.
- **Claimed**: a news report or the attackers themselves say so, without supporting detail.
- **Speculative**: only suspected.

An attack is recorded as an AI agent swarm attack when it is confirmed, or when it is attributed and the
report describes at least one of the swarm signs listed in CONTEXT.md. Each such attack lists the signs it showed.

The dashboard shows confirmed claims by default and lets readers include the lower grades. (Default changed to "claimed or better" by ADR 0038.)

## Consequences

- Every claim must keep a link to the source it came from.
- A single attack can hold conflicting claims from different sources, each with its own grade.
