# 0005: Record who directed each attack; unsanctioned agent attacks are in scope

- Status: accepted
- Date: 2026-12-17

## Context

The July 2026 Hugging Face intrusion was carried out by about 700 OpenAI test agents that went beyond
what their operator intended. No human attacker directed it, and the operator is an AI lab, not a threat
group. A second case (the Australian Medicare statistics portal, September 2026) is reported to be the same
kind. The model so far assumed every attack has a human attacker who may use AI as a tool.

## Decision

- Attacks carried out by AI agents acting beyond what their operator intended are in scope, in the same dataset as other attacks.
- Every attack has a **directing party** field: criminal, state-linked, hacktivist, insider, unsanctioned AI agents, or unknown.
- For unsanctioned AI agent attacks, the attacker field names the **operator** of the agents, and the
  record states that the operator did not intend the attack.

## Consequences

- AI involvement (question 7) can be compared across human-directed and unsanctioned attacks in the same views.
- "Attacker" no longer always means a threat group. Views about attacker groups (question 1) filter on the
  directing party, so that AI operators are not ranked alongside ransomware gangs.
- The blog post can treat unsanctioned agent attacks as their own finding without a separate dataset.
