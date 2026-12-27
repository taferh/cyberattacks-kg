# 0010: Attack type describes what the attack did to the victim

- Status: accepted
- Date: 2026-12-18

## Context

The list of types in ADR 0003 mixed what happened to the victim (ransomware, DDoS), how the attacker got in
(supply chain) and why (espionage). How and who already have their own fields: entry point, technique and
directing party. Existing schemes were considered: VERIS is too detailed for public sources, and the
Reference Security Incident Taxonomy used by European CERTs is too coarse for the questions in ADR 0004.

## Decision

Attack type records only what the attack did to the victim, from this project's own list.
An attack can have several types.

| Attack type | What happened to the victim |
|---|---|
| Encryption | Systems were locked or encrypted for ransom |
| Data theft | Data was taken, with or without extortion |
| Extortion | Payment was demanded under threat, with or without encryption |
| Disruption | Service was knocked offline, for example by DDoS |
| Destruction | Data or systems were wiped or damaged, with no ransom |
| Fraud | Money or goods were diverted, for example through business email compromise |
| Espionage access | The attacker kept hidden, long-term access to collect information |
| Defacement | Public content was altered |
| Unknown | Not reported |

A mapping to the Reference Security Incident Taxonomy may be added for exchanging data.

## Consequences

- "Supply chain" is recorded as an entry point (compromised supplier), not an attack type.
- "Espionage" is split: the attack type "espionage access" and, where known, the directing party "state-linked".
- A typical ransomware attack is recorded as encryption + data theft + extortion.
- Counts by attack type add up to more than the number of attacks; views must say so.
