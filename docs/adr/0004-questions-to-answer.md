# 0004: The questions the project must answer

- Status: accepted
- Date: 2026-12-17

## Context

"Link and classify attacks to gain insight" does not say which metadata to collect. With a global,
all-type scope since 2020 (ADR 0002, ADR 0003), only metadata that some question needs is worth
collecting, cleaning and linking.

## Decision

The dashboard and the blog post must answer these questions:

1. Which attacker groups hit which sectors and countries, and how does that change over time?
2. Which vulnerabilities (CVEs) and entry points led to the most attacks, and how fast were they exploited after disclosure?
3. Which attacks belong to the same campaign (a shared supplier, product, vulnerability or group within a short period)?
4. Which attacker techniques (MITRE ATT&CK) are most common for each type of attack?
5. What is the impact of attacks by type and sector (downtime, records leaked, ransom, cost)?
6. How long does it take from an attack to its public disclosure, and how does that vary by country and regulation?
7. Was AI involved in the attack, and if so, was it working autonomously or with a human in the loop?

## Consequences

- Each question adds fields to the attack record; see CONTEXT.md for the terms.
- Impact (5) and AI involvement (7) are rarely and unreliably reported. Their fields must allow
  "unknown" and record how strong the evidence is, and the dashboard must show how much is unknown
  instead of hiding it.
- Questions 2 and 6 depend on dates being recorded separately: the date of the attack, of its discovery
  and of its disclosure, and the date a vulnerability was made public.
