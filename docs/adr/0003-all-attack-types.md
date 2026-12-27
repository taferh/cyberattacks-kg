# 0003: All types of attack are in scope

- Status: accepted
- Date: 2026-12-17

## Context

Starting with ransomware and data extortion was proposed, because public leak-site trackers give a
consistent global record of it from 2020. The operator chose to cover every type of attack from the start.

## Decision

All types of cyberattack are in scope, including ransomware and extortion, data breaches, DDoS,
business email compromise, supply-chain compromise, espionage, defacement and wipers.

## Consequences

- No single source covers every type. The data has to combine sources that differ by type: leak-site
  trackers for extortion, breach notifications and breach indexes for data breaches, and news,
  advisories and vendor reports for the rest. News and disclosures become the main common source,
  and extracting structured fields from free text becomes a core part of the system.
- Each attack needs an attack type from a fixed classification scheme, and one attack can have more
  than one type (for example a breach followed by extortion).
- Reporting rates differ by orders of magnitude between types. Counts must not be compared across
  types as if they measured the same thing, on the dashboard or in the blog post.
- The fields that matter differ by type (a ransom amount, a DDoS size, a number of leaked records).
  The data model needs a common core plus type-specific fields.
