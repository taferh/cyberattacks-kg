# 0002: Global scope, all sectors, since 2020

- Status: accepted (the type of attack is still open)
- Date: 2026-12-17

## Context

A narrow scope (one region, since 2024) was proposed so that each attack could be checked by hand.
The operator chose a wide scope instead.

## Decision

- Region: global.
- Sector: all sectors, recorded as a field on each attack.
- Time window: attacks reported from 1 January 2020 onwards.

## Consequences

- Volume is far beyond hand curation: ransomware leak sites alone have posted victims on the order of
  tens of thousands since 2020. Collecting, deduplicating and classifying attacks must be automated,
  and hand review becomes sampling and correction, not a check of every record.
- Sources come in many languages and from many countries, so extraction must cope with non-English text.
- Reporting is uneven: some countries and sectors disclose far more than others. The dashboard and the
  blog post must not present reporting volume as attack volume.
- Data before roughly 2021 is thinner, because fewer trackers existed. Trends that start in 2020 need that caveat.
