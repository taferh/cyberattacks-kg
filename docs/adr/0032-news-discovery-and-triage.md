# 0032: News discovery from GDELT files, with title triage before fetching

- Status: accepted
- Date: 2026-12-19

## Context

ADR 0023 finds news through GDELT. GDELT's API hosts are not reachable from every environment, and its
full-text search only covers recent months. The raw Global Knowledge Graph (GKG) files, every 15 minutes since
2015 in English and machine-translated from 65 languages, are also served from GDELT's public cloud bucket.

GDELT's CYBER_ATTACK theme has good recall but poor precision. A real 6-hour sample (2026-12-18/19) gave
313 candidate stories after collapsing syndicated copies, about 1,250 a day. Many were explainers, market news,
policy or funding announcements.

## Decision

- **Discovery** reads the GKG files (English and translated) from `storage.googleapis.com/data.gdeltproject.org`.
  It keeps a story if its title uses cyberattack words, or if GDELT tags it with at least four cyber themes.
  Copies with the same title on the same day are collapsed, and their URLs are kept as fallbacks for fetching.
- **Triage** comes next. The extraction model reads titles in batches of 40 and drops obvious non-incidents.
  When unsure, it keeps the story. This happens before any article is fetched, so fetching and full extraction
  are spent only on likely incident reports.
- A cheap keyword gate runs before each extraction as a last filter.

## Consequences

- Recall is bounded by GDELT's themes and the title rule. The accuracy check (ADR 0009) samples dropped
  stories too, to measure what triage misses.
- The backfill reads about 35,000 GKG file pairs a year. At the rate measured here (6 hours of files in 15 s),
  2024–2026 takes a few hours of download in a job.
