# Manual extraction and merge audit (2026-12-29 snapshot)

This file records the manual quality audit run on the frozen 2026-12-29 graph snapshot (GitHub Actions run `52524610725`, `seed=42`, ADR 0030). Full copyrighted news article texts are never stored in this repository or in public GitHub Actions artifacts (ADR 0023); they are kept only in the private dataset for verification. No `.onion` addresses or individual persons are included.

## Sample design

- **News extraction sample (`audit-news-30`)**: simple random sample (`seed=42`) of 30 extracted news attacks drawn from 6,015 eligible news attacks (99 skipped by privacy rules). All 30 matched their stored source article across 8 languages.
- **Merge sample (`audit-merges-30`)**: simple random sample (`seed=42`) drawn from:
  - 2,857 merged attack clusters (2,826 eligible, 31 skipped for privacy): 30 sampled.
  - 2,314 merged organisation clusters (2,298 eligible, 16 skipped for privacy): 15 sampled.
  - 253 merged attacker-group clusters (224 eligible, 29 skipped for privacy): 10 sampled.
- **Review queue**: 1,301 ambiguous candidate pairs were held out for manual review instead of merging automatically (`1,217` attack, `47` organisation, `37` group).

## Audit results

| Check | Sample | Result | Notes |
|---|---:|---|---|
| Real cyberattack (news) | 30 attacks | 30/30 (100%) | Zero non-attack articles in sample. |
| Claim-level precision (news) | 176 claims | 159/176 (90.3%) | 20 of 30 attacks had zero errors; 17 errors sat across 10 attacks. |
| Attack merges | 30 clusters | 30/30 clean (0% false merge) | Dates within 60 days, matching organisation, no group conflict. |
| Attacker-group merges | 10 clusters | 10/10 clean (0% false merge) | Canonical names and MITRE IDs matched cleanly. |
| Organisation merges | 15 clusters | 13/15 clean, 1 false merge, 1 questionable | `eGOV` (no country) falsely merged into `egov.sc` (Seychelles); 3-letter acronym `KWS` merged into `kwsmfg.com` (questionable). |

## Four concrete bugs surfaced by the audit

Because every claim records its source, quote, and extraction rule, inspecting the sample and outlier queries uncovered four specific defects:

1. **Non-Latin organisation slug collision.** `ns.slug()` strips non-ASCII characters and falls back to `"x"`, so unrelated Chinese-named US victims collapse onto `org/name/x--us`.
2. **Misclassified crypto theft in `cy:ransomDemandedUSD`.** Queries for largest ransom demand surfaced the October 2026 Binance $6.36 billion cryptocurrency theft stored in `cy:ransomDemandedUSD` (and linked in one Chinese news article to a mis-extracted victim string, `Км Профиль`, across multiple sectors).
3. **Customer and outage user counts extracted as `recordsLeaked`.** On two US finance articles (Fidelity `1.7M` and Principal `10M`), total customer or locked-out user counts were extracted into `cy:recordsLeaked`.
4. **Date and quote-support errors.** One Italian article from December 2026 was extracted with attack date `2025-12-10`, and three claims attached a verbatim article quote that did not actually support the extracted field.

## Why these bugs were left unpatched during the benchmark

The 2026-12-29 graph snapshot was kept strictly frozen across all eight benchmark runs and this audit so every setup and model is measured on identical data. All four bugs and the `eGOV` generic-name merge guard are queued for the next pipeline release.
