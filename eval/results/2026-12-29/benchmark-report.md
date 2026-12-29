# Benchmark report: 26-question evaluation (2026-12-29 snapshot)

All runs evaluated the same frozen 26 questions in [questions.json](../../questions.json) against the frozen 2026-12-29 graph snapshot (51,139 attacks, 7,459 raw news articles dated 2002-01-01 to 2026-12-29, and 63,069 plain-text structured records for Setup 1b). No question wording or target entity changed after the first run (ADR 0014).

Every answer was hand-scored out of 2 for `correct`, `complete`, and `backed`, plus 0/1 for `grade_honest` on the three evidence questions (`q09`, `q20`, `q23`). Automated checks confirmed that cited claim IRIs, `count:<name>` identifiers, `"sparql"` markers, and document IDs exist.

## Full 12-series scoreboard

| Model | Setup | Correct | Complete | Backed | Evidence honest | Errors | Avg steps | Avg sec | Existing citations | Prompt tokens | Cache hit | Uncached cost | 0.25× cache-adjusted |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `gemini-3.5-flash-lite` | `1-ai-alone` | 17.3% (9/52) | 7.7% (4/52) | 34.6% (18/52) | 1/3 (33%) | 0/26 | 4.1 | 3.0 | 34/34 | *(legacy)* | – | $0.49* | $0.49* |
| *(no AI)* | `2-database-alone` | 42.3% (22/52) | 40.4% (21/52) | 53.8% (28/52) | 1/3 (33%) | 11/26 | 0.6 | 0.2 | 16/16 | 0 | – | $0.00 | $0.00 |
| `gemini-3.5-flash-lite` | `3a-graph-ark` | 48.1% (25/52) | 34.6% (18/52) | 59.6% (31/52) | 0/3 (0%) | 6/26 | 7.3 | 15.6 | 39/39 | *(legacy)* | – | *(incl. above)* | *(incl. above)* |
| `gemini-3.5-flash-lite` | `3b-graph-hybrid` | 50.0% (26/52) | 36.5% (19/52) | 59.6% (31/52) | 0/3 (0%) | 0/26 | 10.2 | 14.9 | 53/53 | *(legacy)* | – | $0.50* | $0.50* |
| `gemini-4-helium` | `1-ai-alone` | 23.1% (12/52) | 7.7% (4/52) | 46.2% (24/52) | 1/3 (33%) | 0/26 | 6.3 | 21.1 | 173/173 | 3,033,187 | 71% | $4.73 | $2.30 |
| `gemini-4-helium` | `1b-ai-alone-full` | 51.9% (27/52) | 36.5% (19/52) | 84.6% (44/52) | 2/3 (67%) | 0/26 | 7.3 | 31.8 | 456/456 | 5,243,071 | 77% | $8.18 | $3.65 |
| `gemini-4-helium` | `3a-graph-ark` | 76.9% (40/52) | 71.2% (37/52) | 90.4% (47/52) | 2/3 (67%) | 0/26 | 5.9 | 32.8 | 239/239 | 1,996,062 | 71% | $3.25 | $1.66 |
| `gemini-4-helium` | `3b-graph-hybrid` | 100.0% (52/52) | 94.2% (49/52) | 100.0% (52/52) | 3/3 (100%) | 0/26 | 6.9 | 26.6 | 228/228 | 1,400,463 | 62% | $2.49 | $1.50 |
| `gemini-4-helium` | `3c-graph-tog2` | 96.2% (50/52) | 96.2% (50/52) | 96.2% (50/52) | 3/3 (100%) | 1/26 | 7.3 | 28.7 | 233/233 | 1,687,323 | 66% | $2.94 | $1.69 |
| `gemini-4-helium` | `3b-noalias` | 86.5% (45/52) | 90.4% (47/52) | 96.2% (50/52) | 3/3 (100%) | 0/26 | 6.7 | 26.5 | 259/259 | 1,377,370 | 62% | $2.47 | $1.51 |
| `gemini-4-carbon` (low) | `1-ai-alone` | 23.1% (12/52) | 7.7% (4/52) | 44.2% (23/52) | 1/3 (33%) | 0/26 | 10.8 | 71.9 | 166/166 | 7,583,437 | 78% | $31.05 | $13.37 |
| `gemini-4-carbon` (low) | `3b-graph-hybrid` | 100.0% (52/52) | 98.1% (51/52) | 100.0% (52/52) | 3/3 (100%) | 0/26 | 10.4 | 88.5 | 494/494 | 3,852,536 | 72% | $17.54 | $9.19 |

*\*Legacy runs (`52524610725` and `52535606118`) recorded run-level uncached totals before per-setup and `cached_tokens` logging was added.*

Pricing assumptions (USD per 1M tokens, input / 0.25× cached input / output): `gemini-3.5-flash-lite` $0.30 / $0.075 / $2.50; `gemini-4-helium` $1.50 / $0.375 / $7.50; `gemini-4-carbon` $4.00 / $1.00 / $20.00. All `gemini-4-helium` and `gemini-4-carbon` 26-question runs used equal limits (`max_steps=12`, `max_calls_per_step=3`, `max_chars=10000`, `temperature=0`).

## Correctness by question type (`gemini-4-helium` 6-setup comparison)

| Type | `1-ai-alone` | `1b-ai-alone-full` | `2-database-alone` | `3a-graph-ark` | `3b-graph-hybrid` | `3c-graph-tog2` |
|---|---:|---:|---:|---:|---:|---:|
| `campaign` (n=3) | 50% | 83% | 17% | 100% | 100% | 100% |
| `count` (n=7) | 29% | 29% | 86% | 86% | 100% | 86% |
| `evidence` (n=3) | 17% | 33% | 33% | 50% | 100% | 100% |
| `lookup` (n=5) | 20% | 90% | 40% | 80% | 100% | 100% |
| `multi-hop` (n=7) | 7% | 43% | 7% | 64% | 100% | 100% |
| `trend` (n=1) | 50% | 50% | 100% | 100% | 100% | 100% |

## Five core findings

1. **Stronger models do not rescue raw-news text search.** Raising input token price 13.3× from `gemini-3.5-flash-lite` ($0.30/1M) to `gemini-4-carbon` ($4.00/1M) moved `1-ai-alone` from 17.3% to 23.1% correct — identical to `gemini-4-helium` (23.1%). On structured lookups, multi-hop joins, and dataset-wide counts, the underlying corpus lacks the cross-source links and aggregates.
2. **Giving text retrieval the exact same structured records still trails the graph and costs 2.4× more.** In `1b-ai-alone-full`, `gemini-4-helium` searched all 7,459 news articles plus 63,069 plain-text structured records. It reached 51.9% correct (36.5% complete) by excelling at single-entity lookups (`q01`, `q02`, `q03`, `q05`, `q08`), yet failed on counts, rankings, and joins (`q06`, `q07`, `q09`, `q11`, `q12`, `q15`, `q26`). It consumed 5,243,071 prompt tokens (3.7× more than `3b-graph-hybrid`'s 1,400,463) and $3.65 cache-adjusted (2.4× more than $1.50). In the unlimited-fan-out `gemini-4-carbon` calibration run (`runs/carbon-medium-preflight/`), `q22` alone used 2,664,755 prompt tokens ($10.84 uncached, returning 26 of 94 groups) on `1b-ai-alone-full` versus 181,892 prompt tokens ($0.86 uncached, exact 94/33/885/293 answer) on `3b-graph-hybrid` — a 14.6× prompt-token gap and 12.5× cost gap.
3. **Fixed queries hit a structural ceiling.** Setup `2-database-alone` answered 15 of 26 questions with fixed parameterised queries (42.3% correct, 40.4% complete), returning `no fixed query` on the other 11 (42%). Adding new views handles known questions, not novel intersections.
4. **Navigation interface and model capability interact sharply.** On `gemini-3.5-flash-lite`, adding read-only SPARQL (`3b`) gave only +1.9 points over pure 1-hop navigation (`3a`: 48.1% → 50.0%) because the small model wrote broken SPARQL queries. On `gemini-4-helium`, pure graph walking (`3a`) topped out at 76.9% because it could not run filtered set joins (`q06`, `q21`, `q23`, `q24`), whereas hybrid navigation with schema lookup, shortest-path connect, and read-only SPARQL (`3b`) reached 100.0% correct (94.2% complete). Adding raw article search in `3c-graph-tog2` matched `3b` on all 25 JSON-valid answers and reached 96.2% overall because `q12` lacked a JSON wrapper.
5. **Removing ontology aliases directly breaks entity resolution and answers (ADR 0018).** Stripping `cy:alias` and `cy:rebrandOf` removed 17,316 lines and 1,924 claims before merge and load (`runs/helium-noalias/`). Folded attacker groups fell from 263 to 153 (-41.8%), folded attacks fell from 6,580 to 6,492 (-88), the merge review queue rose from 1,304 to 1,366 (+62), and inferred `group-exploits-cve` claims dropped from 9,388 to 9,236 (-152). Accuracy fell from 100.0% to 86.5% (-13.5 points), degrading seven questions:
   - `q01` (2→0): all 14 MITRE ATT&CK aliases vanished from `APT29` (`G0016`).
   - `q10` (2→1): 9 of 11 `suspectedState` groups targeting Germany found instead of 11.
   - `q11` (1, complete 2): 2023–2026 totals drifted upward (+57 in 2023, +26 in 2024, +3 in 2025, +2 in 2026) from unmerged attacks.
   - `q13` (2, complete 1): `thegentlemen` (1,249) split from `G1058`, shifting totals.
   - `q18` (1, complete 2): Cl0p's MOVEit campaign fractured from 132 attacks into `98 (cl0p) + 33 (CLOP)`, producing 9 clusters instead of 7.
   - `q22` (1, complete 2): 96 healthcare groups instead of 94, and 290 techniques instead of 293.
   - `q26` (1, complete 1): `PsExec` disappeared from the 4-group 2026 overlap because `thegentlemen` failed to merge with MITRE `G1058`.

## Where Setup 3 did not win or hit limits

- **`q12` on `3c-graph-tog2` (`gemini-4-helium`)**: returned the exact figures (526 healthcare, 18 technology, 17 government, 15 finance, 9 legal-professional) in plain prose without a JSON wrapper; scored 0 strictly per ADR 0014.
- **`q23` on `3b-graph-hybrid` (`gemini-4-helium` and `gemini-4-carbon`)**: both confirmed 129 US healthcare pairs out of 147 `laterReportedAs` pairs, yet hit the 12-step limit before outputting the full 49-group breakdown (`complete=1`). `3c-graph-tog2` completed all 49 groups on the same limit.
- **`q24` on `3b-graph-hybrid` (`gemini-4-helium`)**: identified all 32 critical, CISA-automatable CVEs, yet output truncation cut the full listing (`complete=1`). `3c-graph-tog2` and `ca_3b` returned the full list.
- **`q10` on `3b-graph-hybrid` (`gemini-4-helium`)**: listed all 11 `suspectedState` groups targeting Germany but omitted the 8 additional attack-level `directedBy state-linked` groups (`complete=1`).
- **`q19` narrative breadth**: `1b-ai-alone-full` produced rich incident descriptions citing multiple named 2026 AI-agent reports directly from structured records and news (`2/2/2`), matching `3b` and `3c`.
- **Single-entity lookups (`q01`, `q02`, `q08`)**: `1b-ai-alone-full` matched `3b` and `3c` at `2/2/2` whenever one BM25 document held the full answer.

## Reproducibility

- Primary 6-setup comparison (`gemini-4-helium`): `answers.jsonl`, `scores.json`, `meta.json`, `results.md` (GitHub Actions runs `52557409850` and `52560508920`).
- Additional runs under `runs/`: `flash-lite-ark/` (`52524610725`), `flash-lite-hybrid/` (`52535606118`), `helium-noalias/` (`52563400309`), `carbon-low-scaling/` (`52565227702`), and `carbon-medium-preflight/` (`52547961574`).
- Ground truth and corpus stats: `ground-truth.json`, `corpus-stats.json`.
- Manual extraction and merge audit: [audit.md](audit.md).
