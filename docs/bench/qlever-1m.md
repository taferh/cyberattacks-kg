# QLever load and query test at 1 million claims (ADR 0020)

Date: 2026-12-18. Raw numbers: `qlever-1m.json`. Reproduce with `bench/qlever_bench.py` (commands below).

## Result

**Passed.** One named graph per claim works in QLever at 1 million claims. Every whole-graph check
and every setup 3 tool query ran in under 0.8 s on a cold cache, and most in under 0.1 s.
The fallback in ADR 0020 (claim nodes for plain fields) is not needed.

## Setup

- Data: synthetic (`cyberkg.synth`, seed 7), with the shape expected of the real graph:
  1,000,018 claims, 40,935 attacks, 37,499 organisations and 320 attacker groups. Activity is Zipf-skewed:
  the busiest group has 8,358 attacks and the median group 31. There are 1–6 news sources per attack, plus
  leak-site listings.
- File: 10.4M lines of N-Triples 1.2 (2.2 GB).
- N-Quads: 1.0M claim graphs, 7.9M provenance quads, 0.5M entity quads and the ontology graph (2.5 GB).
- Machine: cloud container, 4 vCPU, 15 GB RAM, no GPU.
- QLever: image `adfreiburg/qlever` (server 173d20c), built 2026-12-18.
- Server settings: 6 GB for queries, 4 GB of cache.

| Step | Time |
|---|---|
| Generate 1M claims (Python) | 64 s |
| N-Triples 1.2 → N-Quads (`cyberkg nquads`, two passes) | 4 min 15 s |
| QLever index build, including text index | 33 s → 208 MB on disk |

## Default graph semantics (pinned)

A query without `GRAPH` reads the **de-duplicated union** of all named graphs. The test:
- `?a cy:victim ?v` returns 40,935 rows, equal to the number of distinct attacks.
- `GRAPH ?c { ?a cy:victim ?v }` returns 123,614 rows: the same fact, once per source that states it.

So fact queries need no `GRAPH`. Counting facts still uses `COUNT(DISTINCT …)` as a safeguard.

## Whole-graph checks (SPARQL, `cyberkg check`)

There are 16 checks; all passed with 0 violations.

| Speed | Cold | Warm |
|---|---|---|
| Slowest | 0.8 s (`claim-source`) | — |
| Total, all 16 | 2.8 s | ≈ 0.3 s |

## Setup 3 tools (ADR 0018)

All times are in ms, measured in the client (HTTP and post-processing included). "Cold" means the cache was cleared first.

| Call | Cold | Warm | Rows |
|---|---|---|---|
| search: group name | 669 | 4 | 1 |
| search: organisation word | 723 | 5 | 10 |
| search: two words, typed Organisation | 565 | 14 | 10 |
| neighbours: organisation | 95 | 19 | 18 |
| neighbours: median group, type Attack | 98 | 17 | 25 |
| neighbours: busiest group, type Attack | 385 | 227 | 25 |
| neighbours: busiest group, type Attack, query "clinic" | 328 | 51 | 25 |
| neighbours: busiest group, everything | 489 | 311 | 25 |
| neighbours: technique, type Attack | 113 | 24 | 25 |
| count: attacks per year | 16 | 2 | 7 |
| count: attacks per year, confirmed or attributed only | 83 | 5 | 7 |
| count: attacks per sector, 2024 | 27 | 5 | 18 |
| count: top groups in healthcare | 53 | 4 | 10 |
| count: techniques of the busiest group | 16 | 3 | 15 |
| count: attacks per type | 17 | 3 | 8 |
| count: attacks per country, 2023–2025 | 26 | 4 | 15 |
| count: most exploited vulnerabilities | 11 | 5 | 15 |

## SHACL compared with SPARQL checks

| | 5,000 claims | 20,000 claims | 1,000,000 claims |
|---|---|---|---|
| pySHACL, whole graph | 37 s | 160 s | not run (hours) |
| pySHACL, sample of 100 claim subjects | 12 s | 12 s | ~12 s (size-independent) |
| Same rules as SPARQL, in rdflib | 27 s | 376 s | not run |
| Same rules as SPARQL, in QLever | — | — | 2.8 s cold |

The rules themselves are cheap: what costs is the engine. rdflib (and pySHACL, which uses it) does not scale
past tens of thousands of claims, while QLever checks the full million in seconds. Hence ADR 0031:
- SHACL on each converter's output and on a random sample of the full graph;
- SPARQL checks on the full graph in QLever.

## Findings to act on

1. **The busiest node needs a summarised neighbourhood.** The full neighbourhood of the top group is 25,505
   rows, which takes 0.8 s but is far too much for an agent. `neighbours` caps the rows at 5,000, so without
   `type` or `query`, a busy node returns an arbitrary subset. Fix for the agent day: return totals per
   predicate and class with the top facts, and tell the agent to narrow with `type` or `query`.
2. **Search uses a regex, not the text index.** It is 0.6–0.7 s cold. That is acceptable, but QLever's text
   index (built here with `-W`) should bring it down. Worth trying when the agent tools are finished.
3. **The SHACL SPARQL constraint can't use escaped prefixed names.** rdflib keeps the `\/` in names like
   `vocab:evidence-grade\/confirmed`, so the rule never matched. Full IRIs are used instead (fixed).

## Reproduce

```sh
.venv/bin/python -c "from cyberkg.synth import generate; generate(open('/data/synth-1m.nt','w'))"
.venv/bin/python -m cyberkg nquads /data/synth-1m.nt --out /data/synth-1m.nq
scripts/qlever.sh index /data synth /data/synth-1m.nq
QLEVER_TOKEN=secret scripts/qlever.sh serve /data synth
.venv/bin/python -m cyberkg check --endpoint http://localhost:7001
.venv/bin/python bench/qlever_bench.py --token secret --out docs/bench/qlever-1m.json
```
