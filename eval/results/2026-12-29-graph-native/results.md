# Comparison results

Answers: `eval/results/2026-12-29-graph-native/answers.jsonl`. Scores out of the maximum, by hand.

| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |
|---|---|---|---|---|---|---|---|---|
| 1b-ai-alone-full | 56% (n=9) | 50% (n=9) | 78% (n=9) | 0% (n=3) | 0/9 | 8.3 | 34.8 | 147/147 |
| 2-database-alone | 17% (n=9) | 17% (n=9) | 33% (n=9) | 0% (n=3) | 6/9 | 0.3 | 0.0 | 3/3 |
| 3a-graph-ark | 44% (n=9) | 33% (n=9) | 67% (n=9) | 0% (n=3) | 0/9 | 7.6 | 35.0 | 40/40 |
| 3b-graph-hybrid | 100% (n=9) | 100% (n=9) | 100% (n=9) | 100% (n=3) | 0/9 | 6.2 | 26.5 | 80/82 |

## Correct, by question type

| Type | 1b-ai-alone-full | 2-database-alone | 3a-graph-ark | 3b-graph-hybrid |
|---|---|---|---|---|
| ontology-evolution | 50% (n=3) | 33% (n=3) | 50% (n=3) | 100% (n=3) |
| provenance-conflict | 33% (n=3) | 17% (n=3) | 17% (n=3) | 100% (n=3) |
| unknown-hop-path | 83% (n=3) | 0% (n=3) | 67% (n=3) | 100% (n=3) |

## Where setup 3 did not win

- none
