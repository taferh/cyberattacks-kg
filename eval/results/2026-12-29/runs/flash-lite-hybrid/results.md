# Comparison results

Answers: `eval/results/2026-12-29/runs/flash-lite-hybrid/answers.jsonl`. Scores out of the maximum, by hand.

| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |
|---|---|---|---|---|---|---|---|---|
| 2-database-alone | 42% (n=26) | 40% (n=26) | 54% (n=26) | 33% (n=3) | 11/26 | 0.6 | 0.2 | 16/16 |
| 3-graph-plus-ai | 50% (n=26) | 37% (n=26) | 60% (n=26) | 0% (n=3) | 0/26 | 10.2 | 14.9 | 53/53 |

## Correct, by question type

| Type | 2-database-alone | 3-graph-plus-ai |
|---|---|---|
| campaign | 17% (n=3) | 67% (n=3) |
| count | 86% (n=7) | 86% (n=7) |
| evidence | 33% (n=3) | 33% (n=3) |
| lookup | 40% (n=5) | 50% (n=5) |
| multi-hop | 7% (n=7) | 21% (n=7) |
| trend | 100% (n=1) | 0% (n=1) |

## Where setup 3 did not win

- q01: 2-database-alone 1/2; 3-graph-plus-ai 1/1
- q02: 2-database-alone 2/2; 3-graph-plus-ai 1/1
- q04: 2-database-alone 1/0; 3-graph-plus-ai 0/0
- q07: 2-database-alone 1/1; 3-graph-plus-ai 0/0
- q09: 2-database-alone 2/1; 3-graph-plus-ai 0/0
- q13: 2-database-alone 2/2; 3-graph-plus-ai 0/0
- q18: 2-database-alone 1/1; 3-graph-plus-ai 1/0
