# Comparison results

Answers: `eval/results/2026-12-29/runs/flash-lite-ark/answers.jsonl`. Scores out of the maximum, by hand.

| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |
|---|---|---|---|---|---|---|---|---|
| 1-ai-alone | 17% (n=26) | 8% (n=26) | 35% (n=26) | 33% (n=3) | 0/26 | 4.1 | 3.0 | 34/34 |
| 2-database-alone | 42% (n=26) | 40% (n=26) | 54% (n=26) | 33% (n=3) | 11/26 | 0.6 | 0.3 | 16/16 |
| 3-graph-plus-ai | 48% (n=26) | 35% (n=26) | 60% (n=26) | 0% (n=3) | 6/26 | 7.3 | 15.6 | 39/39 |

## Correct, by question type

| Type | 1-ai-alone | 2-database-alone | 3-graph-plus-ai |
|---|---|---|---|
| campaign | 17% (n=3) | 17% (n=3) | 33% (n=3) |
| count | 21% (n=7) | 86% (n=7) | 79% (n=7) |
| evidence | 17% (n=3) | 33% (n=3) | 33% (n=3) |
| lookup | 20% (n=5) | 40% (n=5) | 50% (n=5) |
| multi-hop | 7% (n=7) | 7% (n=7) | 36% (n=7) |
| trend | 50% (n=1) | 100% (n=1) | 0% (n=1) |

## Where setup 3 did not win

- q01: 1-ai-alone 0/0; 2-database-alone 1/2; 3-graph-plus-ai 1/1
- q02: 1-ai-alone 0/0; 2-database-alone 2/2; 3-graph-plus-ai 2/1
- q04: 1-ai-alone 0/0; 2-database-alone 1/0; 3-graph-plus-ai 0/0
- q10: 1-ai-alone 1/0; 2-database-alone 0/0; 3-graph-plus-ai 0/0
- q11: 1-ai-alone 0/0; 2-database-alone 2/2; 3-graph-plus-ai 2/1
- q13: 1-ai-alone 1/0; 2-database-alone 2/2; 3-graph-plus-ai 0/0
- q16: 1-ai-alone 1/0; 2-database-alone 2/2; 3-graph-plus-ai 1/1
- q18: 1-ai-alone 0/0; 2-database-alone 1/1; 3-graph-plus-ai 1/0
- q19: 1-ai-alone 1/1; 2-database-alone 0/0; 3-graph-plus-ai 1/0
- q20: 1-ai-alone 1/1; 2-database-alone 0/0; 3-graph-plus-ai 0/0
