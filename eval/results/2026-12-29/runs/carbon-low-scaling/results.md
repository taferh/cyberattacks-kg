# Comparison results

Answers: `eval/results/2026-12-29/runs/carbon-low-scaling/answers.jsonl`. Scores out of the maximum, by hand.

| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |
|---|---|---|---|---|---|---|---|---|
| 1-ai-alone | 23% (n=26) | 8% (n=26) | 44% (n=26) | 33% (n=3) | 0/26 | 10.8 | 71.9 | 166/166 |
| 3b-graph-hybrid | 100% (n=26) | 98% (n=26) | 100% (n=26) | 100% (n=3) | 0/26 | 10.4 | 88.5 | 494/494 |

## Correct, by question type

| Type | 1-ai-alone | 3b-graph-hybrid |
|---|---|---|
| campaign | 50% (n=3) | 100% (n=3) |
| count | 29% (n=7) | 100% (n=7) |
| evidence | 17% (n=3) | 100% (n=3) |
| lookup | 20% (n=5) | 100% (n=5) |
| multi-hop | 7% (n=7) | 100% (n=7) |
| trend | 50% (n=1) | 100% (n=1) |

## Where setup 3 did not win

- none
