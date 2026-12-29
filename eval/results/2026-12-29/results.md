# Comparison results

Answers: `eval/results/2026-12-29/answers.jsonl`. Scores out of the maximum, by hand.

| Setup | Correct | Complete | Backed by a source | States evidence strength | No answer or error | Avg. tool calls | Avg. seconds | Citations that exist |
|---|---|---|---|---|---|---|---|---|
| 1-ai-alone | 23% (n=26) | 8% (n=26) | 46% (n=26) | 33% (n=3) | 0/26 | 6.3 | 21.1 | 173/173 |
| 1b-ai-alone-full | 52% (n=26) | 37% (n=26) | 85% (n=26) | 67% (n=3) | 0/26 | 7.3 | 31.8 | 456/456 |
| 2-database-alone | 42% (n=26) | 40% (n=26) | 54% (n=26) | 33% (n=3) | 11/26 | 0.6 | 0.2 | 16/16 |
| 3a-graph-ark | 77% (n=26) | 71% (n=26) | 90% (n=26) | 67% (n=3) | 0/26 | 5.9 | 32.8 | 239/239 |
| 3b-graph-hybrid | 100% (n=26) | 94% (n=26) | 100% (n=26) | 100% (n=3) | 0/26 | 6.9 | 26.6 | 228/228 |
| 3c-graph-tog2 | 96% (n=26) | 96% (n=26) | 96% (n=26) | 100% (n=3) | 1/26 | 7.3 | 28.7 | 233/233 |

## Correct, by question type

| Type | 1-ai-alone | 1b-ai-alone-full | 2-database-alone | 3a-graph-ark | 3b-graph-hybrid | 3c-graph-tog2 |
|---|---|---|---|---|---|---|
| campaign | 50% (n=3) | 83% (n=3) | 17% (n=3) | 100% (n=3) | 100% (n=3) | 100% (n=3) |
| count | 29% (n=7) | 29% (n=7) | 86% (n=7) | 86% (n=7) | 100% (n=7) | 86% (n=7) |
| evidence | 17% (n=3) | 33% (n=3) | 33% (n=3) | 50% (n=3) | 100% (n=3) | 100% (n=3) |
| lookup | 20% (n=5) | 90% (n=5) | 40% (n=5) | 80% (n=5) | 100% (n=5) | 100% (n=5) |
| multi-hop | 7% (n=7) | 43% (n=7) | 7% (n=7) | 64% (n=7) | 100% (n=7) | 100% (n=7) |
| trend | 50% (n=1) | 50% (n=1) | 100% (n=1) | 100% (n=1) | 100% (n=1) | 100% (n=1) |

## Where setup 3 did not win

- q12: 1-ai-alone 0/0; 1b-ai-alone-full 0/0; 2-database-alone 2/2; 3a-graph-ark 2/2; 3b-graph-hybrid 2/2; 3c-graph-tog2 0/0 (Returned exact counts in plain prose without JSON wrapper; scored 0 strictly per ADR 0014.)
