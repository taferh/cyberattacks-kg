# 0026: Models are chosen by benchmark, starting from low-cost candidates

- Status: accepted (the benchmark design is still open)
- Date: 2026-12-18

## Context

Running the largest commercial model on every article was too expensive. Smaller and open-weight models can
extract claims, and the quote check (ADR 0012) rejects invented claims whichever model wrote them, but no
public benchmark settles which small model extracts best for this schema.

## Decision

- The model is configuration, never hard-coded, and each claim records the model and prompt version (ADR 0012).
- Candidates for **extraction**: gpt-oss-20b (local GPU, no cost per token), gpt-oss-120b (hosted open-weight),
  and Claude Haiku 5.5 as a commercial reference. Other low-cost models may be added.
- Candidates for **flagged cases and the setup 1 and setup 3 agents**: Qwen3.5-397B-A17B and DeepSeek-V4-Pro
  (hosted open-weight). Setups 1 and 3 always use the same model (ADR 0014).
- The models are chosen by benchmarking the candidates on this project's own data before the backfill runs.
- Working defaults until the benchmark: gpt-oss-20b locally for the backfill, gpt-oss-120b hosted for weekly
  runs, Qwen3.5-397B-A17B for flagged cases and both agent setups.

## Consequences

- Expected model spend for the whole project is under about USD 100, most of it the three-setup comparison.
- The benchmark is a deliverable in its own right and can be published with the comparison.
- A finding that a mid-size open model with the graph beats it without the graph is itself evidence for the blog thesis.
