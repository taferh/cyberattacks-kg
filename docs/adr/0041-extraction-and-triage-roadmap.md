# 0041: Extraction and triage: what runs now, and how the January benchmark decides the rest

- Status: accepted
- Date: 2026-12-21

## Context

The first weekly run spent about USD 8 on model calls for one week of news, mostly the extraction model's
reasoning (12.4 M output tokens against 4.9 M input). The options discussed with the owner:

- **A**: a generative model as now, through a cheaper provider or a model that does not reason first
  (Qwen3-30B-A3B-Instruct, Gemma 3 27B).
- **B**: a small decoder-only model of our own (Qwen3-4B-Instruct or NuExtract 2.0, LoRA), trained on the facts
  that passed the pipeline's checks; private, as it learns from article texts.
- **C**: a chain of specialised models: a decision model as a gate and for the fields with fixed values (sector,
  attack type, entry point, AI involvement, speaker), GLiNER and patterns for names, CVEs, dates and amounts, quotes
  chosen among the article's sentences, the LLM for the hard cases.
- **Triage**: a small classifier or a decision model (Hugging Face's decision-model interface, November 2026: Jev,
  Kev and others) in place of the LLM, at least for the clear cases.

## Decision

1. **Until the target date**: extraction and triage keep gpt-oss-120b, through the router's cheapest provider
   (`openai/gpt-oss-120b:cheapest`, the default), with each story read twice at most (ADR 0040).
2. **The pipeline collects what the comparison needs**: every triage decision (`build/triage-*.jsonl`) and, per
   article, the incidents and facts that passed every check (`verified` in `build/extract-*.jsonl`). Both stay in
   the private dataset.
3. **In January**, three tools in `bench/` settle it:
   - `extract_bench.py`: the gold set and the benchmark of ADR 0027 (sample of about 200 articles, about 50 hidden;
     drafted by a model outside the candidates, reviewed by the operator; scored per field group). Candidates: A
     (gpt-oss-120b, Qwen3-30B-A3B-Instruct, Gemma 3 27B), B once a few weeks of training pairs exist, and C's
     fixed-value step. The rule is ADR 0027's, made exact here: the cheapest model with **F1 ≥ 0.90** on victim,
     date, attack type and attacker, and at most 5% failed quotes, on the hidden articles.
   - `distill_data.py`: training pairs for B (article → verified facts), leaving out the benchmark's articles.
   - `triage_bench.py`: embeddings with a logistic regression, and a decision model asked one yes/no question, against
     the LLM's labels; each at the threshold that keeps 98% of what the LLM kept. A method takes over when it drops a
     useful share at that recall; the uncertain band can still go to the LLM.

## Consequences

- No model changes before the benchmark; the cheaper provider changes the price, not the model.
- The operator's review of the gold set is the main human cost, as ADR 0027 said.
- Articles, gold labels and training pairs never enter this repository.
