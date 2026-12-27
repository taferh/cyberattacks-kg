# 0027: How the extraction benchmark is built and decided

- Status: accepted
- Date: 2026-12-18

## Context

Models are chosen by benchmark (ADR 0026). A benchmark is only as trustworthy as its gold labels: gold drafted
by a candidate favours that candidate, and labelling from scratch is slow.

## Decision

- **Sample**: about 200 articles, stratified across every attack type (ADR 0010), at least 25% non-English,
  a mix of speakers (victim, regulator, vendor, journalist), all cases in `docs/ai-agent-cases.md`, and about
  20 irrelevant articles that should yield no claims.
- **Gold labels**: drafted by a model outside the candidate set (Claude Opus 5.5), then reviewed and corrected
  in full by the operator. The corrections are recorded, so the drafter's own accuracy is known.
- **Scores per model**: precision and recall per field (victim, dates, attack type, attacker, entry point,
  AI involvement); share of claims failing the quote check; share of outputs breaking the schema; claims made on
  irrelevant articles; seconds and cost per article.
- **Decision rule, fixed before any run**: the cheapest model with at least 0.90 on victim, date, attack type
  and attacker, and at most 5% failed quotes. If none passes, those fields go to a stronger model, or more
  articles are escalated.
- **Hidden test set**: about 50 of the 200 articles are held back and not looked at while prompts are tuned;
  the reported score is on them.

## Consequences

- The operator's review of about 200 drafted articles is the main human cost of choosing a model.
- The same gold set can later check prompt or model changes without new labelling.
