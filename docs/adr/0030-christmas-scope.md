# 0030: What ships by the target date

- Status: accepted
- Date: 2026-12-18

## Context

The target date is before Christmas 2026, at the latest 27 December (ADR 0029). A cut that kept only a static
dashboard was rejected: the operator wants a functional dashboard and the blog draft, building on an existing platform.

## Decision

By the target date:

- **Interactive views** over real data since 2020: filterable charts, tables, an attack and campaign explorer,
  AI agent cases, logos for named victims.
- **Live graph-plus-AI agent** for invited users, with citations, and the public read-only SPARQL endpoint.
- **Automatic weekly updates**: collection, extraction, reasoning, validation and rebuild on a schedule.
- **Broad news coverage**: news articles extracted at scale with the quote check, not only a hand-checked set.
- **The three-setup comparison**, run on about 20 test questions with hand-checked answers.
- **The blog draft** for the CTO.

Reduced to fit the date, and stated as such in the post and on the methods page:

- No 200-article model benchmark (ADR 0027): the default models of ADR 0026 are used, and the benchmark follows.
- Accuracy checked on a sample of about 30 attacks, reported as a direction, not a rate (ADR 0009 asks for 100).
- About 20 test questions instead of 50 (ADR 0014).
- The 1-million-claim performance test (ADR 0020) is replaced by loading the real data and timing the agent's queries.

Never reduced: the victim publication rules (ADR 0021), the quote check (ADR 0012), evidence grades (ADR 0006)
and the marking of inferred facts (ADR 0017).

If the week runs short, these are dropped in this order:

1. News backfill depth: news extracted for 2024–2026 only; structured sources still cover 2020 onwards.
2. The weekly schedule: the pipeline is run once by hand, and the schedule is switched on after the target date.
3. The public SPARQL endpoint: it goes live in January.
4. The number of test questions: from about 20 down to about 10, still covering every question type.

Never dropped: the interactive views, the live agent, the three-setup comparison and the blog draft.

## Consequences

- News collection (finding and fetching articles at scale) is the riskiest part of the week.
- The extraction accuracy is unknown beyond the 30-attack sample; the post must say so.
