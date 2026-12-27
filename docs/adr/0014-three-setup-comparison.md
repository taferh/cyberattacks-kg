# 0014: Compare three setups on fixed test questions, as part of v1

- Status: accepted
- Date: 2026-12-18

## Context

The blog post argues that a knowledge graph combined with AI gives more insight than either alone (ADR 0013).
Without a baseline and a measurement, that is only an assertion.

## Decision

The same fixed set of about 50 test questions is answered by three setups:

1. **AI alone**: an LLM searches the raw source articles and answers (retrieval-augmented generation).
2. **Database alone**: fixed queries and charts over the extracted claims, with no AI at question time.
3. **Graph plus AI**: an LLM answers by querying the knowledge graph and cites the claims and quotes it used.

The questions are written, and their answers checked by hand, before any setup is run. They mix simple lookups,
questions that follow several links, counts and trends, campaign linking and evidence questions.
Each answer is scored for correctness, completeness and whether every statement is backed by a source.
The questions and all results, including where setup 3 does not win, are published with the blog post.

Running this comparison is a v1 criterion (added to ADR 0009).

## Consequences

- Setups 1 and 2 must be built well enough to be fair baselines, not straw men.
- The raw articles must be kept, not only the extracted claims, so setup 1 can be run.
- The test questions cannot be changed after the first run without saying so in the post.
