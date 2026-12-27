# 0012: Hybrid claim extraction with quoted evidence

- Status: accepted
- Date: 2026-12-18

## Context

Most sources are free text in many languages; only leak-site trackers and some breach notices are structured.
The volume (global, since 2020) rules out reading by hand. Rules alone cannot read free text; a language model
alone can invent claims.

## Decision

- Structured feeds are parsed directly, without a language model.
- Free-text sources are read by a language model (LLM) that fills in the claim fields.
- Every LLM claim must quote the passage of the source it comes from. A claim whose quote cannot be found in
  the source text is rejected automatically.
- The LLM only suggests evidence grades. Grades for AI involvement and directing party are set by rules,
  from the kind of source and what the quote says.
- Each claim stores the model and prompt version that produced it.

## Consequences

- Readers and reviewers can check any claim against its quote, which speeds up the v1 accuracy check (ADR 0009).
- Changing the model or prompt shows exactly which claims to re-extract.
- Extraction has a running cost per article; it is estimated once the source list is chosen.
