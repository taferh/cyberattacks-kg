# 0040: Read each story twice at most

- Status: accepted
- Date: 2026-12-21

## Context

The first weekly run cost about USD 8 in model calls for one week of news (2,630 articles; 4.9 M input and
12.4 M output tokens, most of the output the model's reasoning). Merging then folded 1,690 of the 2,479
incidents it extracted into others: most articles retold a story that another article had already given.
At that rate the weekly runs alone would pass the project's model budget (ADR 0026) within three months.

## Decision

Before triage, candidates whose titles share most of their words (Jaccard ≥ 0.5 on the title's words, without
the outlet's name) are grouped as one story, and only the two strongest of each group are read (title match
first, then GDELT theme mentions; config `per_story`, 0 turns it off). Two, not one: a second outlet often
carries the victim's or a regulator's statement, which raises the evidence grade. The run report gives the
number skipped (`[stories]`).

## Consequences

- Fewer triage batches, fetches and extraction calls; the saving is measured on the next run, not assumed.
- A story retold with different words (another language, another angle) is not grouped and is still read.
- Copies that are skipped are not cited as sources. The model, the prompt and the extraction benchmark
  (ADR 0027) are unchanged; a cheaper extraction model stays a separate decision for the benchmark.
