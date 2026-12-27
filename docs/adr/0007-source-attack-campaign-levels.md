# 0007: Three linked levels: source, attack, campaign

- Status: accepted
- Date: 2026-12-17

## Context

"Attack" had been used loosely. One vulnerability exploited at 395 organisations (PaperCut, 2026),
700 agents against one target (Hugging Face, 2026), and one ransomware attack reported by a news article,
a leak site and a regulator notice all need to be counted consistently.

## Decision

The data has three linked levels:

- **Source**: one publication. A source makes **claims** about attacks, each with an evidence grade (ADR 0006).
- **Attack**: one victim organisation hit in one intrusion, however many people or agents took part.
  Claims from all sources about the same intrusion are merged onto one attack. The attack is the unit the dashboard counts.
- **Campaign**: a group of attacks linked by a shared actor, vulnerability, product or supplier within a
  short period. A campaign also records a **reported victim count**, for victims that are not named.

## Consequences

- Merging duplicate reports into one attack (deduplication) is a core step and the hardest to automate.
  It needs a rule for when two reports describe the same attack, and a way to undo a wrong merge.
- Counts can show named attacks and reported victims side by side without inventing records for unnamed victims.
- Question 3 (which attacks belong to the same campaign) is answered by campaign records, not recomputed in each view.
- Each field shown on an attack is derived from its claims. When claims conflict, the attack shows the
  best-graded claim and keeps the others.
