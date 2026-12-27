# 0017: What the ontology infers, and how inferred facts are marked

- Status: accepted
- Date: 2026-12-18

## Context

Reasoning over the ontology is the main reason for choosing RDF (ADR 0016). Inferred facts must not
look like facts a source reported, or the evidence grades (ADR 0006) lose their meaning.

## Decision

The store infers three kinds of fact, and no others:

1. **Structure**: class membership and inverse relations from the OWL ontology, for example linking an
   attacker group to its aliases and rebrands. Uses OWL 2 RL.
2. **Roll-ups**: parent organisation, region and sector groupings. Uses OWL 2 RL.
3. **Candidate links**: rules that propose links, for example two attacks with the same entry point and
   the same attacker within 30 days proposed as one campaign. Uses SHACL rules or SPARQL rules kept in this repository.

Attribution is **not** inferred: the store never fills in an unknown attacker from technique patterns or similar evidence.

Every inferred fact has its own reifier with the evidence grade **inferred**, the rule that produced it and
the claims it rests on. Inferred facts are not counted as reported facts on the dashboard; candidate links
are shown as proposals until a source or a reviewer confirms them.

## Consequences

- Any inferred link can be traced back to the reported claims behind it.
- The share of proposed campaign links later confirmed is measured and can be reported in the blog post.
- The evidence grade scale in ADR 0006 gains a fifth value, inferred, which is never shown as confirmed.
