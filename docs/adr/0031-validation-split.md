# 0031: SHACL on converter output and samples, SPARQL checks on the full graph

- Status: accepted
- Date: 2026-12-18

## Context

ADR 0016 runs SHACL validation in the pipeline before indexing. pySHACL took 160 s for 20,000 claims and
would take hours for the full graph. The same rules written as SPARQL are no faster in rdflib (376 s), but
in QLever they check 1 million claims in 2.8 s (docs/bench/qlever-1m.md). The operator asked to use SPARQL
on the whole graph, or to test only some of it.

## Decision

- **SHACL** (`shapes/cyber-shapes.ttl`, pySHACL) runs on:
  - each converter's output, which is small: one source at a time;
  - a random sample of the full graph (`cyberkg validate --sample N`), which takes claim subjects with all
    their claims, provenance and sources.
  It stays the reference statement of the rules.
- **SPARQL checks** (`src/cyberkg/checks.py`, `cyberkg check`) run on the full graph in QLever after every
  rebuild, one query per rule, before the index is published. Any violation stops the publish.
- When a rule is added to the shapes, the matching SPARQL check is added in the same change. The tests run
  both on the same fixtures and on violations planted on purpose.

## Consequences

- The full graph is checked in seconds, so a weekly rebuild is not slowed down.
- Two statements of the rules must be kept in step. The tests catch drift only for the cases they cover.
- SHACL features with no SPARQL check (such as `sh:class` on every property) are covered only for samples.
