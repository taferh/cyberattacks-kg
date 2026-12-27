# 0020: RDF 1.2 files as the source of truth, one named graph per claim in QLever

- Status: accepted; performance test passed on 2026-12-18 (docs/bench/qlever-1m.md)
- Date: 2026-12-18

## Context

Claims are modelled as RDF 1.2 reifiers (ADR 0016), but QLever does not support RDF 1.2 (ADR 0019).
A named graph per source is too coarse: one article makes many claims with different quotes and grades.

## Decision

- The source of truth is a set of RDF 1.2 files, written as N-Triples 1.2: each claim is the asserted
  statement plus `<claim> rdf:reifies <<( s p o )>>` and the claim's own properties, the line-by-line
  equivalent of the Turtle annotation syntax.
- The loader converts each claim to one named graph in QLever: the claimed statement is asserted inside
  `GRAPH <claim IRI>`, and the claim IRI carries the source, quote, evidence grade, and model and prompt version
  in a separate claims-metadata graph. Facts are read from the union of graphs; claims with `GRAPH ?claim { ?s ?p ?o }`.
- STIX `relationship` objects keep their own IDs; claims about them use the same per-claim graphs.
- Before building on this, a sample of about 1 million claims is loaded into QLever as named graphs and the
  setup 3 tool queries (`search`, `neighbours` with `type` and `query`, `count`) are timed.
  If that is too slow, plain fields (such as dates) fall back to claim nodes that point to subject, predicate
  and object, while relationships stay in per-claim graphs.

## Consequences

- When a store with RDF 1.2 support is used, the same files load natively and the conversion is dropped.
- How QLever's default graph treats named graphs (union or not) must be pinned by a test, since fact queries depend on it.
- Counting facts must deduplicate statements asserted in several claim graphs.

## Result of the test (2026-12-18)

- 1,000,018 synthetic claims loaded as 1.0M named graphs. The QLever index built in 33 s (208 MB).
- Every `search`, `neighbours` and `count` call ran in under 0.8 s on a cold cache, so the fallback is not needed.
- QLever's default graph is the de-duplicated union of all named graphs. A fact stated by three sources is
  in three claim graphs but appears once without `GRAPH`.
