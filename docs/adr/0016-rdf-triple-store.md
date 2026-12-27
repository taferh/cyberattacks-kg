# 0016: RDF 1.2 triple store, with claims as reifiers

- Status: accepted; amended by ADR 0019 (QLever, which does not support RDF 1.2 triple terms)
- Date: 2026-12-18

## Context

Setup 3 (graph plus AI, ADR 0014) answers questions by having an LLM write queries against the knowledge graph.
A property graph (Cypher) was proposed because LLMs write Cypher more reliably. The operator chose RDF,
which is the native form for a formal ontology and allows reasoning over it.

## Decision

- The knowledge graph is stored as RDF and queried with SPARQL.
- STIX 2.1 and the project extension (ADR 0015) are expressed as an OWL ontology, with SHACL shapes to validate data on load.
- Claims use RDF 1.2 reification: each claimed statement is a triple term, and the claim is its reifier,
  carrying the source, quoted passage, evidence grade, and model and prompt version. For example, in Turtle 1.2:
  `:attack42 :directedBy :unsanctionedAgents ~ :claim917 {| :source :report88 ; :quote "..." ; :evidenceGrade :confirmed |} .`

## Consequences

- The store must support RDF 1.2 triple terms and SPARQL 1.2. RDF 1.2 is recent; support must be checked before choosing a store.
- LLM-written SPARQL may be less reliable than Cypher, though with the ontology schema and query templates in the
  tool description it can be close to reliable on graphs of this kind. Setup 3 gets the schema, templates and a
  validate-and-retry step; the share of queries that ran and were right is measured and reported in the results.
- Under RDF 1.2, a statement written only as `<< s p o >> :q :v .` is annotated but **not asserted**. Every claimed
  statement must be written with the annotation syntax `s p o ~ r {| ... |}`, and a test must guard this.
- Dashboard and visual-exploration tooling is thinner than for property graphs and may need more custom work.
