# 0019: QLever as the triple store

- Status: accepted (how claims are stored in it is still open)
- Date: 2026-12-18
- Amends: ADR 0016

## Context

ADR 0016 chose RDF 1.2, with each claim as the reifier of the claimed statement. The operator chose QLever
as the store. QLever is fast at scale, open source (Apache-2.0), supports SPARQL 1.1 Update, named graphs, the
Graph Store Protocol and a text index whose records can name entities. As of December 2026 it does not
support RDF 1.2 triple terms or SPARQL 1.2 (its issue "Support SPARQL-1.2 specification" is still open).
QLever builds its index offline; updates on a running index are kept as a delta that slows queries as it grows.
It does no OWL reasoning and no SHACL validation.

## Decision

The knowledge graph is served by QLever.

## Consequences

- RDF 1.2 reifiers cannot be stored as such. Claims need a representation in plain RDF 1.1 with named graphs (open).
- The index is rebuilt from files on each collection run rather than updated in place, which suits QLever's
  offline index build and makes merges reversible by editing files and rebuilding (ADR 0011).
- Inference (ADR 0017) runs before indexing: OWL 2 RL and the project's rules are applied by a separate reasoner
  in the pipeline, and the inferred facts are written to files and indexed with everything else.
- SHACL validation (ADR 0016) also runs in the pipeline, before indexing, not in the store.
- QLever's text index can serve the `search` tool of setup 3 (ADR 0018) directly.
