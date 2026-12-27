# 0018: Setup 3 navigates the graph agentically (ARK / Prospector family)

- Status: accepted
- Date: 2026-12-18

## Context

ADR 0016 assumed setup 3 (graph plus AI, ADR 0014) would answer questions by having an LLM write SPARQL,
which LLMs do less reliably than Cypher. The operator asked to use ARK / Prospector instead, to improve
how the agent navigates the RDF graph.

- **ARK** (Adaptive Retriever of Knowledge; Polonuer et al., arXiv 2601.13969, ACL 2026): a training-free agent
  with two tools, global lexical (BM25) search over node descriptions and one-hop neighbourhood exploration.
  It chooses broad search for text-heavy questions and local exploration for relation-heavy ones.
  Its stated weakness is vocabulary mismatch, such as paraphrases and domain-specific aliases.
  Its tool-use policy can be distilled into a smaller model.
- **Prospector** (lamm-mit, arXiv 2610.37121): a compact LLM trained as a graph-traversal policy over a large,
  schema-less graph with free-text relations, reached through three tools, one call at a time.

Neither writes SPARQL; both retrieve by walking the graph.

## Decision

Setup 3 answers questions with an agent that navigates the knowledge graph through tools, following the
ARK / Prospector approach, rather than relying only on generated SPARQL.

For v1, setup 3 uses an ARK-style agent with no training, running on a general-purpose LLM, with three tools:

| Tool | What it does |
|---|---|
| `search` | Keyword search over node labels, aliases and descriptions (ARK's global search) |
| `neighbours` | One step from a node to its neighbours, including the claims on each fact with their evidence grades and quotes. Optional `type` (keep neighbours of one ontology class, filtered in the store) and `query` (rank the whole neighbourhood by BM25 of the question's words against each neighbour's label and aliases), so a node with thousands of neighbours, such as a large ransomware group, stays usable |
| `count` | Fixed, parameterised SPARQL queries for counts and trends; setup 2 uses the same queries |

After v1, the agent's successful walks are used as training data for a small Prospector-style traversal model.

## Consequences

- Because setups 2 and 3 share the `count` queries, differences between them come from navigation, not from better queries.
- If time allows before v1, setup 3 is also run without alias data, to isolate what the ontology contributes.
- Word ranking matches names, not meanings. A question about a class ("attacks on hospitals", "wipers") needs the
  class as a node (sector, attack type, technique), not better text ranking. This is why those are ontology classes.
- An agent rarely chooses a graph route on its own when it is merely told the graph exists; the tool descriptions
  must say when to use each tool, and the setup should route to the graph by design.

- Graph navigation retrieves facts but does not count or aggregate; trend and count questions still need a query tool.
- The ontology's alias and rebrand records can be indexed into node descriptions, which targets ARK's stated
  vocabulary-mismatch weakness. This is itself evidence for the blog thesis.
- Navigation tools must expose each fact's evidence grade and whether it is inferred, so the agent does not
  cite an inferred or claimed fact as confirmed.
