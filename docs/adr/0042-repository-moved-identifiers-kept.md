# 0042: The project moves to cyberattacks-kg; its identifiers keep their namespace

- Status: accepted
- Date: 2026-12-22

## Context

The project started in the repository `taferh/cyberattack-dashboard`. The dashboard is one of its outputs; the
knowledge graph is the subject, so the project moves, with its full history, to `taferh/cyberattacks-kg`.

The graph's identifiers (entities, vocabulary, ontology and shapes) are built on
`https://taferh.github.io/cyberattack-dashboard/`. Every graph already extracted and saved in the private dataset,
and every published graph, uses them.

## Decision

- Code, job scripts, documentation and site links point at `taferh/cyberattacks-kg`. The Hugging Face job downloads
  its script and code from there.
- The identifiers keep the namespace `https://taferh.github.io/cyberattack-dashboard/`. Renaming them would split
  this week's saved extraction from the next run's graph, and would break links people may already hold.
- The crawler's user agent names the new repository.

## Consequences

- The identifiers resolve only while the old repository's GitHub Pages site stays up: keep that repository (archived
  is fine), or later serve the namespace from elsewhere and say so in a new decision.
- Moving the namespace remains possible, as one change that rewrites the saved graphs, with `owl:sameAs` or
  redirects from the old identifiers.
