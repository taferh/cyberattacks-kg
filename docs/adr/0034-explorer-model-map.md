# 0034: An explorer page: the data model as a clickable map that builds tables

- Status: accepted
- Date: 2026-12-21

## Context

The dashboard answers fixed questions; SPARQL answers any question but readers will not write it, and the
graph agent (ADR 0024) is for invited users and costs a model call per question. Readers need a way to ask
their own "per what, broken down by what" questions, and to see how the data is modelled, since the blog post's
point is that the model (ontology plus claims) is what makes the data navigable.

## Decision

A second page, `site/explore.html`, with three parts:

1. **The data model as a map.** One box per kind of thing (attack, victim, sector, country, region, size,
   attacker group, technique, vulnerability, vendor, attack type, campaign, AI agents, entry point, date,
   evidence grade, kind of source), lines for the links between them, labelled as in the ontology. Each box
   shows how many distinct values the current selection has. Clicking a box opens a small menu: make it the
   rows of the view, add it as a column, cross it with the rows, or narrow down to one of its values.
2. **The view the map builds.** "One row per X, columns Y, narrowed to Z", shown as a sentence of chips that
   can be edited directly; as a table (sortable, searchable, CSV), a cross-table of rows by the first column,
   or a bar chart. Clicking a row opens its neighbourhood: a radial graph of its most frequent neighbours of
   each kind, plus what reference sources say (group aliases and ATT&CK techniques, CVE vendor and KEV
   date); clicking a neighbour moves there. Every state is in the URL, so a view can be linked from the blog.
3. **What each link is made of.** A diagram of one link stored as two claims with different sources and
   grades (RDF 1.2 reifiers, one named graph per claim; ADR 0016, ADR 0019).

The page computes in the browser from the same prepared views as the dashboard (`attacks.json`), plus a new
small `entities.json` (views.py) with the reference links the attack rows do not carry: group aliases,
suspected state and ATT&CK techniques, technique tactics, CVE product, vendor and KEV date. It also adds a
`source_kinds` column per attack. No SPARQL endpoint is needed, so the page works on GitHub Pages and in
previews. For each view the page also shows the equivalent SPARQL query over the public graph, as a
bridge for readers who want to go further; it was checked against QLever on the real graph (the same counts,
except where an attack has two values of a single-valued fact, which the query counts twice).

The evidence filter defaults to "confirmed", as on the dashboard (ADR 0006). When the rows are empty because
of it (attacker groups come almost only from leak-site claims, graded "claimed"), the page says so and offers
to include claimed evidence, instead of showing an empty table.

Shared helpers moved from `app.js` to `common.js`, loaded by both pages.

## Consequences

- Readers can build most "who, where, what, when" tables without SPARQL or the agent.
- Only what the prepared views hold can be explored in the browser; deeper paths (claims, quotes, sources of
  one fact) stay on the dashboard's attack details and the SPARQL endpoint.
- Anonymous victims are never rows (they have no name in the public graph); they count in every total, and the
  page says how many attacks have no value for the chosen rows.
