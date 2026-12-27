# 0024: Prepared views for everyone, live agent for invited users

- Status: accepted
- Date: 2026-12-18

## Context

A live graph-plus-AI agent shows the thesis best, but every question costs model calls, invites abuse and
publishes unreviewed answers. Executive readers mostly need prepared views.

## Decision

- **Everyone** sees prepared views regenerated on each rebuild: charts, tables, an attack and campaign explorer,
  the AI agent cases, and the recorded answers of all three setups to the test questions (ADR 0014), with citations.
- **Invited users** (or visitors who supply their own model API key) can ask the live setup 3 agent questions.
  Sessions are logged and usage is limited.
- **A public, read-only SPARQL endpoint** serves the publication-filtered graph.
- The live agent and the SPARQL endpoint query only the publication-filtered graph (ADR 0021), never the full graph.

## Consequences

- The public site can be served as static files; only the agent and the SPARQL endpoint need running services.
- Two QLever indexes are built on each rebuild: the full graph (internal) and the publication-filtered graph (public).
- An invitation and API-key mechanism, usage limits and session logs are part of v1.
