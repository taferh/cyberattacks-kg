# 0028: Run on Hugging Face, with portable containers

- Status: accepted
- Date: 2026-12-18

## Context

The project needs storage for the RDF files, a weekly pipeline, language models, an always-on QLever with the
live agent and SPARQL endpoint (ADR 0024), and a static public dashboard. Models already come from Hugging Face
Inference Providers (ADR 0026).

## Decision

| Part | Where |
|---|---|
| RDF files, raw articles, full graph | Private Hugging Face **dataset** |
| Publication-filtered graph (ADR 0021) | Public Hugging Face **dataset** |
| Weekly pipeline: collect, extract, reason, validate, build indexes | Scheduled **HF Jobs** |
| Backfill extraction | HF Jobs calling **Inference Providers** (the local GPU remains a free option) |
| Language models | **Inference Providers** (ADR 0026) |
| QLever (both indexes), live agent, SPARQL endpoint | A **Docker Space**; the live agent behind Sign in with Hugging Face for invited users |
| Static public dashboard | **GitHub Pages** |

- Every service is a container image that also runs with podman and podman-compose, so the Space can move to a
  small EU server without other changes.
- Secrets (provider tokens, invitation lists) live in Hugging Face and GitHub secret stores, never in the public repository.

## Consequences

- Before building on the Space: check that both QLever indexes load fast enough after the Space wakes, and how
  index files are mounted (storage bucket or dataset). If not, the server part moves to an EU server.
- Prices and limits (PRO requirement for Docker Spaces, sleep after inactivity, Jobs timeouts, storage) are
  checked against the official Hugging Face pricing and docs before the first deployment.
- The public dataset is a second publication channel for the graph, beside the SPARQL endpoint.
