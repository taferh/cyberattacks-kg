# 0008: The blog post waits for the finished dashboard

- Status: accepted
- Date: 2026-12-17

## Context

Publishing a standalone post on AI agent attacks first was proposed, because those cases are few enough
to verify by hand and are timely. The operator chose to publish one post once the dashboard is finished.

## Decision

The blog post is written from the finished dashboard. It presents the dashboard and its findings across
the questions in ADR 0004, with charts taken from the dashboard.

## Consequences

- The post depends on the whole pipeline: automated collection, extraction, deduplication and classification.
- "Finished" must be defined, or the post has no date. See CONTEXT.md, open questions.
- The AI agent cases in docs/ai-agent-cases.md may become dated before publication and must be refreshed then.
