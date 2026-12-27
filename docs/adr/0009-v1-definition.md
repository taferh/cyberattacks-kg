# 0009: What "finished" means (v1)

- Status: accepted (target date still open)
- Date: 2026-12-18

## Context

The blog post waits for the finished dashboard (ADR 0008). Global coverage of all types of attack
is never complete, so "finished" needs criteria that can be checked.

## Decision

The dashboard reaches v1, and the blog post can be written, when all of these hold:

1. **Questions answered**: each of the 7 questions in ADR 0004 has a working view. A view may show mostly "unknown" if it says so.
2. **Coverage**: data from 2020 to v1, with at least one source per main type of attack
   (leak-site trackers for extortion, breach notifications for data breaches, news and advisories for the rest).
3. **Collection**: runs automatically on a schedule, at least weekly, with no manual steps.
4. **Accuracy**: a random sample of about 100 attacks is checked by hand; at least 90% have the right
   victim, date, type and attacker. The rate of wrong and missed merges is measured and published.
5. **AI involvement**: every case in docs/ai-agent-cases.md has been checked against its original report and graded.
6. **Caveats**: a methods page explains reporting bias, the evidence grades and what "unknown" means.
7. **Comparison**: the three-setup comparison on fixed test questions has been run (added by ADR 0014).

If a target date is set and arrives before all criteria are met, the post is published with what is done
and states what is missing.

## Consequences

- The accuracy sample is what makes the post's findings defensible; it is a required step, not polish.
- Target date: not yet set.
