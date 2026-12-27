# 0021: What the public dashboard may say about victims

- Status: accepted; rule 1 replaced by [ADR 0035](0035-name-claimed-victims.md) on 2026-12-21
- Date: 2026-12-18

## Context

Leak-site trackers are a major source, but a leak-site listing is the attacker's own claim: gangs list fake or
recycled victims, and naming a victim from a listing repeats the extortion. Some victims are individuals or
organisations named after a person. Linking to leak sites points readers to stolen data.

## Decision

1. A victim organisation is **named publicly only when a source other than a leak site** supports the attack at
   the evidence grade confirmed or attributed (for example the victim's statement, a regulator notice or a credible
   news report). A victim known only from a leak site is counted in every statistic, but shown anonymously, by
   sector, country and size band (for example "a manufacturing company, Germany, 50–250 staff").
2. **Individuals are never named**, including sole traders, staff and contacts. Organisations named after a person are shown anonymously.
3. **Leak sites are never linked and leaked data is never collected or stored.** Leak-site listings are cited
   through the tracker that indexes them; the pipeline reads only listing metadata (name, date, group).
4. **Victims can dispute or correct an entry** through a published contact and process. Corrections are recorded
   as claims like any other.

These rules are checked automatically on every rebuild.

## Consequences

- Each organisation needs a sector, country and size band, so anonymous victims can still be shown and counted.
- The public views and exports are generated through a publication filter; the full graph is not published as is.
- The blog post and the comparison test questions must follow the same rules.
