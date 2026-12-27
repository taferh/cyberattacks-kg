# 0025: Show the logo of named victim organisations

- Status: accepted
- Date: 2026-12-18

## Context

The operator wants each attacked organisation shown with its logo, to make the dashboard more visually pleasant.
Organisations are identified by web domain (ADR 0011), which is what logo and favicon services key on.
Victims known only from leak sites are anonymous (ADR 0021).

## Decision

- **Named victims only.** An organisation's logo is shown only where its name is shown (ADR 0021). Anonymous
  victims get a neutral sector icon; a logo would identify them.
- **Logos are fetched by domain and stored with the site**, not hotlinked: from the organisation's own site
  (favicon or declared logo) or a logo service, with the source and retrieval date recorded on the organisation
  (for example `schema:logo` with provenance). Missing logos fall back to the sector icon.
- **Shown small and unaltered**, only to identify the organisation, never in a way that suggests endorsement or affiliation.
- **No logos for attacker groups.** Gang branding from leak sites is not reproduced.

## Consequences

- The publication filter (ADR 0021) drops the logo together with the name for anonymous victims.
- Logo fetching runs in the rebuild pipeline; failures do not block a rebuild.
- If a victim objects to its logo being shown, the correction route (ADR 0021) removes it.
