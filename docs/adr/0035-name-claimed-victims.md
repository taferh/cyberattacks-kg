# 0035: Name victims claimed on leak sites, marked as claims

- Status: accepted (replaces rule 1 of ADR 0021)
- Date: 2026-12-21

## Context

Under ADR 0021 a victim was named only when a source other than a leak site confirmed it. With the real data,
36,111 of 39,982 attacks are known only from leak sites, so nine victims in ten were shown as "a manufacturing
company, United States". Logos were missing too: a logo is fetched from the victim's own website, but the
3,871 named victims come almost all from the US breach portal, which gives no web domain, while the leak-site
listings that have a domain were all anonymous. The dashboard could not show who was attacked, which readers
expect and which comparable trackers show. The owner decided to name claimed victims.

## Decision

1. A victim organisation is named when a source says it was attacked at the grade **confirmed, attributed or
   claimed**: a leak-site listing (always "claimed") is enough. Speculative and inferred victims stay
   anonymous.
2. Every claimed name is shown as a claim: a "claimed" mark next to the name wherever it appears, and on the
   attack's details "Not confirmed: the attackers claim this, usually on their leak site. Such claims are
   sometimes false, recycled or exaggerated." The methods page and the blog say the same. The evidence filter
   ("confirmed only", the default) still hides everything that is only claimed.
3. ADR 0021's other rules stand: **individuals are never named**, leak sites are never linked, leaked data is
   never collected, victims can dispute an entry. Because leak-site names do not pass through the model, which
   flags individuals in news, the person check is stronger: besides titles and professional suffixes, a bare
   name of two or three capitalised words that starts with a given name and has no word that marks an
   organisation ("Jane Doe") stays anonymous. Given names come from the Faker library's person data (MIT
   licence, 60 locales). On the real listings this hides 2.3% of names, some of them companies ("Victoria
   Benelux"); they are still counted.
4. Logos follow the names: the logo step now looks up the newest victims first, 32 at a time, at most 5,000 new
   domains per run (the rest in later weekly runs; the index is kept in the private dataset), shrinks icons
   to 64 px PNG, and retries a missing logo after half a year.

## Consequences

- Most attacks now show a name and, after a few weekly runs, a logo.
- A listing can name an organisation that was not attacked, or name it again for an old breach. The marks and
  the default evidence filter keep that visible; corrections go through the dispute process (ADR 0021, rule 4).
- Naming from leak sites repeats the attackers' claim, which ADR 0021 avoided. The trade-off was made
  deliberately, for a usable dashboard, with the claim shown as a claim.
