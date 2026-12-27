# 0033: Leak-site history since 2020 and the HHS breach portal as structured sources

- Status: accepted
- Date: 2026-12-20

## Context

The first build read only the leak-site tracker's latest listings (`recentvictims`), so the graph had a few
weeks of extortion listings, not the history since 2020 that ADR 0002 asks for. Healthcare is the sector with
the best official disclosure: under HIPAA a US organisation must report a breach of health information affecting
500 or more people to the HHS Office for Civil Rights, which lists it publicly with the number of people
affected and the report date. Both were on the source list (docs/sources.md) but not collected.

## Decision

- **Leak-site history.** ransomware.live's yearly archives (`data.ransomware.live/{year}-victims.json`, keyed
  by the year of the leak-site post) are read since 2020 (`feeds.ransomware_live_years`): 36,503 listings on
  2026-12-20, of which only 270 in 2020, where the tracker's history is thin. Each year is cached in the private
  work folder with listing metadata only (no descriptions, screenshots or leak-site links); past years are
  fetched once, the current and previous year again on every run because listings arrive late. A year that
  fails is reported in the run report and its cached copy used. The listing date is the post date ("published"),
  not the date the tracker found the post, which for some 2020 posts is 2024. A listing that names its victim
  only by a leak-site address (.onion) is skipped.
  The claims stay `claimed` with the attacker as speaker, so these victims stay anonymous unless another source
  names them (ADR 0021).
- **HHS OCR breach portal.** The cases under investigation and the archive (691 and 7,511 rows on 2026-12-20)
  are exported as CSV by following the portal's own JSF forms: front page, "View HIPAA Breach Reports", CSV
  export, then a tab change to the archive and a second export (`feeds.hhs_breaches`). The export labels two
  columns with internal names, so columns are read by position once the header is recognised. Only the columns
  used are kept. `converters/hhs_breach.py` then reads them:
  - only rows whose type of breach includes "Hacking/IT Incident", submitted since 2020;
  - the covered entity is the victim, in the US, named: the report is the organisation's own, published by a
    regulator, so the claims are `confirmed` with the victim as speaker;
  - names that look like a person (individual practitioners report too: "Jane Doe, M.D., P.C.", "Jane Q Doe")
    are dropped, never stored. The person check in publish.py was widened for this and applies everywhere;
  - "Individuals Affected" becomes `cy:recordsLeaked`. It counts people, not records; the methods page says so;
  - the submission date becomes `cy:disclosureDate`. The portal has no attack date, so the merge step's
    60-day window (ADR 0011) matches it to news reports of the same attack only when those are near the report;
  - business associates get no sector, since many are not health firms; the free-text description is not read.

- **Publication scan.** Literals are checked for anonymous victims' names outside the spans that are a named
  organisation's own name, and numbers and dates are not checked. Before this, generic leak-site victim names
  ("Health", "New York", "2008") and real overlaps ("Example Holdings d/b/a PayrHealth", named by HHS, while
  "payrhealth.com" is an anonymous listing) failed the build. A text that mentions an anonymous victim outside a
  named organisation's name still fails it.

## Consequences

- The dashboard covers extortion listings since 2020 and gains a large set of named, confirmed US healthcare
  attacks with impact figures, which makes the impact and disclosure views (questions 3 and 4) much less empty.
- It also adds a strong reporting bias: US healthcare is over-represented because the law makes it visible.
  The methods page says so; the views do not correct for it.
- On 2026-12-20: 3,847 HHS hacking incidents since 2020 (194 person-like names dropped), 3,613 organisations
  named in the public graph, 34,076 anonymous; about 2 million public lines. The leak-site graph file is about
  575 MB, uploaded to the private dataset when it changes.
- The same organisation can appear twice, keyed by domain on the leak site and by name at HHS; the merge step
  and its review queue (ADR 0011) are what link them.
- Both sites are reached by URL shapes and a form that can change. A change fails that source only, with the
  reason in the run report.
