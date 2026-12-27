# 0038: The evidence filter starts at "claimed or better"

- Status: accepted (replaces the default set in ADR 0006)
- Date: 2026-12-21

## Context

ADR 0006 made the dashboard start with confirmed victims only. With the data as it now is, about one attack in ten
has a confirmed or attributed victim; the rest are leak-site claims. Starting at "confirmed only" left a dashboard
that looked broken: a map of the United States alone (the HHS breach portal), shares of 100%, groups missing (they
come almost only from leak-site claims), and the explorer's tables often empty.

## Decision

The dashboard and the explorer both start at "claimed or better" (`DEFAULT_GRADE` in `site/common.js`). Claims stay
marked wherever a victim is shown: the grade badge in tables and detail panels, the caveat on a claimed victim's
page, the lede, and the tile that gives the share of confirmed or attributed victims. Readers narrow to attributed
or confirmed, or widen to speculative, with the same filter. A link that carries no grade opens at the default; a
link made at another grade keeps it.

## Consequences

- Most figures at the default count claims. The lede, the methods page and the tiles say so.
- Links made before this change at "confirmed only" carried no grade and now open at "claimed or better".
