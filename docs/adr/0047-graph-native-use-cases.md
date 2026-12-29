# 0047: Graph-native use-cases (conflict adjudication, 5-hop paths, OSV packages, group lineage)

- Status: accepted
- Date: 2026-12-29

## Context

The 26-question benchmark (`eval/results/2026-12-29/`) measured `3b-graph-hybrid` at 100.0% on `gemini-4-helium`, yet those 26 questions are fixed-depth joins (1–4 hops) where pre-resolved SQL plus vector search would perform similarly (consistent with Edge et al. 2024 arXiv:2404.16130, Biswal et al. 2024 arXiv:2408.14717, and Sequeda, Allemang, and Jacob 2023 arXiv:2311.07509).

Three graph-native capabilities already motivated the RDF / QLever / Loze architecture (ADR 0016, ADR 0017, ADR 0020, ADR 0045) but were not yet surfaced in tools, UI, data extensions, or evaluation:

1. Per-claim conflict adjudication and `cy:restsOn` premise auditing across competing sources (Carroll et al., WWW 2005).
2. Variable-length cross-class path discovery (1–5 hops) where intermediate node and edge types are unknown upfront, carrying per-hop claim provenance and weakest-hop evidence grade.
3. Non-breaking ontology evolution and Loze upper-level alignment for open-source / CI/CD package advisories (CQ10) and time-bounded attacker-group rebrands and successors (CQ8).

## Decision

### 1. Per-claim conflict adjudication and derivation auditing

- Add `tools.conflicts(execute, node=None, predicate=None, limit=25)` over per-claim named graphs (`GRAPH ?c { ?a ?p ?v }`) to report competing values across sources for `attackDate`, `recordsLeaked`, `ransomDemandedUSD`, `attackedBy`, and `directedBy`, with speakers, grades, and quotes.
- Add `tools.audit_claim(execute, target=None, rule=None, limit=25)` to walk `cy:restsOn` derivation trees on `cy:InferredFact` claims and compute the weakest leaf non-inferred premise grade under `confirmed > attributed > claimed > speculative`.
- Export `disputed` predicates per attack row in `views.py`, group competing claim values visually in `site/common.js`, and expose `disputed` as an explorer dimension in `site/explore.js`.

### 2. Bidirectional 1-to-5-hop path discovery with per-hop provenance

- Upgrade `tools.connect(execute, source, target, max_hops=5, max_paths=5)` to run bidirectional frontier expansion across 19 predicates and 12 classes (including `Package` and `rebrandOf`), reconstructing shortest simple paths up to 5 hops and attaching per-hop claim IRIs, grades, and `weakest_grade`.

### 3. Non-breaking ontology growth and Loze alignment (CQ10 and CQ8)

- **CQ10 (packages and CI/CD):** add `cy:Package` (`cy:purl`, `cy:ecosystem`, `cy:advisoryId`, `cy:isMaliciousPackage`) and `cy:affectsPackage` linking `cy:Vulnerability` (CVEs only) to packages from Open Source Vulnerabilities (OSV, including GitHub Actions advisories and OpenSSF `MAL-*` malicious-package records). Align `cy:Package` under `loze:SchematicParticular` and `loze:InformationArtefact`.
- **CQ8 (group rebrands and active periods):** add `cy:rebrandOf` (kept distinct from `cy:alias` so `merge.py` does not collapse distinct operational eras) from MISP galaxy (`threat-actor` and `ransomware`) and MITRE ATT&CK descriptions, plus inferred rule `group-active-period` emitting `cy:firstSeen` and `cy:lastSeen` on `cy:AttackerGroup`. Remove `rdfs:domain cy:Campaign` from `cy:firstSeen` and `cy:lastSeen`, and align `cy:firstSeen` → `loze:fromTime`, `cy:lastSeen` → `loze:untilTime`, and `cy:rebrandOf` → `loze:succeeds`.
- Expose `conflicts`, `audit_claim`, and 5-hop `connect` to the `hybrid` and `tog2` graph agents, add three matching `COUNTS` entries (`conflicting_claims`, `vulnerable_packages`, `group_rebrands`), and evaluate a separate 9-question graph-native slice (`eval/questions-graph-native.json`) without modifying the locked `eval/questions.json` v1 set.

## Consequences

- Existing attack IRIs, existing claim graphs, and `eval/questions.json` (v1) remain untouched with zero table migrations.
- `CQ8` and `CQ10` move to `answered` in `docs/competency-questions.md`.
- The prepared views gain `disputed` per attack row and `packages` / `rebrand_of` / `first` / `last` in `entities.json`, with graceful fallbacks in the browser when older view snapshots lack those fields.
