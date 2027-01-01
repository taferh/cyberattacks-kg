# Decision records

| ADR | Decision |
|---|---|
| [0001](0001-public-sources-only.md) | Use public sources only |
| [0002](0002-scope-global-since-2020.md) | Global scope, all sectors, since 2020 |
| [0003](0003-all-attack-types.md) | All types of attack are in scope |
| [0004](0004-questions-to-answer.md) | The questions the project must answer |
| [0005](0005-directing-party-and-unsanctioned-agents.md) | Record who directed each attack; unsanctioned agent attacks are in scope |
| [0006](0006-evidence-grades.md) | Grade the evidence for each claim |
| [0007](0007-source-attack-campaign-levels.md) | Three linked levels: source, attack, campaign |
| [0008](0008-blog-post-after-dashboard.md) | The blog post waits for the finished dashboard |
| [0009](0009-v1-definition.md) | What "finished" means (v1) |
| [0010](0010-attack-type-classification.md) | Attack type describes what the attack did to the victim |
| [0011](0011-merge-rule.md) | When two reports describe the same attack |
| [0012](0012-claim-extraction.md) | Hybrid claim extraction with quoted evidence |
| [0013](0013-blog-thesis.md) | The blog post argues that a knowledge graph combined with AI adds value |
| [0014](0014-three-setup-comparison.md) | Compare three setups on fixed test questions, as part of v1 |
| [0015](0015-stix-with-extension.md) | STIX 2.1 as the core ontology, with a documented extension |
| [0016](0016-rdf-triple-store.md) | RDF 1.2 triple store, with claims as reifiers |
| [0017](0017-inference-scope.md) | What the ontology infers, and how inferred facts are marked |
| [0018](0018-agentic-graph-navigation.md) | Setup 3 navigates the graph agentically (ARK / Prospector family) |
| [0019](0019-qlever-store.md) | QLever as the triple store |
| [0020](0020-named-graph-per-claim.md) | RDF 1.2 files as the source of truth, one named graph per claim in QLever |
| [0021](0021-victim-publication-rules.md) | What the public dashboard may say about victims |
| [0022](0022-blog-reader.md) | The blog post is written for executives |
| [0023](0023-v1-sources.md) | Sources for v1 |
| [0024](0024-public-access.md) | Prepared views for everyone, live agent for invited users |
| [0025](0025-victim-logos.md) | Show the logo of named victim organisations |
| [0026](0026-models-chosen-by-benchmark.md) | Models are chosen by benchmark, starting from low-cost candidates |
| [0027](0027-extraction-benchmark.md) | How the extraction benchmark is built and decided |
| [0028](0028-hugging-face-infrastructure.md) | Run on Hugging Face, with portable containers |
| [0029](0029-target-date.md) | Target date: before Christmas 2026, at the latest the end of that week |
| [0030](0030-christmas-scope.md) | What ships by the target date |
| [0031](0031-validation-split.md) | SHACL on converter output and samples, SPARQL checks on the full graph |
| [0032](0032-news-discovery-and-triage.md) | News discovery from GDELT files, with title triage before fetching |
| [0033](0033-leak-site-history-and-hhs-breaches.md) | Leak-site history since 2020 and the HHS breach portal |
| [0034](0034-explorer-model-map.md) | An explorer page: the data model as a clickable map that builds tables |
| [0035](0035-name-claimed-victims.md) | Name victims claimed on leak sites, marked as claims |
| [0036](0036-competency-questions-drive-the-model.md) | Competency questions drive the model; more reference data linked |
| [0037](0037-graph-representation.md) | How the graph is drawn: expand on demand, matrices and parallel sets, d3-force for layout |
| [0038](0038-default-to-claimed-evidence.md) | The evidence filter starts at "claimed or better" |
| [0039](0039-run-time-budget.md) | A weekly run has a time budget, carries unfinished work over and never loses what it did |
| [0040](0040-read-each-story-twice-at-most.md) | Read each story twice at most |
| [0041](0041-extraction-and-triage-roadmap.md) | Extraction and triage: what runs now, and how the January benchmark decides the rest |
| [0042](0042-repository-moved-identifiers-kept.md) | The project moves to cyberattacks-kg; its identifiers keep their namespace |
| [0043](0043-go-kgc-second-extractor-non-commercial.md) | GO-KGC as a second news extractor; the project is non-commercial |
| [0044](0044-ai-role-and-ai-incident-sources.md) | Expand AI involvement with an explicit AI role, and connect structured AI-incident sources |
| [0045](0045-loze-upper-level-alignment.md) | Align cyberattacks-kg to the Loze upper-level ontology without rewriting claims |
| [0046](0046-actionable-exposure-to-defence-graph.md) | Actionable layered Exposure-to-Defence graph and guided playbooks as the default explorer view |
| [0047](0047-graph-native-use-cases.md) | Graph-native use-cases (conflict adjudication, 5-hop paths, OSV packages, group lineage) |
| [0048](0048-graph-workspace-pathfinder-and-visual-sparql.md) | Graph Workspace (360° dossiers, multi-hop path finder, visual SPARQL builder), inline dashboard proofs, and /sparql workbench |
| [0049](0049-graph-lenses-custom-dashboard-and-mcp-server.md) | Graph-driven visualization Lenses, stateless Custom Dashboard, and dual-adapter MCP Endpoint |
