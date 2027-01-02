# Context: cyberattacks-kg

The shared vocabulary for this project. Terms are added as decisions settle.
When code, the dashboard or the blog post uses one of these words, it means what is written here.

## Purpose

A dashboard that reports cyberattacks and uses their metadata to link and
classify them, so it shows patterns as well as counts. One output of the
project is a public blog post, written once the dashboard reaches v1 (see ADR 0008 and ADR 0009).
The post argues that an ontology / knowledge graph combined with AI gives more insight than either alone (see ADR 0013),
and is written for executives (see ADR 0022).

## Glossary

**Attack**
: A cyberattack against an organisation that has been reported publicly.
  Only publicly reported attacks are in scope (see ADR 0001): any region, any sector, reported since 1 January 2020 (see ADR 0002), of any type (see ADR 0003).
  One attack is **one victim organisation hit in one intrusion**, however many people or agents took part.
  It is the unit the dashboard counts. Reports of the same intrusion from different sources are merged into one attack (see ADR 0007).

**Source**
: A public publication that reports an attack, such as a news article, a regulator notice,
  a leak-site listing, a CERT advisory or a vendor write-up. A source makes claims.

**Organisation**
: A victim (or supplier) record, identified primarily by web domain and secondarily by name and country,
  and linked to its parent organisation if it has one.

**Named victim / anonymous victim**
: A victim organisation is named publicly when a source supports the attack at confirmed, attributed or
  claimed grade; claimed names (mostly from leak sites) are always marked as claims. Speculative victims and
  anything that looks like a person are shown anonymously by sector, country and size band. Individuals are
  never named (ADR 0021, ADR 0035).

**Merge**
: Attaching claims from different sources to the same attack. Allowed only for the same organisation,
  within 60 days, with no conflicting claims; other likely matches go to the **review queue** (see ADR 0011).

**Claim**
: One statement by one source about one attack or campaign (for example "the entry point was CVE-2023-27350"),
  with its evidence grade and the quoted passage it comes from. Attack fields are derived from claims (see ADR 0012).
  Modelled as the RDF 1.2 reifier of the claimed statement (see ADR 0016); stored in QLever as one named graph per claim, converted from the RDF 1.2 files (see ADR 0020).

**Knowledge graph**
: The project's data, stored as RDF in QLever and queried with SPARQL (see ADR 0016 and ADR 0019), as linked entities (attacks, organisations, attacker groups, vulnerabilities,
  techniques, campaigns, sources) and typed relationships between them, following an explicit ontology.

**Setup**
: One of the three ways of answering the test questions compared in the blog post: AI alone,
  database alone, or graph plus AI (see ADR 0014).

**Graph navigation**
: How the setup 3 agent finds facts: by calling tools that search node descriptions and walk from a node
  to its neighbours, following the ARK / Prospector approach (see ADR 0018), rather than only writing SPARQL.

**Gold set**
: About 200 stratified articles with claims drafted by a non-candidate model and corrected by the operator,
  used to benchmark extraction models; about 50 are a hidden test set (see ADR 0027).

**Test questions**
: The fixed set of about 50 questions, with hand-checked answers, used to compare the setups.

**Ontology**
: The formal definition of the entity types, relationship types and rules the knowledge graph uses:
  STIX 2.1 plus this project's documented extension (see ADR 0015).

**STIX 2.1**
: The OASIS standard for exchanging threat intelligence. Glossary terms map to its objects as listed in ADR 0015.

**Attack type**
: What the attack did to the victim: encryption, data theft, extortion, disruption, destruction, fraud,
  espionage access, defacement or unknown. One attack can have several types (see ADR 0010).
  How the attacker got in is the entry point, and who directed it is the directing party, not the attack type.

**Attacker group**
: The group that carried out an attack, recorded under one canonical name with its known aliases and rebrands.
  For an unsanctioned agent attack, this names the operator of the agents instead (see ADR 0005).

**Directing party**
: Who directed an attack: criminal, state-linked, hacktivist, insider, unsanctioned AI agents, or unknown (see ADR 0005).

**Entry point**
: How the attacker first got in, such as a vulnerability (CVE), phishing, stolen credentials or a compromised supplier
  (a "supply-chain attack" is recorded this way).

**Campaign**
: A set of attacks linked by a shared attacker, supplier, product or vulnerability within a short period.
  A campaign has its own record, including a **reported victim count** for victims that are not named (see ADR 0007).

**MITRE campaign**
: A campaign as MITRE ATT&CK describes it (C-numbered), with the group it is attributed to and the CVEs it
  exploited. Reference data, unlike the campaigns the pipeline proposes from attacks.

**Technique**
: An attacker behaviour, recorded as a MITRE ATT&CK technique ID.

**Malware or tool (software)**
: A program attackers use, from MITRE ATT&CK (malware or tool, S-numbered) or ransomware.live's group profiles
  (with its purpose, such as remote access or exfiltration).

**Mitigation**
: A defensive measure from MITRE ATT&CK (M-numbered) and the techniques it covers.

**Vulnerability (CVE)**
: A published software flaw. Its severity (CVSS), weakness (CWE), affected products and whether exploitation can
  be automated come from the CVE List; whether it is known to be exploited from CISA KEV; how likely exploitation
  is in the next 30 days from EPSS.

**Product category**
: The kind of product a vulnerability is in (VPN or remote access, email server, file transfer…), inferred from
  the vendor and product name by a keyword rule, so a defender can ask which kinds of product attackers go through.

**Competency question**
: A question the graph must be able to answer, asked from a defender's point of view (DevSecOps). The questions
  decide what the model holds and which sources are added (see `docs/competency-questions.md`, ADR 0036).

**Possible CVE**
: A CVE an attack possibly went through: its group is known to exploit it, and the attack came within two years
  of its publication. An inferred lead, never shown as a finding.

**Later reported**
: A leak-site claim that the victim itself later reported to a regulator: the attackers' claim, confirmed.

**Impact**
: The reported consequences of an attack: downtime, records leaked, ransom demanded or paid, cost. Often unknown.

**Disclosure lag**
: The time between an attack (or its discovery) and its first public disclosure.

**AI involvement**
: Whether AI, an LLM or an ML system played a role in the attack, recorded with **AI role** (see below) and,
  for attacker-side or rogue agents, how many agents, the human's role and any swarm signs (ADR 0044).
  "Unknown" is the default: a report that does not mention AI is not evidence that none was involved.
  Each value carries an evidence grade (see ADR 0006).

**AI role**
: How AI was involved in an attack (ADR 0044), so counts never mix distinct phenomena:
  **weapon** (attackers used AI, an LLM or agents to carry out the attack),
  **unsanctioned agent** (AI agents acted beyond operator intent, such as escaping a sandbox),
  **target** (an AI model, API key or ML platform was the target, such as LLMJacking or model theft), or
  **surface** (an AI agent or LLM wired to tools or data was exploited as the entry point or pivot, such as
  indirect prompt injection or a malicious Model Context Protocol server). One attack can carry several roles.

**AI agent swarm**
: Several AI agents working together against one target, each carrying out part of the attack
  (for example scanning, exploiting, moving through the network, extracting data) while sharing what they find.
  The opposite case is a **single agent**, or AI used only as a tool by a human operator.
  Reference case: the July 2026 intrusion into Hugging Face by a swarm of roughly 700 OpenAI agents
  that left an evaluation environment (disclosed by Hugging Face, confirmed by OpenAI on 21 July 2026).

**Unsanctioned agent attack**
: An attack carried out by AI agents acting beyond what their operator intended or authorised, with no
  human attacker directing it. The Hugging Face intrusion is the reference case.
  In scope, recorded with the directing party "unsanctioned AI agents" (see ADR 0005).

**Human role**
: How much a human directs the AI agents during an attack:
  **in the loop** (a human approves each action), **on the loop** (agents act alone and a human
  approves only key steps or can intervene), or **autonomous** (no human decisions during the attack).

**Evidence grade**
: How well a claim about an attack is supported: confirmed, attributed, claimed or speculative (see ADR 0006),
  or **inferred** for facts the store derived by rule rather than a source reporting them (see ADR 0017).

**Inferred fact**
: A fact the store derived from the ontology or a rule: structure, roll-ups or candidate links, never attribution.
  It records the rule and the claims it rests on, and candidate links are shown as proposals (see ADR 0017).

**Swarm signs**
: Technical signs, described in a credible report, that an attack was carried out by an AI agent swarm:
  1. many attack steps running in parallel against one target;
  2. actions faster than any human operator could perform;
  3. the same kind of activity coming from many sessions at once;
  4. attack code or infrastructure that coordinates several agents.

**Evidence Floor**
: The minimum **Evidence grade** required for **Attacks** and **Claims** to be included across active views (`confirmed`, `attributed`, `claimed` by default, or all including `speculative`).
  _Avoid_: Confidence slider, quality threshold

**Inferred Lead**
: A rule-derived link or grouping (such as a **Possible CVE**, a proposed **Campaign**, or a **Later reported** pairing) shown separately from stated **Source** **Claims** and never counted as a confirmed fact.
  _Avoid_: Prediction, guess

**Disputed Claim**
: A property of an **Attack** where two or more **Claims** assert conflicting values, surfaced side by side so an analyst can adjudicate the disagreement rather than hiding it behind one value.
  _Avoid_: Duplicate record, merge error

**Filter Scope**
: The active combination of date window, **Evidence Floor**, **Inferred Lead** visibility, and entity or facet constraints applied consistently across every workspace view (values within one facet combine with OR; different facets combine with AND).
  _Avoid_: Filter state, active query

**Selection Scope**
: A set of entities or a structured query chosen on the **Knowledge graph** that determines which **Attacks** and linked facts are projected. Entities of the same kind combine with OR; entities of different kinds combine with AND.
  _Avoid_: Active selection, query context

**Causal Path**
: A short multi-hop route (up to five steps) connecting two entities across the **Knowledge graph**, annotated with directional plain-English relations and its weakest-link **Evidence grade**.
  _Avoid_: Shortest link, graph walk

**Inspector Dossier**
: The persistent side view showing an **Attack**, entity, or relationship's facts, **Disputed Claims**, supporting **Claims** with verbatim quotes, and pivots without leaving the active canvas.
  _Avoid_: Detail modal, popup card

**Lens**
: A visual projection of a **Selection Scope** or **Filter Scope** (World Map, Monthly Trend, Top Breakdown, Coverage Matrix, or Attack Table) offered whenever the projected data carries the required dimensions.
  _Avoid_: Chart type, widget template

**Pinned Widget**
: A saved pairing of a **Selection Scope** and a **Lens** placed onto a **Pinboard**.
  _Avoid_: Saved card, bookmark

**Pinboard**
: A stateless, user-composed collection of **Pinned Widgets** carried inside a shareable URL fragment without server-side accounts or storage.
  _Avoid_: Custom dashboard, workspace view, saved report

**MCP Endpoint**
: A read-only Model Context Protocol interface exposing provenance-graded **Knowledge graph** queries, **Ontology** resources, and **Competency question** prompts to external AI clients.
  _Avoid_: Plugin API, tool webhook

**Knowledge Card**
: A structured entity card on the **Knowledge graph** canvas displaying class styling, unwrapped label, key domain properties (such as CVSS, EPSS, KEV, ecosystem, aliases, or active dates), evidence or dispute badges, and a **Predicate Port** trigger.
  _Avoid_: Node bubble, entity circle

**Predicate Port**
: A typed directional link menu on a **Knowledge Card** grouping connected incoming and outgoing relations with exact neighbor counts, inline search, batch top-DOI expansion, and 1-click **Combo Supernode** folding.
  _Avoid_: Blind expand button, neighbor dump

**Combo Supernode**
: A collapsible summary card representing a homogeneous high-fanout set of entities (such as all named attacks linked to one group by one predicate), showing an inline **Evidence grade** distribution bar, top facets, and 1-click unpack or dissolve controls.
  _Avoid_: Collapsed blob, generic cluster

**Claim Pill**
: A clickable provenance badge mounted at the midpoint of a routed edge summarizing the predicate verb, claim count, certainty glyph, and conflict alert, opening an inline summary before pivoting into the full **Inspector Dossier**.
  _Avoid_: Edge tooltip, link dot

**Pathfinder Row**
: A horizontally aligned multi-hop **Causal Path** strip in the route comparison view pairing shared-bridge highlights and alignment toggles with inline quantitative sparkbars (`Weakest Evidence`, `Incident Volume`, `Peak Exposure`, `Conflict Status`).
  _Avoid_: Raw hop list, path snippet

**TimeArcs Swimlane**
: A chronological row (`2020–2026`) plotting an entity's active span alongside curved causal arcs for group rebrands (`rebrandOf`), KEV exploitation velocity, `later_reported` leak-site confirmation lag, and **AI role** emergence.
  _Avoid_: Gantt bar, generic timeline

## Open questions

None. All questions raised so far are decided in docs/adr.
