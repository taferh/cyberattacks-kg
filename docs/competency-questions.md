# Competency questions

The questions the graph must answer, written from the point of view of a DevSecOps or security engineer: someone
who builds, deploys and patches services and wants to know **am I exposed, what do I fix first, and what should I
watch for**. They drive the model (ADR 0036): every class and property in `ontology/cyber.ttl` should serve at least
one of them, and every question names the path through the graph that answers it. They are also the test set of
the three-setup comparison (`eval/questions.json`, ADR 0014).

Status: **answered** (the dashboard or Explore shows the answer), **partly** (some of the data is there),
**later** (needs a source not yet read).

## A. Exposure and what to patch first

| # | Question | Path through the graph | Sources | Status |
|---|---|---|---|---|
| CQ1 | Which vulnerabilities are exploited by ransomware or state groups now, and which affect the products we run? | Vulnerability → `affectsProduct` → Product (`vendor`, `productCategory`); Vulnerability ← `exploits` ← AttackerGroup (`directedBy`, `suspectedState`); `usedInRansomware`, `knownExploitedSince` | CISA KEV, MITRE ATT&CK, ransomware.live group profiles | answered |
| CQ2 | How fast does exploitation follow disclosure: CVE published → added to KEV → first attack by a group that exploits it? This sets patch deadlines. | Vulnerability `publishedDate`, `knownExploitedSince`; Attack → `attackedBy` → Group → `exploits` → Vulnerability | CVE List, KEV, ATT&CK, leak sites | answered |
| CQ3 | Which kinds of product (VPN, firewall, file transfer, remote access…) are the most common way in? | Product `productCategory` (rule, graded inferred) ← `affectsProduct` ← Vulnerability ← `exploits` | KEV, ATT&CK | answered |
| CQ4 | Which vulnerabilities are likely to be exploited soon (high EPSS score, not yet in KEV)? | Vulnerability `epssScore`, `epssPercentile`, no `knownExploitedSince` | FIRST EPSS | answered |
| CQ5 | For one CVE: who exploits it, in which campaigns, against which sectors and countries, since when? | Vulnerability ← `exploits` ← Group / Campaign; Group ← `attackedBy` ← Attack → `victim` → Organisation (`sector`, `country`) | ATT&CK, ransomware.live, KEV, leak sites, news | answered |

## B. Who threatens us

| # | Question | Path | Sources | Status |
|---|---|---|---|---|
| CQ6 | Which groups hit our sector and region most, and are they rising? | Attack → `attackedBy`, `victim` → `sector`, `country`; dates | leak sites, HHS, news | answered |
| CQ7 | Which techniques and tools do those groups use, especially to get in, and which mitigations cover them? | Group → `usesTechnique` → Technique (`tactic`) ← `mitigates` ← Mitigation; Group → `usesSoftware` → Software | ATT&CK, ransomware.live group profiles | answered |
| CQ8 | Which groups are the same operation under another name? | Group `alias`; merged groups (`mergedInto`); `cy:rebrandOf`; `firstSeen`/`lastSeen` | ATT&CK, MISP (threat-actor & ransomware), pipeline active-period rule | answered |

## C. Supply chain and CI/CD

| # | Question | Path | Sources | Status |
|---|---|---|---|---|
| CQ9 | Which attacks came through a supplier or a product (MOVEit, Kaseya, Citrix Bleed…), and how many victims did each produce? | Campaign → `exploits` → Vulnerability → Product; Attack → `partOf` → Campaign; Attack → `entryPoint` | ATT&CK campaigns, news, EuRepoC, CISSM, campaign rules (inferred) | answered |
| CQ10 | Have packages or CI/CD components we depend on been compromised (malicious packages, poisoned GitHub Actions)? | Vulnerability → `affectsPackage` → Package (`purl`, `ecosystem`, `advisoryId`, `isMaliciousPackage`) | OSV, GitHub Advisory Database | answered |
| CQ11 | How often do attacks start from stolen credentials rather than vulnerabilities? | Attack `entryPoint`; Group → `usesTechnique` T1078 / T1133 | news, EuRepoC, CISSM, ATT&CK, ransomware.live | answered |

## D. Impact and disclosure

| # | Question | Path | Sources | Status |
|---|---|---|---|---|
| CQ12 | How many people are affected per group and sector, and how long from attack to disclosure? | Attack `recordsLeaked`, dates; claim → `laterReportedAs` (rule, inferred) → regulator report | HHS, leak sites, news | answered (US healthcare) |
| CQ13 | Which leak-site claims does a regulator or the victim later confirm, and how long after? | Attack (leak-site claim) → `laterReportedAs` → Attack (regulator notice), or one attack with both | leak sites, HHS | answered (US healthcare) |

## E. AI

| # | Question | Path | Sources | Status |
|---|---|---|---|---|
| CQ14 | Which attacks involved AI, LLMs or agents — as weapon, unsanctioned agent, target or attack surface? | Attack `aiRole`, `aiAgentCount`, `humanRole`, `usedTechnique` (ATT&CK / ATLAS); victim `sector` ai-research; Campaign → `exploits` (ShadowRay → CVE-2023-48022) | Orca AI Incident Archive, AI Agent Incidents, news, ATT&CK campaigns | answered |

## How a CVE is linked to an attack

No free source says "this attack used this CVE" in bulk. The graph keeps three levels apart by evidence grade:

1. **Stated for one attack:** a news report or the victim names the CVE. A claim like any other (`exploits`, graded
   by its speaker).
2. **Stated for a group or campaign:** MITRE ATT&CK and ransomware.live's group profiles say a group or campaign
   exploits a CVE, with the passage quoted. Graded attributed (MITRE, or a profile that cites its source), claimed
   (a profile without a citation) or speculative (a profile that says "plausible" or "unconfirmed").
3. **Inferred for an attack:** rule `group-exploits-cve`: an attack by a group that exploits a CVE, dated within two
   years after the CVE was published, is marked "possibly through" that CVE. Graded **inferred**, with the rule and
   the two claims it rests on. Never shown as a fact; the dashboard counts it apart.

## What is not answered

- Detections (ATT&CK data components) are not read; mitigations are.
- No paid feed is used (ransomware.live's paid API, redeyesecurity). The free ransomware.live API gives group
  profiles and a small feed of press-reported attacks.
