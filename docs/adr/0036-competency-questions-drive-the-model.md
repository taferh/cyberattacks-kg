# 0036: Competency questions drive the model; more reference data linked

- Status: accepted
- Date: 2026-12-21

## Context

The owner's aim is to show what a knowledge graph adds over a flat table. The first dashboard counted attacks by
sector, country and group: the same answers a spreadsheet gives. The graph showed little of its value because the
data connected little: vulnerabilities, techniques and groups were loaded but not linked to the attacks, and the
two sources that describe the same breach (a leak-site listing and the victim's own report to a regulator) were
never joined. Ontology practice starts from competency questions: the questions the graph must answer, from which
the classes, properties and data follow.

## Decision

1. The questions are written in `docs/competency-questions.md`, from a DevSecOps engineer's point of view (am I
   exposed, what do I fix first, what should I watch for). Each names the path through the graph that answers it
   and its status. The dashboard's analysis sections are organised by these questions (not by chart type), each
   showing its answer and the path; the three-setup comparison uses them as test questions.
2. The model grows only where a question needs it:
   - Vulnerability: `publishedDate`, `cvssScore`, `cvssSeverity`, `weakness` (CWE, a new class), `automatable`,
     `epssScore`, `epssPercentile`.
   - Product: `productCategory` (VPN, firewall, file transfer…), set by a keyword rule and graded inferred.
   - `exploits` now applies to attacks, campaigns, groups and software.
   - New classes Software (malware or tool), Mitigation, Weakness; properties `usesSoftware`, `mitigates`,
     `attributedTo` (campaign → group), `firstSeen`, `lastSeen`, `subTechniqueOf`, `laterReportedAs`.
3. New free sources only (no paid feed): the CVE List (CVEProject on GitHub, only the CVEs the graph mentions),
   CISA KEV from CISA's own GitHub repository (the cisa.gov file stays the first choice), FIRST EPSS, ransomware.live's
   free group profiles (techniques, tools, CVEs; the leak-site addresses in the same records are dropped at download)
   and its feed of press-reported attacks (victim, domain, news link; no summaries). MITRE ATT&CK is read further:
   campaigns, software, mitigations, sub-techniques, and the CVEs named in its descriptions (with the passage
   quoted).
4. Two new rules (ADR 0017), graded inferred:
   - `group-exploits-cve`: an attack by a group that exploits a CVE, dated from the CVE's publication to two years
     after, possibly went through that CVE.
   - `claim-later-reported`: a leak-site claim against an organisation that the organisation itself reports to a
     regulator between 60 days before and 365 days after the listing is probably the same incident
     (`laterReportedAs`). Reports within 60 days are already folded into one attack by the merge step (ADR 0011).

## Consequences

- The dashboard can answer exposure questions (which exploited CVEs affect which product categories, how fast
  exploitation follows disclosure) and link threats to mitigations, which a list of attacks cannot.
- Inferred links are many and weak; they are always labelled "possibly" and counted apart from stated ones.
- Questions 10 (packages, CI/CD) and part of 11 and 14 wait for further sources.
