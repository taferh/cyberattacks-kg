# Sources and their licences

One row per source used (ADR 0023). Fill in the licence and terms before the source is first collected.

| Source | Used for | Licence / terms | Checked on |
|---|---|---|---|
| CISSM / GoTech Cyber Events Database (University of Maryland) | Backbone, all types since 2020 (XLSX snapshot + CSV fallback) | Public academic dataset, citation required (`cybereventsdatabase.org`) | 2026-12-27 |
| EuRepoC Global Dataset (Zenodo `10.5281/zenodo.14965395`) | Backbone, state-linked, political and critical-infrastructure incidents since 2020 | CC BY-NC 4.0 (allowed under ADR 0043) | 2026-12-27 |
| Leak-site tracker: ransomware.live, month by month since 2020 (ADR 0033) | Extortion listings, metadata only | _to check_: free API, attribution to ransomware.live | |
| ransomware.live free API: group profiles (ADR 0036) | Techniques with detail, tools by purpose, other names, CVEs named in the detail. Leak-site addresses and descriptions are dropped at download | _to check_: free API, attribution to ransomware.live; paid API not used | |
| ransomware.live free API: attacks reported in the press (ADR 0036) | Victim, domain, country, date, group, article URL (the last 100, accumulated weekly) | _to check_: free API, attribution to ransomware.live | |
| FIRST EPSS scores, through FIRST's public API (api.first.org; ADR 0036) | Probability of exploitation in the next 30 days, for the CVEs in the graph | _to check_: free public API, FIRST asks for attribution (given on methods.html) | |
| US HHS OCR breach portal, hacking incidents since 2020 (ADR 0033) | Named US healthcare attacks, people affected, report dates | US federal government work, public domain | 2026-12-20 |
| US state attorney-general breach lists | Data breaches, disclosure dates | _to check_ | |
| Have I Been Pwned breach list | Data breaches | _to check_ | |
| CISA Known Exploited Vulnerabilities (cisagov/kev-data mirror as fallback) | Exploited vulnerabilities, product, ransomware use | CC0 1.0; no CISA logo or endorsement | 2026-12-21 |
| CVE List (CVEProject/cvelistV5), records of the CVEs in the graph (ADR 0036) | Publication date, CVSS, CWE weakness, affected products, CISA ADP "automatable" | CVE Program Terms of Use (free to search, download and use) | 2026-12-21 |
| MITRE ATT&CK, enterprise (ADR 0036) | Groups, techniques, malware and tools, mitigations, MITRE campaigns, CVEs named in descriptions | Royalty-free licence; reproduce MITRE's copyright notice and licence (on methods.html) | 2026-12-21 |
| MISP threat-actor galaxy | Group aliases, suspected state | CC0 1.0 or BSD 2-Clause (dual) | 2026-12-21 |
| GDELT | Finding news articles | _to check_ | |
| News articles | Claims, quotes, named victims | Stored privately; short quotes only | |
| FinaPolat/Qwen3-8B-GO-KGC, a model (ADR 0043) | Second news extractor: grounded, typed triples | CC BY-NC-SA 4.0 (model and training data); credit given on methods.html and in the dataset card; the public dataset is CC BY-NC-SA 4.0 | 2026-12-22 |
| Orca AI Incident Archive (`Continuum-AI-Corp/Orca-AI-Incident-Archive`; ADR 0044) | Real-world AI, LLM and agent security incidents, roles, confidence and primary source links | CC BY 4.0 (attribution to Orca AI Incident Archive contributors) | 2026-12-23 |
| AI Agent Incidents (`basitalisandhu/ai-agent-incidents`; ADR 0044) | AI agent and LLM security incidents coded by role (weapon, target, surface), CVEs and MITRE ATLAS mappings | Data CC BY 4.0, code MIT | 2026-12-23 |
| Government / CERT advisories, AI-provider and vendor reports | Primary evidence | _to check per publisher_ | |
