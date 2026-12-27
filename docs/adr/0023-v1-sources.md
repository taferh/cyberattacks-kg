# 0023: Sources for v1

- Status: accepted
- Date: 2026-12-18

## Context

v1 needs data from 2020 onwards with at least one source per main type of attack (ADR 0009). Building everything
from raw news is slow; curated datasets already classify many attacks. The operator chose not to limit the approach
by any future publisher's licensing constraints.

## Decision

v1 collects from all of these:

| Role | Sources |
|---|---|
| Backbone, all attack types | University of Maryland CISSM Cyber Events Database; European Repository of Cyber Incidents (EuRepoC) |
| Extortion | A leak-site tracker such as ransomware.live or RansomLook (listing metadata only, ADR 0021) |
| Data breaches | US HHS breach portal; US state attorney-general breach lists; Have I Been Pwned breach list |
| Exploitation | CISA Known Exploited Vulnerabilities; CVE and NVD records |
| Techniques and groups | MITRE ATT&CK (STIX); MISP threat-actor galaxy |
| News, to confirm and enrich | GDELT to find articles, then the articles themselves, in any language |
| Primary reports | Government and CERT advisories; AI-provider threat reports; security-vendor reports |

- No source is dropped for its licence. Each source's licence and terms are recorded in `docs/sources.md` where it is used.
- Raw article texts are stored privately, used only for extraction and the three-setup comparison (ADR 0014),
  and never republished. The public dashboard shows short quotes with links to the original.

## Consequences

- If the dashboard or the post later becomes commercial, the recorded licences show which sources need permission.
- The backbone datasets set the 2020-onwards counts; news is where named victims (ADR 0021), quotes and AI-agent cases come from.
- The extraction cost (ADR 0012) can now be estimated from the volume of these sources.
