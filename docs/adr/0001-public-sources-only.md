# 0001: Use public sources only

- Status: accepted
- Date: 2026-12-17

## Context

The data could come from public reporting, from the operator's own security
incidents, or from both. A public blog post is a planned output.

## Decision

The dashboard covers only attacks reported in public sources.
No internal incident or security-monitoring data is used.

## Consequences

- Everything shown on the dashboard can be published, including in the blog post, without redaction.
- Records will be incomplete and inconsistent from one source to another. The data model must handle
  fields that are unknown or disputed, and must record which source each claim comes from.
- Low-level technical indicators (IPs, file hashes) will be rare. Linking will rely on
  higher-level details: attacker group, sector, entry point, vulnerabilities (CVEs), ATT&CK techniques.
- Internal incidents can be added later if the attack record does not depend on where its data came from.
