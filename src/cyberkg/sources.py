"""The sources the converters read, described as cy:Source (ADR 0023, docs/sources.md)."""

from __future__ import annotations

from dataclasses import dataclass

from . import ns
from .model import IRI, Batch, Literal


@dataclass(frozen=True)
class Source:
    key: str
    label: str
    kind: str  # a value of vocab:source-kind
    url: str | None = None
    licence: str | None = None

    @property
    def iri(self) -> IRI:
        return IRI(ns.source_iri(self.key))

    def describe(self, batch: Batch) -> None:
        batch.typed(self.iri, "Source")
        batch.label(self.iri, self.label)
        batch.state(self.iri, ns.cy("sourceKind"), IRI(ns.vocab("source-kind", self.kind)))
        if self.url:
            batch.state(self.iri, ns.cy("url"), Literal(self.url, ns.XSD + "anyURI"))
        if self.licence:
            batch.state(self.iri, ns.cy("licence"), Literal(self.licence))


MITRE_ATTACK = Source(
    "mitre-attack-enterprise", "MITRE ATT&CK Enterprise", "reference-dataset",
    "https://attack.mitre.org/", "to check (see docs/sources.md)",
)
MISP_THREAT_ACTOR = Source(
    "misp-galaxy-threat-actor", "MISP galaxy: threat actors", "reference-dataset",
    "https://www.misp-project.org/galaxy.html", "to check (see docs/sources.md)",
)
MISP_RANSOMWARE = Source(
    "misp-galaxy-ransomware", "MISP galaxy: ransomware", "reference-dataset",
    "https://www.misp-project.org/galaxy.html", "to check (see docs/sources.md)",
)
OSV = Source(
    "osv-advisories", "Open Source Vulnerabilities (OSV and GitHub Advisory Database)", "reference-dataset",
    "https://osv.dev/", "CC BY 4.0 (see docs/sources.md)",
)
CISA_KEV = Source(
    "cisa-kev", "CISA Known Exploited Vulnerabilities catalogue", "government-catalogue",
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "to check (see docs/sources.md)",
)


def leak_site_tracker(name: str, url: str | None = None) -> Source:
    """A leak-site tracker. Its claims are graded at most 'claimed' (ADR 0021)."""
    return Source(f"leak-tracker-{name}", f"Leak-site tracker: {name}", "leak-site-tracker", url,
                  "to check (see docs/sources.md)")


HHS_OCR = Source(
    "hhs-ocr-breach-portal", "US HHS Office for Civil Rights: breaches of unsecured health information",
    "regulator-notice", "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf",
    "US federal government work, public domain (see docs/sources.md)",
)

CVE_LIST = Source(
    "cve-list", "CVE List (CVE Program records, cvelistV5)", "reference-dataset",
    "https://github.com/CVEProject/cvelistV5", "CVE Terms of Use (free to use with attribution, see docs/sources.md)",
)
FIRST_EPSS = Source(
    "first-epss", "FIRST Exploit Prediction Scoring System (EPSS)", "reference-dataset",
    "https://www.first.org/epss/", "free to use with attribution (see docs/sources.md)",
)
RANSOMWARE_LIVE_PROFILES = Source(
    "ransomware-live-groups", "ransomware.live group profiles (free API)", "reference-dataset",
    "https://www.ransomware.live/", "to check (see docs/sources.md)",
)
RANSOMWARE_LIVE_PRESS = Source(
    "ransomware-live-press", "ransomware.live: attacks reported in the press (free API)", "news",
    "https://www.ransomware.live/", "to check (see docs/sources.md)",
)
ORCA_AI_ARCHIVE = Source(
    "orca-ai-incident-archive", "Orca AI Incident Archive", "incident-dataset",
    "https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive", "CC BY 4.0 (see docs/sources.md)",
)
AI_AGENT_INCIDENTS = Source(
    "ai-agent-incidents", "AI Agent Incidents dataset (basitalisandhu/ai-agent-incidents)", "incident-dataset",
    "https://github.com/basitalisandhu/ai-agent-incidents", "CC BY 4.0 (see docs/sources.md)",
)
EUREPOC = Source(
    "eurepoc-global", "European Repository of Cyber Incidents (EuRepoC) Global Dataset", "incident-dataset",
    "https://zenodo.org/records/14965395", "CC BY-NC 4.0 (see docs/sources.md)",
)
CISSM = Source(
    "cissm-cyber-events", "CISSM / GoTech Cyber Events Database (University of Maryland)", "incident-dataset",
    "https://cybereventsdatabase.org/", "Public academic dataset with citation (see docs/sources.md)",
)
