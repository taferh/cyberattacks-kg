"""Namespaces and IRI minting.

Every IRI the pipeline creates is minted here, so the same thing always gets the same IRI
whichever source mentions it (the basis of merging, ADR 0011).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata

# The identifiers keep the project's first name: every saved and published graph uses them (ADR 0042).
BASE = "https://taferh.github.io/cyberattack-dashboard/"
CY = BASE + "ns#"
VOCAB = BASE + "vocab/"
ID = BASE + "id/"

RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
RDFS = "http://www.w3.org/2000/01/rdf-schema#"
XSD = "http://www.w3.org/2001/XMLSchema#"
SKOS = "http://www.w3.org/2004/02/skos/core#"
SCHEMA = "https://schema.org/"
LOZE = "https://loze-ontology.org/"

RDF_TYPE = RDF + "type"
RDF_REIFIES = RDF + "reifies"
RDFS_LABEL = RDFS + "label"
SKOS_CLOSE_MATCH = SKOS + "closeMatch"

# Named graphs used when loading into QLever (ADR 0020).
GRAPH_ENTITIES = ID + "graph/entities"
GRAPH_CLAIMS_META = ID + "graph/claims-meta"
GRAPH_ONTOLOGY = ID + "graph/ontology"


def cy(local: str) -> str:
    return CY + local


def vocab(scheme: str, value: str) -> str:
    return f"{VOCAB}{scheme}/{value}"


def slug(text: str, max_len: int = 80) -> str:
    """A stable, ASCII, lower-case slug for use in IRIs."""
    nfkd = unicodedata.normalize("NFKD", text)
    ascii_slug = re.sub(r"[^a-zA-Z0-9]+", "-", nfkd.encode("ascii", "ignore").decode("ascii")).strip("-").lower()
    non_ascii_alnum = sum(1 for ch in nfkd if ord(ch) > 127 and ch.isalnum())
    if not ascii_slug:
        if non_ascii_alnum:
            key = unicodedata.normalize("NFKC", text).strip().casefold()
            return f"u-{short_hash(key, length=12)}"
        return "x"
    if non_ascii_alnum >= 2:
        key = unicodedata.normalize("NFKC", text).strip().casefold()
        suffix = f"-{short_hash(key, length=8)}"
        return ascii_slug[: max(1, max_len - len(suffix))] + suffix
    return ascii_slug[:max_len]


def short_hash(*parts: str, length: int = 16) -> str:
    h = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return h[:length]


_DOMAIN_RE = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)\.?(?:[/:].*)?$", re.I)


def normalise_domain(text: str | None) -> str | None:
    """Return a bare lower-case domain if `text` is or contains one at its start, else None."""
    if not text:
        return None
    m = _DOMAIN_RE.match(text.strip())
    if not m:
        return None
    domain = m.group(1).lower()
    tld = domain.rsplit(".", 1)[-1]
    if not re.fullmatch(r"[a-z]{2,24}", tld):
        return None
    return domain


def org_iri(domain: str | None = None, name: str | None = None, country: str | None = None) -> str:
    """Organisations are keyed primarily by web domain, secondarily by name and country (ADR 0011)."""
    if domain:
        return f"{ID}org/{domain}"
    if not name:
        raise ValueError("an organisation needs a domain or a name")
    key = slug(name) + (f"--{country.lower()}" if country else "")
    return f"{ID}org/name/{key}"


def group_iri(name: str) -> str:
    return f"{ID}group/{slug(name)}"


def mitre_group_iri(mitre_id: str) -> str:
    return f"{ID}group/mitre/{mitre_id.upper()}"


def technique_iri(mitre_id: str) -> str:
    return f"{ID}technique/{mitre_id.upper()}"


def vulnerability_iri(cve_id: str) -> str:
    return f"{ID}vulnerability/{cve_id.upper()}"


def software_iri(name: str) -> str:
    """Malware and tools are keyed by name, so MITRE's record and a tracker's meet without a merge."""
    return f"{ID}software/{slug(name)}"


def mitigation_iri(mitre_id: str) -> str:
    return f"{ID}mitigation/{mitre_id.upper()}"


def weakness_iri(cwe_id: str) -> str:
    return f"{ID}weakness/{cwe_id.upper()}"


def mitre_campaign_iri(mitre_id: str) -> str:
    return f"{ID}campaign/mitre/{mitre_id.upper()}"


def product_iri(vendor: str, product: str) -> str:
    return f"{ID}product/{slug(vendor)}/{slug(product)}"


def package_iri(ecosystem: str, name: str) -> str:
    return f"{ID}package/{slug(ecosystem)}/{slug(name, max_len=120)}"


def source_iri(key: str) -> str:
    return f"{ID}source/{slug(key)}"


def attack_iri(*key_parts: str) -> str:
    return f"{ID}attack/{short_hash(*key_parts)}"


def claim_iri(*key_parts: str) -> str:
    return f"{ID}claim/{short_hash(*key_parts, length=24)}"
