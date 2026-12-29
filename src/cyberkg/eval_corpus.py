"""Evaluation corpus helpers for Setup 1b (full structured + news text baseline) and ADR 0018 alias ablation.

- `build_structured_documents(rdf_dir)`: renders every non-news structured source file in `work/rdf/*.nt`
  into compact, human-readable `Article` records so Setup 1b (`1b-ai-alone-full`) searches the exact same
  underlying source facts as the knowledge graph, without merges, inferred links, or SPARQL joins.
- `strip_alias_triples(rdf_dir, out_dir)`: removes `cy:alias` and `cy:rebrandOf` assertions and their
  reified claims across `work/rdf/*.nt` before `merge()` and `load()` for the ADR 0018 ablation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from . import ns
from .extract import Article
from .model import IRI
from .rdf12 import TripleTerm, read_ntriples12

_LEAK = re.compile(r"\.onion\b|\.i2p\b", re.I)
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")

_PRIMARY_CLASSES = {
    ns.cy("Attack"): "Attack",
    ns.cy("AttackerGroup"): "AttackerGroup",
    ns.cy("Vulnerability"): "Vulnerability",
    ns.cy("Campaign"): "Campaign",
    ns.cy("Technique"): "Technique",
    ns.cy("Software"): "Software",
    ns.cy("Mitigation"): "Mitigation",
    ns.cy("Package"): "Package",
}

_LABEL_RANK = {
    ns.RDFS_LABEL: 1,
    ns.cy("nameMentioned"): 2,
    ns.SKOS + "prefLabel": 3,
    ns.cy("cveId"): 4,
    ns.cy("mitreId"): 5,
}

_SKIP_PREDS = {ns.RDF_TYPE, ns.cy("isIndividual"), ns.cy("sourceRecord")}
_DATE_PRIORITY = ("attackDate", "listedDate", "disclosureDate", "discoveryDate", "publishedDate")
_GRADED_PREDS = {"victim", "attackedBy", "directedBy", "exploits", "aiRole", "affectsPackage", "rebrandOf"}
_GRADE_RANK = {"confirmed": 1, "attributed": 2, "claimed": 3, "speculative": 4, "inferred": 5}
_MAX_DOC_CHARS = 16000
_MAX_QUOTE_CHARS = 300


def _short_id(iri: str) -> str:
    for base in (ns.VOCAB, ns.ID, ns.CY):
        if iri.startswith(base):
            return iri.removeprefix(base)
    return iri


def _vocab_slug(iri: str) -> str:
    short = _short_id(iri)
    return short.rsplit("/", 1)[-1] if "/" in short else short


def _local_pred(iri: str) -> str:
    if iri.startswith(ns.CY):
        return iri.removeprefix(ns.CY)
    if iri.startswith(ns.RDFS):
        return "rdfs:" + iri.removeprefix(ns.RDFS)
    if iri.startswith(ns.SKOS):
        return "skos:" + iri.removeprefix(ns.SKOS)
    return iri.rsplit("/", 1)[-1].rsplit("#", 1)[-1]


def _is_news_file(path: Path) -> bool:
    name = path.name
    return name.startswith("news-") or name.startswith("gokgc-")


def build_structured_documents(rdf_dir: Path) -> list[Article]:
    """Build compact plain-text `Article` documents for primary entities in non-news `*.nt` files."""
    files = sorted(p for p in Path(rdf_dir).glob("*.nt") if not _is_news_file(p))
    if not files:
        return []

    labels: dict[str, str] = {}
    label_rank: dict[str, int] = {}
    mitre_ids: dict[str, str] = {}
    cve_meta: dict[str, dict[str, object]] = defaultdict(dict)
    org_meta: dict[str, dict[str, str]] = defaultdict(dict)
    prod_meta: dict[str, dict[str, str]] = defaultdict(dict)
    pkg_meta: dict[str, dict[str, str]] = defaultdict(dict)
    is_individual: set[str] = set()

    claim_target: dict[str, tuple[str, str, str]] = {}
    claim_grade: dict[str, str] = {}
    claim_quote: dict[str, str] = {}

    p_ind = ns.cy("isIndividual")
    p_mitre = ns.cy("mitreId")
    p_cve = ns.cy("cveId")
    p_sev = ns.cy("cvssSeverity")
    p_score = ns.cy("cvssScore")
    p_auto = ns.cy("automatable")
    p_rw = ns.cy("usedInRansomware")
    p_kev = ns.cy("knownExploitedSince")
    p_aff = ns.cy("affectsProduct")
    p_domain = ns.cy("domain")
    p_country = ns.cy("country")
    p_sector = ns.cy("sector")
    p_vendor = ns.cy("vendor")
    p_purl = ns.cy("purl")
    p_eco = ns.cy("ecosystem")
    p_name_m = ns.cy("nameMentioned")
    p_grade = ns.cy("evidenceGrade")
    p_quote = ns.cy("quote")

    # Pass 1: collect labels, entity metadata, privacy flags, and claim provenance across structured files.
    for path in files:
        with path.open(encoding="utf-8") as fh:
            for s, p, o in read_ntriples12(fh):
                sv, pv = s.value, p.value
                if pv == ns.RDF_REIFIES and isinstance(o, TripleTerm):
                    ov = o.o.value if hasattr(o.o, "value") else str(o.o)
                    claim_target[sv] = (o.s.value, o.p.value, ov)
                    continue
                ov = getattr(o, "value", None)
                if ov is None:
                    continue
                ov_s = str(ov)

                if pv in _LABEL_RANK and not _LEAK.search(ov_s):
                    rk = _LABEL_RANK[pv]
                    if rk < label_rank.get(sv, 99):
                        labels[sv] = ov_s
                        label_rank[sv] = rk

                if pv == p_ind and ov_s.lower() == "true":
                    is_individual.add(sv)
                elif pv == p_mitre:
                    mitre_ids[sv] = ov_s
                elif pv == p_cve:
                    cve_meta[sv]["cveId"] = ov_s
                elif pv == p_sev:
                    cve_meta[sv]["cvssSeverity"] = ov_s
                elif pv == p_score:
                    cve_meta[sv]["cvssScore"] = ov_s
                elif pv == p_auto:
                    cve_meta[sv]["automatable"] = ov_s
                elif pv == p_rw:
                    cve_meta[sv]["usedInRansomware"] = ov_s
                elif pv == p_kev:
                    cve_meta[sv]["knownExploitedSince"] = ov_s
                elif pv == p_aff:
                    prods = cve_meta[sv].setdefault("affectsProduct", set())
                    assert isinstance(prods, set)
                    prods.add(ov_s)
                elif pv == p_domain and not _LEAK.search(ov_s):
                    org_meta[sv]["domain"] = ov_s
                elif pv == p_country:
                    org_meta[sv]["country"] = ov_s
                elif pv == p_sector:
                    org_meta[sv]["sector"] = _vocab_slug(ov_s)
                elif pv == p_name_m and not _LEAK.search(ov_s):
                    org_meta[sv].setdefault("name", ov_s)
                elif pv == ns.RDFS_LABEL and "/org/" in sv and not _LEAK.search(ov_s):
                    org_meta[sv]["name"] = ov_s
                elif pv == p_vendor and not _LEAK.search(ov_s):
                    prod_meta[sv]["vendor"] = ov_s
                elif pv == p_purl and not _LEAK.search(ov_s):
                    pkg_meta[sv]["purl"] = ov_s
                elif pv == p_eco and not _LEAK.search(ov_s):
                    pkg_meta[sv]["ecosystem"] = ov_s
                elif pv == ns.RDFS_LABEL and "/product/" in sv and not _LEAK.search(ov_s):
                    prod_meta[sv]["label"] = ov_s
                elif "/claim/" in sv:
                    if pv == p_grade:
                        claim_grade[sv] = _vocab_slug(ov_s)
                    elif pv == p_quote and not _LEAK.search(ov_s):
                        clean_q = re.sub(r"\s+", " ", ov_s).strip()
                        if clean_q:
                            claim_quote[sv] = clean_q[:_MAX_QUOTE_CHARS]

    fact_grade: dict[tuple[str, str, str], str] = {}
    fact_quote: dict[tuple[str, str, str], str] = {}
    for c_iri, triple in claim_target.items():
        gr = claim_grade.get(c_iri)
        if gr:
            prev = fact_grade.get(triple)
            if prev is None or _GRADE_RANK.get(gr, 99) < _GRADE_RANK.get(prev, 99):
                fact_grade[triple] = gr
        qt = claim_quote.get(c_iri)
        if qt and triple not in fact_quote:
            fact_quote[triple] = qt
    claim_target.clear()
    claim_grade.clear()
    claim_quote.clear()

    def _display(iri: str) -> str:
        return labels.get(iri) or org_meta.get(iri, {}).get("name") or _short_id(iri)

    def _format_val(pred_iri: str, obj_iri: str, is_iri: bool) -> str | None:
        if _LEAK.search(obj_iri):
            return None
        if not is_iri:
            return re.sub(r"\s+", " ", obj_iri).strip() or None
        if obj_iri.startswith(ns.VOCAB):
            return _vocab_slug(obj_iri)
        if pred_iri == ns.cy("victim"):
            om = org_meta.get(obj_iri, {})
            name = om.get("name") or _display(obj_iri)
            if _LEAK.search(name):
                return None
            parts = []
            if om.get("sector"):
                parts.append(f"sector: {om['sector']}")
            if om.get("country"):
                parts.append(f"country: {om['country']}")
            if om.get("domain"):
                parts.append(f"domain: {om['domain']}")
            return f"{name} ({', '.join(parts)})" if parts else name
        if pred_iri == ns.cy("exploits"):
            cm = cve_meta.get(obj_iri, {})
            cid = str(cm.get("cveId") or _display(obj_iri))
            parts = []
            if cm.get("cvssSeverity"):
                parts.append(f"severity: {cm['cvssSeverity']}")
            if cm.get("automatable"):
                parts.append(f"automatable: {cm['automatable']}")
            if cm.get("usedInRansomware"):
                parts.append(f"ransomware: {cm['usedInRansomware']}")
            return f"{cid} ({', '.join(parts)})" if parts else cid
        if pred_iri == ns.cy("affectsProduct"):
            pm = prod_meta.get(obj_iri, {})
            pl = pm.get("label") or _display(obj_iri)
            if pm.get("vendor"):
                return f"{pl} (vendor: {pm['vendor']})"
            return pl
        if pred_iri == ns.cy("affectsPackage"):
            pm = pkg_meta.get(obj_iri, {})
            pl = pm.get("purl") or _display(obj_iri)
            if pm.get("ecosystem"):
                return f"{pl} (ecosystem: {pm['ecosystem']})"
            return pl
        if pred_iri == ns.cy("rebrandOf"):
            return _display(obj_iri)
        if pred_iri in (ns.cy("usesTechnique"), ns.cy("mitigates")):
            mid = mitre_ids.get(obj_iri)
            nm = labels.get(obj_iri)
            if mid and nm and mid not in nm:
                return f"{mid} {nm}"
            return nm or mid or _short_id(obj_iri)
        if pred_iri in (ns.cy("usesSoftware"), ns.cy("attackedBy"), ns.cy("attributedTo")):
            mid = mitre_ids.get(obj_iri)
            nm = _display(obj_iri)
            if mid and mid not in nm:
                return f"{nm} ({mid})"
            return nm
        return _display(obj_iri)

    # Pass 2: render one compact document per primary entity per non-news source file.
    docs: list[Article] = []
    for path in files:
        stem = path.stem
        types_by_s: dict[str, list[str]] = defaultdict(list)
        triples_by_s: dict[str, list[tuple[str, str, bool]]] = defaultdict(list)

        with path.open(encoding="utf-8") as fh:
            for s, p, o in read_ntriples12(fh):
                sv, pv = s.value, p.value
                if pv == ns.RDF_REIFIES or isinstance(o, TripleTerm) or "/claim/" in sv:
                    continue
                if _LEAK.search(sv):
                    continue
                ov = getattr(o, "value", None)
                if ov is None:
                    continue
                is_iri = isinstance(o, IRI)
                ov_s = str(ov)
                if pv == ns.RDF_TYPE and ov_s in _PRIMARY_CLASSES:
                    types_by_s[sv].append(_PRIMARY_CLASSES[ov_s])
                elif pv not in _SKIP_PREDS:
                    triples_by_s[sv].append((pv, ov_s, is_iri))

        for sv, cls_list in types_by_s.items():
            if sv in is_individual:
                continue
            cls_name = cls_list[0]
            display_name = _display(sv)
            if _LEAK.search(display_name):
                continue

            header_parts = [f"Record type: {cls_name}", f"Source file: {stem}", f"Name: {display_name}"]
            if sv in mitre_ids and mitre_ids[sv] not in display_name:
                header_parts.append(f"ID: {mitre_ids[sv]}")
            cid = cve_meta.get(sv, {}).get("cveId")
            if cid and str(cid) not in display_name:
                header_parts.append(f"CVE: {cid}")

            grouped: dict[str, list[str]] = defaultdict(list)
            seen_vals: dict[str, set[str]] = defaultdict(set)
            dates_found: dict[str, str] = {}
            quotes_seen: list[str] = []
            quotes_dedup: set[str] = set()

            for pv, ov_s, is_iri in triples_by_s.get(sv, ()):
                plocal = _local_pred(pv)
                if plocal in _DATE_PRIORITY and _ISO_DATE.match(ov_s):
                    dates_found.setdefault(plocal, ov_s[:10])
                formatted = _format_val(pv, ov_s, is_iri)
                if not formatted:
                    continue
                if plocal in _GRADED_PREDS:
                    gr = fact_grade.get((sv, pv, ov_s))
                    if gr:
                        formatted = f"{formatted} [grade: {gr}]"
                if formatted not in seen_vals[plocal]:
                    seen_vals[plocal].add(formatted)
                    grouped[plocal].append(formatted)
                qt = fact_quote.get((sv, pv, ov_s))
                if qt and qt not in quotes_dedup:
                    quotes_dedup.add(qt)
                    quotes_seen.append(qt)

            lines = [" | ".join(header_parts)]
            seen_lines = {lines[0]}
            for plocal in sorted(grouped):
                sep = "; " if any("," in v for v in grouped[plocal]) else ", "
                line = f"{plocal}: {sep.join(grouped[plocal])}"
                if line not in seen_lines:
                    seen_lines.add(line)
                    lines.append(line)
            if quotes_seen:
                q_line = "quotes: " + " | ".join(quotes_seen[:3])
                if q_line not in seen_lines:
                    lines.append(q_line)

            body = "\n".join(lines)[:_MAX_DOC_CHARS]
            best_date = next((dates_found[k] for k in _DATE_PRIORITY if k in dates_found), None)
            docs.append(Article(
                url=f"structured://{stem}/{_short_id(sv)}",
                title=f"[{stem}] {cls_name}: {display_name}",
                text=body,
                published=best_date,
            ))

    return docs


def strip_alias_triples(rdf_dir: Path, out_dir: Path) -> dict[str, int]:
    """Copy `rdf_dir/*.nt` to `out_dir/*.nt` without `cy:alias`, `cy:rebrandOf`, or their claims."""
    rdf_dir = Path(rdf_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_preds = {ns.cy("alias"), ns.cy("rebrandOf")}
    files = sorted(rdf_dir.glob("*.nt"))

    dropped_claims: set[str] = set()
    for path in files:
        with path.open(encoding="utf-8") as fh:
            for s, p, o in read_ntriples12(fh):
                if p.value == ns.RDF_REIFIES and isinstance(o, TripleTerm) and o.p.value in target_preds:
                    dropped_claims.add(s.value)

    dropped_lines = 0
    for path in files:
        dst = out_dir / path.name
        with path.open(encoding="utf-8") as src, dst.open("w", encoding="utf-8") as out:
            for raw in src:
                stripped = raw.strip()
                if not stripped or stripped.startswith("#"):
                    out.write(raw)
                    continue
                s, p, o = next(read_ntriples12([stripped]))
                drop = (
                    p.value in target_preds
                    or (p.value == ns.RDF_REIFIES and isinstance(o, TripleTerm) and o.p.value in target_preds)
                    or s.value in dropped_claims
                )
                if drop:
                    dropped_lines += 1
                else:
                    out.write(raw)

    return {"files": len(files), "dropped_lines": dropped_lines, "dropped_claims": len(dropped_claims)}
