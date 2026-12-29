"""Deterministic retrospective sanitisation of stored news N-Triples 1.2 files.

Repairs and filters legacy claims already persisted in `rdf/news-*.nt` and `rdf/gokgc-*.nt`
without re-running paid language-model extraction:

1. Re-keys legacy `/org/name/x` and `/org/name/x--<cc>` victims/organisations per incident from
   `cy:nameMentioned` (and `cy:country` when `--<cc>` is absent), un-merging collided non-Latin names.
2. Re-keys legacy `/group/x` objects on `cy:attackedBy` claims using the longest declared label
   that appears in the claim's quote; drops unresolvable `/group/x` claims.
3. Repairs yearless off-by-one dates and drops unsupported dates (`quotes.resolve_date`).
4. Drops unsupported `ransomDemandedUSD`, `ransomPaidUSD`, `recordsLeaked`, `downtimeDays`, and
   (for `llm:*` claims) `attackedBy` / `parentOrganisation` claims whose quote fails support checks.

When a file has zero changes, it is left untouched (idempotent).
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path

from . import ns
from .extract import _LEGAL
from .model import IRI, Batch, Claim, Literal, Term, date_lit
from .quotes import (
    normalise,
    resolve_date,
    supports_downtime_days,
    supports_named_entity,
    supports_ransom,
    supports_records_leaked,
)
from .rdf12 import TripleTerm, read_ntriples12, write_ntriples12

_LEGACY_ORG_RE = re.compile(rf"^{re.escape(ns.ID)}org/name/x(?:--([a-z]{{2}}))?$")
_LEGACY_GROUP = f"{ns.ID}group/x"
_DATE_PREDS = {ns.cy("attackDate"), ns.cy("discoveryDate"), ns.cy("disclosureDate")}
_RANSOM_PREDS = {ns.cy("ransomDemandedUSD"), ns.cy("ransomPaidUSD")}
_RECORDS_PRED = ns.cy("recordsLeaked")
_DOWNTIME_PRED = ns.cy("downtimeDays")
_VICTIM_PRED = ns.cy("victim")
_NAME_PRED = ns.cy("nameMentioned")
_COUNTRY_PRED = ns.cy("country")
_ATTACKED_BY_PRED = ns.cy("attackedBy")
_PARENT_PRED = ns.cy("parentOrganisation")
_SOURCE_PRED = ns.cy("source")
_GRADE_PRED = ns.cy("evidenceGrade")
_EXTRACTOR_PRED = ns.cy("extractor")
_SPEAKER_PRED = ns.cy("speaker")
_QUOTE_PRED = ns.cy("quote")
_RECORD_PRED = ns.cy("sourceRecord")
_PROMPT_PRED = ns.cy("promptVersion")
_RETRIEVED_PRED = ns.cy("retrieved")
_RULE_PRED = ns.cy("rule")
_RESTS_ON_PRED = ns.cy("restsOn")
_PUBLISHED_PRED = ns.cy("publishedDate")
_DOMAIN_PRED = ns.cy("domain")
_CVE_PRED = ns.cy("cveId")
_MITRE_PRED = ns.cy("mitreId")
_ENTITY_PLAIN_PREDS = {ns.RDF_TYPE, ns.RDFS_LABEL, _DOMAIN_PRED, _CVE_PRED, _MITRE_PRED}


def _clean_org_name(name: str) -> str:
    return _LEGAL.sub("", name).strip() or name


def _parse_int(term: Term) -> int | None:
    if not isinstance(term, Literal):
        return None
    s = term.value.strip()
    return int(s) if s.isdigit() and int(s) > 0 else None


def _short_vocab(value: str | None) -> str | None:
    if not value:
        return None
    return value.rsplit("/", 1)[-1]


def _incident_org_names(
    attack_iri: str,
    legacy_org: str,
    claims: list[dict],
    fallback_org_names: dict[str, list[str]],
) -> tuple[str | None, str | None]:
    """Find the victim name and country tied to one `(attack_iri, legacy_org)` incident."""
    m = _LEGACY_ORG_RE.match(legacy_org)
    cc_from_iri = m.group(1).upper() if m and m.group(1) else None

    atk_v_quotes = {
        normalise(c["meta"].get(_QUOTE_PRED, ""))
        for c in claims
        if c["s"].value == attack_iri and c["p"].value == _VICTIM_PRED and c["o"].value == legacy_org
        and c["meta"].get(_QUOTE_PRED)
    }
    atk_sources = {
        c["meta"].get(_SOURCE_PRED)
        for c in claims
        if c["s"].value == attack_iri and c["meta"].get(_SOURCE_PRED)
    }
    name_claims = [
        c for c in claims
        if c["s"].value == legacy_org and c["p"].value == _NAME_PRED and isinstance(c["o"], Literal)
    ]

    picked_name: str | None = None
    # 1. Exact quote match with the attack's victim claim
    for c in name_claims:
        q = normalise(c["meta"].get(_QUOTE_PRED, ""))
        if q and q in atk_v_quotes:
            picked_name = c["o"].value.strip()
            break
    # 2. Same source as the attack, preferring a name mentioned in the victim quote
    if not picked_name:
        same_src = [c for c in name_claims if c["meta"].get(_SOURCE_PRED) in atk_sources]
        for c in same_src:
            nm = c["o"].value.strip()
            if nm and any(normalise(nm) in vq for vq in atk_v_quotes):
                picked_name = nm
                break
        if not picked_name and same_src:
            picked_name = same_src[0]["o"].value.strip()
    # 3. Single fallback name for this legacy org in the file
    if not picked_name and fallback_org_names.get(legacy_org):
        for nm in fallback_org_names[legacy_org]:
            if any(normalise(nm) in vq for vq in atk_v_quotes):
                picked_name = nm
                break
        if not picked_name:
            picked_name = fallback_org_names[legacy_org][0]

    country = cc_from_iri
    if not country:
        for c in claims:
            if (c["s"].value == legacy_org and c["p"].value == _COUNTRY_PRED
                    and isinstance(c["o"], Literal) and c["meta"].get(_SOURCE_PRED) in atk_sources):
                raw_cc = c["o"].value.strip().upper()
                if re.fullmatch(r"[A-Z]{2}", raw_cc):
                    country = raw_cc
                    break
    return picked_name, country


def clean_file(path: Path) -> dict[str, int]:
    """Sanitise one N-Triples 1.2 news file in place. Returns counts of changes made."""
    stats = {
        "changed": 0,
        "orgs_rekeyed": 0,
        "groups_rekeyed": 0,
        "groups_dropped": 0,
        "dates_repaired": 0,
        "dates_dropped": 0,
        "ransom_dropped": 0,
        "records_dropped": 0,
        "downtime_dropped": 0,
        "entities_dropped": 0,
        "claims_kept": 0,
        "claims_dropped": 0,
    }
    if not path.exists() or path.stat().st_size == 0:
        return stats

    plain_statements: list[tuple[IRI, IRI, Term]] = []
    reified_order: list[str] = []
    reified_triple: dict[str, tuple[IRI, IRI, Term]] = {}
    claim_meta: dict[str, dict[str, str]] = defaultdict(dict)
    claim_rests_on: dict[str, list[str]] = defaultdict(list)
    published_by_source: dict[str, str] = {}
    legacy_group_labels: list[str] = []
    fallback_org_names: dict[str, list[str]] = defaultdict(list)
    entity_labels: dict[str, list[str]] = defaultdict(list)

    with path.open(encoding="utf-8") as fh:
        for s, p, o in read_ntriples12(fh):
            sv, pv = s.value, p.value
            if pv == ns.RDF_REIFIES and isinstance(o, TripleTerm) and isinstance(s, IRI):
                if not isinstance(o.s, IRI) or isinstance(o.o, TripleTerm):
                    continue
                if sv not in reified_triple:
                    reified_order.append(sv)
                reified_triple[sv] = (o.s, o.p, o.o)
                continue
            if sv.startswith(f"{ns.ID}claim/"):
                if pv == _RESTS_ON_PRED and isinstance(o, IRI):
                    claim_rests_on[sv].append(o.value)
                elif pv != ns.RDF_TYPE and hasattr(o, "value"):
                    claim_meta[sv][pv] = o.value
                continue
            if isinstance(o, TripleTerm):
                continue
            plain_statements.append((s, p, o))
            if pv == _PUBLISHED_PRED and isinstance(o, Literal):
                published_by_source[sv] = o.value
            elif pv == ns.RDFS_LABEL and isinstance(o, Literal):
                entity_labels[sv].append(o.value)
                if sv == _LEGACY_GROUP and o.value.strip():
                    legacy_group_labels.append(o.value.strip())

    # Assemble ordered claim records and drop duplicate asserted triples later via Batch
    claims: list[dict] = []
    for cid in reified_order:
        cs, cp, co = reified_triple[cid]
        meta = dict(claim_meta.get(cid, {}))
        claims.append({"id": cid, "s": cs, "p": cp, "o": co, "meta": meta, "rests_on": tuple(claim_rests_on.get(cid, ()))})
        if cp.value == _NAME_PRED and isinstance(co, Literal) and _LEGACY_ORG_RE.match(cs.value):
            nm = co.value.strip()
            if nm and nm not in fallback_org_names[cs.value]:
                fallback_org_names[cs.value].append(nm)

    legacy_group_labels = sorted(set(legacy_group_labels), key=len, reverse=True)

    # Map legacy /org/name/x(--cc)? per attack incident (and also track org-level claims per source/quote)
    attack_legacy_map: dict[tuple[str, str], IRI] = {}
    attack_victim_names: dict[str, set[str]] = defaultdict(set)
    source_legacy_map: dict[tuple[str, str], IRI] = {}
    for c in claims:
        if c["p"].value == _VICTIM_PRED and isinstance(c["o"], IRI):
            atk = c["s"].value
            org = c["o"].value
            if _LEGACY_ORG_RE.match(org):
                key = (atk, org)
                if key not in attack_legacy_map:
                    nm, cc = _incident_org_names(atk, org, claims, fallback_org_names)
                    if nm and nm.strip().casefold() != "x":
                        new_iri = IRI(ns.org_iri(name=_clean_org_name(nm), country=cc))
                        if new_iri.value != org:
                            attack_legacy_map[key] = new_iri
                            stats["orgs_rekeyed"] += 1
                        attack_victim_names[atk].add(nm)
            else:
                q = c["meta"].get(_QUOTE_PRED, "")
                if q:
                    for nm in fallback_org_names.get(org, ()):
                        if normalise(nm) in normalise(q):
                            attack_victim_names[atk].add(nm)

    # Also capture victim names from non-legacy org nameMentioned claims sharing a source
    org_name_by_src: dict[tuple[str, str], list[str]] = defaultdict(list)
    for c in claims:
        if c["p"].value == _NAME_PRED and isinstance(c["o"], Literal):
            src = c["meta"].get(_SOURCE_PRED, "")
            org_name_by_src[(src, c["s"].value)].append(c["o"].value.strip())
    for c in claims:
        if c["p"].value == _VICTIM_PRED and isinstance(c["o"], IRI) and not _LEGACY_ORG_RE.match(c["o"].value):
            src = c["meta"].get(_SOURCE_PRED, "")
            for nm in org_name_by_src.get((src, c["o"].value), ()):
                attack_victim_names[c["s"].value].add(nm)

    # Build a mapping from `(legacy_org, quote)` / `(legacy_org, source)` for org-subject claims
    quote_legacy_map: dict[tuple[str, str], IRI] = {}
    for c in claims:
        if c["p"].value == _VICTIM_PRED and isinstance(c["o"], IRI):
            key = (c["s"].value, c["o"].value)
            if key in attack_legacy_map:
                new_iri = attack_legacy_map[key]
                q = normalise(c["meta"].get(_QUOTE_PRED, ""))
                if q:
                    quote_legacy_map[(c["o"].value, q)] = new_iri

    # Build a per-source mapping only when a source maps a legacy org to one distinct victim
    by_src_org: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (atk, org), new_iri in attack_legacy_map.items():
        for c in claims:
            if c["s"].value == atk and c["p"].value == _VICTIM_PRED and c["o"].value == org:
                src = c["meta"].get(_SOURCE_PRED)
                if src:
                    by_src_org[(src, org)].add(new_iri.value)
    for (src, org), targets in by_src_org.items():
        if len(targets) == 1:
            source_legacy_map[(src, org)] = IRI(next(iter(targets)))

    # Process every claim
    batch = Batch()
    referenced_entities: set[str] = set()
    referenced_sources: set[str] = set()
    new_group_labels: dict[str, str] = {}
    new_org_types: set[str] = set()
    dirty = False

    def _remap_org(org_iri: IRI, atk_hint: str | None, meta: dict[str, str], name_lit: str | None = None) -> IRI:
        ov = org_iri.value
        m = _LEGACY_ORG_RE.match(ov)
        if not m:
            return org_iri
        if atk_hint and (atk_hint, ov) in attack_legacy_map:
            return attack_legacy_map[(atk_hint, ov)]
        q = normalise(meta.get(_QUOTE_PRED, ""))
        if q and (ov, q) in quote_legacy_map:
            return quote_legacy_map[(ov, q)]
        if name_lit and name_lit.strip().casefold() != "x":
            cc = m.group(1).upper() if m.group(1) else None
            return IRI(ns.org_iri(name=_clean_org_name(name_lit.strip()), country=cc))
        src = meta.get(_SOURCE_PRED)
        if src and (src, ov) in source_legacy_map:
            return source_legacy_map[(src, ov)]
        # Try matching any known name for this legacy org inside the claim's quote
        if q:
            for nm in fallback_org_names.get(ov, ()):
                if normalise(nm) in q and nm.strip().casefold() != "x":
                    cc = m.group(1).upper() if m.group(1) else None
                    return IRI(ns.org_iri(name=_clean_org_name(nm), country=cc))
        return org_iri

    for c in claims:
        cs, cp, co = c["s"], c["p"], c["o"]
        meta = c["meta"]
        pv = cp.value
        quote = meta.get(_QUOTE_PRED, "")
        src_str = meta.get(_SOURCE_PRED, "")
        extractor = meta.get(_EXTRACTOR_PRED, "")
        grade = _short_vocab(meta.get(_GRADE_PRED)) or "claimed"
        speaker = _short_vocab(meta.get(_SPEAKER_PRED))
        record = meta.get(_RECORD_PRED)
        prompt_v = meta.get(_PROMPT_PRED)
        retrieved = meta.get(_RETRIEVED_PRED)
        rule = meta.get(_RULE_PRED)
        pub = published_by_source.get(src_str)

        # Remap legacy /org/name/x(--cc)? subjects and objects
        new_s, new_o = cs, co
        if pv == _VICTIM_PRED and isinstance(co, IRI):
            remapped = _remap_org(co, cs.value, meta)
            if remapped != co:
                new_o = remapped
                new_org_types.add(remapped.value)
                dirty = True
        elif pv == _PARENT_PRED and isinstance(co, IRI):
            remapped = _remap_org(co, None, meta)
            if remapped != co:
                new_o = remapped
                new_org_types.add(remapped.value)
                dirty = True
        if _LEGACY_ORG_RE.match(cs.value):
            nm_hint = co.value if pv == _NAME_PRED and isinstance(co, Literal) else None
            remapped = _remap_org(cs, None, meta, name_lit=nm_hint)
            if remapped != cs:
                new_s = remapped
                new_org_types.add(remapped.value)
                dirty = True
            elif pv in (_COUNTRY_PRED, ns.cy("sector"), ns.cy("sizeBand"), ns.cy("isIndividual")):
                # An org-level attribute whose legacy subject cannot be assigned to a single victim is orphaned
                if len({t.value for (s_k, o_k), t in attack_legacy_map.items() if o_k == cs.value}) > 1:
                    dirty = True
                    stats["claims_dropped"] += 1
                    stats["entities_dropped"] += 1
                    continue

        # Remap legacy /group/x objects
        if pv == _ATTACKED_BY_PRED and isinstance(co, IRI) and co.value == _LEGACY_GROUP:
            q_norm = normalise(quote)
            matched_lbl = next((lbl for lbl in legacy_group_labels if normalise(lbl) in q_norm), None)
            if matched_lbl and matched_lbl.strip().casefold() != "x":
                new_o = IRI(ns.group_iri(matched_lbl))
                new_group_labels[new_o.value] = matched_lbl
                stats["groups_rekeyed"] += 1
                dirty = True
            else:
                stats["groups_dropped"] += 1
                stats["claims_dropped"] += 1
                dirty = True
                continue

        # Semantic / value-support validation (only when a quote is present)
        if quote:
            if pv in _DATE_PREDS and isinstance(co, Literal):
                resolved = resolve_date(co.value, quote, pub)
                if resolved is None:
                    stats["dates_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue
                if resolved.isoformat() != co.value:
                    new_o = date_lit(resolved.isoformat())
                    stats["dates_repaired"] += 1
                    dirty = True
            elif pv in _RANSOM_PREDS:
                num = _parse_int(co)
                vnames = sorted(attack_victim_names.get(new_s.value, ()))
                ok = False
                if num is not None:
                    if not vnames:
                        ok = supports_ransom(num, quote)
                    else:
                        ok = any(supports_ransom(num, quote, victim=vn) for vn in vnames)
                if not ok:
                    stats["ransom_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue
            elif pv == _RECORDS_PRED:
                num = _parse_int(co)
                if num is None or not supports_records_leaked(num, quote):
                    stats["records_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue
            elif pv == _DOWNTIME_PRED:
                num = _parse_int(co)
                if num is None or not supports_downtime_days(num, quote):
                    stats["downtime_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue
            elif extractor.startswith("llm:") and pv == _ATTACKED_BY_PRED and isinstance(new_o, IRI):
                labels = [new_group_labels[new_o.value]] if new_o.value in new_group_labels else entity_labels.get(new_o.value, [])
                if not labels:
                    labels = [new_o.value.rsplit("/", 1)[-1]]
                if not any(supports_named_entity(lbl, quote) for lbl in labels):
                    stats["entities_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue
            elif extractor.startswith("llm:") and pv == _PARENT_PRED and isinstance(new_o, IRI):
                pnames = fallback_org_names.get(co.value, []) or [
                    oc["o"].value for oc in claims
                    if oc["s"].value in (co.value, new_o.value) and oc["p"].value == _NAME_PRED and isinstance(oc["o"], Literal)
                ]
                if not pnames:
                    pnames = [new_o.value.rsplit("/", 1)[-1].split("--", 1)[0]]
                if not any(supports_named_entity(nm, quote) for nm in pnames):
                    stats["entities_dropped"] += 1
                    stats["claims_dropped"] += 1
                    dirty = True
                    continue

        if not src_str:
            continue
        batch.claim(Claim(
            new_s, cp, new_o, IRI(src_str), grade, extractor,
            speaker=speaker, quote=quote or None, record=record,
            prompt_version=prompt_v, retrieved=retrieved, rule=rule, rests_on=c["rests_on"],
        ))
        referenced_entities.add(new_s.value)
        if isinstance(new_o, IRI):
            referenced_entities.add(new_o.value)
        referenced_sources.add(src_str)
        stats["claims_kept"] += 1

    if not dirty:
        return stats

    # Rebuild plain statements only for sources and entities still referenced by kept claims
    clean_batch = Batch()
    for s, p, o in plain_statements:
        sv, pv = s.value, p.value
        if sv.startswith(f"{ns.ID}source/"):
            if sv in referenced_sources:
                clean_batch.state(s, p, o)
        elif pv in _ENTITY_PLAIN_PREDS and sv in referenced_entities:
            clean_batch.state(s, p, o)
    for org_iri in sorted(new_org_types):
        if org_iri in referenced_entities:
            clean_batch.typed(org_iri, "Organisation")
    for grp_iri, lbl in sorted(new_group_labels.items()):
        if grp_iri in referenced_entities:
            clean_batch.typed(grp_iri, "AttackerGroup")
            clean_batch.label(grp_iri, lbl)
    clean_batch.extend(batch)

    tmp = path.with_name(path.name + ".part")
    with tmp.open("w", encoding="utf-8") as fh:
        write_ntriples12(clean_batch, fh)
    os.replace(tmp, path)
    stats["changed"] = 1
    return stats


def clean_dir(rdf_dir: Path) -> dict[str, int]:
    """Sanitise all `news-*.nt` and `gokgc-*.nt` files under `rdf_dir`."""
    totals: dict[str, int] = defaultdict(int)
    files = sorted([*rdf_dir.glob("news-*.nt"), *rdf_dir.glob("gokgc-*.nt")]) if rdf_dir.is_dir() else []
    totals["files_scanned"] = len(files)
    for f in files:
        res = clean_file(f)
        for k, v in res.items():
            totals[k] += v
    return dict(totals)
