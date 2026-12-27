"""US HHS OCR breach portal → named attacks on US healthcare organisations.

Under HIPAA a covered entity must report a breach of health information affecting 500 or more people to the
Office for Civil Rights, which lists it publicly. The listing is the organisation's own report, published by a
regulator, so its claims are graded 'confirmed' with the victim as speaker, and the victim is named (ADR 0021).

Only rows whose "Type of Breach" includes "Hacking/IT Incident" and that were submitted since 2020 are kept: the
portal also lists theft, loss and unauthorised disclosure by staff, which are not cyberattacks. Read:
  Name of Covered Entity → the victim (country US); rows whose name looks like a person are dropped, since
    individual practitioners also report and people are never named (ADR 0021);
  State → kept in the source record only;
  Covered Entity Type → sector 'healthcare' for providers, health plans and clearing houses; business associates
    (vendors, often not health firms) get no sector;
  Individuals Affected → cy:recordsLeaked. This counts people whose information was affected, not records: an
    approximation, stated on the methods page;
  Breach Submission Date → cy:disclosureDate (the report date; the portal gives no attack date).
The free-text "Web Description" of archived rows is not read: it can name people.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Iterable

from .. import ns
from ..model import IRI, Batch, Claim, Literal, date_lit, lit
from ..publish import looks_like_person
from ..sources import HHS_OCR

EXTRACTOR = "converter:hhs-breach@0.1"
SINCE = date(2020, 1, 1)  # ADR 0002
HEALTHCARE_TYPES = {"healthcare provider", "health plan", "healthcare clearing house", "health care clearinghouse"}


def _date(text: str | None) -> date | None:
    m = re.match(r"\s*(\d{1,2})/(\d{1,2})/(\d{4})", text or "")
    if not m:
        return None
    try:
        return date(int(m.group(3)), int(m.group(1)), int(m.group(2)))
    except ValueError:
        return None


def _int(text: str | None) -> int | None:
    digits = re.sub(r"[,\s]", "", text or "")
    return int(digits) if digits.isdigit() else None


def convert(records: Iterable[dict[str, Any]], retrieved: str | None = None) -> Batch:
    src = HHS_OCR
    batch = Batch()
    src.describe(batch)
    stats = {"kept": 0, "not_hacking": 0, "too_old": 0, "incomplete": 0, "person_like": 0, "duplicate": 0}
    seen: set[str] = set()

    for rec in records:
        name = (rec.get("Name of Covered Entity") or "").strip()
        submitted = _date(rec.get("Breach Submission Date"))
        if "hacking/it incident" not in (rec.get("Type of Breach") or "").lower():
            stats["not_hacking"] += 1
            continue
        if not (name and submitted):
            stats["incomplete"] += 1
            continue
        if submitted < SINCE:
            stats["too_old"] += 1
            continue
        if looks_like_person(name):
            stats["person_like"] += 1
            continue
        state = (rec.get("State") or "").strip().upper()
        record = f"hhs-ocr|{name}|{state}|{submitted.isoformat()}"
        if record in seen:  # the current list and the archive can overlap
            stats["duplicate"] += 1
            continue
        seen.add(record)

        org = IRI(ns.org_iri(name=name, country="US"))
        atk = IRI(ns.attack_iri(org.value, "hhs-ocr", submitted.isoformat()))

        def claim(s: IRI, p: str, o) -> None:
            batch.claim(Claim(s, IRI(ns.cy(p)), o, src.iri, "confirmed", EXTRACTOR,
                              speaker="victim", record=record, retrieved=retrieved))

        batch.typed(org, "Organisation")
        claim(org, "nameMentioned", Literal(name))
        claim(org, "country", Literal("US"))
        if (rec.get("Covered Entity Type") or "").strip().lower() in HEALTHCARE_TYPES:
            claim(org, "sector", IRI(ns.vocab("sector", "healthcare")))

        batch.typed(atk, "Attack")
        claim(atk, "victim", org)
        claim(atk, "disclosureDate", date_lit(submitted.isoformat()))
        affected = _int(rec.get("Individuals Affected"))
        if affected:
            claim(atk, "recordsLeaked", lit(affected))
        stats["kept"] += 1

    batch.stats = stats  # type: ignore[attr-defined]
    return batch
