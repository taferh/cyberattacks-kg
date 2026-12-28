"""The in-memory model: terms, plain statements and claims.

A *statement* is an asserted triple that needs no provenance of its own: types, labels, and the
description of a source. A *claim* is a statement made by one source, with its evidence grade and
either the quoted passage (free text) or the source record (structured data) it comes from
(ADR 0006, ADR 0012). Claims are written to RDF 1.2 as reifiers of the asserted triple (ADR 0016)
and loaded into QLever as one named graph each (ADR 0020).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from . import ns


@dataclass(frozen=True)
class IRI:
    value: str

    def __post_init__(self) -> None:
        if not self.value or any(c in self.value for c in ' <>"{}|^`\\\n\r\t'):
            raise ValueError(f"not a valid IRI: {self.value!r}")


@dataclass(frozen=True)
class Literal:
    value: str
    datatype: str | None = None
    lang: str | None = None

    def __post_init__(self) -> None:
        if self.datatype and self.lang:
            raise ValueError("a literal has a datatype or a language tag, not both")


Term = IRI | Literal


def lit(value: object) -> Literal:
    """Make a typed literal from a Python value."""
    if isinstance(value, bool):
        return Literal("true" if value else "false", ns.XSD + "boolean")
    if isinstance(value, int):
        return Literal(str(value), ns.XSD + "integer")
    if isinstance(value, float):
        return Literal(repr(value), ns.XSD + "decimal")
    if isinstance(value, date):
        return Literal(value.isoformat(), ns.XSD + "date")
    return Literal(str(value))


def date_lit(iso: str) -> Literal:
    return Literal(iso, ns.XSD + "date")


@dataclass(frozen=True)
class Statement:
    s: IRI
    p: IRI
    o: Term


GRADES = ("confirmed", "attributed", "claimed", "speculative", "inferred")


@dataclass(frozen=True)
class Claim:
    s: IRI
    p: IRI
    o: Term
    source: IRI
    grade: str
    extractor: str
    speaker: str | None = None
    quote: str | None = None
    record: str | None = None
    prompt_version: str | None = None
    retrieved: str | None = None  # ISO date
    rule: str | None = None  # inferred facts: the rule that produced them (ADR 0017)
    rests_on: tuple[str, ...] = ()  # inferred facts: the claims they rest on

    def __post_init__(self) -> None:
        if self.grade not in GRADES:
            raise ValueError(f"unknown evidence grade {self.grade!r}")
        if not (self.quote or self.record):
            raise ValueError("a claim needs a quote or a source record (ADR 0012)")

    @property
    def iri(self) -> IRI:
        o = self.o.value if isinstance(self.o, IRI) else f"{self.o.value}^^{self.o.datatype}@{self.o.lang}"
        return IRI(ns.claim_iri(self.s.value, self.p.value, o, self.source.value, self.record or self.quote or "",
                                self.grade, self.extractor))

    def annotations(self) -> list[tuple[IRI, Term]]:
        """The claim's own properties, as (predicate, object) pairs on the claim IRI."""
        out: list[tuple[IRI, Term]] = [
            (IRI(ns.RDF_TYPE), IRI(ns.cy("InferredFact" if self.grade == "inferred" else "Claim"))),
            (IRI(ns.cy("source")), self.source),
            (IRI(ns.cy("evidenceGrade")), IRI(ns.vocab("evidence-grade", self.grade))),
            (IRI(ns.cy("extractor")), Literal(self.extractor)),
        ]
        if self.speaker:
            out.append((IRI(ns.cy("speaker")), IRI(ns.vocab("speaker", self.speaker))))
        if self.quote:
            out.append((IRI(ns.cy("quote")), Literal(self.quote)))
        if self.record:
            out.append((IRI(ns.cy("sourceRecord")), Literal(self.record)))
        if self.prompt_version:
            out.append((IRI(ns.cy("promptVersion")), Literal(self.prompt_version)))
        if self.retrieved:
            out.append((IRI(ns.cy("retrieved")), date_lit(self.retrieved)))
        if self.rule:
            out.append((IRI(ns.cy("rule")), Literal(self.rule)))
        for c in self.rests_on:
            out.append((IRI(ns.cy("restsOn")), IRI(c)))
        return out


@dataclass
class Batch:
    """What one converter run produces: plain statements and claims, deduplicated."""

    statements: list[Statement] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    _seen_statements: set = field(default_factory=set, repr=False)
    _seen_claims: set = field(default_factory=set, repr=False)

    def state(self, s: str | IRI, p: str | IRI, o: Term | str) -> None:
        st = Statement(_iri(s), _iri(p), o if isinstance(o, (IRI, Literal)) else IRI(o))
        if st not in self._seen_statements:
            self._seen_statements.add(st)
            self.statements.append(st)

    def label(self, s: str | IRI, text: str) -> None:
        self.state(s, ns.RDFS_LABEL, Literal(text))

    def typed(self, s: str | IRI, cls: str) -> None:
        self.state(s, ns.RDF_TYPE, IRI(ns.cy(cls)))

    def claim(self, c: Claim) -> None:
        key = c.iri
        if key not in self._seen_claims:
            self._seen_claims.add(key)
            self.claims.append(c)

    def extend(self, other: "Batch") -> None:
        for st in other.statements:
            self.state(st.s, st.p, st.o)
        for c in other.claims:
            self.claim(c)


def _iri(x: str | IRI) -> IRI:
    return x if isinstance(x, IRI) else IRI(x)
