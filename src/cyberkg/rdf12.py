"""RDF 1.2 files (the source of truth) and their conversion for QLever.

Files are N-Triples 1.2: one triple per line, readable by any RDF 1.2 tool. Each claim is written as

    <s> <p> <o> .                                   # the statement, asserted
    <claim> rdf:reifies <<( <s> <p> <o> )>> .       # the claim reifies it
    <claim> cy:source <source> .                    # ... and carries its provenance
    ...

Under RDF 1.2 a reified statement is not asserted by the reification alone, so the writer always
writes the asserted line too, and the reader refuses a file where it is missing (ADR 0016).

QLever has no RDF 1.2 (ADR 0019), so `to_nquads` puts each claimed statement in a named graph named
by its claim, the claim's provenance in a claims-metadata graph, and plain statements in an
entities graph (ADR 0020).
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TextIO

from . import ns
from .model import IRI, Batch, Literal, Term


# ---------------------------------------------------------------- writing

def _escape(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return "".join(out)


def term(t: Term) -> str:
    if isinstance(t, IRI):
        return f"<{t.value}>"
    s = f'"{_escape(t.value)}"'
    if t.lang:
        return f"{s}@{t.lang}"
    if t.datatype and t.datatype != ns.XSD + "string":
        return f"{s}^^<{t.datatype}>"
    return s


def write_ntriples12(batch: Batch, out: TextIO) -> int:
    """Write a batch as N-Triples 1.2. Returns the number of lines written."""
    n = 0
    for st in batch.statements:
        out.write(f"{term(st.s)} {term(st.p)} {term(st.o)} .\n")
        n += 1
    for c in batch.claims:
        triple = f"{term(c.s)} {term(c.p)} {term(c.o)}"
        out.write(f"{triple} .\n")
        ci = term(c.iri)
        out.write(f"{ci} <{ns.RDF_REIFIES}> <<( {triple} )>> .\n")
        n += 2
        for p, o in c.annotations():
            out.write(f"{ci} {term(p)} {term(o)} .\n")
            n += 1
    return n


# ---------------------------------------------------------------- reading

@dataclass(frozen=True)
class TripleTerm:
    s: Term
    p: IRI
    o: "Term | TripleTerm"


_TOKEN = re.compile(
    r"""\s*(?:
        (?P<iri><[^<>"{}|^`\\\s]*>)
      | (?P<lit>"(?:[^"\\]|\\.)*")(?:\^\^(?P<dt><[^>]*>)|@(?P<lang>[A-Za-z]+(?:-[A-Za-z0-9]+)*))?
      | (?P<open><<\()
      | (?P<close>\)>>)
      | (?P<bnode>_:[A-Za-z0-9_\-.]+)
      | (?P<dot>\.)
    )""",
    re.X,
)

_UNESCAPE = re.compile(r'\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|(.))')
_SIMPLE = {"t": "\t", "n": "\n", "r": "\r", "b": "\b", "f": "\f", '"': '"', "'": "'", "\\": "\\"}


def _unescape(s: str) -> str:
    def rep(m: re.Match) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 16))
        return _SIMPLE[m.group(3)]

    return _UNESCAPE.sub(rep, s)


class ParseError(ValueError):
    pass


def _tokens(line: str, lineno: int) -> list[tuple[str, object]]:
    pos, toks = 0, []
    line = line.rstrip()
    while pos < len(line):
        m = _TOKEN.match(line, pos)
        if not m or m.end() == pos:
            raise ParseError(f"line {lineno}: cannot read at column {pos}: {line[pos:pos + 30]!r}")
        pos = m.end()
        if m.group("iri"):
            toks.append(("term", IRI(m.group("iri")[1:-1])))
        elif m.group("lit"):
            dt = m.group("dt")
            toks.append(("term", Literal(_unescape(m.group("lit")[1:-1]),
                                          dt[1:-1] if dt else None, m.group("lang"))))
        elif m.group("open"):
            toks.append(("open", None))
        elif m.group("close"):
            toks.append(("close", None))
        elif m.group("bnode"):
            raise ParseError(f"line {lineno}: blank nodes are not used in these files")
        elif m.group("dot"):
            toks.append(("dot", None))
    return toks


def _parse_term(toks: list, i: int, lineno: int):
    kind, val = toks[i]
    if kind == "term":
        return val, i + 1
    if kind == "open":
        s, i = _parse_term(toks, i + 1, lineno)
        p, i = _parse_term(toks, i, lineno)
        o, i = _parse_term(toks, i, lineno)
        if toks[i][0] != "close" or not isinstance(p, IRI):
            raise ParseError(f"line {lineno}: malformed triple term")
        return TripleTerm(s, p, o), i + 1
    raise ParseError(f"line {lineno}: unexpected token {kind}")


def read_ntriples12(lines: Iterable[str]) -> Iterator[tuple[Term, IRI, "Term | TripleTerm"]]:
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        toks = _tokens(stripped, lineno)
        s, i = _parse_term(toks, 0, lineno)
        p, i = _parse_term(toks, i, lineno)
        o, i = _parse_term(toks, i, lineno)
        if i != len(toks) - 1 or toks[i][0] != "dot" or not isinstance(p, IRI):
            raise ParseError(f"line {lineno}: expected '<s> <p> <o> .'")
        yield s, p, o


# ---------------------------------------------------------------- conversion for QLever

def _triple_text(s, p, o) -> str:
    return f"{term(s)} {term(p)} {term(o)}"


def to_nquads(lines: "Iterable[str] | Callable[[], Iterable[str]]", out: TextIO,
              rename: dict[str, str] | None = None) -> dict[str, int]:
    """Convert N-Triples 1.2 to N-Quads with one named graph per claim (ADR 0020).

    `lines` is read twice: pass a list, or a function that returns a fresh iterator (for large files).
    Memory holds the claims (their IRIs and reified triples), not the whole graph.
    `rename` maps record IRIs onto the records they were merged into (ADR 0011); it is applied to subjects and
    objects everywhere except in the cy:mergedInto statements that record the merges.
    Raises ParseError if a reified statement is not also asserted.
    """
    src = lines if callable(lines) else (lambda: lines)
    if rename:
        merged_into = ns.cy("mergedInto")

        def r(t):
            return IRI(rename[t.value]) if isinstance(t, IRI) and t.value in rename else t

        def again():
            for s, p, o in read_ntriples12(src()):
                if p.value == merged_into:
                    yield s, p, o
                elif isinstance(o, TripleTerm):
                    yield r(s), p, TripleTerm(r(o.s), o.p, r(o.o))
                else:
                    yield r(s), p, r(o)
    else:
        def again():
            return read_ntriples12(src())

    # pass 1: which triples are reified, and by which claims
    reifies: dict[str, list[str]] = defaultdict(list)
    for s, p, o in again():
        if p.value == ns.RDF_REIFIES:
            if not isinstance(o, TripleTerm) or not isinstance(s, IRI):
                raise ParseError("rdf:reifies must link a claim IRI to a triple term")
            if isinstance(o.o, TripleTerm):
                raise ParseError("nested triple terms are not used in these files")
            reifies[_triple_text(o.s, o.p, o.o)].append(term(s))
    reifiers = {c for cs in reifies.values() for c in cs}

    # pass 2: write
    counts = {"claim_quads": 0, "meta_quads": 0, "entity_quads": 0, "claims": len(reifiers)}
    seen: set[int] = set()          # 64-bit hashes of lines already written (duplicates across files)
    single_claim_preds = {ns.cy(k) for k in ("source", "evidenceGrade", "extractor", "speaker",
                                             "quote", "sourceRecord", "promptVersion", "retrieved")}
    seen_single: set[tuple[str, str]] = set()  # prevent colliding legacy claim IRIs from emitting two grades/sources
    asserted_reified: set[str] = set()
    meta_g, ent_g = f"<{ns.GRAPH_CLAIMS_META}>", f"<{ns.GRAPH_ENTITIES}>"
    for s, p, o in again():
        if p.value == ns.RDF_REIFIES:
            continue
        if isinstance(o, TripleTerm):
            raise ParseError("triple terms are only used with rdf:reifies")
        text = _triple_text(s, p, o)
        h = hash(text)
        if h in seen:
            continue
        seen.add(h)
        sterm = term(s)
        if sterm in reifiers:
            if p.value in single_claim_preds:
                sk = (sterm, p.value)
                if sk in seen_single:
                    continue
                seen_single.add(sk)
            out.write(f"{text} {meta_g} .\n")
            counts["meta_quads"] += 1
        elif text in reifies:
            asserted_reified.add(text)
            for c in dict.fromkeys(reifies[text]):
                out.write(f"{text} {c} .\n")
                counts["claim_quads"] += 1
        else:
            out.write(f"{text} {ent_g} .\n")
            counts["entity_quads"] += 1

    missing = [t for t in reifies if t not in asserted_reified]
    if missing:
        raise ParseError(f"{len(missing)} reified statement(s) are not asserted, e.g. {missing[0]}")
    return counts
