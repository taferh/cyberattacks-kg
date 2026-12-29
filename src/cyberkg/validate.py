"""SHACL validation of RDF 1.2 files before indexing (ADR 0016, ADR 0019).

pySHACL works on RDF 1.1, so the data graph is built from the asserted statements and each claim's
provenance; the rdf:reifies links themselves are checked by the reader (every reified statement
must be asserted).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from rdflib import Graph
from rdflib import Literal as RLiteral
from rdflib import URIRef

from . import ns
from .model import IRI, Literal
from .rdf12 import TripleTerm, read_ntriples12, to_nquads

ROOT = Path(__file__).resolve().parents[2]
ONTOLOGY = ROOT / "ontology" / "cyber.ttl"
LOZE_ALIGNMENT = ROOT / "ontology" / "loze-alignment.ttl"
SHAPES = ROOT / "shapes" / "cyber-shapes.ttl"


def _r(t):
    if isinstance(t, IRI):
        return URIRef(t.value)
    if isinstance(t, Literal):
        return RLiteral(t.value, datatype=URIRef(t.datatype) if t.datatype else None, lang=t.lang)
    raise TypeError(t)


def data_graph(lines: Iterable[str]) -> Graph:
    lines = list(lines)
    to_nquads(lines, _Null())  # raises if a reified statement is not asserted
    g = Graph()
    for s, p, o in read_ntriples12(lines):
        if p.value == ns.RDF_REIFIES or isinstance(o, TripleTerm):
            continue
        g.add((_r(s), _r(p), _r(o)))
    return g


def ontology_nquads(out) -> int:
    """Write the ontology, its vocabularies and the Loze alignment as N-Quads in their own graph, for QLever."""
    g = Graph().parse(ONTOLOGY)
    if LOZE_ALIGNMENT.exists():
        g.parse(LOZE_ALIGNMENT)
    n = 0
    for line in g.serialize(format="nt").splitlines():
        if line.strip():
            out.write(line.rstrip()[:-1].rstrip() + f" <{ns.GRAPH_ONTOLOGY}> .\n")
            n += 1
    return n


class _Null:
    def write(self, _: str) -> None:
        pass


def validate(lines: Iterable[str]) -> tuple[bool, str]:
    g = data_graph(lines)
    g.parse(ONTOLOGY)
    shapes = Graph().parse(SHAPES)
    import pyshacl  # here only: the Space imports this module without pySHACL
    conforms, _, text = pyshacl.validate(g, shacl_graph=shapes, advanced=True, inference="none")
    return bool(conforms), text


# ---------------------------------------------------------------- sampling, for large graphs

def sample_lines(open_lines, subjects: int = 2000, seed: int = 7) -> list[str]:
    """Pick random claim subjects and keep a closed piece of the graph around them for SHACL.

    `open_lines` returns a fresh iterator over the N-Triples 1.2 lines (it is read up to five times; lines are
    split on spaces, not parsed, which holds for files this package writes). Kept: every claim about
    the sampled subjects, the claims' provenance and sources, and the plain statements (types, labels)
    of the subjects, the claims' objects and the sources.
    """
    import random

    reifies = f"<{ns.RDF_REIFIES}>"
    source_p = f"<{ns.cy('source')}>"

    def split(line: str):
        parts = line.split(" ", 2)
        return parts if len(parts) == 3 else None

    # 1: claim subjects
    subs: set[str] = set()
    for line in open_lines():
        sp = split(line)
        if sp and sp[1] == reifies:
            subs.add(sp[2][4:].split(" ", 1)[0])
    rng = random.Random(seed)
    chosen = set(rng.sample(sorted(subs), min(subjects, len(subs))))

    # 2: their claims, and the claims' objects
    claims: set[str] = set()
    keep_triples: set[str] = set()
    entities: set[str] = set(chosen)
    for line in open_lines():
        sp = split(line)
        if sp and sp[1] == reifies:
            inner = sp[2][4:].rsplit(" )>>", 1)[0]
            s, p, o = inner.split(" ", 2)
            if s in chosen:
                claims.add(sp[0])
                keep_triples.add(inner)
                if o.startswith("<"):
                    entities.add(o)

    # 3: the claims that the sampled inferred facts rest on, with their statements
    rests_p = f"<{ns.cy('restsOn')}>"
    rested: set[str] = set()
    extra: set[str] = set()  # their subjects and objects: only identifying statements are kept
    ident = {f"<{x}>" for x in (ns.RDF_TYPE, ns.RDFS_LABEL, ns.cy("cveId"), ns.cy("mitreId"), ns.cy("vendor"),
                                 ns.cy("cweId"), ns.cy("domain"), ns.cy("purl"), ns.cy("ecosystem"))}
    for line in open_lines():
        sp = split(line)
        if sp and sp[0] in claims and sp[1] == rests_p:
            rested.add(sp[2].rsplit(" .", 1)[0].strip())
    if rested:
        for line in open_lines():
            sp = split(line)
            if sp and sp[1] == reifies and sp[0] in rested:
                inner = sp[2][4:].rsplit(" )>>", 1)[0]
                s, p, o = inner.split(" ", 2)
                claims.add(sp[0])
                keep_triples.add(inner)
                extra.add(s)
                if o.startswith("<"):
                    extra.add(o)

    # 4: the claims' sources (kept whole)
    sources: set[str] = set()
    for line in open_lines():
        sp = split(line)
        if sp and sp[0] in claims and sp[1] == source_p:
            sources.add(sp[2].rsplit(" .", 1)[0].strip())
    # entities met only as objects keep their identifying statements, not their own claimed links, whose
    # objects would be outside the sample
    full = chosen | sources
    extra = (entities | extra) - full

    # 5: keep claim lines, the claimed statements, and anything else said about kept entities
    out = []
    for line in open_lines():
        sp = split(line)
        if not sp:
            continue
        triple = line.rstrip().rsplit(" .", 1)[0]
        if (sp[0] in claims or triple in keep_triples or (sp[0] in full and sp[1] != reifies)
                or (sp[0] in extra and sp[1] in ident)):
            out.append(line if line.endswith("\n") else line + "\n")
    return out
