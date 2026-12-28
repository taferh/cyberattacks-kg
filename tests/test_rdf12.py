import io

import pytest

from cyberkg import ns
from cyberkg.model import IRI, Batch, Claim, Literal
from cyberkg.rdf12 import ParseError, TripleTerm, read_ntriples12, to_nquads, write_ntriples12

from conftest import to_lines


def test_round_trip_and_escaping():
    b = Batch()
    s, src = IRI(ns.ID + "org/example.com"), IRI(ns.source_iri("x"))
    quote = 'He said "it\'s down"\nback\\slash'
    b.claim(Claim(s, IRI(ns.cy("nameMentioned")), Literal("Exämple", lang="de"), src, "claimed", "t",
                  quote=quote))
    lines = to_lines(b)
    triples = list(read_ntriples12(lines))
    reif = [t for t in triples if t[1].value == ns.RDF_REIFIES]
    assert len(reif) == 1 and isinstance(reif[0][2], TripleTerm)
    assert reif[0][2].o == Literal("Exämple", lang="de")
    assert (b.claims[0].iri, IRI(ns.cy("quote")), Literal(quote)) in triples
    # the reified triple is asserted as well
    assert (s, IRI(ns.cy("nameMentioned")), Literal("Exämple", lang="de")) in triples


def test_blank_nodes_rejected():
    with pytest.raises(ParseError):
        list(read_ntriples12(["_:b <http://x/p> <http://x/o> .\n"]))


def test_nquads_one_graph_per_claim(batches):
    lines = to_lines(batches["misp-threat-actor"])
    out = io.StringIO()
    counts = to_nquads(lines, out)
    quads = out.getvalue().splitlines()
    assert counts["claims"] == len(batches["misp-threat-actor"].claims)
    claim_graphs = {q.rsplit(" ", 2)[-2] for q in quads if "/claim/" in q.rsplit(" ", 2)[-2]}
    assert len(claim_graphs) == counts["claims"]
    assert not any(ns.RDF_REIFIES in q for q in quads)
    assert counts["entity_quads"] > 0 and counts["meta_quads"] > 0


def test_same_triple_two_claims_two_graphs():
    b = Batch()
    s, p, o = IRI(ns.group_iri("a")), IRI(ns.cy("alias")), Literal("b")
    for key in ("one", "two"):
        b.claim(Claim(s, p, o, IRI(ns.source_iri(key)), "attributed", "t", record=key))
    out = io.StringIO()
    counts = to_nquads(to_lines(b), out)
    assert counts["claim_quads"] == 2  # the triple sits in both claims' graphs


def test_unasserted_reification_is_refused(batches):
    lines = to_lines(batches["kev"])
    reified = next(l for l in lines if ns.RDF_REIFIES in l)
    inner = reified.split("<<( ", 1)[1].rsplit(" )>>", 1)[0] + " .\n"
    broken = [l for l in lines if l != inner]
    with pytest.raises(ParseError, match="not asserted"):
        to_nquads(broken, io.StringIO())


def test_claim_needs_quote_or_record():
    with pytest.raises(ValueError):
        Claim(IRI("http://x/s"), IRI("http://x/p"), Literal("o"), IRI("http://x/src"), "claimed", "t")
    with pytest.raises(ValueError):
        Claim(IRI("http://x/s"), IRI("http://x/p"), Literal("o"), IRI("http://x/src"), "sure", "t", record="r")


def test_different_grades_get_distinct_claim_iris_and_nquads_dedups_legacy_collisions():
    s, p, o, src = IRI(ns.attack_iri("a")), IRI(ns.cy("attackDate")), Literal("2026-12-20"), IRI(ns.source_iri("news-1"))
    c1 = Claim(s, p, o, src, "attributed", "llm:m1", quote="Hit on 2026-12-20")
    c2 = Claim(s, p, o, src, "claimed", "llm:m1", quote="Hit on 2026-12-20")
    assert c1.iri != c2.iri

    # Legacy colliding claim IRI with two different grades in two files must keep only one grade quad.
    c_iri = IRI(ns.ID + "claim/legacycollision1234567")
    legacy_lines = [
        f"<{s.value}> <{p.value}> \"2026-12-20\" .\n",
        f"<{c_iri.value}> <{ns.RDF_REIFIES}> <<( <{s.value}> <{p.value}> \"2026-12-20\" )>> .\n",
        f"<{c_iri.value}> <{ns.cy('evidenceGrade')}> <{ns.vocab('evidence-grade', 'attributed')}> .\n",
        f"<{c_iri.value}> <{ns.cy('evidenceGrade')}> <{ns.vocab('evidence-grade', 'claimed')}> .\n",
    ]
    out = io.StringIO()
    to_nquads(legacy_lines, out)
    grade_lines = [ln for ln in out.getvalue().splitlines() if "evidenceGrade" in ln]
    assert len(grade_lines) == 1
