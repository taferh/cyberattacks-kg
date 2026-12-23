from cyberkg import ns
from cyberkg.model import IRI, Batch, Claim, Literal
from cyberkg.sources import leak_site_tracker
from cyberkg.validate import validate

from conftest import to_lines


def test_all_converters_conform(batches):
    lines = [l for b in batches.values() for l in to_lines(b)]
    ok, report = validate(lines)
    assert ok, report


def _leak_batch(grade: str, record: str = "t|g|v|2024-01-01") -> Batch:
    src = leak_site_tracker("t")
    b = Batch()
    src.describe(b)
    org = IRI(ns.org_iri(domain="example.com"))
    b.typed(org, "Organisation")
    b.claim(Claim(org, IRI(ns.cy("nameMentioned")), Literal("Example"), src.iri, grade, "t", record=record))
    return b


def test_leak_site_claim_cannot_be_confirmed():
    ok, report = validate(to_lines(_leak_batch("confirmed")))
    assert not ok and "ADR 0021" in report
    ok, _ = validate(to_lines(_leak_batch("claimed")))
    assert ok


def test_onion_record_refused():
    ok, report = validate(to_lines(_leak_batch("claimed", record="http://abc.onion/x")))
    assert not ok


def test_bad_country_refused():
    b = _leak_batch("claimed")
    b.state(IRI(ns.org_iri(domain="example.com")), ns.cy("country"), Literal("Germany"))
    ok, _ = validate(to_lines(b))
    assert not ok


def test_sample_keeps_what_inferred_facts_rest_on(batches):
    """A sampled inferred fact (a product's category, resting on KEV's affectsProduct claim) arrives with the claim
    it rests on and that claim's source, so the sample still conforms."""
    from cyberkg.validate import sample_lines, validate
    lines = to_lines(batches["kev"])
    sample = sample_lines(lambda: iter(lines), subjects=1000)
    assert any(ns.cy("restsOn") in ln for ln in sample)
    assert any(ns.cy("affectsProduct") in ln for ln in sample)
    ok, report = validate(sample)
    assert ok, report


def test_loze_alignment_parses_and_maps_defined_cy_terms():
    import io

    from rdflib import Graph, RDFS, URIRef

    from cyberkg.validate import LOZE_ALIGNMENT, ONTOLOGY, ontology_nquads

    ont = Graph().parse(ONTOLOGY)
    al = Graph().parse(LOZE_ALIGNMENT)
    assert len(al) >= 15
    ont_subjects = set(ont.subjects())
    aligned = [s for s in set(al.subjects(RDFS.subClassOf)) | set(al.subjects(RDFS.subPropertyOf)) if str(s).startswith(ns.CY)]
    assert aligned and all(s in ont_subjects for s in aligned)
    assert (URIRef(ns.cy("Attack")), RDFS.subClassOf, URIRef("https://loze-ontology.org/Eventuality")) in al
    assert (URIRef(ns.cy("Product")), RDFS.subClassOf, URIRef("https://loze-ontology.org/SchematicParticular")) in al

    buf = io.StringIO()
    ontology_nquads(buf)
    assert "https://loze-ontology.org/Eventuality" in buf.getvalue()
