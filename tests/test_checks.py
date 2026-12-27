import io

from rdflib import Dataset

from cyberkg import checks, ns
from cyberkg.model import IRI, Batch, Claim, Literal
from cyberkg.rdf12 import to_nquads
from cyberkg.sources import leak_site_tracker
from cyberkg.synth import generate
from cyberkg.validate import ontology_nquads, sample_lines, validate

from conftest import to_lines


def dataset(lines) -> Dataset:
    buf = io.StringIO()
    to_nquads(lines, buf)
    ontology_nquads(buf)
    ds = Dataset(default_union=True)  # QLever reads the union of graphs too (checked on QLever itself)
    ds.parse(data=buf.getvalue(), format="nquads")
    return ds


def run(ds):
    def execute(q):
        return [{str(k): str(v) for k, v in row.asdict().items()} for row in ds.query(q)]
    return {c.name: rows for c, rows in checks.run(execute)}


def test_converter_output_passes_checks(batches):
    lines = [l for b in batches.values() for l in to_lines(b)]
    failed = {k: v for k, v in run(dataset(lines)).items() if v}
    assert not failed, failed


def test_checks_catch_violations():
    src = leak_site_tracker("t")
    b = Batch()
    src.describe(b)
    org = IRI(ns.org_iri(domain="example.com"))
    b.typed(org, "Organisation")
    b.claim(Claim(org, IRI(ns.cy("nameMentioned")), Literal("Example"), src.iri, "confirmed", "t",
                  record="http://abc.onion/x"))
    b.state(org, ns.cy("country"), Literal("Germany"))
    b.claim(Claim(org, IRI(ns.cy("sector")), IRI(ns.vocab("sector", "nonsense")), src.iri, "claimed", "t", record="r"))
    b.typed(IRI(ns.attack_iri("lonely")), "Attack")
    res = run(dataset(to_lines(b)))
    for name in ("leak-site-grade", "no-leak-links", "identifiers", "sector", "attack-victim"):
        assert res[name], name
    assert not res["claim-source"] and not res["claim-graph"]


def test_synthetic_sample_passes_shacl():
    buf = io.StringIO()
    generate(buf, claims=3000, seed=1)
    lines = buf.getvalue().splitlines(keepends=True)
    sample = sample_lines(lambda: iter(lines), subjects=40)
    assert 0 < len(sample) < len(lines)
    ok, report = validate(sample)
    assert ok, report
    failed = {k: v for k, v in run(dataset(lines)).items() if v}
    assert not failed, failed
