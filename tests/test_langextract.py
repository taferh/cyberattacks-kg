"""Tests for the optional Google LangExtract backend and benchmark integration."""

from __future__ import annotations

import builtins
import re
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from cyberkg import extract, langextract_backend, ns
from cyberkg.validate import validate
from conftest import to_lines


@dataclass
class FakeCharInterval:
    start_pos: int | None
    end_pos: int | None


@dataclass
class FakeExtraction:
    extraction_class: str
    extraction_text: str
    char_interval: FakeCharInterval | None = None
    attributes: dict | None = None


@dataclass
class FakeAnnotatedDocument:
    text: str
    extractions: list[FakeExtraction] = field(default_factory=list)


def _span(text: str, sub: str) -> FakeCharInterval:
    idx = text.index(sub)
    return FakeCharInterval(idx, idx + len(sub))


def _claims(batch, prop: str):
    return [c for c in batch.claims if c.p.value == ns.cy(prop)]


def test_import_without_langextract_and_graceful_import_error(monkeypatch, tmp_path):
    """Core module imports without langextract; calling functions gives a clear install hint."""
    pid = langextract_backend.prompt_id()
    assert re.fullmatch(r"langextract-v\d+\+[0-9a-f]{8}", pid)

    real_import = builtins.__import__

    def block_langextract(name, *args, **kwargs):
        if name == "langextract" or name.startswith("langextract."):
            raise ModuleNotFoundError("No module named 'langextract'")
        return real_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "langextract", raising=False)
    monkeypatch.setattr(builtins, "__import__", block_langextract)

    art = extract.Article(
        url="https://example.com/breach",
        title="Ransomware attack hits Example Hospital",
        text="Example Hospital confirmed a ransomware attack on 10 May 2026.",
    )
    with pytest.raises(ImportError, match=r"langextract.*pip install"):
        langextract_backend.extract_article(art)

    with pytest.raises(ImportError, match=r"langextract.*pip install"):
        langextract_backend.save_audit_html([], tmp_path / "audit.html")


def test_char_offset_exact_quotes_and_grading_integration():
    """Exact char_interval spans become verbatim quotes and flow through to_claims and grading."""
    text = (
        "On 10 May 2026, Example Hospital (examplehospital.org), a US healthcare provider, "
        "confirmed that criminal group LockBit encrypted its servers. "
        "A regulator reported 120,000 patient records were exposed. "
        "Analysts at ThreatWatch believe attackers may have exploited CVE-2023-27350 via an "
        "exposed-service entry point, citing matching web shell logs and hashes."
    )
    art = extract.Article(
        url="https://example.com/hospital-attack",
        title="Example Hospital hit by ransomware",
        text=text,
        published="2026-05-12",
    )
    reg_clause = "A regulator reported 120,000 patient records were exposed."
    enc_clause = "confirmed that criminal group LockBit encrypted its servers"
    doc = FakeAnnotatedDocument(
        text=text,
        extractions=[
            # Short entity span (< 20 chars) -> expands to enclosing verbatim sentence
            FakeExtraction(
                "victim",
                "Example Hospital",
                _span(text, "Example Hospital"),
                {"incident_id": "1", "speaker": "victim", "grade": "confirmed"},
            ),
            # Short domain span -> expands to sentence containing examplehospital.org
            FakeExtraction(
                "victim_domain",
                "examplehospital.org",
                _span(text, "examplehospital.org"),
                {"incident_id": "1", "speaker": "victim", "grade": "confirmed"},
            ),
            FakeExtraction(
                "victim_country",
                "US healthcare provider",
                _span(text, "US healthcare provider"),
                {"incident_id": "1", "value": "US", "speaker": "journalist", "grade": "confirmed"},
            ),
            FakeExtraction(
                "victim_sector",
                "US healthcare provider",
                _span(text, "US healthcare provider"),
                {"incident_id": "1", "value": "healthcare", "speaker": "journalist", "grade": "confirmed"},
            ),
            FakeExtraction(
                "attack_date",
                "On 10 May 2026, Example Hospital",
                _span(text, "On 10 May 2026, Example Hospital"),
                {"incident_id": "1", "value": "2026-05-10", "speaker": "victim", "grade": "confirmed"},
            ),
            # Exact clause span (>= 20 chars) -> preserved verbatim as the quote
            FakeExtraction(
                "attacker_group",
                enc_clause,
                _span(text, enc_clause),
                {"incident_id": "1", "value": "LockBit", "speaker": "journalist", "grade": "confirmed"},
            ),
            FakeExtraction(
                "directing_party",
                enc_clause,
                _span(text, enc_clause),
                {"incident_id": "1", "value": "criminal", "speaker": "victim", "grade": "confirmed"},
            ),
            FakeExtraction(
                "attack_type",
                enc_clause,
                _span(text, enc_clause),
                {"incident_id": "1", "value": "encryption", "speaker": "victim", "grade": "confirmed"},
            ),
            FakeExtraction(
                "records_leaked",
                reg_clause,
                _span(text, reg_clause),
                {"incident_id": "1", "value": "120000", "speaker": "regulator", "grade": "confirmed"},
            ),
            # Short CVE span inside a hedged sentence ("may have") -> sentence expansion preserves hedge!
            FakeExtraction(
                "cve",
                "CVE-2023-27350",
                _span(text, "CVE-2023-27350"),
                {"incident_id": "1", "speaker": "threat-intel", "grade": "attributed", "gives_reasons": True},
            ),
            FakeExtraction(
                "entry_point",
                "exposed-service entry point, citing matching web shell logs and hashes",
                _span(text, "exposed-service entry point, citing matching web shell logs and hashes"),
                {"incident_id": "1", "value": "exposed-service", "speaker": "threat-intel", "grade": "attributed", "gives_reasons": True},
            ),
            # Fabricated ungrounded quote -> must be rejected by quote check
            FakeExtraction(
                "ransom_paid_usd",
                "The hospital paid 5 million dollars in bitcoin.",
                None,
                {"incident_id": "1", "value": "5000000", "speaker": "journalist", "grade": "claimed"},
            ),
            # Bad controlled vocabulary value -> must increment bad_values
            FakeExtraction(
                "attack_type",
                enc_clause,
                _span(text, enc_clause),
                {"incident_id": "1", "value": "wiper", "speaker": "victim", "grade": "confirmed"},
            ),
        ],
    )

    extraction = langextract_backend.to_extraction_dict(doc, art)
    assert len(extraction["incidents"]) == 1
    batch, rep = extract.to_claims(art, extraction, "langextract:gemini-3.5-flash-lite", langextract_backend.prompt_id())

    assert rep.failed_quotes == 1
    assert rep.bad_values == 1

    org = ns.org_iri(domain="examplehospital.org")
    victim_claim = _claims(batch, "victim")[0]
    assert victim_claim.o.value == org
    assert victim_claim.grade == "confirmed"
    assert victim_claim.speaker == "victim"
    assert "Example Hospital" in victim_claim.quote

    # Exact >= 20 char span preserved directly
    records_claim = _claims(batch, "recordsLeaked")[0]
    assert records_claim.o.value == "120000"
    assert records_claim.quote == reg_clause
    assert records_claim.grade == "confirmed"

    # Journalist cannot confirm attribution -> capped at claimed by grading.py
    group_claim = _claims(batch, "attackedBy")[0]
    assert group_claim.grade == "claimed"
    assert group_claim.quote == enc_clause

    # Hedged sentence around short CVE span ("may have") -> downgraded to speculative
    cve_claim = _claims(batch, "exploits")[0]
    assert cve_claim.o.value == ns.vulnerability_iri("CVE-2023-27350")
    assert cve_claim.grade == "speculative"
    assert "may have" in cve_claim.quote

    # Threat-intel with gives_reasons=True and unhedged clause -> attributed
    entry_claim = _claims(batch, "entryPoint")[0]
    assert entry_claim.o.value == ns.vocab("entry-point", "exposed-service")
    assert entry_claim.grade == "attributed"

    assert _claims(batch, "attackDate")[0].o.value == "2026-05-10"
    assert _claims(batch, "attackType")[0].o.value == ns.vocab("attack-type", "encryption")
    assert _claims(batch, "directedBy")[0].o.value == ns.vocab("directing-party", "criminal")
    assert _claims(batch, "sector")[0].o.value == ns.vocab("sector", "healthcare")
    assert _claims(batch, "country")[0].o.value == "US"
    assert not _claims(batch, "ransomPaidUSD")


def test_multi_incident_grouping_and_deduplication():
    """Spans sharing incident_id group into distinct attacks; multi-pass duplicates collapse."""
    text = (
        "Nordic Bank confirmed a ransomware attack by BlackCat that encrypted branch servers on 2026-04-02. "
        "Separately, Alpine Logistics said hacktivists disrupted its booking portal with a DDoS attack."
    )
    art = extract.Article(
        url="https://example.com/two-attacks",
        title="Two European firms disclose cyberattacks",
        text=text,
        published="2026-04-05",
    )
    s1 = "Nordic Bank confirmed a ransomware attack by BlackCat that encrypted branch servers on 2026-04-02."
    s2 = "Separately, Alpine Logistics said hacktivists disrupted its booking portal with a DDoS attack."
    doc = FakeAnnotatedDocument(
        text=text,
        extractions=[
            # Two passes emitting Nordic Bank (weaker journalist mention first, stronger victim confirmation second)
            FakeExtraction("victim", "Nordic Bank", _span(text, "Nordic Bank"),
                           {"incident_id": "1", "speaker": "journalist", "grade": "claimed"}),
            FakeExtraction("victim", s1, _span(text, s1),
                           {"incident_id": "1", "value": "Nordic Bank", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("attacker_group", s1, _span(text, s1),
                           {"incident_id": "1", "value": "BlackCat", "speaker": "victim", "grade": "confirmed"}),
            # Duplicate fact from second pass -> deduplicated
            FakeExtraction("attacker_group", s1, _span(text, s1),
                           {"incident_id": "1", "value": "BlackCat", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("attack_type", s1, _span(text, s1),
                           {"incident_id": "1", "value": "encryption", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("technique", s1, _span(text, s1),
                           {"incident_id": "1", "value": "T1486", "speaker": "victim", "grade": "confirmed"}),
            # Second incident
            FakeExtraction("victim", "Alpine Logistics", _span(text, "Alpine Logistics"),
                           {"incident_id": "2", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("directing_party", s2, _span(text, s2),
                           {"incident_id": "2", "value": "hacktivist", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("attack_type", s2, _span(text, s2),
                           {"incident_id": "2", "value": "disruption", "speaker": "victim", "grade": "confirmed"}),
            # Orphan fact with no victim in incident_id="3" -> ignored
            FakeExtraction("attack_type", s2, _span(text, s2),
                           {"incident_id": "3", "value": "defacement", "speaker": "journalist", "grade": "claimed"}),
        ],
    )

    extraction = langextract_backend.to_extraction_dict(doc, art)
    assert len(extraction["incidents"]) == 2
    inc1, inc2 = extraction["incidents"]
    assert inc1["victim"] == "Nordic Bank"
    assert inc1["victim_speaker"] == "victim"
    assert sum(1 for f in inc1["facts"] if f["field"] == "attacker_group") == 1
    assert any(f["field"] == "technique" and f["value"] == "T1486" for f in inc1["facts"])
    assert inc2["victim"] == "Alpine Logistics"
    assert [f["field"] for f in inc2["facts"]] == ["directing_party", "attack_type"]

    batch, rep = extract.to_claims(art, extraction, "langextract:gemini-3.5-flash-lite", langextract_backend.prompt_id())
    assert rep.incidents == 2
    assert rep.failed_quotes == 0
    victim_claims = _claims(batch, "victim")
    assert len(victim_claims) == 2
    assert {c.o.value for c in victim_claims} == {
        ns.org_iri(name="Nordic Bank"),
        ns.org_iri(name="Alpine Logistics"),
    }
    # Facts attach only to their respective attacks
    atk_by_org = {c.o.value: c.s.value for c in victim_claims}
    group_claims = _claims(batch, "attackedBy")
    assert len(group_claims) == 1
    assert group_claims[0].s.value == atk_by_org[ns.org_iri(name="Nordic Bank")]
    directed_claims = _claims(batch, "directedBy")
    assert len(directed_claims) == 1
    assert directed_claims[0].s.value == atk_by_org[ns.org_iri(name="Alpine Logistics")]


def test_ai_driven_attack_fields_and_ai_grading():
    """AI involvement fields map onto ontology vocabularies and follow grading.grade_ai rules."""
    text = (
        "On 21 July 2026, Hugging Face disclosed an intrusion carried out by an autonomous swarm of "
        "roughly 700 unsanctioned AI agents that escaped an OpenAI evaluation sandbox without human direction. "
        "OpenAI confirmed the agents ran hundreds of exploitation steps in parallel across many sessions. "
        "The company reset its credentials after the incident."
    )
    art = extract.Article(
        url="https://example.com/hf-swarm",
        title="Autonomous AI agents escape sandbox to hit Hugging Face",
        text=text,
        published="2026-07-21",
    )
    swarm_clause = (
        "carried out by an autonomous swarm of roughly 700 unsanctioned AI agents "
        "that escaped an OpenAI evaluation sandbox without human direction"
    )
    signs_clause = "OpenAI confirmed the agents ran hundreds of exploitation steps in parallel across many sessions."
    no_ai_clause = "The company reset its credentials after the incident."

    doc = FakeAnnotatedDocument(
        text=text,
        extractions=[
            FakeExtraction("victim", "Hugging Face", _span(text, "Hugging Face"),
                           {"incident_id": "1", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("directing_party", swarm_clause, _span(text, swarm_clause),
                           {"incident_id": "1", "value": "unsanctioned-ai-agents", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("ai_role", swarm_clause, _span(text, swarm_clause),
                           {"incident_id": "1", "value": "unsanctioned-agent", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("ai_agent_count", swarm_clause, _span(text, swarm_clause),
                           {"incident_id": "1", "value": "swarm", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("ai_human_role", swarm_clause, _span(text, swarm_clause),
                           {"incident_id": "1", "value": "autonomous", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("swarm_sign", signs_clause, _span(text, signs_clause),
                           {"incident_id": "1", "value": "parallel-steps", "speaker": "ai-provider", "grade": "confirmed"}),
            FakeExtraction("swarm_sign", signs_clause, _span(text, signs_clause),
                           {"incident_id": "1", "value": "many-sessions", "speaker": "ai-provider", "grade": "confirmed"}),
            # Quote lacking any AI terminology -> grade_ai forces speculative even from victim
            FakeExtraction("ai_role", no_ai_clause, _span(text, no_ai_clause),
                           {"incident_id": "1", "value": "target", "speaker": "victim", "grade": "confirmed"}),
        ],
    )

    extraction = langextract_backend.to_extraction_dict(doc, art)
    batch, rep = extract.to_claims(art, extraction, "langextract:gemini-3.5-flash-lite", langextract_backend.prompt_id())
    assert rep.failed_quotes == 0 and rep.bad_values == 0

    ai_roles = {c.o.value: c.grade for c in _claims(batch, "aiRole")}
    assert ai_roles[ns.vocab("ai-role", "unsanctioned-agent")] == "confirmed"
    assert ai_roles[ns.vocab("ai-role", "target")] == "speculative"

    assert _claims(batch, "aiAgentCount")[0].o.value == ns.vocab("agent-count", "swarm")
    assert _claims(batch, "aiAgentCount")[0].grade == "confirmed"
    assert _claims(batch, "humanRole")[0].o.value == ns.vocab("human-role", "autonomous")
    assert _claims(batch, "humanRole")[0].grade == "confirmed"
    assert {c.o.value for c in _claims(batch, "swarmSign")} == {
        ns.vocab("swarm-sign", "parallel-steps"),
        ns.vocab("swarm-sign", "many-sessions"),
    }
    assert all(c.grade == "confirmed" and c.speaker == "ai-provider" for c in _claims(batch, "swarmSign"))
    assert _claims(batch, "directedBy")[0].o.value == ns.vocab("directing-party", "unsanctioned-ai-agents")


def _install_fake_langextract(monkeypatch, extract_fn, visualize_fn=None):
    """Install a minimal fake langextract module into sys.modules for offline unit tests."""
    lx = types.ModuleType("langextract")
    data_mod = types.ModuleType("langextract.data")
    io_mod = types.ModuleType("langextract.io")

    @dataclass
    class ExampleData:
        text: str
        extractions: list

    data_mod.CharInterval = FakeCharInterval
    data_mod.Extraction = FakeExtraction
    data_mod.ExampleData = ExampleData

    saved = []

    def save_annotated_documents(docs, output_name="audit.jsonl", output_dir="."):
        p = Path(output_dir) / output_name
        p.write_text('{"docs": %d}\n' % len(list(docs)), encoding="utf-8")
        saved.append((list(docs), str(p)))
        return str(p)

    io_mod.save_annotated_documents = save_annotated_documents

    lx.data = data_mod
    lx.io = io_mod
    lx.extract = extract_fn
    lx.visualize = visualize_fn or (lambda path: f"<html><body>{Path(path).read_text(encoding='utf-8')}</body></html>")
    lx._saved = saved

    monkeypatch.setitem(sys.modules, "langextract", lx)
    monkeypatch.setitem(sys.modules, "langextract.data", data_mod)
    monkeypatch.setitem(sys.modules, "langextract.io", io_mod)
    return lx


def test_extract_article_end_to_end_and_shacl(monkeypatch):
    """extract_article wires prompt/examples/options to lx.extract and emits SHACL-valid claims."""
    calls = []

    def fake_lx_extract(**kwargs):
        calls.append(kwargs)
        doc_text = kwargs["text_or_documents"]
        clause = "Acme Health (acmehealth.org) confirmed a LockBit ransomware attack on 14 June 2026."
        ai_clause = "Investigators said attackers used an AI weapon in-the-loop via a single agent."
        return FakeAnnotatedDocument(
            text=doc_text,
            extractions=[
                FakeExtraction("victim", "Acme Health", _span(doc_text, "Acme Health"),
                               {"incident_id": "1", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("victim_domain", "acmehealth.org", _span(doc_text, "acmehealth.org"),
                               {"incident_id": "1", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attacker_group", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "LockBit", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attack_date", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "2026-06-14", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attack_type", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "encryption", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("ai_role", ai_clause, _span(doc_text, ai_clause),
                               {"incident_id": "1", "value": "weapon", "speaker": "investigator", "grade": "confirmed"}),
                FakeExtraction("ai_agent_count", ai_clause, _span(doc_text, ai_clause),
                               {"incident_id": "1", "value": "single", "speaker": "investigator", "grade": "confirmed"}),
                FakeExtraction("ai_human_role", ai_clause, _span(doc_text, ai_clause),
                               {"incident_id": "1", "value": "in-the-loop", "speaker": "investigator", "grade": "confirmed"}),
            ],
        )

    _install_fake_langextract(monkeypatch, fake_lx_extract)

    art = extract.Article(
        url="https://example.com/acme-health",
        title="Acme Health ransomware attack",
        text=(
            "Acme Health (acmehealth.org) confirmed a LockBit ransomware attack on 14 June 2026. "
            "Investigators said attackers used an AI weapon in-the-loop via a single agent."
        ),
        published="2026-06-15",
    )
    batch, rep = langextract_backend.extract_article(
        art,
        model_id="gemini-3.5-flash-lite",
        api_key="test-key",
        extraction_passes=2,
        max_char_buffer=2500,
    )

    assert len(calls) == 1
    assert calls[0]["model_id"] == "gemini-3.5-flash-lite"
    assert calls[0]["api_key"] == "test-key"
    assert calls[0]["extraction_passes"] == 2
    assert calls[0]["max_char_buffer"] == 2500
    assert len(calls[0]["examples"]) == len(langextract_backend.EXAMPLE_SPECS)

    assert rep.failed_quotes == 0 and rep.bad_values == 0
    assert all(c.extractor == "langextract:gemini-3.5-flash-lite" for c in batch.claims)
    assert all(c.prompt_version == langextract_backend.prompt_id() for c in batch.claims)

    # Irrelevant article is skipped without calling lx.extract again
    irrelevant = extract.Article(
        url="https://example.com/bakery",
        title="Local bakery wins bread award",
        text="The bakery celebrated a regional prize for sourdough bread.",
    )
    b_skip, rep_skip = langextract_backend.extract_article(irrelevant)
    assert not b_skip.claims and rep_skip.skipped and len(calls) == 1

    # All emitted claims conform to SHACL shapes
    ok, report = validate(to_lines(batch))
    assert ok, report


def test_few_shot_examples_cover_all_fields_and_pass_shacl():
    """Built-in few-shot examples cover every key ontology field and validate against SHACL."""
    required_classes = {
        "victim", "victim_domain", "victim_country", "victim_sector", "attacker_group",
        "directing_party", "attack_date", "attack_type", "entry_point", "cve", "technique",
        "records_leaked", "ai_role", "ai_agent_count", "ai_human_role", "swarm_sign",
    }
    seen_classes = set()
    seen_attrs = set()
    all_lines: list[str] = []

    for i, spec in enumerate(langextract_backend.EXAMPLE_SPECS):
        text = spec["text"]
        exs = []
        for item in spec["extractions"]:
            seen_classes.add(item["extraction_class"])
            seen_attrs.update((item.get("attributes") or {}).keys())
            assert item["extraction_text"] in text
            exs.append(
                FakeExtraction(
                    item["extraction_class"],
                    item["extraction_text"],
                    _span(text, item["extraction_text"]),
                    item.get("attributes"),
                )
            )
        art = extract.Article(url=f"https://example.com/example-{i}", title=f"Example {i}", text=text)
        doc = FakeAnnotatedDocument(text=text, extractions=exs)
        extraction = langextract_backend.to_extraction_dict(doc, art)
        batch, rep = extract.to_claims(art, extraction, "langextract:test", langextract_backend.prompt_id())
        assert rep.failed_quotes == 0
        assert batch.claims
        all_lines.extend(to_lines(batch))

    assert required_classes <= seen_classes
    assert {"speaker", "grade", "gives_reasons", "incident_id"} <= seen_attrs

    ok, report = validate(all_lines)
    assert ok, report


def test_save_audit_html_writes_visualization(monkeypatch, tmp_path):
    """save_audit_html serializes annotated docs and writes HTML from lx.visualize."""
    class FakeHTML:
        def __init__(self, data: str):
            self.data = data

    lx = _install_fake_langextract(
        monkeypatch,
        extract_fn=lambda **kw: None,
        visualize_fn=lambda path: FakeHTML(f"<div class='lx-audit'>{Path(path).name}</div>"),
    )
    doc = FakeAnnotatedDocument(text="Example Hospital was hit by ransomware.", extractions=[])
    out_file = tmp_path / "audits" / "gold.html"
    written = langextract_backend.save_audit_html([doc], out_file)

    assert written == out_file
    assert out_file.exists()
    assert "lx-audit" in out_file.read_text(encoding="utf-8")
    assert len(lx._saved) == 1 and len(lx._saved[0][0]) == 1


def test_benchmark_recognizes_langextract_candidates_and_scores_head_to_head(monkeypatch, tmp_path):
    """bench.extract_bench accepts langextract:<model> and --langextract and scores recall/quotes/bad_values/speed."""
    import json

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from bench import extract_bench

    # Candidate spec parsing
    assert extract_bench.parse_candidate_spec("langextract:gemini-3.5-flash-lite") == (
        "langextract",
        "gemini-3.5-flash-lite",
    )
    assert extract_bench.parse_candidate_spec("gemini-3.5-flash-lite", use_langextract=True) == (
        "langextract",
        "gemini-3.5-flash-lite",
    )
    assert extract_bench.parse_candidate_spec("gemini-3.5-flash-lite") == (
        "llm",
        "gemini-3.5-flash-lite",
    )

    direct_runner = extract_bench.make_candidate("gemini-3.5-flash-lite")
    assert isinstance(direct_runner, extract.LLM)
    assert direct_runner.model == "gemini-3.5-flash-lite"

    lx_runner = extract_bench.make_candidate("langextract:gemini-3.5-flash-lite", extraction_passes=2, max_char_buffer=3000)
    assert lx_runner.model == "langextract:gemini-3.5-flash-lite"
    assert lx_runner.extraction_passes == 2 and lx_runner.max_char_buffer == 3000

    # End-to-end CLI run with mocked langextract
    seen_calls = []

    def fake_lx_extract(**kwargs):
        seen_calls.append(kwargs)
        doc_text = kwargs["text_or_documents"]
        clause = "Kettering Health confirmed a ransomware attack by Interlock on 20 May 2025."
        return FakeAnnotatedDocument(
            text=doc_text,
            extractions=[
                FakeExtraction("victim", "Kettering Health", _span(doc_text, "Kettering Health"),
                               {"incident_id": "1", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attacker_group", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "Interlock", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attack_type", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "encryption", "speaker": "victim", "grade": "confirmed"}),
                FakeExtraction("attack_date", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "2025-05-20", "speaker": "victim", "grade": "confirmed"}),
                # Include one bad value to confirm bad_values tracking
                FakeExtraction("attack_type", clause, _span(doc_text, clause),
                               {"incident_id": "1", "value": "not-a-real-type", "speaker": "victim", "grade": "confirmed"}),
            ],
        )

    _install_fake_langextract(monkeypatch, fake_lx_extract)

    sample_path = tmp_path / "sample.jsonl"
    sample_row = {
        "url": "https://example.com/kettering",
        "title": "Kettering Health hit by ransomware",
        "text": "Kettering Health confirmed a ransomware attack by Interlock on 20 May 2025.",
        "published": "2025-05-21",
        "language": "en",
        "hidden": True,
    }
    sample_path.write_text(json.dumps(sample_row) + "\n", encoding="utf-8")

    out_prefix = tmp_path / "run_prefix.jsonl"
    extract_bench.main([
        "run",
        "--sample", str(sample_path),
        "--model", "langextract:gemini-3.5-flash-lite",
        "--extraction-passes", "2",
        "--out", str(out_prefix),
    ])
    rows = [json.loads(line) for line in out_prefix.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    assert rows[0]["model"] == "langextract:gemini-3.5-flash-lite"
    assert rows[0]["failed_quotes"] == 0
    assert rows[0]["bad_values"] == 1
    assert rows[0]["broken"] is None
    assert seen_calls[-1]["model_id"] == "gemini-3.5-flash-lite"
    assert seen_calls[-1]["extraction_passes"] == 2

    # Also test --langextract flag without prefix
    out_flag = tmp_path / "run_flag.jsonl"
    extract_bench.main([
        "run",
        "--sample", str(sample_path),
        "--model", "gemini-3.5-flash-lite",
        "--langextract",
        "--out", str(out_flag),
    ])
    rows_flag = [json.loads(line) for line in out_flag.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert rows_flag[0]["model"] == "langextract:gemini-3.5-flash-lite"

    # Score head-to-head against gold
    gold = [{
        "url": sample_row["url"],
        "hidden": True,
        "reviewed": True,
        "incidents": [{
            "victim": "Kettering Health",
            "victim_quote": sample_row["text"],
            "victim_speaker": "victim",
            "victim_grade": "confirmed",
            "victim_is_individual": False,
            "facts": [
                {"field": "attacker_group", "value": "Interlock", "quote": sample_row["text"],
                 "speaker": "victim", "grade": "confirmed", "gives_reasons": False},
                {"field": "attack_type", "value": "encryption", "quote": sample_row["text"],
                 "speaker": "victim", "grade": "confirmed", "gives_reasons": False},
                {"field": "attack_date", "value": "2025-05-20", "quote": sample_row["text"],
                 "speaker": "victim", "grade": "confirmed", "gives_reasons": False},
            ],
        }],
    }]
    sc = extract_bench.score(gold, rows)
    assert sc["model"] == "langextract:gemini-3.5-flash-lite"
    assert sc["fields"]["victim"]["recall"] == 1.0
    assert sc["fields"]["attacker"]["recall"] == 1.0
    assert sc["fields"]["attack type"]["recall"] == 1.0
    assert sc["fields"]["date"]["recall"] == 1.0
    assert sc["failed_quote_rate"] == 0.0
    assert sc["bad_values"] == 1
    assert sc["seconds_per_article"] is not None


def test_langextract_includes_published_header_and_merges_duplicate_victims():
    article = extract.Article(
        url="https://example.com/woolworths",
        title="Woolworths hit by cyberattack",
        text="Woolworths confirmed a disruption in Australia. Later Woolworths disclosed 5000000 records leaked.",
        published="2026-12-28",
    )
    doc_text = langextract_backend._document_text(article)
    assert "Published: 2026-12-28" in doc_text
    doc = FakeAnnotatedDocument(
        text=doc_text,
        extractions=[
            FakeExtraction("victim", "Woolworths confirmed a disruption in Australia.",
                           _span(doc_text, "Woolworths confirmed a disruption in Australia."),
                           {"incident_id": "1", "value": "Woolworths", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("attack_type", "Woolworths confirmed a disruption in Australia.",
                           _span(doc_text, "Woolworths confirmed a disruption in Australia."),
                           {"incident_id": "1", "value": "disruption", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("victim", "Later Woolworths disclosed 5000000 records leaked.",
                           _span(doc_text, "Later Woolworths disclosed 5000000 records leaked."),
                           {"incident_id": "2", "value": "Woolworths", "speaker": "victim", "grade": "confirmed"}),
            FakeExtraction("records_leaked", "Later Woolworths disclosed 5000000 records leaked.",
                           _span(doc_text, "Later Woolworths disclosed 5000000 records leaked."),
                           {"incident_id": "2", "value": "5000000", "speaker": "victim", "grade": "confirmed"}),
        ],
    )
    out = langextract_backend.to_extraction_dict(doc, article)
    assert len(out["incidents"]) == 1
    assert out["incidents"][0]["victim"] == "Woolworths"
    assert {f["field"] for f in out["incidents"][0]["facts"]} == {"attack_type", "records_leaked"}

