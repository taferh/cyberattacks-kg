from cyberkg import ns
from cyberkg.extract import SCHEMA, SYSTEM, extract, looks_relevant, parse_json, prompt_id

from conftest import FakeLLM, articles, to_lines


def _claims(batch, p):
    return [c for c in batch.claims if c.p.value == ns.cy(p)]


def test_hospital_article():
    art = articles()[0]
    b, rep = extract(art, FakeLLM())
    assert rep.failed_quotes == 1 and rep.bad_values == 1  # the invented ransom payment; the "wiper" type
    org = ns.org_iri(domain="examplehospital.org")
    victim = _claims(b, "victim")[0]
    assert victim.o.value == org and victim.grade == "confirmed" and victim.speaker == "victim"
    grades = {c.p.value.rsplit("#", 1)[-1]: c.grade for c in b.claims}
    assert grades["attackedBy"] == "claimed"            # a journalist relaying the leak-site listing
    assert grades["exploits"] == "speculative"          # "believe ... may have"
    assert grades["entryPoint"] == "speculative"        # "likely", even from threat intelligence with reasons
    assert grades["recordsLeaked"] == "confirmed"       # a regulator notice
    assert grades["discoveryDate"] == "confirmed"
    assert _claims(b, "recordsLeaked")[0].o.value == "120000"
    assert not _claims(b, "ransomPaidUSD")
    assert all(c.prompt_version == prompt_id() and c.extractor == "llm:fake-model" for c in b.claims)
    assert all(c.quote and c.quote.lower() for c in b.claims)


def test_german_article_keys_victim_by_name_and_country():
    b, rep = extract(articles()[1], FakeLLM())
    assert rep.failed_quotes == 0
    victim = _claims(b, "victim")[0]
    assert victim.o.value == ns.org_iri(name="Muster Bau", country="DE")
    assert {c.o.value for c in _claims(b, "attackType")} == {ns.vocab("attack-type", "data-theft")}


def test_invented_victim_is_rejected():
    art = articles()[2]
    answer = {"incidents": [{"victim": "Globex Corporation", "victim_quote": "Globex Corporation was attacked",
                             "victim_speaker": "victim", "victim_grade": "confirmed", "victim_is_individual": False,
                             "facts": []}]}
    b, rep = extract(art, lambda s, u, sc: answer)
    assert not b.claims and rep.rejected


def test_relevance_gate_and_json_parsing():
    assert looks_relevant("Cyberangriff auf Stadtwerke", "")
    assert not looks_relevant("Local bakery wins award", "The bakery won a prize for its bread.")
    assert parse_json('```json\n{"incidents": []}\n```') == {"incidents": []}
    assert "quote" in SYSTEM and SCHEMA["required"] == ["incidents"]


def test_extracted_claims_pass_shacl():
    from cyberkg.validate import validate
    lines = [l for a in articles() for l in to_lines(extract(a, FakeLLM())[0])]
    ok, report = validate(lines)
    assert ok, report


def test_llm_steps_down_response_formats(monkeypatch):
    import io
    import json as _json
    import urllib.error

    from cyberkg.extract import LLM

    seen = []

    def fake_post(self, body):
        fmt = (body.get("response_format") or {}).get("type")
        seen.append(fmt)
        if fmt == "json_schema":
            raise urllib.error.HTTPError("u", 400, "response_format not supported", {}, io.BytesIO(b""))
        return {"choices": [{"message": {"content": '```json\n{"incidents": []}\n```'}}], "usage": {"prompt_tokens": 5}}

    monkeypatch.setattr(LLM, "_post", fake_post)
    llm = LLM(model="m", api_key="k")
    assert llm("s", "u", SCHEMA) == {"incidents": []}
    assert llm("s", "u", SCHEMA) == {"incidents": []}
    assert seen == ["json_schema", "json_object", "json_object"]  # stepped down once, then stays there
    assert llm.usage["calls"] == 2 and llm.usage["prompt_tokens"] == 10


def test_llm_gemini_env_and_reasoning_effort(monkeypatch):
    from cyberkg.extract import LLM

    monkeypatch.delenv("CYBERKG_LLM_API_KEY", raising=False)
    monkeypatch.setenv("HF_TOKEN", "hf-token")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-token")
    monkeypatch.setenv("CYBERKG_LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/")
    monkeypatch.setenv("CYBERKG_EXTRACT_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("CYBERKG_REASONING_EFFORT", "")

    llm = LLM()
    assert llm.api_key == "gem-token"
    assert llm.model == "gemini-2.5-flash"
    assert llm.reasoning_effort is None
    body = llm._body("s", "u", SCHEMA, "json_schema")
    assert "reasoning_effort" not in body
    assert body["response_format"]["type"] == "json_schema"


def test_ai_driven_attack_headlines_pass_relevance_and_discover():
    from cyberkg import discover, triage

    assert looks_relevant("Prompt injection exploited in Acme AI agent", "")
    assert looks_relevant("Autonomous AI agents escape sandbox at CloudLab", "")
    assert looks_relevant("Attackers use AI-powered phishing to hit European banks", "")
    assert looks_relevant("Malicious MCP server steals credentials from DevCorp", "")
    assert not looks_relevant("Acme launches new AI chatbot for customer support", "The new product adds features.")

    # GDELT row with only an AI theme + AI-attack title should be picked up by discover.scan
    row = [""] * 27
    row[1] = "20261227120000"
    row[3] = "example.com"
    row[4] = "https://example.com/ai-escape"
    row[8] = "WB_2670_ARTIFICIAL_INTELLIGENCE"
    row[26] = "<PAGE_TITLE>Autonomous AI agents escape sandbox at CloudLab</PAGE_TITLE>"
    cands = list(discover.scan([row]))
    assert len(cands) == 1 and cands[0].title_match
    assert "AI" in triage.SYSTEM and "agent" in triage.SYSTEM.lower()


def test_llm_surfaces_error_body_and_falls_back_on_reasoning_effort(monkeypatch):
    import io
    import urllib.error
    import pytest
    from cyberkg.extract import LLM

    calls = []

    def fake_post(self, body):
        calls.append((body.get("reasoning_effort"), (body.get("response_format") or {}).get("type")))
        if body.get("reasoning_effort"):
            raise urllib.error.HTTPError("u", 400, "Bad Request", {}, io.BytesIO(b'{"error":"unsupported reasoning_effort"}'))
        return {"choices": [{"message": {"content": '{"incidents": []}'}}], "usage": {"prompt_tokens": 3}}

    monkeypatch.setattr(LLM, "_post", fake_post)
    llm = LLM(model="gemini-2.5-flash", api_key="k", reasoning_effort="low")
    assert llm("s", "u", SCHEMA) == {"incidents": []}
    assert llm.reasoning_effort is None
    assert calls == [("low", "json_schema"), (None, "json_schema")]

    def bad_key_post(self, body):
        raise urllib.error.HTTPError("u", 400, "Bad Request", {}, io.BytesIO(b'{"error":{"status":"API_KEY_INVALID"}}'))

    monkeypatch.setattr(LLM, "_post", bad_key_post)
    llm2 = LLM(model="gemini-2.5-flash", api_key="bad", retries=5)
    with pytest.raises(RuntimeError, match="API_KEY_INVALID"):
        llm2("s", "u", SCHEMA)


def test_technique_id_value_matches_case_insensitively():
    from cyberkg.extract import _value

    assert _value("technique", "T1486", "Data encrypted") == "T1486"
    assert _value("technique", "t1566", "Phishing email") == "T1566"
    assert _value("technique", "T9999", "Unknown") is None
    assert _value("attacker_group", "unknown", "unknown hackers") is None
    assert _value("attacker_group", "LockBit", "LockBit claimed") == "LockBit"
