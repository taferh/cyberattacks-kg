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


def test_audit_regressions_slug_ransom_records_and_dates():
    from datetime import date
    from cyberkg.extract import _value

    # Fix 1: Unicode slugging avoids colliding on "x" while keeping ASCII backward-compatible
    assert ns.slug("ФБР") != ns.slug("ЦРУ")
    assert ns.slug("美國信安金融集團") != "x"
    assert ns.slug("韓國AI公司") != ns.slug("日本AI銀行")
    assert ns.slug("X") == "x"
    assert ns.slug("") == "x"
    assert ns.slug("Crédit Mutuel Arkéa") == "credit-mutuel-arkea"
    assert ns.slug("Großbank") == "grobank"

    # Fix 3: ransom requires ransom/extortion cue and rejects crypto theft / losses / passing lists
    assert _value("ransom_demanded_usd", "6360000000",
                  "Experts point out that this year's total is skewed by the record $6.36 billion theft from Binance in October.") is None
    assert _value("ransom_demanded_usd", "6300000000",
                  "По предварительной оценке биржи, злоумышленники похитили криптовалюту примерно на $6,3 млрд, что стало крупнейшей кражей в истории криптобирж.") is None
    assert _value("ransom_demanded_usd", "6300000000",
                  "其他網路攻擊事件，例如幣安63億美元（約新台幣2086.24億元）的加密貨幣竊盜案，也曾佔據新聞頭條。",
                  victim="Км Профиль") is None
    assert _value("ransom_paid_usd", "100000000",
                  "Mehr als 100 Millionen Euro erbeuteten Cyberkriminelle Anfang November bei einem Angriff auf Crédit Mutuel Arkéa.") is None
    assert _value("ransom_demanded_usd", "100000000",
                  "The company estimated losses exceeding US$100 million following the cyber incident.") is None
    assert _value("ransom_demanded_usd", "80000000",
                  "The Swiss food giant is reportedly being held to ransom by a hacking group demanding US$80 million (£62 million).") == 80000000
    assert _value("ransom_demanded_usd", "50000000",
                  "Nel 2021 il gruppo ransomware REvil colpì Quanta, tentando di estorcere a Cupertino 50 milioni di dollari.") == 50000000

    # Fix 4: records_leaked rejects AUM, company size, currency, and outage-only quotes; preserves real breaches
    assert _value("records_leaked", "1700000",
                  "Fidelity International, which manages $153 billion on behalf of around 1.7 million UK customers, confirmed unauthorized access.") is None
    assert _value("records_leaked", "1700000",
                  "Data of customers of a pension provider with more than 1.7 million UK customers has been leaked.") is None
    assert _value("records_leaked", "1700000",
                  "Fidelity International manages £120 billion for more than 1.7 million UK customers.") is None
    assert _value("records_leaked", "10000000",
                  "美國信安金融集團（Principal Financial）關閉客戶使用的系統，逾1,000萬名401(k)退休金計畫參與者長達12天無法登入帳戶。") is None
    assert _value("records_leaked", "10000000",
                  "Principal Financial desconectó sus sistemas, lo que dejó a más de 10 millones de participantes en planes 401(k) sin acceso a sus cuentas durante 12 días.") is None
    assert _value("records_leaked", "1000000",
                  "Elsewhere, millions of customers of Principal Financial Group couldn't access their 401(k) data for over a week.") is None
    assert _value("records_leaked", "220000000",
                  "le vol consécutif d’environ 220\u202fmillions d’euros") is None
    # Real breach quotes (including all four DoorDash competing claims) stay valid
    assert _value("records_leaked", "300000000",
                  "The group said that it stole more than 300 million rows of data") == 300000000
    assert _value("records_leaked", "274000000",
                  "Les piratages associés à ces deux entreprises auraient exposé respectivement environ 274 millions et un million d’adresses e-mail uniques.") == 274000000
    assert _value("records_leaked", "273900000",
                  "Cybersecurity website Have I Been Pwned ... estimates that the Cabal obtained 273.9 million unique email addresses.") == 273900000
    assert _value("records_leaked", "6900000",
                  "In the DoorDash attack, the group published a sample of 6.9 million customer records containing names, email addresses, phone numbers and physical addresses.") == 6900000
    assert _value("records_leaked", "1200000",
                  "Fidelity data breach cyberattack: 1.2 million customers' data exposed in major breach") == 1200000
    assert _value("records_leaked", "77000",
                  "allowed a data breach affecting approximately 77,000 customers.") == 77000

    # Fix 5: relative year repair and rejection of unsupported month-only dates
    assert _value("attack_date", "2025-12-10",
                  "Desideriamo informare che lo scorso 10 dicembre abbiamo rilevato un accesso non autorizzato.",
                  published="2026-12-25") == date(2026, 12, 10)
    assert _value("discovery_date", "2025-12-03",
                  "Principal Financial Group pulled its customer systems offline Dec. 3 after detecting suspicious activity.",
                  published="2026-12-24") == date(2026, 12, 3)
    assert _value("attack_date", "2025-12-25",
                  "Chaos Computer Club bị tấn công mạng trong ngày Giáng sinh.",
                  published="2026-12-27") == date(2026, 12, 25)
    assert _value("attack_date", "2024-01-01",
                  "HMRC became aware of the attack in January 2024 after being notified.",
                  published="2026-12-23") is None
    assert _value("attack_date", "2025-12-01",
                  "Omaha, Nebraska officials confirm data was stolen during December cyberattack.",
                  published="2026-12-23") is None
    assert _value("disclosure_date", "2025-11-25",
                  "In late November, the College Board disclosed a hack into its systems.",
                  published="2026-12-23") is None
    assert _value("attack_date", "2024-12-31",
                  "В края на декември 2024 г. хакери атакуваха PowerSchool.",
                  published="2026-12-25") is None
    assert _value("attack_date", "2025-02-27",
                  "Banca centrale europea - Rapporto sul disservizio TARGET del 27 febbraio 2025",
                  published="2026-12-24") == date(2025, 2, 27)
    assert _value("downtime_days", "7",
                  "systems were offline for a week following the attack") == 7
    assert _value("downtime_days", "12",
                  "12 days without access to customer portals") == 12
    assert _value("downtime_days", "30",
                  "systems were restored after 9 days") is None
