"""GO-KGC as a second extractor (ADR 0043): its own prompts, and its triples checked, mapped and graded by our rules."""

from cyberkg import gokgc
from cyberkg.extract import Article

TEXT = ("Example Hospital in Germany was hit by a ransomware attack on 3 December 2026, the hospital said. "
        "The LockBit gang claimed the attack on its leak site. Attackers exploited CVE-2024-1234 in the hospital's VPN. "
        "Data of 1.2 million patients was exposed, according to the hospital.")
ART = Article(url="https://news.example/hospital", title="Example Hospital hit by ransomware", text=TEXT,
              published="2026-12-05", retrieved="2026-12-06")


def t(s, st, rel, rel_anchor, o, ot, s_anchor=None, o_anchor=None, o_kind="entity"):
    return {"subject_grounding": {"anchor_text": s_anchor or s, "anchor_type": "entity"}, "subject": s, "subject_type": st,
            "relation_grounding": {"anchor_text": rel_anchor, "anchor_type": "relation"}, "relation": rel,
            "object_grounding": {"anchor_text": o_anchor or o, "anchor_type": o_kind}, "object": o, "object_type": ot}


ANSWER = {"anchors": [], "triplets": [
    t("ransomware attack", "RansomwareAttack", "victim", "was hit by", "Example Hospital", "Hospital"),
    t("Example Hospital", "Hospital", "country", "in", "Germany", "Country"),
    t("ransomware attack", "RansomwareAttack", "attackDate", "on", "2026-12-03", "xsd:date",
      o_anchor="3 December 2026", o_kind="literal"),
    t("ransomware attack", "RansomwareAttack", "carriedOutBy", "claimed", "LockBit", "RansomwareGroup",
      s_anchor="the attack"),
    t("ransomware attack", "RansomwareAttack", "exploited", "exploited", "CVE-2024-1234", "Vulnerability",
      s_anchor="Attackers"),
    t("ransomware attack", "RansomwareAttack", "recordsExposed", "was exposed", "1.2 million", "xsd:decimal",
      s_anchor="Data", o_kind="literal"),
    t("cyberattack", "Cyberattack", "victim", "was hit by", "Other Clinic", "Hospital"),  # not in the text
]}


def facts(batch):
    return {(c.p.value.rsplit("#", 1)[-1], getattr(c.o, "value", None)): (c.grade, c.speaker) for c in batch.claims}


def test_prompt_is_the_models_own():
    u = gokgc.user_prompt("A text.")
    assert u.startswith("Extract a knowledge graph from the input text according to the provided ontology schema.")
    assert '\n\nInput text:\n"A text."\n\nOntology schema:\n### Types' in u and u.endswith("\n\nOutput:")
    assert "- Cyberattack -> Organisation: victim" in gokgc.ONTOLOGY
    assert gokgc.prompt_id().startswith("go-kgc-v1+")


def test_triples_become_checked_graded_claims():
    batch, rep = gokgc.to_claims(ART, [(TEXT, ANSWER)])
    f = facts(batch)
    victim = next(k for k in f if k[0] == "victim")
    assert f[victim] == ("confirmed", "victim")                        # "..., the hospital said."
    assert ("sector", gokgc.ns.vocab("sector", "healthcare")) in f     # from the class Hospital
    assert ("attackType", gokgc.ns.vocab("attack-type", "encryption")) in f
    assert ("country", "DE") in f
    assert any(k[0] == "attackDate" for k in f)
    group = next(k for k in f if k[0] == "attackedBy")
    assert f[group] == ("claimed", "attacker")                         # the gang's own claim
    assert any(k[0] == "exploits" for k in f)
    assert ("recordsLeaked", "1200000") in {(k[0], str(k[1])) for k in f}
    assert rep.incidents == 1 and rep.rejected[0]["victim"] == "Other Clinic" and rep.failed_quotes >= 1
    assert all(c.extractor == gokgc.MODEL and c.prompt_version.startswith("go-kgc-v1") for c in batch.claims)


def test_windows_keep_whole_sentences():
    long = Article(url="u", title="T", text=" ".join(f"Sentence number {i} is here." for i in range(400)))
    ws = gokgc.windows(long, size=1000, limit=3)
    assert len(ws) == 3 and all(len(w) <= 1100 and w.rstrip().endswith(".") for w in ws)


def test_speaker_rules():
    assert gokgc.speaker("Police said the attack began on Monday.") == "government"
    assert gokgc.speaker("The Akira group posted the data on its leak site.") == "attacker"
    assert gokgc.speaker("Researchers at a security firm linked the attack to FIN7.") == "threat-intel"
    assert gokgc.speaker("The breach exposed 3,000 records.") == "journalist"


def test_plain_requests_send_the_prompt_unchanged():
    llm = gokgc.endpoint("http://localhost:8000/v1")
    body = llm._body("sys", "user prompt", {}, "plain")
    assert body["messages"][1]["content"] == "user prompt" and "response_format" not in body
    assert body["chat_template_kwargs"] == {"enable_thinking": False} and body["temperature"] == 0


def test_a_run_writes_claims_and_a_private_report(tmp_path):
    import io, json

    def fake(system, user, schema):
        assert system == gokgc.SYSTEM and "Ontology schema:" in user
        return ANSWER if "Example Hospital" in user else {"anchors": [], "triplets": []}

    out = io.StringIO()
    stats = gokgc.run([ART, ART], fake, out, tmp_path / "r.json", workers=2)
    assert stats["articles"] == 2 and stats["incidents"] == 2 and stats["kept"] > 10
    assert "#victim>" in out.getvalue() and "Example Hospital" in out.getvalue()
    rep = json.loads((tmp_path / "r.json").read_text())
    assert rep["verified"][0]["incidents"][0]["victim"] == "Example Hospital"


def test_the_public_dataset_card_declares_the_licence_and_credits_go_kgc():
    from cyberkg import hub
    assert "license: cc-by-nc-sa-4.0" in hub.CARD and "FinaPolat/Qwen3-8B-GO-KGC" in hub.CARD
