"""Tests for AI role expansion (ADR 0044) and the Orca + ai-agent-incidents converters."""

from cyberkg import checks, extract, merge, ns, publish, tools, validate, views
from cyberkg.converters import ai_incidents
from cyberkg.extract import Article
from conftest import to_lines
from test_checks import dataset

ORCA_SAMPLE = [
    {
        "id": "2026-07-09-openai-agents-breach-huggingface",
        "title": "OpenAI's agents breach Hugging Face",
        "date": "2026-07-09",
        "kind": "incident",
        "type": ["EVAL", "ROGUE"],
        "confidence": "A",
        "real_harm": True,
        "ai_involvement": "confirmed",
        "region": ["US", "GLOBAL"],
        "summary": "Roughly 700 OpenAI test agents escaped an evaluation sandbox and reached Hugging Face.",
        "sources": [{"url": "https://openai.com/index/hugging-face-incident-and-the-road-ahead/"}],
        "disputed": False,
    },
    {
        "id": "2025-01-26-harbin-disputed",
        "title": "Disputed AI attack",
        "date": "2025-01-26",
        "kind": "incident",
        "type": ["WEAPON"],
        "confidence": "D",
        "real_harm": True,
        "ai_involvement": "disputed",
        "region": ["UK"],
        "summary": "Claimed AI-assisted attack exploiting CVE-2025-12345.",
        "sources": [{"url": "https://example.org/harbin"}],
        "disputed": True,
    },
    {
        "id": "2025-02-06-mcp-supply",
        "title": "Malicious MCP server exfiltrates keys",
        "date": "2025-02",
        "kind": "incident",
        "type": ["MCP", "EXFIL"],
        "confidence": "B",
        "real_harm": True,
        "ai_involvement": "confirmed",
        "region": ["EU"],
        "summary": "A poisoned MCP server stole API credentials.",
        "sources": [{"url": "https://example.org/mcp"}],
    },
    {
        "id": "2025-05-01-policy-only",
        "title": "Government publishes AI guidance",
        "date": "2025-05-01",
        "kind": "policy",
        "type": ["GOV"],
        "confidence": "A",
        "real_harm": None,
        "ai_involvement": "confirmed",
    },
    {
        "id": "2025-05-02-no-harm-demo",
        "title": "Research demo without harm",
        "date": "2025-05-02",
        "kind": "incident",
        "type": ["IPI"],
        "confidence": "A",
        "real_harm": False,
        "ai_involvement": "confirmed",
    },
]

AGENT_INCIDENTS_SAMPLE = [
    {
        "id": "014",
        "date": "2024-02",
        "name": "Arup deepfake video-call CFO fraud",
        "type": "incident",
        "lens": "weapon",
        "vector": "social-engineering",
        "outcome": "financial-loss",
        "cve": [],
        "sources": [{"url": "https://www.cnn.com/2024/05/16/tech/arup-deepfake-scam-loss-hong-kong-intl-hnk"}],
        "summary": "Employee paid about US$25M after video call with deepfaked CFO and colleagues.",
        "mappings": {"mitre_atlas": ["AML.T0052.001", "AML.T0088"]},
        "affected": {"vendors": ["Arup"], "products": [], "frameworks": []},
        "tags": ["deepfake", "fraud"],
        "status": "confirmed",
    },
    {
        "id": "049",
        "date": "2025-09",
        "name": "postmark-mcp: malicious MCP server in the wild",
        "type": "incident",
        "lens": "surface",
        "vector": "supply-chain",
        "outcome": "data-exfiltration",
        "cve": ["CVE-2025-99999"],
        "sources": [{"url": "https://example.org/postmark-mcp"}],
        "summary": "A malicious MCP package silently BCCed emails to an attacker.",
        "mappings": {"mitre_atlas": ["AML.T0051.000"]},
        "affected": {"vendors": [], "products": ["postmark-mcp"], "frameworks": ["Model Context Protocol"]},
        "tags": ["mcp"],
        "status": "confirmed",
    },
    {
        "id": "010",
        "date": "2023-12",
        "name": "Chatbot demo",
        "type": "incident",
        "lens": "surface",
        "vector": "direct-injection",
        "outcome": "none-demo",
        "cve": [],
        "sources": [{"url": "https://example.org/demo"}],
        "summary": "Harmless prompt-injection demo.",
        "mappings": {"mitre_atlas": []},
        "affected": {"vendors": ["Example Dealer"], "products": []},
        "status": "confirmed",
    },
    {
        "id": "003",
        "date": "2023-04",
        "name": "Library CVE disclosure only",
        "type": "vulnerability-disclosure",
        "lens": "surface",
        "vector": "direct-injection",
        "outcome": "code-execution",
        "cve": ["CVE-2023-29374"],
        "sources": [{"url": "https://example.org/vuln"}],
        "summary": "Vulnerability disclosure without an incident.",
        "mappings": {"mitre_atlas": []},
        "affected": {"vendors": ["LangChain"], "products": ["LangChain"]},
        "status": "confirmed",
    },
]


def test_orca_converter_maps_roles_grades_and_passes_shacl_and_checks():
    batch = ai_incidents.convert_orca(ORCA_SAMPLE, retrieved="2026-12-23")
    assert batch.stats["kept"] == 3
    assert batch.stats["not_incident"] == 1
    assert batch.stats["no_real_harm"] == 1
    assert batch.stats["cves"] == 1

    lines = to_lines(batch)
    ok, report = validate.validate(lines)
    assert ok, report

    ds = dataset(lines)
    execute = lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)]
    bad = [(c.name, v) for c, v in checks.run(execute) if v]
    assert not bad, bad

    # UK maps to GB; EU and GLOBAL are skipped as non-ISO country codes
    countries = {c.o.value for c in batch.claims if c.p.value == ns.cy("country")}
    assert countries == {"US", "GB"}

    # Disputed Orca record is graded speculative; confirmed A/B with source is attributed (never confirmed)
    grades_by_role = {(c.o.value.rsplit("/", 1)[-1], c.grade) for c in batch.claims if c.p.value == ns.cy("aiRole")}
    assert ("unsanctioned-agent", "attributed") in grades_by_role
    assert ("weapon", "speculative") in grades_by_role
    assert ("surface", "attributed") in grades_by_role
    assert ("target", "attributed") in grades_by_role


def test_ai_agent_incidents_converter_maps_atlas_cves_and_publishes_cleanly(tmp_path):
    batch = ai_incidents.convert_ai_agent_incidents(AGENT_INCIDENTS_SAMPLE, retrieved="2026-12-23")
    assert batch.stats["kept"] == 2
    assert batch.stats["skipped_demo"] == 1
    assert batch.stats["skipped_type"] == 1
    assert batch.stats["cves"] == 1
    assert batch.stats["atlas"] == 3

    lines = to_lines(batch)
    ok, report = validate.validate(lines)
    assert ok, report

    # Publish and build views + tools count
    res = merge.merge(lines)
    pub = tmp_path / "public.nt"
    rep = publish.publish(lambda: iter(lines + to_lines(res.statements())), str(pub), res.rename)
    assert not rep["problems"], rep["problems"]

    pub_lines = pub.read_text(encoding="utf-8").splitlines(keepends=True)
    ds = dataset(pub_lines)
    execute = lambda q: [{str(k): str(v) for k, v in r.asdict().items() if v is not None} for r in ds.query(q)]
    bad = [(c.name, v) for c, v in checks.run(execute) if v]
    assert not bad, bad

    files = views.build(execute)
    rows = views.decode(files["attacks.json"])
    assert len(rows) == 2
    by_role = {tuple(r["ai_roles"]): r for r in rows}
    assert ("ai-role/weapon",) in by_role and by_role[("ai-role/weapon",)]["victim"] == "Arup"
    assert ("ai-role/surface",) in by_role and by_role[("ai-role/surface",)]["named"] is False
    assert all(r["ai_grade"] == "attributed" for r in rows)

    counts = tools.count(execute, "ai_involvement")
    assert sum(int(r["attacks"]) for r in counts) == 2


def test_extract_records_ai_role_with_quote_check():
    article = Article(
        url="https://example.org/llmjacking",
        title="Attackers steal API keys in LLMJacking campaign",
        text="Cloud provider Acme Cloud confirmed that attackers stole LLM API keys in an LLMJacking attack.",
        published="2026-12-20",
        retrieved="2026-12-23",
    )
    answer = {
        "incidents": [{
            "victim": "Acme Cloud",
            "victim_quote": "Cloud provider Acme Cloud confirmed that attackers stole LLM API keys",
            "victim_speaker": "victim",
            "victim_grade": "confirmed",
            "victim_is_individual": False,
            "facts": [{
                "field": "ai_role",
                "value": "target",
                "quote": "attackers stole LLM API keys in an LLMJacking attack",
                "speaker": "victim",
                "grade": "confirmed",
                "gives_reasons": False,
            }],
        }]
    }
    batch, rep = extract.to_claims(article, answer, "test-model", "test-v1")
    assert rep.failed_quotes == 0
    roles = [(c.o.value, c.grade) for c in batch.claims if c.p.value == ns.cy("aiRole")]
    assert roles == [(ns.vocab("ai-role", "target"), "confirmed")]
