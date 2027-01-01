"""Behavioral tests for cyberkg.mcp_server at the MCPServer/adapter/stdio seams."""

from __future__ import annotations

import json
from pathlib import Path

import cyberkg.mcp_server as mcp


def _fnv1a_shard(short_id: str, shards: int = 64) -> str:
    h = 2166136261
    for b in short_id.encode("utf-8"):
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return f"{h % shards:02x}"


def _encode_format2(rows: list[dict]) -> dict:
    keys = list(rows[0].keys())
    cols: dict[str, dict] = {}
    for col in keys:
        vals = [r[col] for r in rows]
        uniq_json = list(dict.fromkeys(json.dumps(v, sort_keys=True) for v in vals))
        if len(uniq_json) <= 1:
            cols[col] = {"c": vals[0]}
        elif col == "id":
            cols[col] = {"prefix": "attack/", "a": [v.removeprefix("attack/") for v in vals]}
        elif len(uniq_json) <= 2:
            idx = {k: i for i, k in enumerate(uniq_json)}
            cols[col] = {"v": [json.loads(k) for k in uniq_json], "i": [idx[json.dumps(v, sort_keys=True)] for v in vals]}
        else:
            cols[col] = {"a": vals}
    return {"format": 2, "n": len(rows), "columns": cols}


def _build_fixture_dataset(tmp_path: Path) -> Path:
    data_dir = tmp_path / "data"
    claims_dir = data_dir / "claims"
    claims_dir.mkdir(parents=True)

    rows = [
        {
            "id": "attack/atk-confirmed",
            "date": "2025-03-14",
            "date_kind": "attack",
            "victim": "Acme Hospital",
            "named": True,
            "sector": "sector/healthcare",
            "country": "US",
            "size": "size/large",
            "logo": None,
            "disclosed": "2025-04-01",
            "records": 50000,
            "downtime_days": 5,
            "ransom_usd": 1000000,
            "ransom_paid_usd": None,
            "ai_agents": None,
            "human_role": None,
            "directed_by": "directing-party/criminal",
            "types": ["attack-type/encryption", "attack-type/data-theft"],
            "groups": ["group/lockbit"],
            "techniques": ["technique/T1190"],
            "campaigns": [],
            "entry": ["entry-point/exposed-service"],
            "ai_roles": [],
            "swarm": [],
            "vulns": ["vulnerability/CVE-2024-0001"],
            "vulns_inferred": [],
            "later_reported": [],
            "disputed": ["attackDate"],
            "victim_grade": "confirmed",
            "group_grade": "attributed",
            "ai_grade": None,
            "sources": 2,
            "source_kinds": ["source-kind/regulator-notice", "source-kind/news"],
        },
        {
            "id": "attack/atk-claimed-anon",
            "date": "2025-04-02",
            "date_kind": "listed",
            "victim": "Secret Person Clinic",
            "named": False,
            "sector": "sector/healthcare",
            "country": "DE",
            "size": "size/small",
            "logo": None,
            "disclosed": None,
            "records": None,
            "downtime_days": None,
            "ransom_usd": None,
            "ransom_paid_usd": None,
            "ai_agents": "agent-count/swarm",
            "human_role": "human-role/autonomous",
            "directed_by": "directing-party/criminal",
            "types": ["attack-type/extortion"],
            "groups": ["group/lockbit"],
            "techniques": ["technique/T1078"],
            "campaigns": [],
            "entry": ["entry-point/stolen-credentials"],
            "ai_roles": ["ai-role/weapon"],
            "swarm": ["parallel-steps"],
            "vulns": [],
            "vulns_inferred": ["vulnerability/CVE-2024-0002"],
            "later_reported": [],
            "disputed": [],
            "victim_grade": "claimed",
            "group_grade": "claimed",
            "ai_grade": "claimed",
            "sources": 1,
            "source_kinds": ["source-kind/leak-site-tracker"],
        },
        {
            "id": "attack/atk-speculative",
            "date": "2025-05-10",
            "date_kind": "attack",
            "victim": "Unverified Corp",
            "named": True,
            "sector": "sector/finance",
            "country": "GB",
            "size": "size/medium",
            "logo": None,
            "disclosed": None,
            "records": None,
            "downtime_days": None,
            "ransom_usd": None,
            "ransom_paid_usd": None,
            "ai_agents": None,
            "human_role": None,
            "directed_by": "directing-party/state-linked",
            "types": ["attack-type/espionage-access"],
            "groups": ["group/apt29"],
            "techniques": ["technique/T1190"],
            "campaigns": [],
            "entry": ["entry-point/phishing"],
            "ai_roles": [],
            "swarm": [],
            "vulns": ["vulnerability/CVE-2024-0001"],
            "vulns_inferred": [],
            "later_reported": [],
            "disputed": [],
            "victim_grade": "speculative",
            "group_grade": "speculative",
            "ai_grade": None,
            "sources": 1,
            "source_kinds": ["source-kind/news"],
        },
    ]

    attacks_doc = {
        **_encode_format2(rows),
        "dict": {
            "group/lockbit": {"name": "LockBit"},
            "group/apt29": {"name": "APT29"},
            "sector/healthcare": {"name": "Healthcare"},
            "sector/finance": {"name": "Finance"},
            "technique/T1190": {"name": "Exploit Public-Facing Application", "extra": "T1190"},
            "technique/T1078": {"name": "Valid Accounts", "extra": "T1078"},
            "vulnerability/CVE-2024-0001": {"name": "CVE-2024-0001", "extra": "2024-01-10"},
            "vulnerability/CVE-2024-0002": {"name": "CVE-2024-0002", "extra": "2024-02-01"},
        },
    }
    entities_doc = {
        "groups": {
            "group/lockbit": {
                "name": "LockBit",
                "aliases": ["LockBit 3.0", "Bitwise Spider"],
                "state": None,
                "techniques": ["technique/T1190", "technique/T1078"],
                "software": ["software/cobalt-strike"],
                "cves": {"vulnerability/CVE-2024-0001": "attributed", "vulnerability/CVE-2024-0002": "claimed"},
            },
            "group/apt29": {
                "name": "APT29",
                "aliases": ["Cozy Bear"],
                "state": "RU",
                "techniques": ["technique/T1190"],
                "software": [],
                "cves": {"vulnerability/CVE-2024-0001": "attributed"},
            },
        },
        "techniques": {
            "technique/T1190": {
                "name": "Exploit Public-Facing Application",
                "id": "T1190",
                "tactics": ["initial-access"],
                "mitigations": ["mitigation/M1048"],
            },
            "technique/T1078": {
                "name": "Valid Accounts",
                "id": "T1078",
                "tactics": ["initial-access"],
                "mitigations": ["mitigation/M1032"],
            },
        },
        "mitigations": {
            "mitigation/M1048": {"name": "Application Isolation and Sandboxing", "id": "M1048"},
            "mitigation/M1032": {"name": "Multi-factor Authentication", "id": "M1032"},
        },
        "software": {
            "software/cobalt-strike": {"name": "Cobalt Strike", "kind": "tool", "id": "S0154", "categories": ["c2"]},
        },
        "campaigns": {
            "campaign/mitre/C0099": {
                "name": "EdgeWave",
                "id": "C0099",
                "first": "2024-01-01",
                "last": "2025-04-01",
                "groups": ["group/lockbit"],
                "techniques": ["technique/T1190"],
                "software": ["software/cobalt-strike"],
                "cves": {"vulnerability/CVE-2024-0001": "attributed"},
            }
        },
        "vulns": {
            "vulnerability/CVE-2024-0001": {
                "cve": "CVE-2024-0001",
                "name": "Gateway RCE",
                "published": "2024-01-10",
                "kev": "2024-01-20",
                "ransomware": True,
                "cvss": 9.8,
                "severity": "CRITICAL",
                "epss": 0.91,
                "cwe": ["weakness/CWE-78"],
                "vendor": "AcmeNet",
                "product": "EdgeGW",
                "category": "product-category/vpn-remote-access",
                "packages": ["package/pypi/edgegw-sdk"],
            },
            "vulnerability/CVE-2024-0002": {
                "cve": "CVE-2024-0002",
                "name": "Auth Bypass",
                "published": "2024-02-01",
                "kev": None,
                "ransomware": False,
                "cvss": 8.1,
                "severity": "HIGH",
                "epss": 0.42,
                "cwe": ["weakness/CWE-287"],
                "vendor": "BetaSoft",
                "product": "AuthSrv",
                "category": "product-category/identity-access",
            },
        },
        "packages": {
            "package/pypi/edgegw-sdk": {
                "name": "edgegw-sdk",
                "purl": "pkg:pypi/edgegw-sdk",
                "ecosystem": "PyPI",
                "advisories": ["GHSA-1111-2222"],
                "malicious": False,
                "vulns": ["vulnerability/CVE-2024-0001"],
            }
        },
        "weaknesses": {
            "weakness/CWE-78": "OS Command Injection",
            "weakness/CWE-287": "Improper Authentication",
        },
        "categories": {
            "product-category/vpn-remote-access": "VPN or remote access",
            "product-category/identity-access": "Identity and access",
        },
    }
    meta_doc = {
        "generated": "2027-01-01T00:00:00+00:00",
        "attacks": len(rows),
        "named_victims": 2,
        "first_date": "2025-03-14",
        "last_date": "2025-05-10",
        "claim_shards": 64,
        "grades": ["confirmed", "attributed", "claimed", "speculative", "inferred"],
    }

    (data_dir / "attacks.json").write_text(json.dumps(attacks_doc), encoding="utf-8")
    (data_dir / "entities.json").write_text(json.dumps(entities_doc), encoding="utf-8")
    (data_dir / "meta.json").write_text(json.dumps(meta_doc), encoding="utf-8")

    # Attack claim shards with .onion/.i2p content and competing attackDate claims.
    shards: dict[str, dict] = {}
    for aid, items in [
        ("attack/atk-confirmed", [
            {"p": "attackDate", "o": "2025-03-14", "g": "confirmed", "s": "source/hhs", "sp": "regulator",
             "q": "Breach confirmed on 2025-03-14.", "r": "https://ocr.example/case-1"},
            {"p": "attackDate", "o": "2025-03-10", "g": "claimed", "s": "source/leak", "sp": "attacker",
             "q": "See dump at http://secretabc123.onion/acme for proof", "r": "http://secretabc123.onion/post"},
            {"p": "attackedBy", "o": "group/lockbit", "oname": "LockBit", "g": "attributed", "s": "source/news",
             "sp": "investigator", "q": "Attributed to LockBit.", "r": "https://news.example/lockbit"},
        ]),
        ("attack/atk-claimed-anon", [
            {"p": "victim", "o": "org/secret", "oname": "Secret Person Clinic", "g": "claimed", "s": "source/leak",
             "sp": "attacker", "q": "Posted mirror at https://evil.i2p/mirror", "r": "https://evil.i2p/item"},
            {"p": "attackedBy", "o": "group/lockbit", "oname": "LockBit", "g": "claimed", "s": "source/leak",
             "sp": "attacker", "q": "Claimed by LockBit gang."},
        ]),
    ]:
        sh = _fnv1a_shard(aid, 64)
        bucket = shards.setdefault(sh, {
            "sources": {
                "source/hhs": {"name": "HHS OCR", "url": "https://ocr.example", "kind": "regulator-notice"},
                "source/leak": {"name": "Leak Tracker", "url": "http://tracker123.onion", "kind": "leak-site-tracker"},
                "source/news": {"name": "SecNews", "url": "https://news.example", "kind": "news"},
            },
            "attacks": {},
        })
        bucket["attacks"][aid] = items
    for sh, doc in shards.items():
        (claims_dir / f"{sh}.json").write_text(json.dumps(doc), encoding="utf-8")

    ent_claims = {
        "sources": {
            "source/mitre": {"name": "MITRE ATT&CK", "url": "https://attack.mitre.org", "kind": "reference-dataset"},
        },
        "entities": {
            "group/lockbit": [
                {"p": "exploits", "o": "vulnerability/CVE-2024-0001", "oname": "CVE-2024-0001",
                 "g": "attributed", "s": "source/mitre", "sp": "threat-intel",
                 "q": "LockBit exploited CVE-2024-0001. Mirror: http://badsite.onion/drop"},
            ]
        },
    }
    (claims_dir / "entities.json").write_text(json.dumps(ent_claims), encoding="utf-8")
    return data_dir


def _req(req_id: int, method: str, params: dict | None = None) -> dict:
    msg: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def test_lifecycle_handshake_ping_notifications_and_unknown_method():
    server = mcp.MCPServer(backend=None)

    for version in ("2025-11-25", "2025-06-18", "2025-03-26"):
        resp = server.handle(_req(1, "initialize", {"protocolVersion": version}))
        assert resp["jsonrpc"] == "2.0"
        assert resp["id"] == 1
        assert resp["result"]["protocolVersion"] == version
        assert "tools" in resp["result"]["capabilities"]
        assert "resources" in resp["result"]["capabilities"]
        assert "prompts" in resp["result"]["capabilities"]
        assert resp["result"]["serverInfo"]["name"] == "cyberattacks-kg"

    # Unknown version falls back to latest supported revision.
    fallback = server.handle(_req(2, "initialize", {"protocolVersion": "2099-01-01"}))
    assert fallback["result"]["protocolVersion"] == "2025-11-25"
    assert mcp.SUPPORTED_VERSIONS == ("2025-11-25", "2025-06-18", "2025-03-26")

    # Notification produces no response.
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Ping succeeds with empty result object.
    ping = server.handle(_req(3, "ping"))
    assert ping == {"jsonrpc": "2.0", "id": 3, "result": {}}

    # Unknown method returns JSON-RPC -32601.
    unknown = server.handle(_req(4, "does/notExist"))
    assert unknown["jsonrpc"] == "2.0"
    assert unknown["id"] == 4
    assert unknown["error"]["code"] == -32601


def test_tools_list_search_and_dossier_over_dataset_adapter(tmp_path: Path):
    data_dir = _build_fixture_dataset(tmp_path)
    server = mcp.MCPServer(mcp.DatasetAdapter(data_dir))

    listing = server.handle(_req(10, "tools/list"))["result"]["tools"]
    names = [t["name"] for t in listing]
    assert names == [
        "search_entities",
        "get_entity_dossier",
        "find_paths",
        "aggregate_attacks",
        "inspect_conflicts",
        "get_schema",
        "query_sparql",
    ]
    for tool in listing:
        assert tool["annotations"] == {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }

    # search_entities returns dual TextContent + structuredContent.
    sr = server.handle(_req(11, "tools/call", {"name": "search_entities", "arguments": {"query": "LockBit"}}))["result"]
    assert sr["isError"] is False
    data = sr["structuredContent"]
    assert json.loads(sr["content"][0]["text"]) == data
    assert any(item["id"] == "group/lockbit" for item in data["results"])

    # Default floor is "claimed": speculative attack must NOT appear in dossier or search.
    spec_search = server.handle(_req(12, "tools/call", {"name": "search_entities", "arguments": {"query": "Unverified Corp"}}))["result"]["structuredContent"]
    assert not any(item["id"] == "attack/atk-speculative" for item in spec_search["results"])

    # Anonymous victim name must NEVER be leaked in search or dossier.
    anon_search = server.handle(_req(13, "tools/call", {"name": "search_entities", "arguments": {"query": "Secret Person Clinic"}}))["result"]["structuredContent"]
    assert anon_search["results"] == []

    anon_dossier = server.handle(_req(14, "tools/call", {"name": "get_entity_dossier", "arguments": {"node": "attack/atk-claimed-anon"}}))["result"]["structuredContent"]
    raw_anon = json.dumps(anon_dossier)
    assert "Secret Person Clinic" not in raw_anon
    assert ".i2p" not in raw_anon.lower()
    assert ".onion" not in raw_anon.lower()

    # Entity dossier for LockBit redacts .onion quotes and excludes speculative attacks by default.
    lockbit = server.handle(_req(15, "tools/call", {"name": "get_entity_dossier", "arguments": {"node": "group/lockbit"}}))["result"]
    assert lockbit["isError"] is False
    lb = lockbit["structuredContent"]
    assert json.loads(lockbit["content"][0]["text"]) == lb
    assert ".onion" not in json.dumps(lb).lower()
    assert lb["name"] == "LockBit"
    assert lb["attack_count"] == 2
    assert lb["min_grade"] == "claimed"

    # Confirmed attack dossier also redacts .onion URLs/quotes from its claim shard.
    atk = server.handle(_req(16, "tools/call", {"name": "get_entity_dossier", "arguments": {"node": "attack/atk-confirmed"}}))["result"]["structuredContent"]
    raw_atk = json.dumps(atk)
    assert ".onion" not in raw_atk.lower()
    assert atk["victim"] == "Acme Hospital"
    assert len(atk["claims"]) >= 2


def test_aggregate_attacks_dimensions_indirect_filters_and_lens_hints(tmp_path: Path):
    server = mcp.MCPServer(mcp.DatasetAdapter(_build_fixture_dataset(tmp_path)))

    def agg(**args):
        res = server.handle(_req(20, "tools/call", {"name": "aggregate_attacks", "arguments": args}))["result"]
        assert res["isError"] is False
        assert json.loads(res["content"][0]["text"]) == res["structuredContent"]
        return res["structuredContent"]

    # Country excludes speculative attack by default (US + DE only) and suggests map/bars/table.
    by_country = agg(group_by="country")
    assert by_country["suggested_views"] == ["map", "bars", "table"]
    assert {r["key"]: r["count"] for r in by_country["buckets"]} == {"US": 1, "DE": 1}

    # Month suggests trend/table.
    by_month = agg(group_by="month")
    assert by_month["suggested_views"] == ["trend", "table"]
    assert {r["key"]: r["count"] for r in by_month["buckets"]} == {"2025-03": 1, "2025-04": 1}

    # Sector, group, vuln, mitigation, group_x_sector.
    by_sector = agg(group_by="sector")
    assert by_sector["buckets"] == [{"key": "sector/healthcare", "label": "Healthcare", "count": 2}]

    by_group = agg(group_by="group")
    assert by_group["buckets"] == [{"key": "group/lockbit", "label": "LockBit", "count": 2}]

    by_vuln = agg(group_by="vuln")
    assert {r["key"]: r["count"] for r in by_vuln["buckets"]} == {"vulnerability/CVE-2024-0001": 1}

    by_mit = agg(group_by="mitigation")
    assert {r["key"]: r["count"] for r in by_mit["buckets"]} == {"mitigation/M1048": 1, "mitigation/M1032": 1}

    by_matrix = agg(group_by="group_x_sector")
    assert by_matrix["suggested_views"] == ["matrix", "table"]
    assert by_matrix["buckets"][0]["group"] == "group/lockbit"
    assert by_matrix["buckets"][0]["sector"] == "sector/healthcare"
    assert by_matrix["buckets"][0]["count"] == 2

    # Indirect entity filters: package, weakness, software, technique, mitigation, mcampaign.
    assert agg(group_by="country", filters={"package": "package/pypi/edgegw-sdk"})["total_attacks"] == 1
    assert agg(group_by="country", filters={"weakness": "weakness/CWE-78"})["total_attacks"] == 1
    assert agg(group_by="country", filters={"software": "software/cobalt-strike"})["total_attacks"] == 2
    assert agg(group_by="country", filters={"technique": "technique/T1190"})["total_attacks"] == 1
    assert agg(group_by="country", filters={"mitigation": "mitigation/M1032"})["total_attacks"] == 1
    assert agg(group_by="country", filters={"mcampaign": "campaign/mitre/C0099"})["total_attacks"] == 2

    # Lowering min_grade to speculative includes the GB attack.
    with_spec = agg(group_by="country", min_grade="speculative")
    assert with_spec["total_attacks"] == 3
    assert {r["key"]: r["count"] for r in with_spec["buckets"]} == {"US": 1, "DE": 1, "GB": 1}

    # Invalid group_by returns actionable Tool Execution Error (isError: True).
    bad = server.handle(_req(21, "tools/call", {"name": "aggregate_attacks", "arguments": {"group_by": "invalid_dim"}}))["result"]
    assert bad["isError"] is True


def test_find_paths_and_inspect_conflicts(tmp_path: Path):
    data_dir = _build_fixture_dataset(tmp_path)
    # Add a second vuln sharing the exact same product-category and vendor to confirm hubs are skipped.
    ent_path = data_dir / "entities.json"
    ent = json.loads(ent_path.read_text(encoding="utf-8"))
    ent["vulns"]["vulnerability/CVE-2024-9999"] = {
        "cve": "CVE-2024-9999",
        "name": "Sibling VPN Bug",
        "vendor": "AcmeNet",
        "product": "OtherGW",
        "category": "product-category/vpn-remote-access",
    }
    ent_path.write_text(json.dumps(ent), encoding="utf-8")

    server = mcp.MCPServer(mcp.DatasetAdapter(data_dir))

    # Multi-hop path from package -> vuln -> group/attack -> technique -> mitigation.
    fp = server.handle(_req(30, "tools/call", {
        "name": "find_paths",
        "arguments": {"source": "package/pypi/edgegw-sdk", "target": "mitigation/M1048", "max_hops": 5},
    }))["result"]
    assert fp["isError"] is False
    data = fp["structuredContent"]
    assert json.loads(fp["content"][0]["text"]) == data
    assert data["hops"] >= 2
    assert len(data["paths"]) >= 1
    first = data["paths"][0]
    assert first["weakest_grade"] in ("confirmed", "attributed", "claimed", "speculative", "inferred")
    assert all("from" in s and "predicate" in s and "to" in s and "grade" in s for s in first["steps"])

    # Broad taxonomy hubs (category, country, vendor) must NOT act as intermediate transit.
    no_hub = server.handle(_req(31, "tools/call", {
        "name": "find_paths",
        "arguments": {"source": "vulnerability/CVE-2024-0001", "target": "vulnerability/CVE-2024-9999", "max_hops": 3},
    }))["result"]["structuredContent"]
    assert no_hub["paths"] == []

    # inspect_conflicts on atk-confirmed surfaces competing attackDate claims with .onion redacted.
    cf = server.handle(_req(32, "tools/call", {
        "name": "inspect_conflicts",
        "arguments": {"node": "attack/atk-confirmed"},
    }))["result"]
    assert cf["isError"] is False
    cdata = cf["structuredContent"]
    assert ".onion" not in json.dumps(cdata).lower()
    date_conflicts = [c for c in cdata["conflicts"] if c["predicate"] == "attackDate"]
    assert len(date_conflicts) == 1
    assert date_conflicts[0]["distinct_values"] == 2
    vals = {v["value"]: v["best_grade"] for v in date_conflicts[0]["values"]}
    assert vals == {"2025-03-14": "confirmed", "2025-03-10": "claimed"}


def test_schema_query_sparql_and_dual_adapters(tmp_path: Path):
    executed_queries: list[str] = []

    def fake_execute(query: str) -> list[dict[str, str]]:
        executed_queries.append(query)
        if "SELECT ?a WHERE" in query:
            return [{"a": "https://taferh.github.io/cyberattack-dashboard/id/attack/1"}]
        return []

    # 1) QleverAdapter with injected execute callable
    qserver = mcp.MCPServer(mcp.QleverAdapter(fake_execute))

    schema = qserver.handle(_req(40, "tools/call", {"name": "get_schema", "arguments": {}}))["result"]
    assert schema["isError"] is False
    assert "Attack" in schema["structuredContent"]["classes"]
    assert "sector" in schema["structuredContent"]["vocabulary_schemes"]

    sector_schema = qserver.handle(_req(41, "tools/call", {"name": "get_schema", "arguments": {"topic": "sector"}}))["result"]["structuredContent"]
    assert sector_schema["scheme"] == "sector"
    assert "healthcare" in sector_schema["values"]

    ok_q = qserver.handle(_req(42, "tools/call", {
        "name": "query_sparql",
        "arguments": {"query": "SELECT ?a WHERE { ?a a cy:Attack }"},
    }))["result"]
    assert ok_q["isError"] is False
    assert ok_q["structuredContent"]["row_count"] == 1
    assert executed_queries

    # Mutating / federated / empty queries return Tool Execution Errors (isError: True) WITHOUT executing.
    before = len(executed_queries)
    for bad_q in (
        "",
        "INSERT DATA { <a> <b> <c> }",
        "DELETE WHERE { ?s ?p ?o }",
        "SELECT * WHERE { SERVICE <http://evil.example/sparql> { ?s ?p ?o } }",
    ):
        err = qserver.handle(_req(43, "tools/call", {"name": "query_sparql", "arguments": {"query": bad_q}}))["result"]
        assert err["isError"] is True
    assert len(executed_queries) == before

    # Unknown tool returns JSON-RPC protocol error -32602.
    unk = qserver.handle(_req(44, "tools/call", {"name": "nonexistent_tool", "arguments": {}}))
    assert unk["error"]["code"] == -32602

    # 2) DatasetAdapter without SPARQL fallback returns actionable isError: True; with fallback executes safely.
    data_dir = _build_fixture_dataset(tmp_path)
    ds_no_sparql = mcp.MCPServer(mcp.DatasetAdapter(data_dir))
    no_fb = ds_no_sparql.handle(_req(45, "tools/call", {
        "name": "query_sparql",
        "arguments": {"query": "SELECT ?a WHERE { ?a a cy:Attack }"},
    }))["result"]
    assert no_fb["isError"] is True
    assert ds_no_sparql.handle(_req(46, "tools/call", {"name": "get_schema", "arguments": {}}))["result"]["isError"] is False

    ds_with_fb = mcp.MCPServer(mcp.DatasetAdapter(data_dir, sparql_execute=fake_execute))
    fb_ok = ds_with_fb.handle(_req(47, "tools/call", {
        "name": "query_sparql",
        "arguments": {"query": "SELECT ?a WHERE { ?a a cy:Attack }"},
    }))["result"]
    assert fb_ok["isError"] is False
    assert fb_ok["structuredContent"]["row_count"] == 1
    fb_bad = ds_with_fb.handle(_req(48, "tools/call", {
        "name": "query_sparql",
        "arguments": {"query": "DELETE DATA { <a> <b> <c> }"},
    }))["result"]
    assert fb_bad["isError"] is True


def test_resources_and_prompts(tmp_path: Path):
    server = mcp.MCPServer(mcp.DatasetAdapter(_build_fixture_dataset(tmp_path)))

    res_list = server.handle(_req(50, "resources/list"))["result"]["resources"]
    uris = [r["uri"] for r in res_list]
    assert uris == [
        "cyberkg://ontology/summary",
        "cyberkg://competency-questions",
        "cyberkg://meta",
    ]

    tpl_list = server.handle(_req(51, "resources/templates/list"))["result"]["resourceTemplates"]
    assert [t["uriTemplate"] for t in tpl_list] == ["cyberkg://vocabulary/{scheme}"]

    ont = server.handle(_req(52, "resources/read", {"uri": "cyberkg://ontology/summary"}))["result"]["contents"]
    assert "Attack" in json.loads(ont[0]["text"])["classes"]

    cqs = server.handle(_req(53, "resources/read", {"uri": "cyberkg://competency-questions"}))["result"]["contents"]
    cq_text = cqs[0]["text"]
    assert "CQ1" in cq_text and "CQ14" in cq_text

    meta = server.handle(_req(54, "resources/read", {"uri": "cyberkg://meta"}))["result"]["contents"]
    assert json.loads(meta[0]["text"])["attacks"] == 3

    sec = server.handle(_req(55, "resources/read", {"uri": "cyberkg://vocabulary/sector"}))["result"]["contents"]
    sec_data = json.loads(sec[0]["text"])
    assert sec_data["scheme"] == "sector"
    assert "healthcare" in sec_data["values"]

    # Unknown resource or vocabulary scheme returns -32602.
    assert server.handle(_req(56, "resources/read", {"uri": "cyberkg://missing"}))["error"]["code"] == -32602
    assert server.handle(_req(57, "resources/read", {"uri": "cyberkg://vocabulary/nope"}))["error"]["code"] == -32602

    # 4 defender prompts
    prompts = server.handle(_req(58, "prompts/list"))["result"]["prompts"]
    pnames = [p["name"] for p in prompts]
    assert pnames == [
        "patch_prioritization",
        "actor_profile",
        "supply_chain_exposure",
        "ai_role_review",
    ]

    got = server.handle(_req(59, "prompts/get", {
        "name": "actor_profile",
        "arguments": {"group": "LockBit"},
    }))["result"]
    assert got["messages"][0]["role"] == "user"
    assert "LockBit" in got["messages"][0]["content"]["text"]

    # Other 3 prompts work without optional arguments.
    for pname in ("patch_prioritization", "supply_chain_exposure", "ai_role_review"):
        pr = server.handle(_req(60, "prompts/get", {"name": pname, "arguments": {}}))["result"]
        assert pr["messages"][0]["role"] == "user"
        assert pr["messages"][0]["content"]["text"]

    # Missing required argument or unknown prompt returns -32602.
    assert server.handle(_req(61, "prompts/get", {"name": "actor_profile", "arguments": {}}))["error"]["code"] == -32602
    assert server.handle(_req(62, "prompts/get", {"name": "unknown_prompt", "arguments": {}}))["error"]["code"] == -32602


def test_serve_stdio_framing_and_cli_script(tmp_path: Path):
    import io
    import tomllib

    server = mcp.MCPServer(mcp.DatasetAdapter(_build_fixture_dataset(tmp_path)))
    lines_in = [
        json.dumps(_req(1, "initialize", {"protocolVersion": "2025-11-25"})),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "{not valid json",
        json.dumps(_req(2, "ping")),
        "",
    ]
    stdin = io.StringIO("\n".join(lines_in) + "\n")
    stdout = io.StringIO()

    mcp.serve_stdio(server, stdin=stdin, stdout=stdout)

    raw_out = stdout.getvalue()
    out_lines = [ln for ln in raw_out.splitlines() if ln]
    # Exactly 3 responses: initialize, parse error (-32700), ping. No line for notification or blank line.
    assert len(out_lines) == 3
    parsed = [json.loads(ln) for ln in out_lines]
    assert parsed[0]["id"] == 1
    assert parsed[0]["result"]["protocolVersion"] == "2025-11-25"
    assert parsed[1]["id"] is None
    assert parsed[1]["error"]["code"] == -32700
    assert parsed[2] == {"jsonrpc": "2.0", "id": 2, "result": {}}

    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["scripts"]["cyberkg-mcp"] == "cyberkg.mcp_server:main"
    assert callable(mcp.main)
