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
    assert agg(group_by="country", filters={"mitigation": "mitigation/M1032"})["total_attacks"] == 2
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


def test_dataset_adapter_buckets_redaction_attack_counts_and_claim_grades(tmp_path: Path):
    data_dir = _build_fixture_dataset(tmp_path)
    # Inject .onion into entity attributes, weakness/category lookup, and speculative/inferred claims.
    ent_path = data_dir / "entities.json"
    ent = json.loads(ent_path.read_text(encoding="utf-8"))
    ent["groups"]["group/lockbit"]["notes"] = "mirror http://leakdrop.onion/info"
    ent["weaknesses"]["weakness/CWE-78"] = "OS Command Injection"
    ent_path.write_text(json.dumps(ent), encoding="utf-8")

    # Add speculative + inferred claims to attack/atk-confirmed and group/lockbit.
    sh = _fnv1a_shard("attack/atk-confirmed", 64)
    shard_path = data_dir / "claims" / f"{sh}.json"
    shard = json.loads(shard_path.read_text(encoding="utf-8"))
    shard["attacks"]["attack/atk-confirmed"].extend([
        {"p": "exploits", "o": "vulnerability/CVE-2024-0002", "g": "speculative", "s": "source/news", "q": "Speculative lead."},
        {"p": "exploits", "o": "vulnerability/CVE-2024-0002", "g": "inferred", "s": "source/news", "q": "Inferred lead."},
    ])
    shard_path.write_text(json.dumps(shard), encoding="utf-8")

    ent_claims_path = data_dir / "claims" / "entities.json"
    ent_claims = json.loads(ent_claims_path.read_text(encoding="utf-8"))
    ent_claims["entities"]["group/lockbit"].append(
        {"p": "exploits", "o": "vulnerability/CVE-2024-0002", "g": "speculative", "s": "source/mitre", "q": "Speculative entity claim."}
    )
    ent_claims_path.write_text(json.dumps(ent_claims), encoding="utf-8")

    adapter = mcp.DatasetAdapter(data_dir)
    # Weakness and ProductCategory dossiers resolve cleanly with accurate attack_count.
    cwe = adapter.get_entity_dossier("weakness/CWE-78")
    assert cwe["type"] == "Weakness"
    assert cwe["attack_count"] == 1
    cat = adapter.get_entity_dossier("product-category/vpn-remote-access")
    assert cat["type"] == "ProductCategory"
    assert cat["attack_count"] == 1

    # Indirect buckets compute attack_count via _matches_filters instead of 0.
    assert adapter.get_entity_dossier("mitigation/M1048")["attack_count"] == 2
    assert adapter.get_entity_dossier("mitigation/M1032")["attack_count"] == 2
    assert adapter.get_entity_dossier("software/cobalt-strike")["attack_count"] == 2
    assert adapter.get_entity_dossier("campaign/mitre/C0099")["attack_count"] == 2
    assert adapter.get_entity_dossier("package/pypi/edgegw-sdk")["attack_count"] == 1

    # .onion stripped from attributes on entity dossier.
    lb = adapter.get_entity_dossier("group/lockbit")
    assert ".onion" not in json.dumps(lb).lower()
    assert lb["attributes"]["notes"] is None
    # Speculative entity claim filtered under default min_grade="claimed", visible at "speculative".
    assert all(c["grade"] not in ("speculative", "inferred") for c in lb["claims"])
    lb_spec = adapter.get_entity_dossier("group/lockbit", min_grade="speculative")
    assert any(c["grade"] == "speculative" for c in lb_spec["claims"])

    # Speculative/inferred attack claims filtered under default min_grade="claimed".
    atk = adapter.get_entity_dossier("attack/atk-confirmed")
    assert all(c["grade"] not in ("speculative", "inferred") for c in atk["claims"])
    atk_inf = adapter.get_entity_dossier("attack/atk-confirmed", min_grade="inferred")
    assert any(c["grade"] == "speculative" for c in atk_inf["claims"])
    assert any(c["grade"] == "inferred" for c in atk_inf["claims"])


def test_dataset_adapter_filters_adr0017_package_dual_and_year_validation(tmp_path: Path):
    import pytest

    data_dir = _build_fixture_dataset(tmp_path)
    # Add a package linked ONLY via entities["packages"][pkg]["vulns"] (not vulns[v]["packages"]).
    ent_path = data_dir / "entities.json"
    ent = json.loads(ent_path.read_text(encoding="utf-8"))
    ent["packages"]["package/npm/authsrv-helper"] = {
        "name": "authsrv-helper",
        "purl": "pkg:npm/authsrv-helper",
        "ecosystem": "npm",
        "vulns": ["vulnerability/CVE-2024-0001"],
    }
    ent["packages"]["package/npm/only-inferred-pkg"] = {
        "name": "only-inferred-pkg",
        "purl": "pkg:npm/only-inferred-pkg",
        "ecosystem": "npm",
        "vulns": ["vulnerability/CVE-2024-0002"],
    }
    ent_path.write_text(json.dumps(ent), encoding="utf-8")

    adapter = mcp.DatasetAdapter(data_dir)
    # Unknown filter key rejected.
    with pytest.raises(ValueError, match="unknown filter"):
        adapter.aggregate_attacks(group_by="country", filters={"bogus_key": "x"})

    # Invalid from_year/to_year fails even if no rows pass visibility.
    with pytest.raises(ValueError):
        adapter.aggregate_attacks(group_by="country", filters={"from_year": "not-a-year"})

    # ADR 0017: vuln filter uses stated vulns only (CVE-2024-0002 is inferred-only on atk-claimed-anon).
    assert adapter.aggregate_attacks(group_by="country", filters={"vuln": "vulnerability/CVE-2024-0002"})["total_attacks"] == 0

    # Package dual lookup checks entities["packages"][pkg]["vulns"].
    assert adapter.aggregate_attacks(group_by="country", filters={"package": "package/npm/authsrv-helper"})["total_attacks"] == 1

    # Indirect bridge excludes inferred CVEs by default, includes them with include_inferred=True.
    default_inf = adapter.aggregate_attacks(group_by="country", filters={"package": "package/npm/only-inferred-pkg"})
    assert default_inf["total_attacks"] == 0
    assert "includes_inferred" not in default_inf
    with_inf = adapter.aggregate_attacks(group_by="country", filters={"package": "package/npm/only-inferred-pkg", "include_inferred": True})
    assert with_inf["total_attacks"] == 1
    assert with_inf["includes_inferred"] is True


def test_dataset_adapter_edge_grades_group_x_sector_dedup_and_conflicts_fail_closed(tmp_path: Path):
    data_dir = _build_fixture_dataset(tmp_path)
    adapter = mcp.DatasetAdapter(data_dir)

    # Duplicate groups on a single row must only count once in group_x_sector.
    adapter.rows[0]["groups"] = ["group/lockbit", "group/lockbit"]
    matrix = adapter.aggregate_attacks(group_by="group_x_sector")
    assert matrix["buckets"][0]["count"] == 2

    # Neutral edge grades: atk-confirmed has victim_grade="confirmed", group_grade="attributed".
    # Its direct attack->technique and attack->vuln edges should NOT inherit "confirmed"/"attributed".
    adj_attr = adapter._build_adjacency("attributed")
    atk_out_attr = {(p, v) for d, p, v, _ in adj_attr.get("attack/atk-confirmed", ()) if d == "out"}
    assert ("usedTechnique", "technique/T1190") not in atk_out_attr
    assert ("exploits", "vulnerability/CVE-2024-0001") not in atk_out_attr
    adj_claimed = adapter._build_adjacency("claimed")
    atk_out_claimed = {(p, v) for d, p, v, _ in adj_claimed.get("attack/atk-confirmed", ()) if d == "out"}
    assert ("usedTechnique", "technique/T1190") in atk_out_claimed
    assert ("exploits", "vulnerability/CVE-2024-0001") in atk_out_claimed

    # inspect_conflicts enforces min_grade (at confirmed, claimed attackDate disappears -> no conflict).
    cf_confirmed = adapter.inspect_conflicts(node="attack/atk-confirmed", min_grade="confirmed")
    assert [c for c in cf_confirmed["conflicts"] if c["predicate"] == "attackDate"] == []

    # inspect_conflicts fails closed for unknown attack id (hides victim claims).
    sh = _fnv1a_shard("attack/ghost", 64)
    shard_path = data_dir / "claims" / f"{sh}.json"
    doc = json.loads(shard_path.read_text(encoding="utf-8")) if shard_path.exists() else {"sources": {"source/leak": {"name": "Leak", "url": "https://x.example"}}, "attacks": {}}
    doc["attacks"]["attack/ghost"] = [
        {"p": "victim", "o": "org/a", "oname": "Secret Victim A", "g": "claimed", "s": "source/leak"},
        {"p": "victim", "o": "org/b", "oname": "Secret Victim B", "g": "claimed", "s": "source/leak"},
    ]
    shard_path.write_text(json.dumps(doc), encoding="utf-8")
    adapter2 = mcp.DatasetAdapter(data_dir)
    ghost = adapter2.inspect_conflicts(node="attack/ghost")
    assert "Secret Victim" not in json.dumps(ghost)


def test_qlever_adapter_parity_and_mcp_server_error_handling():
    import urllib.error

    from cyberkg import ns

    # _to_iri maps vocab prefixes to ns.VOCAB, else ns.ID.
    assert mcp._to_iri("sector/healthcare") == f"{ns.VOCAB}sector/healthcare"
    assert mcp._to_iri("ai-role/weapon") == f"{ns.VOCAB}ai-role/weapon"
    assert mcp._to_iri("evidence-grade/claimed") == f"{ns.VOCAB}evidence-grade/claimed"
    assert mcp._to_iri("group/lockbit") == f"{ns.ID}group/lockbit"

    seen_queries: list[str] = []

    def fake_exec(q: str) -> list[dict[str, str]]:
        seen_queries.append(q)
        if "SELECT ?dir ?p ?t" in q:
            return []
        if "SELECT ?dir ?p ?n" in q:
            return [
                {"dir": "out", "p": ns.cy("exploits"), "n": f"{ns.ID}vulnerability/CVE-1", "claim": f"{ns.ID}c/1", "grade": f"{ns.VOCAB}evidence-grade/confirmed", "source": f"{ns.ID}s/1"},
                {"dir": "out", "p": ns.cy("exploits"), "n": f"{ns.ID}vulnerability/CVE-2", "claim": f"{ns.ID}c/2", "grade": f"{ns.VOCAB}evidence-grade/speculative", "source": f"{ns.ID}s/2"},
            ]
        if "SELECT ?n ?name" in q:
            return []
        if "GROUP BY ?key ORDER BY ?key" in q:
            return [{"key": "2025-03", "count": "2"}]
        if "cy:mitigates" in q:
            return [{"key": f"{ns.ID}mitigation/M1048", "label": "App Isolation", "count": "3"}]
        if "SELECT ?p (COUNT(DISTINCT ?a)" in q:
            return [{"p": ns.cy("attackDate"), "attacks": "1"}]
        if "SELECT DISTINCT ?a ?p ?vname" in q:
            return [{"a": f"{ns.ID}attack/1", "p": ns.cy("attackDate"), "vname": "http://hidden.onion/victim"}]
        if "SELECT ?a ?p ?v ?vlabel" in q:
            return [
                {"a": f"{ns.ID}attack/1", "p": ns.cy("attackDate"), "v": "2025-03-01", "claim": f"{ns.ID}c1", "grade": f"{ns.VOCAB}evidence-grade/claimed", "src": f"{ns.ID}s1"},
                {"a": f"{ns.ID}attack/1", "p": ns.cy("attackDate"), "v": "2025-03-02", "claim": f"{ns.ID}c2", "grade": f"{ns.VOCAB}evidence-grade/confirmed", "src": f"{ns.ID}s2"},
            ]
        return []

    qa = mcp.QleverAdapter(fake_exec)

    # get_entity_dossier filters facts & claims by min_grade.
    dossier = qa.get_entity_dossier("group/lockbit", min_grade="claimed")
    assert len(dossier["facts"]) == 1
    assert dossier["facts"][0]["best_grade"] == "confirmed"

    # find_paths filters weakest_grade < min_grade and intermediate taxonomy hubs.
    def path_exec(q: str) -> list[dict[str, str]]:
        if "SELECT ?d1 ?p1 ?m1" in q:
            return [
                {"d1": "out", "p1": ns.cy("productCategory"), "m1": f"{ns.ID}product-category/vpn", "c1": "c1", "g1": f"{ns.VOCAB}evidence-grade/confirmed",
                 "d2": "in", "p2": ns.cy("productCategory"), "c2": "c2", "g2": f"{ns.VOCAB}evidence-grade/confirmed"},
                {"d1": "out", "p1": ns.cy("attackedBy"), "m1": f"{ns.ID}group/g1", "c1": "c3", "g1": f"{ns.VOCAB}evidence-grade/speculative",
                 "d2": "in", "p2": ns.cy("attackedBy"), "c2": "c4", "g2": f"{ns.VOCAB}evidence-grade/confirmed"},
                {"d1": "out", "p1": ns.cy("attackedBy"), "m1": f"{ns.ID}group/g2", "c1": "c5", "g1": f"{ns.VOCAB}evidence-grade/attributed",
                 "d2": "in", "p2": ns.cy("attackedBy"), "c2": "c6", "g2": f"{ns.VOCAB}evidence-grade/confirmed"},
            ]
        return []

    fp = mcp.QleverAdapter(path_exec).find_paths("attack/1", "attack/2", max_hops=2, min_grade="claimed")
    assert len(fp["paths"]) == 1
    assert fp["paths"][0]["steps"][0]["to"].endswith("group/g2")

    # aggregate_attacks: genuine month (SUBSTR 1..7) & mitigation (cy:mitigates) + filters + min_grade.
    seen_queries.clear()
    mo = qa.aggregate_attacks(group_by="month", min_grade="attributed", filters={"from_year": 2024, "to_year": 2025, "sector": "healthcare", "country": "US", "group": "group/lockbit"}, limit=12)
    assert mo["group_by"] == "month"
    assert mo["buckets"] == [{"key": "2025-03", "count": "2"}]
    assert "SUBSTR(STR(?date), 1, 7)" in seen_queries[-1]
    assert "grade:attributed" in seen_queries[-1]
    assert "attackDate" in seen_queries[-1] and "discoveryDate" in seen_queries[-1]
    assert "LIMIT 12" in seen_queries[-1]

    mit = qa.aggregate_attacks(group_by="mitigation", min_grade="claimed", limit=10)
    assert mit["group_by"] == "mitigation"
    assert "cy:mitigates" in seen_queries[-1]
    assert "grade:claimed" in seen_queries[-1]

    try:
        qa.aggregate_attacks(group_by="sector", filters={"bad_filter": 1})
        raise AssertionError("expected ValueError for unknown filter")
    except ValueError:
        pass

    # inspect_conflicts masks hidden-net victim in global summary examples.
    cf = qa.inspect_conflicts()
    assert cf["examples"][0]["victim"] is None

    # MCPServer malformed params / tools/call validation and transport errors.
    class FailingBackend:
        def search_entities(self, **_kw):
            raise urllib.error.URLError("connection refused")

    srv = mcp.MCPServer(FailingBackend())
    assert srv.handle({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": ["not-a-dict"]})["error"]["code"] == -32602
    assert srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": 123, "arguments": {}}})["error"]["code"] == -32602
    assert srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_entities", "arguments": ["bad"]}})["error"]["code"] == -32602
    err_res = srv.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search_entities", "arguments": {"query": "x"}}})["result"]
    assert err_res["isError"] is True
    assert "connection refused" in err_res["content"][0]["text"]


def test_mcp_adapters_protocol_and_reexports(tmp_path: Path):
    import inspect
    import os
    import subprocess
    import sys

    import cyberkg.mcp_adapters as adapters

    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, cyberkg.mcp_adapters, cyberkg.mcp_server; assert 'rdflib' not in sys.modules",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"rdflib imported transitively: {proc.stderr}"
    assert getattr(adapters.GraphBackend, "_is_protocol", False) is True

    expected_methods = {
        "search_entities",
        "get_entity_dossier",
        "find_paths",
        "aggregate_attacks",
        "inspect_conflicts",
        "get_schema",
        "query_sparql",
    }
    proto_methods = {
        name for name, member in inspect.getmembers(adapters.GraphBackend)
        if not name.startswith("_") and callable(member)
    }
    assert expected_methods <= proto_methods

    ds = adapters.DatasetAdapter(_build_fixture_dataset(tmp_path))
    qa = adapters.QleverAdapter(lambda _q: [])
    assert isinstance(ds, adapters.GraphBackend)
    assert isinstance(qa, adapters.GraphBackend)

    # Every protocol method has matching parameter names on both adapters.
    for method_name in expected_methods:
        p_params = list(inspect.signature(getattr(adapters.GraphBackend, method_name)).parameters)[1:]
        ds_params = list(inspect.signature(getattr(ds, method_name)).parameters)
        qa_params = list(inspect.signature(getattr(qa, method_name)).parameters)
        assert ds_params == p_params, f"DatasetAdapter.{method_name} params mismatch"
        assert qa_params == p_params, f"QleverAdapter.{method_name} params mismatch"

    # mcp_server re-exports symbols identically.
    assert mcp.GraphBackend is adapters.GraphBackend
    assert mcp.DatasetAdapter is adapters.DatasetAdapter
    assert mcp.QleverAdapter is adapters.QleverAdapter
    assert mcp.DEFAULT_MIN_GRADE is adapters.DEFAULT_MIN_GRADE
    assert mcp.GRADE_ORDER is adapters.GRADE_ORDER


def test_dataset_adapter_remote_https_streaming_and_memoization(tmp_path: Path):
    import io
    import urllib.error

    import cyberkg.mcp_adapters as adapters

    data_dir = _build_fixture_dataset(tmp_path)
    base_url = "https://huggingface.co/datasets/htafer/cyberattack-graph/resolve/main/views"

    # Build in-memory URL -> parsed JSON mapping from the fixture dataset.
    remote_docs: dict[str, dict] = {}
    for p in data_dir.rglob("*.json"):
        rel = p.relative_to(data_dir).as_posix()
        remote_docs[f"{base_url}/{rel}"] = json.loads(p.read_text(encoding="utf-8"))

    def make_fetcher(docs: dict[str, dict], *, missing_404: set[str] = frozenset(), missing_none: set[str] = frozenset()):
        calls: list[str] = []

        def fake_fetch(url: str):
            calls.append(url)
            if url in missing_404:
                raise urllib.error.HTTPError(url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b""))
            if url in missing_none:
                return None
            if url not in docs:
                raise urllib.error.HTTPError(url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b""))
            return docs[url]

        return fake_fetch, calls

    # 1) Direct HTTPS base URL: construction is lazy (0 fetches), then fetches on demand and memoizes.
    fake_fetch, calls = make_fetcher(remote_docs)
    adapter = adapters.DatasetAdapter(base_url, fetch_json=fake_fetch)
    assert calls == []

    # search_entities fetches attacks.json and entities.json once; second call does NOT re-fetch.
    res1 = adapter.search_entities("LockBit")
    assert any(r["id"] == "group/lockbit" for r in res1["results"])
    assert calls.count(f"{base_url}/attacks.json") == 1
    assert calls.count(f"{base_url}/entities.json") == 1
    # Speculative attack excluded by default "claimed" floor.
    assert not any(r["id"] == "attack/atk-speculative" for r in adapter.search_entities("Unverified Corp")["results"])
    # Anonymous victim name never leaked.
    assert adapter.search_entities("Secret Person Clinic")["results"] == []
    assert calls.count(f"{base_url}/attacks.json") == 1
    assert calls.count(f"{base_url}/entities.json") == 1

    # Entity dossier fetches claims/entities.json lazily and memoizes it.
    lb1 = adapter.get_entity_dossier("group/lockbit")
    lb2 = adapter.get_entity_dossier("group/lockbit")
    assert lb1 == lb2
    assert ".onion" not in json.dumps(lb1).lower()
    assert calls.count(f"{base_url}/claims/entities.json") == 1

    # Attack dossier fetches meta.json + claims/<hh>.json lazily and memoizes both.
    atk_sh = _fnv1a_shard("attack/atk-confirmed", 64)
    atk1 = adapter.get_entity_dossier("attack/atk-confirmed")
    atk2 = adapter.get_entity_dossier("attack/atk-confirmed")
    assert atk1 == atk2
    assert ".onion" not in json.dumps(atk1).lower()
    assert calls.count(f"{base_url}/meta.json") == 1
    assert calls.count(f"{base_url}/claims/{atk_sh}.json") == 1

    # Anonymous attack dossier masks victim and redacts .i2p/.onion.
    anon_sh = _fnv1a_shard("attack/atk-claimed-anon", 64)
    anon_dossier = adapter.get_entity_dossier("attack/atk-claimed-anon")
    raw_anon = json.dumps(anon_dossier)
    assert "Secret Person Clinic" not in raw_anon
    assert ".i2p" not in raw_anon.lower()
    assert ".onion" not in raw_anon.lower()
    assert calls.count(f"{base_url}/claims/{anon_sh}.json") == 1

    # 2) from_hf_dataset shorthand builds the resolve/main/views URL and handles missing optional files (404 & None).
    hf_fetch_404, hf_calls_404 = make_fetcher(
        remote_docs,
        missing_404={f"{base_url}/claims/entities.json"},
    )
    hf_adapter = adapters.DatasetAdapter.from_hf_dataset("htafer/cyberattack-graph", fetch_json=hf_fetch_404)
    lb_missing = hf_adapter.get_entity_dossier("group/lockbit")
    assert lb_missing["claims"] == []
    # Repeated call does NOT re-fetch the memoized 404.
    hf_adapter.get_entity_dossier("group/lockbit")
    assert hf_calls_404.count(f"{base_url}/claims/entities.json") == 1

    hf_fetch_none, hf_calls_none = make_fetcher(
        remote_docs,
        missing_none={f"{base_url}/claims/{atk_sh}.json", f"{base_url}/meta.json"},
    )
    hf_adapter2 = adapters.DatasetAdapter.from_hf_dataset("htafer/cyberattack-graph", fetch_json=hf_fetch_none)
    assert hf_adapter2.meta == {}
    atk_no_shard = hf_adapter2.get_entity_dossier("attack/atk-confirmed")
    assert atk_no_shard["claims"] == []
    assert hf_calls_none.count(f"{base_url}/claims/{atk_sh}.json") == 1


def test_cli_dataset_flag_and_zero_config_default(monkeypatch):
    calls: list[tuple[str, object]] = []
    served: list[mcp.MCPServer] = []

    class StubBackend:
        meta = {"source": "stub"}

    def fake_from_hf(repo_id: str, revision: str = "main", *, fetch_json=None, sparql_execute=None):
        calls.append(("from_hf", (repo_id, revision, sparql_execute)))
        return StubBackend()

    def fake_serve(server: mcp.MCPServer, stdin=None, stdout=None):
        served.append(server)

    monkeypatch.setattr(mcp.DatasetAdapter, "from_hf_dataset", classmethod(lambda cls, repo_id, revision="main", *, fetch_json=None, sparql_execute=None: fake_from_hf(repo_id, revision, fetch_json=fetch_json, sparql_execute=sparql_execute)))
    monkeypatch.setattr(mcp, "serve_stdio", fake_serve)
    monkeypatch.delenv("CYBERKG_DATASET", raising=False)

    # 1) Explicit --dataset flag
    rc = mcp.main(["--dataset", "htafer/cyberattack-graph"])
    assert rc == 0
    assert calls[-1] == ("from_hf", ("htafer/cyberattack-graph", "main", None))
    assert len(served) == 1

    # 2) Zero-arg default uses "htafer/cyberattack-graph" when CYBERKG_DATASET is unset
    rc = mcp.main([])
    assert rc == 0
    assert calls[-1] == ("from_hf", ("htafer/cyberattack-graph", "main", None))
    assert len(served) == 2

    # 3) Zero-arg respects CYBERKG_DATASET env var when set
    monkeypatch.setenv("CYBERKG_DATASET", "org/custom-dataset")
    rc = mcp.main([])
    assert rc == 0
    assert calls[-1] == ("from_hf", ("org/custom-dataset", "main", None))
    assert len(served) == 3


def test_from_hf_dataset_validation_and_fetch_size_limit(monkeypatch):
    import io

    import pytest

    import cyberkg.mcp_adapters as adapters

    for bad_repo in ("", "noslash", "a/b/c", "../evil", "owner/..", "owner/bad repo", "owner/repo?x=1", "owner/repo\n"):
        with pytest.raises(ValueError, match="repo_id"):
            adapters.DatasetAdapter.from_hf_dataset(bad_repo)

    for bad_rev in ("", "..", "main/../secret", "main branch", "main?x=1", "main#frag", "main\n"):
        with pytest.raises(ValueError, match="revision"):
            adapters.DatasetAdapter.from_hf_dataset("htafer/cyberattack-graph", revision=bad_rev)

    # Valid repo_id and revision with slash succeed.
    ok = adapters.DatasetAdapter.from_hf_dataset("htafer/cyberattack-graph", revision="refs/heads/main")
    assert ok.base_url == "https://huggingface.co/datasets/htafer/cyberattack-graph/resolve/refs/heads/main/views"

    # _default_fetch_json rejects payloads exceeding max_bytes.
    class _BigResp:
        def __init__(self, data: bytes):
            self._buf = io.BytesIO(data)

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(adapters.urllib.request, "urlopen", lambda req, timeout=30: _BigResp(b'{"a":"' + b"x" * 20 + b'"}'))
    with pytest.raises(ValueError, match="limit"):
        adapters._default_fetch_json("https://example.test/big.json", max_bytes=16)

    # Default limit is 50 MiB.
    seen_reads: list[int] = []

    class _TrackingResp:
        def read(self, n: int = -1) -> bytes:
            seen_reads.append(n)
            return b'{"ok": true}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(adapters.urllib.request, "urlopen", lambda req, timeout=30: _TrackingResp())
    assert adapters._default_fetch_json("https://example.test/small.json") == {"ok": True}
    assert seen_reads == [50 * 1024 * 1024 + 1]
