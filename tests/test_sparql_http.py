"""HTTP tests for the /sparql endpoint, CORS preflight, and interactive SPARQL Workbench."""

from __future__ import annotations

import io
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from cyberkg import space


class _FakeResponse:
    def __init__(self, body: bytes, ctype: str = "application/sparql-results+json"):
        self._buf = io.BytesIO(body)
        self.headers = {"Content-Type": ctype}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


@pytest.fixture
def sparql_server(monkeypatch):
    captured = {}

    def fake_qlever(query, accept="application/sparql-results+json", timeout=None):
        captured["query"] = query
        captured["accept"] = accept
        payload = json.dumps({
            "head": {"vars": ["s"]},
            "results": {"bindings": [{"s": {"type": "uri", "value": "https://taferh.github.io/cyberattack-dashboard/id/group/lockbit"}}]},
        }).encode()
        return _FakeResponse(payload)

    monkeypatch.setattr(space, "qlever", fake_qlever)
    monkeypatch.setattr(space.Handler, "limits", space.Limits())
    srv = ThreadingHTTPServer(("127.0.0.1", 0), space.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", captured
    srv.shutdown()


def test_sparql_options_preflight(sparql_server):
    base, _ = sparql_server
    req = urllib.request.Request(base + "/sparql", method="OPTIONS")
    with urllib.request.urlopen(req) as r:
        assert r.status == 204
        assert r.headers["Access-Control-Allow-Origin"] == "*"
        assert "POST" in r.headers["Access-Control-Allow-Methods"]
        assert "OPTIONS" in r.headers["Access-Control-Allow-Methods"]


def test_sparql_workbench_html(sparql_server):
    base, _ = sparql_server
    with urllib.request.urlopen(base + "/sparql") as r:
        assert r.status == 200
        assert "text/html" in r.headers["Content-Type"]
        html = r.read().decode("utf-8")
    assert "SPARQL Workbench" in html
    assert "wb-class" in html and "wb-grade" in html
    assert "GRAPH ?c" in html
    assert "location.hash" in html
    assert 'href="/#ask"' in html
    assert 'href="/mcp"' not in html
    assert "POST /mcp" in html
    assert "Model Context Protocol" in html
    assert ".innerHTML" not in html


def test_sparql_get_post_and_error_cors(sparql_server):
    base, captured = sparql_server
    q = "SELECT ?s WHERE { ?s ?p ?o } LIMIT 1"

    # GET
    with urllib.request.urlopen(base + "/sparql?" + urllib.parse.urlencode({"query": q})) as r:
        assert r.status == 200
        assert r.headers["Access-Control-Allow-Origin"] == "*"
        data = json.load(r)
        assert data["results"]["bindings"][0]["s"]["value"].endswith("/lockbit")
        assert captured["query"] == q

    # POST
    req = urllib.request.Request(
        base + "/sparql",
        data=urllib.parse.urlencode({"query": q}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/sparql-results+json"},
    )
    with urllib.request.urlopen(req) as r:
        assert r.status == 200
        assert r.headers["Access-Control-Allow-Origin"] == "*"

    # Write query rejected with 400 + CORS headers
    bad = urllib.request.Request(
        base + "/sparql",
        data=urllib.parse.urlencode({"query": "INSERT DATA { <a:b> <a:c> <a:d> }"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(bad)
    assert exc.value.code == 400
    assert exc.value.headers["Access-Control-Allow-Origin"] == "*"


def test_mcp_options_and_method_not_allowed(sparql_server):
    base, _ = sparql_server

    req = urllib.request.Request(base + "/mcp", method="OPTIONS")
    with urllib.request.urlopen(req) as r:
        assert r.status == 204
        assert r.read() == b""
        assert r.headers["Access-Control-Allow-Origin"] == "*"
        assert r.headers["Access-Control-Allow-Methods"] == "POST, OPTIONS"
        allow_headers = r.headers["Access-Control-Allow-Headers"]
        for h in ("Accept", "Content-Type", "Mcp-Session-Id", "MCP-Protocol-Version"):
            assert h in allow_headers
        assert "Mcp-Session-Id" in r.headers["Access-Control-Expose-Headers"]

    for method in ("GET", "DELETE"):
        bad = urllib.request.Request(base + "/mcp", method=method)
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad)
        assert exc.value.code == 405
        assert exc.value.headers["Allow"] == "POST, OPTIONS"
        assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
        assert "MCP-Protocol-Version" in exc.value.headers["Access-Control-Allow-Headers"]


def _post_mcp(base: str, payload: dict | bytes, headers: dict | None = None):
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **(headers or {}),
    }
    req = urllib.request.Request(base + "/mcp", data=data, headers=hdrs, method="POST")
    return urllib.request.urlopen(req)


def test_mcp_post_initialize_and_notification(sparql_server):
    base, _ = sparql_server

    with _post_mcp(base, {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
    }) as r:
        assert r.status == 200
        assert "application/json" in r.headers["Content-Type"]
        assert r.headers["Access-Control-Allow-Origin"] == "*"
        body = json.load(r)
        assert body["jsonrpc"] == "2.0"
        assert body["id"] == 1
        assert body["result"]["protocolVersion"] == "2025-11-25"
        assert body["result"]["serverInfo"]["name"] == "cyberattacks-kg"

    with _post_mcp(base, {
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    }, headers={"MCP-Protocol-Version": "2025-11-25"}) as r:
        assert r.status == 202
        assert r.read() == b""
        assert r.headers["Access-Control-Allow-Origin"] == "*"


def test_mcp_tools_call_read_only_and_reject_writes(sparql_server, monkeypatch):
    base, _ = sparql_server
    calls = []

    def fake_qlever(query, accept="application/sparql-results+json", timeout=None):
        calls.append(query)
        if "SELECT DISTINCT ?node" in query:
            bindings = [{
                "node": {"type": "uri", "value": "https://taferh.github.io/cyberattack-dashboard/id/group/lockbit"},
                "name": {"type": "literal", "value": "LockBit"},
                "type": {"type": "uri", "value": "https://taferh.github.io/cyberattack-dashboard/ns#AttackerGroup"},
            }]
            vars_ = ["node", "name", "type"]
        else:
            bindings = [{"s": {"type": "uri", "value": "https://taferh.github.io/cyberattack-dashboard/id/group/lockbit"}}]
            vars_ = ["s"]
        payload = json.dumps({"head": {"vars": vars_}, "results": {"bindings": bindings}}).encode()
        return _FakeResponse(payload)

    monkeypatch.setattr(space, "qlever", fake_qlever)

    # search_entities
    with _post_mcp(base, {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "search_entities", "arguments": {"query": "LockBit"}},
    }) as r:
        assert r.status == 200
        body = json.load(r)
        assert body["result"]["isError"] is False
        assert body["result"]["structuredContent"]["results"][0]["node"].endswith("/group/lockbit")

    # query_sparql read-only
    with _post_mcp(base, {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "query_sparql", "arguments": {"query": "SELECT ?s WHERE { ?s ?p ?o } LIMIT 1"}},
    }) as r:
        assert r.status == 200
        body = json.load(r)
        assert body["result"]["isError"] is False
        assert body["result"]["structuredContent"]["row_count"] == 1

    # Mutating SPARQL rejected with isError: True without hitting qlever
    before = len(calls)
    with _post_mcp(base, {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "query_sparql", "arguments": {"query": "INSERT DATA { <a:b> <a:c> <a:d> }"}},
    }) as r:
        assert r.status == 200
        body = json.load(r)
        assert body["result"]["isError"] is True
        assert len(calls) == before


def test_mcp_validation_json_protocol_and_origin(sparql_server):
    base, _ = sparql_server
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}

    # Malformed JSON -> 400 + -32700 + CORS_MCP
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post_mcp(base, b"{not valid json")
    assert exc.value.code == 400
    assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
    err_body = json.load(exc.value)
    assert err_body["jsonrpc"] == "2.0"
    assert err_body["error"]["code"] == -32700

    # Unsupported MCP-Protocol-Version -> 400 + CORS_MCP
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post_mcp(base, ping, headers={"MCP-Protocol-Version": "1999-01-01"})
    assert exc.value.code == 400
    assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
    assert "error" in json.load(exc.value)

    # Invalid Origin headers -> 403 + CORS_MCP
    for bad_origin in ("null", "javascript:alert(1)", "ftp://example.com", "https://"):
        with pytest.raises(urllib.error.HTTPError) as exc:
            _post_mcp(base, ping, headers={"Origin": bad_origin})
        assert exc.value.code == 403, f"expected 403 for Origin={bad_origin!r}"
        assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
        assert "error" in json.load(exc.value)

    # Invalid Origin on GET / DELETE / OPTIONS as well -> 403 + CORS_MCP
    for method in ("OPTIONS", "GET", "DELETE"):
        req = urllib.request.Request(base + "/mcp", method=method, headers={"Origin": "null"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        assert exc.value.code == 403
        assert exc.value.headers["Access-Control-Allow-Origin"] == "*"

    # Valid browser Origin succeeds
    with _post_mcp(base, ping, headers={"Origin": "https://taferh.github.io"}) as r:
        assert r.status == 200
        assert r.headers["Access-Control-Allow-Origin"] == "*"
        assert json.load(r)["id"] == 1


def test_mcp_rate_limit_returns_429(sparql_server, monkeypatch):
    base, _ = sparql_server
    monkeypatch.setattr(space, "SPARQL_PER_MINUTE", 2)
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}

    for _ in range(2):
        with _post_mcp(base, ping) as r:
            assert r.status == 200

    with pytest.raises(urllib.error.HTTPError) as exc:
        _post_mcp(base, ping)
    assert exc.value.code == 429
    assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
    assert "error" in json.load(exc.value)


def test_mcp_oversized_body_returns_413(sparql_server):
    base, _ = sparql_server
    huge = b"{" + b" " * 200_050 + b"}"
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post_mcp(base, huge)
    assert exc.value.code == 413
    assert exc.value.headers["Access-Control-Allow-Origin"] == "*"
    body = json.load(exc.value)
    assert body["jsonrpc"] == "2.0"
    assert body["error"]["code"] == -32000
