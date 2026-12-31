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
