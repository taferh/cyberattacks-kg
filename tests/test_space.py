import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from cyberkg import space, tools
from test_agent import ScriptedChat, call
from test_tools import execute  # noqa: F401


def test_read_only():
    ok = ["SELECT * WHERE { ?s ?p ?o }", "PREFIX cy: <x:y#>\nASK { ?s cy:p \"INSERT DATA\" }",
          "construct { ?s ?p ?o } where { ?s ?p ?o }", "PREFIX a: <http://x/DELETE> DESCRIBE <http://x/DROP>"]
    bad = ["INSERT DATA { <a:b> <a:c> <a:d> }", "SELECT * WHERE {} ; DELETE WHERE { ?s ?p ?o }",
           "DROP ALL", "PREFIX x: <y:> CLEAR DEFAULT", "LOAD <http://x>", ""]
    assert all(space.read_only(q) for q in ok)
    assert not any(space.read_only(q) for q in bad)


def test_signed_cookies():
    v = space.sign({"user": "alice", "t": time.time()})
    assert space.unsign(v)["user"] == "alice"
    mac = v.rsplit(".", 1)[1]
    forged = space.sign({"user": "mallory", "t": time.time()}).rsplit(".", 1)[0]
    assert space.unsign(forged + "." + mac) is None
    assert space.unsign(space.sign({"user": "x", "t": time.time() - 9 * 3600})) is None


@pytest.fixture
def server(execute, tmp_path, monkeypatch):
    top = tools.count(execute, "top_groups", limit=1)[0]

    def chat(**kw):
        return ScriptedChat([
            lambda r: call("search", text=top["name"]),
            lambda r: {"role": "assistant", "content": json.dumps(
                {"answer": "found", "citations": [r[-1][0]["node"]], "grade": "claimed"})}])

    monkeypatch.setattr(space, "INVITED", {"alice"})
    monkeypatch.setattr(space, "USER_DAILY", 2)
    monkeypatch.setattr(space, "LOGS", tmp_path)
    monkeypatch.setattr(space.Handler, "limits", space.Limits())
    monkeypatch.setattr(space.Handler, "chat_factory", staticmethod(chat))
    monkeypatch.setattr(space.Handler, "execute", staticmethod(execute))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), space.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", tmp_path
    srv.shutdown()


def post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_ask_needs_invite_or_own_key_and_is_limited_and_logged(server):
    base, logs = server
    alice = {"Cookie": "session=" + space.sign({"user": "alice", "t": time.time()})}
    bob = {"Cookie": "session=" + space.sign({"user": "bob", "t": time.time()})}
    assert post(base + "/api/ask", {"question": "who?"})[0] == 403
    assert post(base + "/api/ask", {"question": "who?"}, bob)[0] == 403
    code, out = post(base + "/api/ask", {"question": "who?"}, alice)
    assert code == 200 and out["answer"] == "found" and out["tools"][0]["tool"] == "search"
    assert post(base + "/api/ask", {"question": "again"}, alice)[0] == 200
    assert post(base + "/api/ask", {"question": "third"}, alice)[0] == 429
    assert post(base + "/api/ask", {"question": "x" * 2000}, alice)[0] == 400
    code, out = post(base + "/api/ask", {"question": "mine"}, {"X-HF-Token": "hf_secret_value"})
    assert code == 200
    text = "".join(p.read_text() for p in logs.glob("ask-*.jsonl"))
    assert text.count("\n") == 3 and "hf:alice" in text and "key:" in text
    assert "hf_secret_value" not in text
    with urllib.request.urlopen(base + "/api/me") as r:
        assert json.load(r)["user"] is None


def test_data_is_served_compressed_when_asked(server, tmp_path, monkeypatch):
    import gzip
    url, _ = server
    views = tmp_path / "views"
    views.mkdir()
    (views / "attacks.json").write_text(json.dumps({"format": 2, "n": 3000, "columns": {"x": {"a": list(range(3000))}}}))
    monkeypatch.setattr(space, "VIEWS", views)
    plain = urllib.request.urlopen(url + "/data/attacks.json").read()
    req = urllib.request.Request(url + "/data/attacks.json", headers={"Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req) as r:
        assert r.headers["Content-Encoding"] == "gzip" and r.headers["Vary"] == "Accept-Encoding"
        packed = r.read()
    assert len(packed) < len(plain) and gzip.decompress(packed) == plain
