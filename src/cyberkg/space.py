"""The public web service, run in a Hugging Face Docker Space (ADR 0024, ADR 0028).

    python -m cyberkg.space            # serves on $PORT (7860), QLever on $CYBERKG_QLEVER (http://127.0.0.1:7001)

- `/` and other paths: the prepared views (static files in $CYBERKG_SITE), for everyone.
- `/sparql`: read-only SPARQL over the publication-filtered graph, for everyone, with a timeout, a cap on the
  size of the result and a per-address rate limit. QLever's access token is never forwarded, so no update can run.
- `/mcp`: read-only stateless Streamable HTTP MCP Endpoint (`POST`/`OPTIONS`; `405` on `GET`/`DELETE`),
  backed by QLever with CORS, `Origin` validation, protocol-version checks, and per-address rate limiting.
- `/api/ask`: the live graph agent (setup 3) for invited users, logged in with Hugging Face, or for anyone who
  sends their own Hugging Face token (header `X-HF-Token`), which pays for their own model calls. Daily limits
  per user and for the Space, and every question is logged with its answer and tool calls.
- `/login`, `/oauth/callback`, `/logout`, `/api/me`: Hugging Face sign-in (OAuth), as the Space provides it.

Only the standard library, so the service runs in the QLever image with nothing else installed.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import agent, mcp_server, tools

ENV = os.environ.get
QLEVER = ENV("CYBERKG_QLEVER", "http://127.0.0.1:7001")
SITE = Path(ENV("CYBERKG_SITE", "site"))
LOGOS = Path(ENV("CYBERKG_LOGOS", "public/logos"))   # the public dataset's logos, for named victims only
VIEWS = Path(ENV("CYBERKG_VIEWS", "public/views"))   # the prepared views (views.py), served at /data/
LOGS = Path(ENV("CYBERKG_LOGS", "logs"))
INVITED = {u.strip().lower() for u in ENV("CYBERKG_INVITED", "").split(",") if u.strip()}
USER_DAILY = int(ENV("CYBERKG_USER_DAILY", "20"))       # questions per invited user per day
OWN_KEY_DAILY = int(ENV("CYBERKG_OWN_KEY_DAILY", "50"))  # questions per own key per day
SPACE_DAILY = int(ENV("CYBERKG_SPACE_DAILY", "200"))     # questions per day paid by the Space's token
SPARQL_PER_MINUTE = int(ENV("CYBERKG_SPARQL_PER_MINUTE", "30"))
SPARQL_MAX_BYTES = int(ENV("CYBERKG_SPARQL_MAX_BYTES", str(20 * 1024 * 1024)))
SPARQL_TIMEOUT = ENV("CYBERKG_SPARQL_TIMEOUT", "30s")
CORS_SPARQL = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Accept, Content-Type",
}
CORS_MCP = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Accept, Content-Type, Mcp-Session-Id, MCP-Protocol-Version",
    "Access-Control-Expose-Headers": "Mcp-Session-Id",
}
MAX_QUESTION = 1000
SECRET = (ENV("CYBERKG_SESSION_SECRET") or ENV("OAUTH_CLIENT_SECRET") or secrets.token_hex(32)).encode()

_UPDATE = re.compile(r"\b(INSERT|DELETE|LOAD|CLEAR|DROP|CREATE|ADD|MOVE|COPY|WITH)\b", re.I)
_FORM = re.compile(r"^\s*(?:(?:PREFIX\s+\S*:\s*<[^>]*>|BASE\s+<[^>]*>)\s*)*(SELECT|ASK|CONSTRUCT|DESCRIBE)\b", re.I)


def read_only(query: str) -> bool:
    """A query form, and no update keyword outside strings and IRIs."""
    if not _FORM.match(query):
        return False
    stripped = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|<[^>\s]*>|#[^\n]*', " ", query)
    return not _UPDATE.search(stripped)


def _valid_origin(origin: str) -> bool:
    """Return True if Origin is a well-formed http/https origin with a non-empty netloc."""
    text = origin.strip()
    if not text or text.lower() == "null":
        return False
    parsed = urllib.parse.urlsplit(text)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


# ---------------------------------------------------------------- limits and logs


COMPRESSIBLE = {"text/html", "text/css", "text/javascript", "application/json", "image/svg+xml"}
_GZ: dict[tuple, bytes] = {}


def gzipped(f: Path) -> bytes:
    """A static file compressed once per version (path, size, modified time)."""
    st = f.stat()
    key = (str(f), st.st_size, st.st_mtime_ns)
    if key not in _GZ:
        for k in [k for k in _GZ if k[0] == key[0]]:
            del _GZ[k]
        _GZ[key] = gzip.compress(f.read_bytes(), 6)
    return _GZ[key]

class Limits:
    def __init__(self):
        self.lock = threading.Lock()
        self.day = date.today().isoformat()
        self.used: dict[str, int] = defaultdict(int)
        self.sparql: dict[str, deque] = defaultdict(deque)
        self.busy = threading.BoundedSemaphore(int(ENV("CYBERKG_CONCURRENT", "2")))

    def _roll(self):
        today = date.today().isoformat()
        if today != self.day:
            self.day, self.used = today, defaultdict(int)

    def take(self, who: str, per_user: int, space_paid: bool) -> str | None:
        """Count one question; return the reason if a limit is reached."""
        with self.lock:
            self._roll()
            if self.used[who] >= per_user:
                return f"daily limit of {per_user} questions reached"
            if space_paid and self.used["@space"] >= SPACE_DAILY:
                return "the Space's daily limit is reached; try again tomorrow or use your own token"
            self.used[who] += 1
            if space_paid:
                self.used["@space"] += 1
        return None

    def left(self, who: str, per_user: int) -> int:
        with self.lock:
            self._roll()
            return max(0, per_user - self.used[who])

    def sparql_ok(self, addr: str) -> bool:
        now = time.time()
        with self.lock:
            q = self.sparql[addr]
            while q and q[0] < now - 60:
                q.popleft()
            if len(q) >= SPARQL_PER_MINUTE:
                return False
            q.append(now)
            return True


_log_lock = threading.Lock()


def log(entry: dict) -> None:
    LOGS.mkdir(parents=True, exist_ok=True)
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
    with _log_lock, (LOGS / f"ask-{date.today().isoformat()}.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def push_logs_forever(repo: str, every: int = 3600) -> None:
    """Copy the logs to a private dataset every hour, so they outlive the Space's disk."""
    from huggingface_hub import HfApi  # only when CYBERKG_LOG_REPO is set

    api = HfApi()
    while True:
        time.sleep(every)
        try:
            if LOGS.exists():
                api.upload_folder(folder_path=LOGS, repo_id=repo, repo_type="dataset", path_in_repo="space-logs",
                                  commit_message="Space logs")
        except Exception as e:  # logging must never stop the service
            print(f"log push failed: {e}", flush=True)


# ---------------------------------------------------------------- sessions (signed cookie)

def sign(data: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()
    mac = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{raw}.{mac}"


def unsign(value: str | None, max_age: int = 8 * 3600) -> dict | None:
    if not value or "." not in value:
        return None
    raw, mac = value.rsplit(".", 1)
    if not hmac.compare_digest(mac, hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()[:32]):
        return None
    data = json.loads(base64.urlsafe_b64decode(raw))
    return data if time.time() - data.get("t", 0) < max_age else None


# ---------------------------------------------------------------- the server

def qlever(query: str, accept: str = "application/sparql-results+json", timeout: str = SPARQL_TIMEOUT):
    body = urllib.parse.urlencode({"query": query, "timeout": timeout}).encode()
    req = urllib.request.Request(QLEVER, data=body, headers={"Accept": accept,
                                                              "Content-Type": "application/x-www-form-urlencoded"})
    return urllib.request.urlopen(req, timeout=120)


def execute(query: str) -> list[dict[str, str]]:
    with qlever(query) as r:
        res = json.load(r)
    return [{k: v["value"] for k, v in b.items()} for b in res["results"]["bindings"]]


class Handler(BaseHTTPRequestHandler):
    server_version = "cyberkg"
    limits = Limits()
    chat_factory = agent.Chat   # replaced in tests
    execute = staticmethod(execute)

    # -- helpers
    def send(self, code: int, body: bytes | str | dict, ctype: str = "application/json", headers: dict | None = None):
        if isinstance(body, dict):
            body = json.dumps(body, ensure_ascii=False)
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/json")) else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def cookie(self, name: str) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def user(self) -> str | None:
        s = unsign(self.cookie("session"))
        return s.get("user") if s else None

    def addr(self) -> str:
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def body(self, limit: int = 100_000) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(n, limit))

    def log_message(self, fmt, *args):  # no request lines with query strings in the Space's log
        pass

    # -- routes
    def do_OPTIONS(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/sparql":
            return self.send(204, b"", "text/plain", CORS_SPARQL)
        if url.path == "/mcp":
            if not self._check_mcp_origin():
                return
            return self.send(204, b"", "text/plain", CORS_MCP)
        return self.send(404, {"error": "not found"})

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/health":
            return self.send(200, {"ok": True})
        if url.path == "/sparql":
            return self.sparql(urllib.parse.parse_qs(url.query).get("query", [""])[0])
        if url.path == "/mcp":
            if not self._check_mcp_origin():
                return
            return self.send(405, {"error": "method not allowed"}, headers={"Allow": "POST, OPTIONS", **CORS_MCP})
        if url.path == "/api/me":
            u = self.user()
            return self.send(200, {"user": u, "invited": bool(u and u.lower() in INVITED),
                                   "left_today": self.limits.left(u, USER_DAILY) if u else None})
        if url.path == "/login":
            return self.login()
        if url.path == "/oauth/callback":
            return self.callback(urllib.parse.parse_qs(url.query))
        if url.path == "/logout":
            return self.send(302, b"", headers={"Location": "/", "Set-Cookie": "session=; Max-Age=0; Path=/"})
        return self.static(url.path)

    def do_DELETE(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/mcp":
            if not self._check_mcp_origin():
                return
            return self.send(405, {"error": "method not allowed"}, headers={"Allow": "POST, OPTIONS", **CORS_MCP})
        return self.send(404, {"error": "not found"})

    def do_POST(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/sparql":
            raw = self.body(200_000)
            ctype = self.headers.get("Content-Type", "")
            q = raw.decode("utf-8", "replace") if "sparql-query" in ctype else \
                urllib.parse.parse_qs(raw.decode("utf-8", "replace")).get("query", [""])[0]
            return self.sparql(q)
        if url.path == "/mcp":
            return self.mcp()
        if url.path == "/api/ask":
            return self.ask()
        return self.send(404, {"error": "not found"})

    def static(self, path: str):
        root, rel = SITE, urllib.parse.unquote(path).lstrip("/") or "index.html"
        if rel.startswith("logos/"):
            root, rel = LOGOS, rel.removeprefix("logos/")
        elif rel.startswith("data/"):
            root, rel = VIEWS, rel.removeprefix("data/")
        f = (root / rel).resolve()
        if root.resolve() not in f.parents and f != root.resolve():
            return self.send(404, {"error": "not found"})
        if f.is_dir():
            f = f / "index.html"
        if not f.is_file():
            if rel == "index.html":
                return self.send(200, INDEX, "text/html")
            return self.send(404, {"error": "not found"})
        types = {".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".json": "application/json",
                 ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".webp": "image/webp"}
        ctype, body, headers = types.get(f.suffix, "application/octet-stream"), f.read_bytes(), {"Vary": "Accept-Encoding"}
        if ctype in COMPRESSIBLE and len(body) > 1024 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body, headers["Content-Encoding"] = gzipped(f), "gzip"
        return self.send(200, body, ctype, headers)

    def sparql(self, query: str):
        if not query:
            return self.send(200, SPARQL_FORM, "text/html")
        if not self.limits.sparql_ok(self.addr()):
            return self.send(429, {"error": f"at most {SPARQL_PER_MINUTE} queries a minute"}, headers=CORS_SPARQL)
        if not read_only(query):
            return self.send(400, {"error": "only SELECT, ASK, CONSTRUCT and DESCRIBE queries"}, headers=CORS_SPARQL)
        accept = self.headers.get("Accept") or "application/sparql-results+json"
        if not any(t in accept for t in ("json", "csv", "tab-separated", "turtle", "n-triples", "octet")):
            accept = "application/sparql-results+json"
        try:
            with qlever(query, accept.split(",")[0]) as r:
                data = r.read(SPARQL_MAX_BYTES + 1)
                ctype = r.headers.get("Content-Type", "application/json").split(";")[0]
        except urllib.error.HTTPError as e:
            return self.send(400, e.read()[:5000], "application/json", CORS_SPARQL)
        except Exception as e:
            return self.send(502, {"error": f"store unavailable: {type(e).__name__}"}, headers=CORS_SPARQL)
        if len(data) > SPARQL_MAX_BYTES:
            return self.send(413, {"error": "result too large; add LIMIT"}, headers=CORS_SPARQL)
        return self.send(200, data, ctype, CORS_SPARQL)

    def _check_mcp_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None and not _valid_origin(origin):
            self.send(403, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Invalid Origin header"}},
                      "application/json", CORS_MCP)
            return False
        return True

    def mcp(self):
        if not self._check_mcp_origin():
            return
        if not self.limits.sparql_ok(self.addr()):
            return self.send(429, {"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32000, "message": f"at most {SPARQL_PER_MINUTE} queries a minute"}},
                             "application/json", CORS_MCP)
        proto = self.headers.get("MCP-Protocol-Version")
        if proto is not None and proto.strip() not in mcp_server.SUPPORTED_VERSIONS:
            return self.send(400, {"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32022, "message": f"Unsupported MCP-Protocol-Version: {proto}"}},
                             "application/json", CORS_MCP)
        try:
            content_len = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            content_len = 0
        if content_len > 200_000:
            return self.send(413, {"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32000, "message": "Request body too large"}},
                             "application/json", CORS_MCP)
        try:
            msg = json.loads(self.body(200_000).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self.send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                             "application/json", CORS_MCP)
        resp = mcp_server.MCPServer(mcp_server.QleverAdapter(self.execute)).handle(msg)
        if resp is None:
            return self.send(202, b"", "text/plain", CORS_MCP)
        return self.send(200, resp, "application/json", CORS_MCP)

    def ask(self):
        try:
            req = json.loads(self.body() or b"{}")
        except ValueError:
            return self.send(400, {"error": "send JSON: {\"question\": \"...\"}"})
        question = str(req.get("question") or "").strip()
        if not question or len(question) > MAX_QUESTION:
            return self.send(400, {"error": f"a question of 1 to {MAX_QUESTION} characters"})
        own = (self.headers.get("X-HF-Token") or "").strip()
        user = self.user()
        if own:
            who = "key:" + hashlib.sha256(own.encode()).hexdigest()[:12]   # the key itself is never stored
            reason = self.limits.take(who, OWN_KEY_DAILY, space_paid=False)
        elif user and user.lower() in INVITED:
            who = "hf:" + user
            reason = self.limits.take(who, USER_DAILY, space_paid=True)
        else:
            return self.send(403, {"error": "invited users only: sign in at /login, or send your own Hugging Face "
                                            "token in the X-HF-Token header"})
        if reason:
            return self.send(429, {"error": reason})
        if not self.limits.busy.acquire(timeout=60):
            return self.send(503, {"error": "busy; try again in a minute"})
        try:
            chat = self.chat_factory(**({"api_key": own} if own else {}))
            res = agent.GraphAgent(chat, self.execute).ask(question)
        except Exception as e:
            log({"who": who, "question": question, "error": f"{type(e).__name__}: {e}"})
            return self.send(502, {"error": "the agent failed; it is logged"})
        finally:
            self.limits.busy.release()
        out = {"answer": res.answer, "citations": res.citations, "grade": res.grade, "steps": res.steps,
               "seconds": res.seconds, "error": res.error,
               "tools": [{"tool": t["tool"], "args": t["args"]} for t in res.trace]}
        log({"who": who, "question": question, **out, "usage": getattr(chat, "usage", None)})
        return self.send(200, out)

    # -- Hugging Face sign-in (https://huggingface.co/docs/hub/spaces-oauth)
    def redirect_uri(self) -> str:
        host = ENV("SPACE_HOST") or self.headers.get("Host", "localhost:7860")
        return f"{'http' if host.startswith(('localhost', '127.')) else 'https'}://{host}/oauth/callback"

    def login(self):
        cid, provider = ENV("OAUTH_CLIENT_ID"), ENV("OPENID_PROVIDER_URL", "https://huggingface.co")
        if not cid:
            return self.send(501, {"error": "sign-in is not set up (hf_oauth: true in the Space's README)"})
        state = secrets.token_urlsafe(16)
        q = urllib.parse.urlencode({"client_id": cid, "redirect_uri": self.redirect_uri(), "response_type": "code",
                                    "scope": ENV("OAUTH_SCOPES", "openid profile"), "state": state})
        return self.send(302, b"", headers={"Location": f"{provider}/oauth/authorize?{q}",
                                            "Set-Cookie": f"oauth_state={sign({'s': state, 't': time.time()})}; "
                                                          "Max-Age=600; Path=/; HttpOnly; Secure; SameSite=Lax"})

    def callback(self, params: dict):
        st = unsign(self.cookie("oauth_state"), 600)
        if not st or params.get("state", [""])[0] != st["s"] or "code" not in params:
            return self.send(400, {"error": "sign-in failed: state does not match"})
        provider = ENV("OPENID_PROVIDER_URL", "https://huggingface.co")
        basic = base64.b64encode(f"{ENV('OAUTH_CLIENT_ID')}:{ENV('OAUTH_CLIENT_SECRET')}".encode()).decode()
        try:
            tok = json.load(urllib.request.urlopen(urllib.request.Request(
                f"{provider}/oauth/token", headers={"Authorization": f"Basic {basic}"},
                data=urllib.parse.urlencode({"grant_type": "authorization_code", "code": params["code"][0],
                                             "redirect_uri": self.redirect_uri(),
                                             "client_id": ENV("OAUTH_CLIENT_ID")}).encode()), timeout=30))
            info = json.load(urllib.request.urlopen(urllib.request.Request(
                f"{provider}/oauth/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"}), timeout=30))
        except Exception as e:
            return self.send(502, {"error": f"sign-in failed: {type(e).__name__}"})
        user = info.get("preferred_username") or info.get("name")
        return self.send(302, b"", headers={"Location": "/", "Set-Cookie": f"session={sign({'user': user, 't': time.time()})}; "
                                                                         "Max-Age=28800; Path=/; HttpOnly; Secure; SameSite=Lax"})


INDEX = """<!doctype html><meta charset=utf-8><title>Cyberattack knowledge graph</title>
<style>:root{color-scheme:dark}body{background:#000;color:#efefef;font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}textarea{width:100%}a{color:#ff8f8a}</style>
<h1>Cyberattack knowledge graph</h1>
<p>The views are being prepared. Meanwhile: <a href="/sparql">query the public graph with SPARQL</a>.</p>
<h2>Ask the graph agent</h2>
<p id=me>Invited users: <a href="/login">sign in with Hugging Face</a>. Others can use their own Hugging Face token.</p>
<textarea id=q rows=3 placeholder="Which groups attacked hospitals in Germany in 2026?"></textarea>
<p><input id=key type=password placeholder="your Hugging Face token (optional)" size=40> <button id=go>Ask</button></p>
<pre id=out style="white-space:pre-wrap"></pre>
<script>
fetch('/api/me').then(r=>r.json()).then(m=>{if(m.user)document.getElementById('me').textContent=
 `Signed in as ${m.user}`+(m.invited?`, ${m.left_today} questions left today.`:' (not on the invite list).')});
document.getElementById('go').onclick=async()=>{const o=document.getElementById('out');o.textContent='Thinking...';
 const k=document.getElementById('key').value.trim();
 const r=await fetch('/api/ask',{method:'POST',headers:Object.assign({'Content-Type':'application/json'},k?{'X-HF-Token':k}:{}),
  body:JSON.stringify({question:document.getElementById('q').value})});const d=await r.json();
 o.textContent=d.error&&!d.answer?d.error:`${d.answer}\\n\\nEvidence: ${d.grade}\\nCited: ${(d.citations||[]).join('\\n')}`};
</script>"""

SPARQL_FORM = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SPARQL Workbench · cyberattacks-kg</title>
<style>
  :root { color-scheme: dark; --page:#000; --s1:#0e0e0e; --fg:#efefef; --muted:#9c9c9c; --grid:#1c1c1c; --axis:#3a3a3a; --accent:#e5484d; --link:#ff8f8a; }
  * { box-sizing: border-box; }
  body { background: var(--page); color: var(--fg); font: 14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; max-width: 72rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 1rem; margin-bottom: 1rem; }
  h1 { font-size: 1.35rem; margin: 0; }
  nav { display: flex; gap: 1rem; font-size: 0.9rem; }
  a { color: var(--link); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .card { background: var(--s1); border: 1px solid rgba(255,255,255,.1); border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; }
  .row { display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: center; }
  label { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--muted); }
  select, button, textarea { font: inherit; color: var(--fg); background: var(--page); border: 1px solid var(--axis); border-radius: 6px; padding: 5px 9px; font-size: 12.5px; }
  button { cursor: pointer; }
  button:hover, select:hover { border-color: var(--accent); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; padding: 6px 14px; }
  textarea { width: 100%; font-family: ui-monospace,SFMono-Regular,Menlo,monospace; font-size: 12.5px; line-height: 1.45; min-height: 220px; resize: vertical; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .meta { color: var(--muted); font-size: 12.5px; margin: 6px 0 0; }
  .err { color: var(--link); border-left: 3px solid var(--accent); padding: 6px 10px; background: rgba(229,72,77,.1); border-radius: 6px; font-family: monospace; font-size: 12px; white-space: pre-wrap; }
  .tablewrap { overflow-x: auto; max-height: 60vh; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 6px 9px; border-bottom: 1px solid var(--grid); vertical-align: top; }
  th { position: sticky; top: 0; background: var(--s1); color: var(--muted); font-weight: 600; }
  td a { word-break: break-all; }
</style>
</head>
<body>
<header>
  <div>
    <h1>SPARQL Workbench · Public Knowledge Graph</h1>
    <p class="meta">Read-only; 30 queries/min. Each claim is a named graph (ADR 0020): wrap triples in <code>GRAPH ?c</code> to filter by evidence grade.</p>
  </div>
  <nav>
    <a href="/explore.html">Graph Workspace</a>
    <a href="/explore.html#ws=builder">Visual Query Builder</a>
    <a href="/#ask" title="Connect AI assistants via Model Context Protocol (POST /mcp)">MCP guide</a>
    <a href="/">Dashboard</a>
  </nav>
</header>

<section class="card">
  <div class="row">
    <strong style="font-size:12.5px;">Guided builder:</strong>
    <label>Find
      <select id="wb-class">
        <option value="cy:Attack">Attacks (cy:Attack)</option>
        <option value="cy:AttackerGroup">Threat groups (cy:AttackerGroup)</option>
        <option value="cy:Vulnerability">Vulnerabilities (cy:Vulnerability)</option>
        <option value="cy:Package">OSV packages (cy:Package)</option>
        <option value="cy:Mitigation">Mitigations (cy:Mitigation)</option>
        <option value="cy:Campaign">Campaigns (cy:Campaign)</option>
      </select>
    </label>
    <label>Relation
      <select id="wb-rel"></select>
    </label>
    <label>Evidence floor
      <select id="wb-grade">
        <option value="claimed">Claimed or better (GRAPH ?c)</option>
        <option value="attributed">Attributed or better (GRAPH ?c)</option>
        <option value="confirmed">Confirmed only (GRAPH ?c)</option>
        <option value="union">Naive union graph (all grades)</option>
      </select>
    </label>
    <button type="button" id="wb-build">Generate query</button>
  </div>
  <div class="presets" id="wb-presets"></div>
</section>

<section class="card">
  <form id="sq-form" method="get" action="/sparql">
    <textarea id="sq" name="query" rows="12">PREFIX cy: &lt;https://taferh.github.io/cyberattack-dashboard/ns#&gt;
PREFIX rdfs: &lt;http://www.w3.org/2000/01/rdf-schema#&gt;
SELECT ?group (SAMPLE(?name) AS ?label) (COUNT(DISTINCT ?a) AS ?attacks) WHERE {
  ?a cy:attackedBy ?group . OPTIONAL { ?group rdfs:label ?name }
} GROUP BY ?group ORDER BY DESC(?attacks) LIMIT 20</textarea>
    <div class="row" style="margin-top:8px; justify-content:space-between;">
      <div class="row">
        <button class="primary" type="submit">Run query</button>
        <button type="button" id="sq-copy">Copy SPARQL</button>
        <button type="button" id="sq-csv" hidden>Download CSV</button>
      </div>
      <span id="sq-status" class="meta" style="margin:0;"></span>
    </div>
  </form>
</section>

<section class="card" id="sq-out-card" hidden>
  <div id="sq-out"></div>
</section>

<script>
"use strict";
const BASE = "https://taferh.github.io/cyberattack-dashboard/";
const PRE = `PREFIX cy: <${BASE}ns#>\nPREFIX vocab: <${BASE}vocab/>\nPREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\n`;
const GRADES = ["confirmed", "attributed", "claimed", "inferred", "speculative"];
const RELS = {
  "cy:Attack": [
    ["cy:attackedBy", "out", "attacked by group (?target)"],
    ["cy:aiRole", "out", "involves AI role (?target)"],
    ["cy:exploits", "out", "exploits CVE (?target)"],
    ["sector", "out", "in victim sector (?target)"],
  ],
  "cy:AttackerGroup": [
    ["cy:rebrandOf", "out", "rebrand of predecessor (?target)"],
    ["cy:exploits", "out", "exploits CVE (?target)"],
    ["cy:usesTechnique", "out", "uses technique (?target)"],
  ],
  "cy:Vulnerability": [
    ["cy:exploits", "in", "exploited by group/campaign (?target)"],
    ["cy:affectsPackage", "out", "affects OSV package (?target)"],
    ["cy:weakness", "out", "has weakness CWE (?target)"],
  ],
  "cy:Package": [["cy:affectsPackage", "in", "has vulnerability (?target)"]],
  "cy:Mitigation": [["cy:mitigates", "out", "mitigates technique (?target)"]],
  "cy:Campaign": [
    ["cy:usesTechnique", "out", "uses technique (?target)"],
    ["cy:aiRole", "out", "involves AI role (?target)"],
  ],
};
const EXAMPLES = [
  ["Conti-rebrand attacks (GRAPH ?c)", PRE + `SELECT DISTINCT ?attack ?group ?sector WHERE {\n  ?attack a cy:Attack .\n  GRAPH ?c1 { ?attack cy:attackedBy ?group }\n  ?c1 cy:evidenceGrade ?g1 .\n  FILTER (?g1 IN (<${BASE}vocab/evidence-grade/confirmed>, <${BASE}vocab/evidence-grade/attributed>, <${BASE}vocab/evidence-grade/claimed>))\n  GRAPH ?c2 { ?group cy:rebrandOf <${BASE}id/group/conti> }\n  OPTIONAL { ?attack cy:victim ?org . ?org cy:sector ?sector }\n} LIMIT 50`],
  ["AI-role attacks with grades", PRE + `SELECT ?attack ?role ?grade ?date WHERE {\n  ?attack a cy:Attack .\n  GRAPH ?c { ?attack cy:aiRole ?role }\n  ?c cy:evidenceGrade ?grade .\n  OPTIONAL { ?attack cy:attackDate ?date }\n} ORDER BY DESC(?date) LIMIT 50`],
  ["Unexploited OSV packages (NOT EXISTS)", PRE + `SELECT DISTINCT ?pkg ?cve WHERE {\n  ?pkg a cy:Package .\n  ?cve cy:affectsPackage ?pkg .\n  FILTER NOT EXISTS { ?actor cy:exploits ?cve }\n} LIMIT 50`],
  ["Group → Technique → Mitigation", PRE + `SELECT DISTINCT ?group ?tech ?mitigation WHERE {\n  ?group a cy:AttackerGroup ; cy:usesTechnique ?tech .\n  ?mitigation a cy:Mitigation ; cy:mitigates ?tech .\n} LIMIT 50`],
];

const $ = (id) => document.getElementById(id);
const mk = (tag, attrs = {}, text = null) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text != null) e.textContent = String(text);
  return e;
};
function fillRels() {
  const cls = $("wb-class").value;
  const sel = $("wb-rel");
  sel.replaceChildren(...(RELS[cls] || []).map(([p, d, lbl]) => {
    const o = mk("option", { value: p + "|" + d }, lbl);
    return o;
  }));
}
$("wb-class").addEventListener("change", fillRels);
fillRels();

$("wb-build").addEventListener("click", () => {
  const cls = $("wb-class").value;
  const [pred, dir] = $("wb-rel").value.split("|");
  const floor = $("wb-grade").value;
  const lines = [`  ?item a ${cls} .`];
  if (pred === "sector") {
    lines.push(`  ?item cy:victim ?org .`);
    if (floor === "union") lines.push(`  ?org cy:sector ?target .`);
    else lines.push(`  GRAPH ?c { ?org cy:sector ?target }`, `  ?c cy:evidenceGrade ?grade .`);
  } else {
    const triple = dir === "out" ? `?item ${pred} ?target` : `?target ${pred} ?item`;
    if (floor === "union") lines.push(`  ${triple} .`);
    else lines.push(`  GRAPH ?c { ${triple} }`, `  ?c cy:evidenceGrade ?grade .`);
  }
  if (floor !== "union") {
    const allowed = GRADES.slice(0, GRADES.indexOf(floor) + 1).map((g) => `<${BASE}vocab/evidence-grade/${g}>`).join(", ");
    lines.push(`  FILTER (?grade IN (${allowed}))`);
  }
  const cols = floor === "union" ? "?item ?target" : "?item ?target ?grade";
  $("sq").value = `${PRE}SELECT DISTINCT ${cols} WHERE {\n${lines.join("\n")}\n} LIMIT 50`;
});

$("wb-presets").replaceChildren(...EXAMPLES.map(([label, q]) => {
  const b = mk("button", { type: "button" }, label);
  b.addEventListener("click", () => { $("sq").value = q; });
  return b;
}));

let lastData = null;
function renderResults(json, ms) {
  lastData = json;
  const out = $("sq-out");
  $("sq-out-card").hidden = false;
  if (json.boolean !== undefined) {
    out.replaceChildren(mk("p", {}, `ASK result: ${json.boolean}`));
    $("sq-csv").hidden = true;
    $("sq-status").textContent = `Done in ${ms} ms`;
    return;
  }
  const vars = (json.head && json.head.vars) || [];
  const rows = (json.results && json.results.bindings) || [];
  $("sq-status").textContent = `${rows.length} row${rows.length === 1 ? "" : "s"} in ${ms} ms`;
  $("sq-csv").hidden = rows.length === 0;
  if (!rows.length) {
    out.replaceChildren(mk("p", { class: "meta" }, "0 results returned."));
    return;
  }
  const table = mk("table");
  const thead = mk("thead"), hr = mk("tr");
  vars.forEach((v) => hr.append(mk("th", {}, "?" + v)));
  thead.append(hr);
  const tbody = mk("tbody");
  for (const b of rows) {
    const tr = mk("tr");
    for (const v of vars) {
      const cell = b[v];
      const td = mk("td");
      if (cell) {
        if (cell.type === "uri" && /^https?:\\/\\//.test(cell.value)) {
          const short = cell.value.startsWith(BASE) ? cell.value.slice(BASE.length) : cell.value;
          td.append(mk("a", { href: cell.value, target: "_blank", rel: "noopener" }, short));
        } else {
          td.textContent = cell.value;
        }
      }
      tr.append(td);
    }
    tbody.append(tr);
  }
  table.append(thead, tbody);
  const wrap = mk("div", { class: "tablewrap" });
  wrap.append(table);
  out.replaceChildren(wrap);
}

$("sq-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const query = $("sq").value.trim();
  if (!query) return;
  $("sq-status").textContent = "Running…";
  $("sq-out-card").hidden = false;
  $("sq-out").replaceChildren(mk("p", { class: "meta" }, "Querying QLever…"));
  const t0 = performance.now();
  try {
    const r = await fetch("/sparql", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/sparql-results+json" },
      body: new URLSearchParams({ query }),
    });
    const text = await r.text();
    const ms = Math.round(performance.now() - t0);
    if (!r.ok) {
      $("sq-status").textContent = `HTTP ${r.status}`;
      $("sq-csv").hidden = true;
      $("sq-out").replaceChildren(mk("div", { class: "err" }, text));
      return;
    }
    renderResults(JSON.parse(text), ms);
  } catch (err) {
    $("sq-status").textContent = "Error";
    $("sq-csv").hidden = true;
    $("sq-out").replaceChildren(mk("div", { class: "err" }, String(err)));
  }
});

$("sq-copy").addEventListener("click", () => {
  if (navigator.clipboard) navigator.clipboard.writeText($("sq").value).catch(() => {});
  $("sq-copy").textContent = "Copied";
  setTimeout(() => { $("sq-copy").textContent = "Copy SPARQL"; }, 1200);
});

$("sq-csv").addEventListener("click", () => {
  if (!lastData || !lastData.head || !lastData.results) return;
  const vars = lastData.head.vars;
  const esc = (s) => '"' + String(s ?? "").replace(/"/g, '""') + '"';
  const lines = [vars.map(esc).join(",")];
  for (const b of lastData.results.bindings) lines.push(vars.map((v) => esc(b[v] ? b[v].value : "")).join(","));
  const a = mk("a", { href: URL.createObjectURL(new Blob([lines.join("\\n")], { type: "text/csv" })), download: "cyberkg-sparql.csv" });
  a.click();
});

if (location.hash && location.hash.includes("q=")) {
  const q = new URLSearchParams(location.hash.slice(1)).get("q");
  if (q) $("sq").value = q;
}
</script>
</body>
</html>"""


def main() -> None:
    if ENV("CYBERKG_LOG_REPO"):
        threading.Thread(target=push_logs_forever, args=(ENV("CYBERKG_LOG_REPO"),), daemon=True).start()
    port = int(ENV("PORT", "7860"))
    print(f"serving on :{port}, store {QLEVER}, {len(INVITED)} invited users", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
