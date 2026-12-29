"""The question-answering agents of the comparison (ADR 0014, ADR 0018).

- Setup 1, `ArticleAgent`: AI alone. The model searches the raw articles (BM25 over passages) and answers,
  citing article URLs and quoting them. Agentic retrieval, so it is a fair baseline rather than a straw man.
- Setup 3, `GraphAgent`: graph plus AI. The model navigates the knowledge graph with `search`, `neighbours`
  and `count` (ARK style), and cites the claims it used.

Both run the same loop on the same model (ADR 0014): the model calls tools until it answers, at most
`max_steps` times. The answer is JSON: the text, the citations, and the evidence grade it relies on. Every
tool call and result is kept in the trace, so a reviewer can check how an answer was reached.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from . import tools
from .extract import Article, _default_api_key, parse_json

# ---------------------------------------------------------------- the model, with tools


@dataclass
class Chat:
    """An OpenAI-compatible chat endpoint with tool calling. Settings come from the environment unless given."""

    model: str = field(default_factory=lambda: (os.environ.get("CYBERKG_AGENT_MODEL")
                                                or os.environ.get("CYBERKG_EXTRACT_MODEL")
                                                or "Qwen/Qwen3.5-397B-A17B"))
    base_url: str = field(default_factory=lambda: os.environ.get("CYBERKG_LLM_BASE_URL", "https://router.huggingface.co/v1"))
    api_key: str | None = None
    reasoning_effort: str | None = field(default_factory=lambda: os.environ.get("CYBERKG_AGENT_REASONING_EFFORT", "").strip() or None)
    timeout: float = 240
    retries: int = 6
    usage: dict = field(default_factory=lambda: {
        "calls": 0, "prompt_tokens": 0, "cached_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0})
    _send_temperature: bool = field(default=True, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        if self.api_key is None:
            self.api_key = _default_api_key(self.base_url)

    def __call__(self, messages: list[dict], tool_specs: list[dict]) -> dict:
        last: Exception | None = None
        attempt = 0
        while attempt < self.retries:
            body: dict[str, Any] = {"model": self.model, "messages": messages, "tools": tool_specs, "tool_choice": "auto"}
            if self._send_temperature:
                body["temperature"] = 0
            if self.reasoning_effort:
                body["reasoning_effort"] = self.reasoning_effort
            try:
                req = urllib.request.Request(f"{self.base_url.rstrip('/')}/chat/completions", data=json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json",
                                                      **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    res = json.load(r)
                u = res.get("usage") or {}
                pt = int(u.get("prompt_tokens", 0) or 0)
                ct = int(u.get("completion_tokens", 0) or 0)
                pdet = u.get("prompt_tokens_details") or {}
                cdet = u.get("completion_tokens_details") or {}
                cached = int(pdet.get("cached_tokens", 0) or 0)
                reas = int(cdet.get("reasoning_tokens", 0) or 0)
                with self._lock:
                    self.usage["calls"] += 1
                    self.usage["prompt_tokens"] += pt
                    self.usage["cached_tokens"] += cached
                    self.usage["completion_tokens"] += ct
                    self.usage["reasoning_tokens"] += reas
                return {**res["choices"][0]["message"],
                        "_usage": {"calls": 1, "prompt_tokens": pt, "cached_tokens": cached,
                                   "completion_tokens": ct, "reasoning_tokens": reas}}
            except urllib.error.HTTPError as e:
                try:
                    err_body = e.read().decode("utf-8", "replace").strip()[:400]
                except Exception:
                    err_body = ""
                detail = f"HTTP {e.code} {e.reason}: {err_body}" if err_body else f"HTTP {e.code} {e.reason}"
                last = RuntimeError(detail)
                low = err_body.lower()
                if e.code in (401, 403) or (e.code == 400 and any(k in low for k in ("api_key_invalid", "api key not valid", "invalid api key"))):
                    raise RuntimeError(f"the model endpoint refused the token ({detail})") from e
                if e.code == 404:
                    raise RuntimeError(f"the model or endpoint was not found ({detail})") from e
                if e.code == 400:
                    with self._lock:
                        if self.reasoning_effort and "reasoning_effort" in low:
                            self.reasoning_effort = None
                            continue
                        if self._send_temperature and "temperature" in low:
                            self._send_temperature = False
                            continue
                if e.code == 429:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else min(60, 2 ** (attempt + 1))
                    time.sleep(delay)
                    attempt += 1
                    continue
            except Exception as e:
                last = e
            time.sleep(min(30, 2 ** attempt))
            attempt += 1
        raise RuntimeError(f"model call failed after {self.retries} attempts: {last}")


# ---------------------------------------------------------------- the loop

ANSWER_FORMAT = """When you have the answer, reply with one JSON object and nothing else:
{"answer": "<the answer, in plain sentences>", "citations": ["<id>", ...], "grade": "<the lowest evidence grade the answer relies on: confirmed, attributed, claimed, speculative, inferred, or none>"}
If the tools do not give you the answer, say so in "answer" and cite nothing. Never answer from memory."""


@dataclass
class Result:
    question: str
    answer: str
    citations: list[str]
    grade: str | None
    steps: int
    trace: list[dict]
    seconds: float
    error: str | None = None
    usage: dict = field(default_factory=dict)


def fit(out: Any, limit: int) -> str:
    """The tool result as JSON of at most about `limit` characters. Lists are shortened from the end, and the
    result says so, so the model sees valid JSON and knows to narrow its call."""
    text = json.dumps(out, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return text
    items = out.get("facts") if isinstance(out, dict) else out if isinstance(out, list) else None
    if isinstance(items, list):
        items = list(items)
        while items and len(text) > limit:
            items = items[:max(0, len(items) * 3 // 4)]
            if isinstance(out, dict):
                trimmed = {**out, "facts": items, "shown": len(items), "truncated": True,
                           "hint": "Cut to fit. Narrow it with `type` and `query`, or use `count`."}
            else:
                trimmed = {"items": items, "cut": f"{len(out) - len(items)} more not shown; narrow the call"}
            text = json.dumps(trimmed, ensure_ascii=False, default=str)
        if len(text) <= limit:
            return text
    return json.dumps({"cut": "result too large; narrow the call", "start": text[:limit // 2]}, ensure_ascii=False)


class Agent:
    system: str = ""
    max_steps: int = 12
    max_chars: int = 10000
    max_calls_per_step: int = 3

    def __init__(self, chat: Callable[[list[dict], list[dict]], dict],
                 max_steps: int | None = None, max_calls_per_step: int | None = None):
        self.chat = chat
        if max_steps is not None:
            self.max_steps = max_steps
        if max_calls_per_step is not None:
            self.max_calls_per_step = max_calls_per_step

    def tool_specs(self) -> list[dict]:
        raise NotImplementedError

    def call_tool(self, name: str, args: dict) -> Any:
        raise NotImplementedError

    def ask(self, question: str) -> Result:
        t0 = time.time()
        messages = [{"role": "system", "content": self.system + "\n\n" + ANSWER_FORMAT},
                    {"role": "user", "content": question}]
        trace: list[dict] = []
        q_usage = {"calls": 0, "prompt_tokens": 0, "cached_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0}
        for step in range(self.max_steps):
            msg = self.chat(messages, self.tool_specs())
            u = msg.get("_usage")
            if isinstance(u, dict):
                q_usage["calls"] += int(u.get("calls", 1) or 0)
                q_usage["prompt_tokens"] += int(u.get("prompt_tokens", 0) or 0)
                q_usage["cached_tokens"] += int(u.get("cached_tokens", 0) or 0)
                q_usage["completion_tokens"] += int(u.get("completion_tokens", 0) or 0)
                q_usage["reasoning_tokens"] += int(u.get("reasoning_tokens", 0) or 0)
            else:
                q_usage["calls"] += 1
            calls = msg.get("tool_calls") or []
            messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls", "extra_content")} | {"role": "assistant"})
            if not calls:
                return self._final(question, msg.get("content") or "", step + 1, trace, t0, usage=q_usage)
            for idx, c in enumerate(calls):
                fn = c.get("function", {})
                if self.max_calls_per_step > 0 and idx >= self.max_calls_per_step:
                    args = fn.get("arguments")
                    out = {"skipped": f"limit of {self.max_calls_per_step} tool calls per step reached; issue any remaining calls on the next step"}
                    text = fit(out, self.max_chars)
                    trace.append({"step": step, "tool": fn.get("name"), "args": args, "result_chars": len(text), "skipped": True})
                    messages.append({"role": "tool", "tool_call_id": c.get("id", ""), "name": fn.get("name", ""), "content": text})
                    continue
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                    out = self.call_tool(fn.get("name", ""), args)
                except Exception as e:  # a bad call is reported back to the model, as a tool would
                    args, out = fn.get("arguments"), {"error": str(e)}
                text = fit(out, self.max_chars)
                trace.append({"step": step, "tool": fn.get("name"), "args": args, "result_chars": len(text)})
                messages.append({"role": "tool", "tool_call_id": c.get("id", ""), "name": fn.get("name", ""), "content": text})
            if step == self.max_steps - 2:
                messages.append({"role": "user",
                                 "content": "Budget notice: you have 1 step left. Return your final JSON answer now using the evidence already retrieved rather than making new tool calls."})
        return Result(question, "", [], None, self.max_steps, trace, round(time.time() - t0, 1),
                      error="no answer within the step limit", usage=q_usage)

    def _final(self, question, content, steps, trace, t0, usage: dict | None = None) -> Result:
        u = dict(usage) if usage is not None else {}
        try:
            d = parse_json(content)
            return Result(question, str(d.get("answer", "")), [str(c) for c in d.get("citations", []) or []],
                          d.get("grade"), steps, trace, round(time.time() - t0, 1), usage=u)
        except Exception:
            return Result(question, content.strip(), [], None, steps, trace, round(time.time() - t0, 1),
                          error="answer was not JSON", usage=u)


# ---------------------------------------------------------------- setup 3: the graph

GRAPH_SYSTEM = """You answer questions about cyberattacks using a knowledge graph, and only the graph.

The graph has attacks (each on one victim organisation), attacker groups, organisations, techniques (MITRE ATT&CK
and ATLAS), software (malware and tools), mitigations, weaknesses (CWE), vulnerabilities (CVEs), products (with vendor
and productCategory), campaigns (both MITRE ATT&CK campaigns and inferred proposed campaigns) and sources. Every fact
comes from claims: a source said it, with an evidence grade: confirmed (the victim, an investigator, a government or
the AI provider), attributed (threat intelligence that gives reasons), claimed (news or the attackers, without
detail), speculative, or inferred (made by a rule; a proposal, never a reported fact). Some victims are anonymous:
they have no name, only sector, country and size. Never guess their names.

Tools, and when to use them:
- search: find a node by name, alias, CVE ID, MITRE ID, vendor, or vocabulary label (for example healthcare,
  state-linked, unsanctioned). Start here when the question names something.
- neighbours: what is connected to a node, each fact with its claims and quotes. Use `type` to keep one class
  (for example the attacks of a group: type "Attack") and `query` to rank neighbours by words. Use it to follow
  links across several steps.
- count: fixed queries for totals, rankings and trends. Use it for "how many", "which most", "over time"
  questions; graph navigation does not count reliably.

Cite claim IRIs (from neighbours) or `count:<name>` (for example `count:attacks_per_year`). Say which grade the
answer rests on; never present a claimed, speculative or inferred fact as confirmed."""


HYBRID_GRAPH_SYSTEM = """You answer questions about cyberattacks using a knowledge graph (today is 2026-12-29; attacks cover 2020-2026, ~51,000 attacks), and only the graph.

Graph model and QLever named-graph layout:
- Classes: Attack (each on one victim organisation), Organisation, AttackerGroup (with cy:rebrandOf, cy:firstSeen, cy:lastSeen), Campaign (both MITRE ATT&CK campaigns with cy:mitreId and inferred proposed campaigns), Vulnerability (CVEs, linking to cy:affectsPackage), Package (open-source and CI/CD components with cy:purl, cy:ecosystem, cy:advisoryId, cy:isMaliciousPackage), Product (vendor, productCategory), Technique (MITRE ATT&CK and ATLAS), Software (malware and tools), Mitigation, Weakness (CWE), Source, Claim.
- Upper-level Loze ontology (`loze:`): `loze:Eventuality` (Attack, Campaign, Technique), `loze:SchematicParticular` (Product, Software, Vulnerability, Weakness, Technique, Mitigation, Package), `loze:hasAgent` (cy:attackedBy), `loze:hasAffected` (cy:victim), `loze:hasInstrument` (cy:usesSoftware), `loze:isStageOf` (cy:partOf), `loze:fromTime` (cy:firstSeen), `loze:untilTime` (cy:lastSeen), `loze:succeeds` (cy:rebrandOf). Unsanctioned AI agent swarms sit outside `loze:Person` and `loze:Organisation`.
- Every claimed fact sits in its own named graph: `GRAPH ?c { ?s ?p ?o } ?c cy:evidenceGrade ?g ; cy:source ?src .` with optional `cy:speaker`, `cy:quote`, `cy:rule`. Queries without GRAPH read the union of all graphs.
- Evidence grades: confirmed (victim, investigator, government, regulator or AI provider), attributed (threat intelligence giving reasons), claimed (news or attackers without detail), speculative, or inferred (derived by a rule; never a reported fact). Filter inferred links with `FILTER (?g != grade:inferred)` unless asked for inferred facts.
- Attack date predicates (use priority order): `cy:attackDate` > `cy:listedDate` > `cy:disclosureDate` > `cy:discoveryDate`.
- Some victims are anonymous (no name, only sector, country and size). Never guess their names.

Routing strategy (ARK + OptimusKG + Prospector + SPINACH + Plan-on-Graph):
- Use `count` for standard rankings and totals when a fixed query fits.
- Use `search` + `neighbours` (or `connect` up to 5 hops with per-hop claim grades and weakest_grade) for single-entity lookups and unknown-intermediate paths.
- Use `conflicts` to inspect competing source claims on one attack or across the graph (grades, speakers, quotes).
- Use `audit_claim` to walk `cy:restsOn` derivation chains on `cy:InferredFact` claims and report weakest premise evidence grades.
- Use `sparql` (calling `schema` with topic='all' or 'loze' first when unsure of predicate names, source IRIs, or vocabulary IRIs) for filtered multi-hop joins, set intersections, evidence-grade splits, custom aggregations, `cy:laterReportedAs`, `cy:affectsPackage`, `cy:rebrandOf`, MITRE campaigns (`cy:mitreId`), and attribute filters (for example `country "DE"`, `cvssSeverity "CRITICAL"`, `automatable true`).
- If `sparql` returns an error or 0 rows, inspect the error message or probe one example node with `search`/`neighbours` to check the exact IRI or predicate, then fix and re-run.
- QLever rules: never reuse a variable inside an aggregate alias like `(MIN(?date) AS ?date)` (write `(MIN(?_d) AS ?date)` instead), and never pass unbound OPTIONAL variables into `SUM()` or `AVG()` (put each aggregate in its own `OPTIONAL { { SELECT ... } }` subquery).
- Never claim the graph lacks data without verifying with `sparql`.

Cite claim IRIs (from neighbours/connect), `count:<name>`, or `"sparql"` alongside entity/claim IRIs returned by the query. State the lowest evidence grade the answer relies on; never present claimed, speculative or inferred facts as confirmed."""


TOG2_GRAPH_SYSTEM = HYBRID_GRAPH_SYSTEM + """

Think-on-Graph 2.0 (graph + raw news articles):
- You also have `search_articles` and `read_article` over the raw news article store.
- Use the knowledge graph tools first for counts, rankings, multi-hop joins, evidence-grade splits, and structured feeds (MITRE ATT&CK, CISA KEV, ransomware.live, HHS).
- Use `search_articles` and `read_article` when a question asks for fine-grained narrative details of a named incident (such as agent counts, human role, campaign context, or reporting nuance) that structured claims may omit, and cross-check any article claim against the graph.
- Cite graph claim IRIs, `count:<name>`, `"sparql"`, and/or article IDs (e.g. `A42`)."""


class GraphAgent(Agent):
    system = GRAPH_SYSTEM

    def __init__(self, chat, execute: tools.Execute, mode: str = "ark",
                 index: ArticleIndex | None = None, max_steps: int | None = None,
                 max_calls_per_step: int | None = None):
        super().__init__(chat, max_steps=max_steps, max_calls_per_step=max_calls_per_step)
        if mode not in ("ark", "hybrid", "tog2"):
            raise ValueError(f"unknown graph mode {mode!r}; choose 'ark', 'hybrid', or 'tog2'")
        if mode == "tog2" and index is None:
            raise ValueError("mode='tog2' requires an ArticleIndex")
        self.execute = execute
        self.mode = mode
        self.index = index
        self.system = (TOG2_GRAPH_SYSTEM if mode == "tog2"
                       else HYBRID_GRAPH_SYSTEM if mode == "hybrid"
                       else GRAPH_SYSTEM)

    def tool_specs(self) -> list[dict]:
        classes = sorted(tools.CLASSES)
        specs = [
            {"type": "function", "function": {
                "name": "search", "description": "Find nodes whose name, alias, CVE ID, MITRE ID, vendor or label contains the words.",
                "parameters": {"type": "object", "properties": {
                    "text": {"type": "string", "description": "Words to look for, e.g. a group, organisation, CVE or product."},
                    "type": {"type": "string", "enum": classes, "description": "Optional: only nodes of this class."}},
                    "required": ["text"]}}},
            {"type": "function", "function": {
                "name": "neighbours",
                "description": "Facts one step from a node, with their claims (grade, speaker, quote, source), plus a "
                               "summary of all its relations. Narrow large neighbourhoods with type and query.",
                "parameters": {"type": "object", "properties": {
                    "node": {"type": "string", "description": "The node's IRI, as returned by search or neighbours."},
                    "type": {"type": "string", "enum": classes, "description": "Optional: keep neighbours of this class."},
                    "query": {"type": "string", "description": "Optional: words to rank neighbours by name."}},
                    "required": ["node"]}}},
            {"type": "function", "function": {
                "name": "count",
                "description": "Run a fixed aggregate query. Names: " + "; ".join(
                    f"{n}({', '.join(_params(f))})" for n, f in tools.COUNTS.items()) +
                    ". sector, attack_type: values of the ontology lists (e.g. healthcare, encryption); group: an IRI; "
                    "min_grade: confirmed or attributed to count only better-supported attacks.",
                "parameters": {"type": "object", "properties": {
                    "name": {"type": "string", "enum": sorted(tools.COUNTS)},
                    "params": {"type": "object", "description": "Parameters of the query, e.g. {\"from_year\": 2024}."}},
                    "required": ["name"]}}},
        ]
        if self.mode in ("hybrid", "tog2"):
            specs.extend([
                {"type": "function", "function": {
                    "name": "schema",
                    "description": "Return the compact ontology schema, prefixes, named-graph layout, key source IRIs "
                                   "and QLever rules (topic='all'), or the exact allowed values for one vocabulary scheme "
                                   "(e.g. sector, product-category, evidence-grade, source-kind, directing-party, ai-role).",
                    "parameters": {"type": "object", "properties": {
                        "topic": {"type": "string", "description": "Use 'all' or a vocabulary scheme name."}}}}},
                {"type": "function", "function": {
                    "name": "connect",
                    "description": "Find shortest paths (1 to 5 hops) between two node IRIs, returning per-hop claim IRIs, evidence grades, and weakest_grade.",
                    "parameters": {"type": "object", "properties": {
                        "source": {"type": "string", "description": "Starting node IRI."},
                        "target": {"type": "string", "description": "Target node IRI."},
                        "max_hops": {"type": "integer", "description": "Maximum hops (1 to 5, default 5)."}},
                        "required": ["source", "target"]}}},
                {"type": "function", "function": {
                    "name": "conflicts",
                    "description": "Find competing source claims for attackDate, recordsLeaked, ransomDemandedUSD, attackedBy, or directedBy on one node or across the graph.",
                    "parameters": {"type": "object", "properties": {
                        "node": {"type": "string", "description": "Optional node IRI to inspect all competing values and quotes."},
                        "predicate": {"type": "string", "description": "Optional predicate name (e.g. recordsLeaked, attackedBy)."},
                        "limit": {"type": "integer", "description": "Maximum example conflicts (default 25)."}}}}},
                {"type": "function", "function": {
                    "name": "audit_claim",
                    "description": "Audit cy:restsOn derivation chains on cy:InferredFact claims and compute weakest leaf premise grade (confirmed > attributed > claimed > speculative).",
                    "parameters": {"type": "object", "properties": {
                        "target": {"type": "string", "description": "Claim IRI, entity IRI, or 'summary' (default)."},
                        "rule": {"type": "string", "description": "Optional inference rule filter (e.g. campaign-group-sector, rollup-parent)."},
                        "limit": {"type": "integer", "description": "Maximum examples (default 25)."}}}}},
                {"type": "function", "function": {
                    "name": "sparql",
                    "description": "Run a read-only SELECT or ASK SPARQL query against the full QLever graph (standard "
                                   "prefixes cy:, rdf:, rdfs:, skos:, grade:, kind:, vocab:, loze: are added automatically if "
                                   "omitted; LIMIT 100 is added if omitted). Returns rows or the exact QLever error.",
                    "parameters": {"type": "object", "properties": {
                        "query": {"type": "string", "description": "Read-only SELECT or ASK SPARQL query."}},
                        "required": ["query"]}}},
            ])
        if self.mode == "tog2":
            specs.extend([
                {"type": "function", "function": {
                    "name": "search_articles", "description": "Keyword search (BM25) over raw news article passages.",
                    "parameters": {"type": "object", "properties": {
                        "query": {"type": "string"}, "k": {"type": "integer", "description": "How many passages (max 20)."}},
                        "required": ["query"]}}},
                {"type": "function", "function": {
                    "name": "read_article", "description": "Full text of one raw news article (first 10,000 characters).",
                    "parameters": {"type": "object", "properties": {"article": {"type": "string"}}, "required": ["article"]}}},
            ])
        return specs

    def call_tool(self, name: str, args: dict) -> Any:
        if name == "search":
            return tools.search(self.execute, args["text"], args.get("type"))
        if name == "neighbours":
            return tools.neighbours(self.execute, args["node"], args.get("type"), args.get("query"))
        if name == "count":
            params = args.get("params")
            if isinstance(params, str):
                params = json.loads(params) if params.strip() else {}
            elif params is None:
                params = {k: v for k, v in args.items() if k != "name"}
            return tools.count(self.execute, args["name"], **params)
        if self.mode in ("hybrid", "tog2"):
            if name == "schema":
                return tools.schema_summary(args.get("topic"))
            if name == "connect":
                return tools.connect(self.execute, args["source"], args["target"], max_hops=int(args.get("max_hops") or 5))
            if name == "conflicts":
                return tools.conflicts(self.execute, node=args.get("node"), predicate=args.get("predicate"),
                                       limit=int(args.get("limit") or 25))
            if name == "audit_claim":
                return tools.audit_claim(self.execute, target=args.get("target"), rule=args.get("rule"),
                                         limit=int(args.get("limit") or 25))
            if name == "sparql":
                return tools.run_sparql(self.execute, args["query"])
        if self.mode == "tog2" and self.index is not None:
            if name == "search_articles":
                return self.index.search(args["query"], min(int(args.get("k") or 8), 20))
            if name == "read_article":
                a = self.index.articles[args["article"]]
                return {"article": args["article"], "url": a.url, "title": a.title, "published": a.published, "text": a.text[:10000]}
        raise ValueError(f"unknown tool {name!r}")


def _params(f) -> list[str]:
    import inspect
    return list(inspect.signature(f).parameters)


# ---------------------------------------------------------------- setup 1: the articles

ARTICLE_SYSTEM = """You answer questions about cyberattacks using a collection of news articles, and only those articles.

Tools:
- search_articles: keyword search (BM25) over passages of the articles; returns passages with their article ID.
  Search several times with different words (names, aliases, other languages) when the first search is thin.
- read_article: the full text of one article, when a passage is not enough.

Cite the article IDs you used, and quote the passages that support each statement. Count only what the
articles show you, and say so when a count can only be partial."""


@dataclass
class Passage:
    article: str
    url: str
    title: str
    published: str | None
    text: str


class ArticleIndex:
    """BM25 over passages of about 800 characters, with an inverted index."""

    def __init__(self, articles: Iterable[Article], size: int = 800, k1: float = 1.2, b: float = 0.75):
        self.articles: dict[str, Article] = {}
        self.passages: list[Passage] = []
        self.postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.lengths: list[int] = []
        self.k1, self.b = k1, b
        for i, a in enumerate(articles):
            aid = f"A{i}"
            self.articles[aid] = a
            text = f"{a.title}. {a.text}"
            for start in range(0, max(1, len(text)), size):
                piece = text[max(0, start - 100):start + size]
                pid = len(self.passages)
                self.passages.append(Passage(aid, a.url, a.title, a.published, piece))
                tf = Counter(tools.words(piece))
                self.lengths.append(sum(tf.values()))
                for w, n in tf.items():
                    self.postings[w].append((pid, n))
        self.avg = (sum(self.lengths) / len(self.lengths)) if self.lengths else 1

    def search(self, query: str, k: int = 8) -> list[dict]:
        n = len(self.passages)
        scores: dict[int, float] = defaultdict(float)
        for w in set(tools.words(query)):
            post = self.postings.get(w, [])
            if not post:
                continue
            idf = math.log(1 + (n - len(post) + 0.5) / (len(post) + 0.5))
            for pid, tf in post:
                scores[pid] += idf * tf * (self.k1 + 1) / (tf + self.k1 * (1 - self.b + self.b * self.lengths[pid] / self.avg))
        best = sorted(scores.items(), key=lambda x: -x[1])[:k]
        return [{"article": self.passages[p].article, "title": self.passages[p].title,
                 "published": self.passages[p].published, "url": self.passages[p].url,
                 "passage": self.passages[p].text, "score": round(s, 2)} for p, s in best]


FULL_CORPUS_ARTICLE_SYSTEM = """You answer questions about cyberattacks using a searchable text corpus, and only that corpus.

The corpus contains both raw news articles AND plain-text structured threat-intelligence records (MITRE ATT&CK, CISA KEV, CVE List, ransomware.live, HHS breach reports, EuRepoC, CISSM, and AI incident archives).

Tools:
- search_articles: keyword search (BM25) over passages of the documents; returns passages with their document ID.
  Search several times with different words (names, aliases, CVE IDs, MITRE IDs, source names, other languages) when the first search is thin.
- read_article: the full text of one document (first 10,000 characters), when a passage is not enough.

Cite the document IDs (e.g. `A42`) you used, and quote the passages that support each statement. Count only what the documents show you, and state clearly when a count across tens of thousands of documents can only be partial."""


class ArticleAgent(Agent):
    system = ARTICLE_SYSTEM

    def __init__(self, chat, index: ArticleIndex, *, system: str | None = None,
                 max_steps: int | None = None, max_calls_per_step: int | None = None):
        super().__init__(chat, max_steps=max_steps, max_calls_per_step=max_calls_per_step)
        self.index = index
        if system is not None:
            self.system = system

    def tool_specs(self) -> list[dict]:
        return [
            {"type": "function", "function": {
                "name": "search_articles", "description": "Keyword search over article passages.",
                "parameters": {"type": "object", "properties": {
                    "query": {"type": "string"}, "k": {"type": "integer", "description": "How many passages (max 20)."}},
                    "required": ["query"]}}},
            {"type": "function", "function": {
                "name": "read_article", "description": "Full text of one article (first 10,000 characters).",
                "parameters": {"type": "object", "properties": {"article": {"type": "string"}}, "required": ["article"]}}},
        ]

    def call_tool(self, name: str, args: dict) -> Any:
        if name == "search_articles":
            return self.index.search(args["query"], min(int(args.get("k") or 8), 20))
        if name == "read_article":
            a = self.index.articles[args["article"]]
            return {"article": args["article"], "url": a.url, "title": a.title, "published": a.published, "text": a.text[:10000]}
        raise ValueError(f"unknown tool {name!r}")


