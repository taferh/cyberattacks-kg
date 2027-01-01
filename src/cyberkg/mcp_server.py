"""Zero-rdflib read-only MCP Endpoint (stdio and reusable JSON-RPC 2.0 core).

Implements the stateless 2025-11-25 / 2025-06-18 / 2025-03-26 JSON-RPC contract
without importing rdflib or views.py (ADR 0049). Backend adapters live in
`cyberkg.mcp_adapters` and are re-exported here for backwards compatibility.
"""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path
from typing import Any

from . import tools
from .mcp_adapters import (
    DEFAULT_MIN_GRADE,
    GRADE_ORDER,
    DatasetAdapter,
    GraphBackend,
    QleverAdapter,
    _to_iri,
)

__all__ = [
    "DEFAULT_MIN_GRADE",
    "GRADE_ORDER",
    "PROMPT_DEFS",
    "RESOURCE_DEFS",
    "RESOURCE_TEMPLATES",
    "SERVER_NAME",
    "SERVER_VERSION",
    "SUPPORTED_VERSIONS",
    "TOOL_DEFS",
    "DatasetAdapter",
    "GraphBackend",
    "MCPServer",
    "QleverAdapter",
    "main",
    "serve_stdio",
]

SUPPORTED_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")
SERVER_NAME = "cyberattacks-kg"
SERVER_VERSION = "0.1.0"

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "search_entities",
        "title": "Search Entities",
        "description": "Search attacks, groups, vulnerabilities, techniques, software, mitigations, campaigns, packages, and weaknesses.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search text."},
                "type": {"type": "string", "description": "Optional entity kind filter."},
                "min_grade": {"type": "string", "enum": list(GRADE_ORDER), "default": DEFAULT_MIN_GRADE},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 15},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_entity_dossier",
        "title": "Get Entity Dossier",
        "description": "Return a provenance-graded dossier for an entity or attack, with anonymous victims masked and hidden-network URLs redacted.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string", "description": "Short key (e.g. group/lockbit, attack/abc) or full IRI."},
                "min_grade": {"type": "string", "enum": list(GRADE_ORDER), "default": DEFAULT_MIN_GRADE},
            },
            "required": ["node"],
        },
    },
    {
        "name": "find_paths",
        "title": "Find Paths",
        "description": "Find shortest graph paths (1-5 hops) between two entities with per-hop evidence grades.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string"},
                "target": {"type": "string"},
                "max_hops": {"type": "integer", "minimum": 1, "maximum": 5, "default": 4},
                "max_paths": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5},
                "min_grade": {"type": "string", "enum": list(GRADE_ORDER), "default": DEFAULT_MIN_GRADE},
            },
            "required": ["source", "target"],
        },
    },
    {
        "name": "aggregate_attacks",
        "title": "Aggregate Attacks",
        "description": "Aggregate attacks by dimension (country, month, sector, group, vuln, mitigation, group_x_sector) with suggested Lens hints.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "group_by": {
                    "type": "string",
                    "enum": ["country", "month", "sector", "group", "vuln", "mitigation", "group_x_sector"],
                    "default": "sector",
                },
                "min_grade": {"type": "string", "enum": list(GRADE_ORDER), "default": DEFAULT_MIN_GRADE},
                "filters": {"type": "object", "description": "Optional facet filters (including indirect entity filters)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
        },
    },
    {
        "name": "inspect_conflicts",
        "title": "Inspect Conflicts",
        "description": "Inspect competing source claims on an attack or across the graph.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string", "description": "Optional attack/entity identifier."},
                "predicate": {"type": "string", "description": "Optional predicate name (e.g. attackDate)."},
                "min_grade": {"type": "string", "enum": list(GRADE_ORDER), "default": DEFAULT_MIN_GRADE},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
        },
    },
    {
        "name": "get_schema",
        "title": "Get Schema",
        "description": "Return the cyberattacks-kg ontology summary, prefixes, classes, LOZE alignment, or a vocabulary scheme.",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic": {"type": "string", "description": "'all', 'loze', or vocabulary scheme name."},
            },
        },
    },
    {
        "name": "query_sparql",
        "title": "Query SPARQL",
        "description": "Run a validated read-only SELECT or ASK SPARQL query (no writes or SERVICE clauses).",
        "annotations": dict(_READ_ONLY_ANNOTATIONS),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "max_rows": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
            },
            "required": ["query"],
        },
    },
]
_TOOL_NAMES = {t["name"] for t in TOOL_DEFS}


def _error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _result(req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": payload}


def _tool_ok(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
        "structuredContent": data,
        "isError": False,
    }


def _tool_err(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


class MCPServer:
    """Stateless JSON-RPC 2.0 dispatcher for the read-only cyberattacks-kg MCP Endpoint."""

    def __init__(self, backend: GraphBackend | Any = None) -> None:
        self.backend = backend

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "search_entities":
            return self.backend.search_entities(
                query=arguments.get("query", ""),
                type_=arguments.get("type"),
                min_grade=arguments.get("min_grade", DEFAULT_MIN_GRADE),
                limit=arguments.get("limit", 15),
            )
        if name == "get_entity_dossier":
            return self.backend.get_entity_dossier(
                node=arguments.get("node", ""),
                min_grade=arguments.get("min_grade", DEFAULT_MIN_GRADE),
            )
        if name == "find_paths":
            return self.backend.find_paths(
                source=arguments.get("source", ""),
                target=arguments.get("target", ""),
                max_hops=arguments.get("max_hops", 4),
                max_paths=arguments.get("max_paths", 5),
                min_grade=arguments.get("min_grade", DEFAULT_MIN_GRADE),
            )
        if name == "aggregate_attacks":
            return self.backend.aggregate_attacks(
                group_by=arguments.get("group_by", "sector"),
                min_grade=arguments.get("min_grade", DEFAULT_MIN_GRADE),
                filters=arguments.get("filters"),
                limit=arguments.get("limit", 20),
            )
        if name == "inspect_conflicts":
            return self.backend.inspect_conflicts(
                node=arguments.get("node"),
                predicate=arguments.get("predicate"),
                limit=arguments.get("limit", 20),
                min_grade=arguments.get("min_grade", DEFAULT_MIN_GRADE),
            )
        if name == "get_schema":
            return self.backend.get_schema(topic=arguments.get("topic"))
        if name == "query_sparql":
            return self.backend.query_sparql(
                query=arguments.get("query", ""),
                max_rows=arguments.get("max_rows", 100),
            )
        raise ValueError(f"tool {name!r} is not yet implemented")

    def _read_resource(self, uri: str) -> dict[str, Any]:
        if uri == "cyberkg://ontology/summary":
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(tools.schema_summary(), ensure_ascii=False)}]}
        if uri == "cyberkg://competency-questions":
            return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": _competency_questions_text()}]}
        if uri == "cyberkg://meta":
            meta = getattr(self.backend, "meta", None) or {}
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(meta, ensure_ascii=False)}]}
        if uri.startswith("cyberkg://vocabulary/"):
            scheme = uri.removeprefix("cyberkg://vocabulary/").strip()
            if scheme not in tools._VOCABS:
                raise KeyError(f"Unknown vocabulary scheme: {scheme!r}")
            payload = tools.schema_summary(scheme)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(payload, ensure_ascii=False)}]}
        raise KeyError(f"Unknown resource URI: {uri!r}")

    def _get_prompt(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        pdef = _PROMPT_MAP.get(name)
        if not pdef:
            raise KeyError(f"Unknown prompt: {name!r}")
        for arg in pdef.get("arguments") or []:
            if arg.get("required") and not str(arguments.get(arg["name"]) or "").strip():
                raise ValueError(f"Missing required argument {arg['name']!r} for prompt {name!r}")
        text = _render_prompt(name, arguments)
        return {
            "description": pdef["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")

        method = message["method"]
        if "id" not in message:
            return None

        req_id = message["id"]
        raw_params = message.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return _error(req_id, -32602, "params must be a JSON object")
        params = raw_params or {}
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
            return _result(req_id, {
                "protocolVersion": version,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"listChanged": False, "subscribe": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            })
        if method == "ping":
            return _result(req_id, {})
        if method == "tools/list":
            return _result(req_id, {"tools": TOOL_DEFS})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or name not in _TOOL_NAMES:
                return _error(req_id, -32602, f"Unknown tool: {name!r}")
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return _error(req_id, -32602, "arguments must be a JSON object")
            arguments = raw_args or {}
            try:
                data = self._call_tool(name, arguments)
            except (ValueError, KeyError, TypeError, urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
                return _result(req_id, _tool_err(str(exc)))
            return _result(req_id, _tool_ok(data))
        if method == "resources/list":
            return _result(req_id, {"resources": RESOURCE_DEFS})
        if method == "resources/templates/list":
            return _result(req_id, {"resourceTemplates": RESOURCE_TEMPLATES})
        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                return _error(req_id, -32602, "uri must be a non-empty string")
            try:
                return _result(req_id, self._read_resource(uri.strip()))
            except KeyError as exc:
                return _error(req_id, -32602, str(exc))
        if method == "prompts/list":
            return _result(req_id, {"prompts": PROMPT_DEFS})
        if method == "prompts/get":
            name = params.get("name")
            if not isinstance(name, str):
                return _error(req_id, -32602, "prompt name must be a string")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _error(req_id, -32602, "arguments must be a JSON object")
            try:
                return _result(req_id, self._get_prompt(name, arguments))
            except (KeyError, ValueError) as exc:
                return _error(req_id, -32602, str(exc))
        return _error(req_id, -32601, f"Method not found: {method}")


_EMBEDDED_CQS = """# Competency questions (embedded summary)

- CQ1: Which vulnerabilities are exploited by ransomware or state groups now, and which affect the products we run?
- CQ2: How fast does exploitation follow disclosure (CVE published -> KEV -> first attack)?
- CQ3: Which kinds of product (VPN, firewall, file transfer, remote access...) are the most common way in?
- CQ4: Which vulnerabilities are likely to be exploited soon (high EPSS, not yet in KEV)?
- CQ5: For one CVE: who exploits it, in which campaigns, against which sectors and countries, since when?
- CQ6: Which groups hit our sector and region most, and are they rising?
- CQ7: Which techniques and tools do those groups use, and which mitigations cover them?
- CQ8: Which groups are the same operation under another name (aliases, rebrands)?
- CQ9: Which attacks came through a supplier or product, and how many victims did each produce?
- CQ10: Have packages or CI/CD components we depend on been compromised?
- CQ11: How often do attacks start from stolen credentials rather than vulnerabilities?
- CQ12: How many people are affected per group and sector, and how long from attack to disclosure?
- CQ13: Which leak-site claims does a regulator or the victim later confirm, and how long after?
- CQ14: Which attacks involved AI, LLMs or agents (weapon, unsanctioned agent, target, surface)?
"""

RESOURCE_DEFS: list[dict[str, Any]] = [
    {
        "uri": "cyberkg://ontology/summary",
        "name": "ontology-summary",
        "title": "Ontology Summary",
        "description": "Classes, properties, named-graph layout, LOZE alignment, and vocabulary scheme names.",
        "mimeType": "application/json",
    },
    {
        "uri": "cyberkg://competency-questions",
        "name": "competency-questions",
        "title": "Competency Questions (CQ1-CQ14)",
        "description": "Defender competency questions guiding the knowledge graph model (ADR 0036).",
        "mimeType": "text/markdown",
    },
    {
        "uri": "cyberkg://meta",
        "name": "dataset-meta",
        "title": "Dataset Metadata",
        "description": "Metadata for the active published dataset snapshot or live graph backend.",
        "mimeType": "application/json",
    },
]

RESOURCE_TEMPLATES: list[dict[str, Any]] = [
    {
        "uriTemplate": "cyberkg://vocabulary/{scheme}",
        "name": "vocabulary-scheme",
        "title": "Controlled Vocabulary Scheme",
        "description": "Allowed IRIs and slugs for a controlled vocabulary scheme (e.g. sector, ai-role, evidence-grade).",
        "mimeType": "application/json",
    },
]

PROMPT_DEFS: list[dict[str, Any]] = [
    {
        "name": "patch_prioritization",
        "title": "Patch Prioritization",
        "description": "Prioritize CVEs to patch first using exploited vulnerabilities, evidence grades, and ATT&CK mitigations (CQ1-CQ5).",
        "arguments": [
            {"name": "sector", "description": "Optional target sector slug (e.g. healthcare).", "required": False},
            {"name": "product_category", "description": "Optional product category slug.", "required": False},
        ],
    },
    {
        "name": "actor_profile",
        "title": "Actor Profile",
        "description": "Profile a threat actor group: aliases/rebrands, targeted sectors/countries, techniques, software, CVEs, and competing claims (CQ6-CQ8).",
        "arguments": [
            {"name": "group", "description": "Attacker group name or identifier (e.g. LockBit).", "required": True},
        ],
    },
    {
        "name": "supply_chain_exposure",
        "title": "Supply-Chain Exposure",
        "description": "Investigate compromised open-source packages, CI/CD components, and supplier-linked campaigns (CQ9-CQ10).",
        "arguments": [
            {"name": "ecosystem", "description": "Optional package ecosystem (e.g. PyPI, npm).", "required": False},
            {"name": "package", "description": "Optional package name or purl.", "required": False},
        ],
    },
    {
        "name": "ai_role_review",
        "title": "AI-Role Review",
        "description": "Review attacks involving AI as weapon, unsanctioned agent, target, or attack surface (CQ14, ADR 0044).",
        "arguments": [
            {"name": "ai_role", "description": "Optional ai-role filter (weapon, unsanctioned-agent, target, surface).", "required": False},
            {"name": "from_year", "description": "Optional starting year.", "required": False},
        ],
    },
]
_PROMPT_MAP = {p["name"]: p for p in PROMPT_DEFS}


def _competency_questions_text() -> str:
    doc_path = Path(__file__).resolve().parents[2] / "docs" / "competency-questions.md"
    if doc_path.exists():
        return doc_path.read_text(encoding="utf-8")
    return _EMBEDDED_CQS


def _render_prompt(name: str, arguments: dict[str, Any]) -> str:
    if name == "patch_prioritization":
        sector = arguments.get("sector") or "all sectors"
        cat = arguments.get("product_category") or "all product categories"
        return (
            f"Prioritize vulnerabilities to patch first for {sector} ({cat}). "
            "Use `aggregate_attacks` (group_by='vuln' and 'mitigation'), `get_entity_dossier`, "
            "and `find_paths` while keeping `min_grade='claimed'` unless asked otherwise. "
            "Clearly separate stated exploitation from inferred leads."
        )
    if name == "actor_profile":
        group = str(arguments["group"]).strip()
        return (
            f"Build a provenance-graded defender profile for attacker group {group}. "
            "Call `search_entities`, `get_entity_dossier`, `aggregate_attacks` (group_by='sector' and 'month'), "
            "`find_paths` to mitigations, and `inspect_conflicts` to surface disagreements across sources."
        )
    if name == "supply_chain_exposure":
        eco = arguments.get("ecosystem") or "all ecosystems"
        pkg = arguments.get("package") or "compromised packages"
        return (
            f"Assess supply-chain exposure for {pkg} ({eco}). "
            "Use `search_entities`, `aggregate_attacks` with indirect `package` and `weakness` filters, "
            "and `find_paths` to link packages through CVEs to groups, attacks, and mitigations."
        )
    role = arguments.get("ai_role") or "all AI roles"
    year = arguments.get("from_year") or "2020"
    return (
        f"Review AI-involved cyberattacks for role '{role}' since {year}. "
        "Keep weapon, unsanctioned-agent, target, and surface roles distinct (ADR 0044), "
        "respect the default 'claimed' evidence floor, and note anonymous victims without naming them."
    )


def serve_stdio(server: MCPServer, stdin: Any = None, stdout: Any = None) -> None:
    """Serve newline-delimited JSON-RPC 2.0 messages over stdio (channel-pure stdout)."""
    import sys

    inp = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _error(None, -32700, f"Parse error: {exc.msg}")
        else:
            resp = server.handle(msg)
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()


DEFAULT_DATASET = "htafer/cyberattack-graph"


def main(argv: list[str] | None = None) -> int:
    """CLI entry point (`cyberkg-mcp`) over published dataset views, HF streaming, or a live SPARQL endpoint."""
    import argparse
    import os
    import sys

    parser = argparse.ArgumentParser(prog="cyberkg-mcp", description="Read-only MCP stdio server for cyberattacks-kg.")
    parser.add_argument("--data-dir", help="Path to published dataset view directory (attacks.json, entities.json, meta.json, claims/).")
    parser.add_argument("--dataset", help=f"Hugging Face dataset repo id to stream views/ from (default: $CYBERKG_DATASET or {DEFAULT_DATASET}).")
    parser.add_argument("--endpoint", help="Live QLever/SPARQL endpoint URL.")
    parser.add_argument("--sparql-fallback", help="Optional SPARQL endpoint URL used for query_sparql when running with --data-dir or --dataset.")
    args = parser.parse_args(argv)

    fallback_exec = None
    if args.sparql_fallback:
        from .checks import sparql_endpoint
        fb_url = args.sparql_fallback
        fallback_exec = lambda q: sparql_endpoint(fb_url, q)

    if args.data_dir:
        backend: Any = DatasetAdapter(args.data_dir, sparql_execute=fallback_exec)
    elif args.endpoint:
        from .checks import sparql_endpoint
        ep_url = args.endpoint
        backend = QleverAdapter(lambda q: sparql_endpoint(ep_url, q))
    else:
        repo_id = args.dataset or os.environ.get("CYBERKG_DATASET") or DEFAULT_DATASET
        backend = DatasetAdapter.from_hf_dataset(repo_id, sparql_execute=fallback_exec)

    serve_stdio(MCPServer(backend), stdin=sys.stdin, stdout=sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
