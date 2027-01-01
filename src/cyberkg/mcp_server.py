"""Zero-rdflib read-only MCP Endpoint (stdio and reusable JSON-RPC 2.0 core).

Implements the stateless 2025-11-25 / 2025-06-18 / 2025-03-26 JSON-RPC contract
without importing rdflib or views.py (ADR 0049).
"""

from __future__ import annotations

import json
import re
import urllib.error
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from . import ns, tools

SUPPORTED_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")
SERVER_NAME = "cyberattacks-kg"
SERVER_VERSION = "0.1.0"
DEFAULT_MIN_GRADE = "claimed"
GRADE_ORDER: tuple[str, ...] = ("confirmed", "attributed", "claimed", "speculative", "inferred")
_HIDDEN_NET_RE = re.compile(r"\.(?:onion|i2p)\b", re.I)

_ENTITY_BUCKETS: tuple[tuple[str, str], ...] = (
    ("groups", "AttackerGroup"),
    ("vulns", "Vulnerability"),
    ("techniques", "Technique"),
    ("mitigations", "Mitigation"),
    ("software", "Software"),
    ("campaigns", "Campaign"),
    ("packages", "Package"),
    ("weaknesses", "Weakness"),
    ("categories", "ProductCategory"),
)
_BUCKET_FILTER_KEY: dict[str, str] = {
    "groups": "group",
    "vulns": "vuln",
    "techniques": "technique",
    "mitigations": "mitigation",
    "software": "software",
    "campaigns": "mcampaign",
    "packages": "package",
    "weaknesses": "weakness",
    "categories": "category",
}
_ALLOWED_FILTER_KEYS: frozenset[str] = frozenset({
    "sector", "country", "group", "vuln", "technique",
    "package", "weakness", "category", "software", "mitigation",
    "mcampaign", "ai_role", "from_year", "to_year", "include_inferred",
})
_QLEVER_FILTER_KEYS: frozenset[str] = frozenset({
    "from_year", "to_year", "sector", "country", "group",
})
_VOCAB_PREFIXES: tuple[str, ...] = (
    "sector/", "size-band/", "attack-type/", "entry-point/", "ai-role/",
    "agent-count/", "human-role/", "directing-party/", "swarm-sign/",
    "source-kind/", "evidence-grade/", "product-category/",
)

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


def _norm_grade(grade: str | None) -> str:
    g = (grade or DEFAULT_MIN_GRADE).strip().lower()
    if g not in GRADE_ORDER:
        raise ValueError(f"invalid min_grade {grade!r}; expected one of {list(GRADE_ORDER)}")
    return g


def _grade_allowed(grade: str | None, min_grade: str) -> bool:
    if not grade:
        return False
    g = grade.rsplit("/", 1)[-1].lower()
    if g not in GRADE_ORDER:
        return False
    return GRADE_ORDER.index(g) <= GRADE_ORDER.index(min_grade)


def _is_hidden_net(text: Any) -> bool:
    return isinstance(text, str) and bool(_HIDDEN_NET_RE.search(text))


def _sanitize_text(text: Any) -> str | None:
    if not isinstance(text, str):
        return None
    if _is_hidden_net(text):
        return None
    return text.strip() or None


def _short_id(node: str) -> str:
    for base in (ns.ID, ns.VOCAB):
        if node.startswith(base):
            return node.removeprefix(base)
    return node


def _anon_label(row: dict[str, Any]) -> str:
    parts = [p for p in (
        (row.get("sector") or "").removeprefix("sector/") or None,
        row.get("country") or None,
    ) if p]
    return f"anonymous ({', '.join(parts)})" if parts else "anonymous"


def _decode_rows(attacks: dict[str, Any]) -> list[dict[str, Any]]:
    """Decode attacks.json format 2 identically to site/common.js:decodeRows."""
    n = int(attacks.get("n", 0))
    columns = attacks.get("columns") or {}
    decoded: dict[str, list[Any]] = {}
    for col, spec in columns.items():
        if "c" in spec:
            decoded[col] = [spec["c"]] * n
        elif "v" in spec:
            vals = spec["v"]
            decoded[col] = [vals[i] for i in spec["i"]]
        elif spec.get("prefix"):
            prefix = spec["prefix"]
            decoded[col] = [prefix + v for v in spec["a"]]
        else:
            decoded[col] = list(spec["a"])
    return [{col: decoded[col][k] for col in decoded} for k in range(n)]


def _claim_shard(short_id: str, shards: int = 64) -> str:
    """FNV-1a 32-bit 2-hex claim shard, matching src/cyberkg/views.py:claim_shard."""
    h = 2166136261
    for b in short_id.encode("utf-8"):
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return f"{h % shards:02x}"


def _sanitize_claim(raw: dict[str, Any], sources: dict[str, dict[str, Any]], *, hide_victim: bool = False) -> dict[str, Any]:
    skey = raw.get("s") or ""
    smeta = sources.get(skey) or {}
    p = raw.get("p") or ""
    o = raw.get("o")
    oname = raw.get("oname")
    if hide_victim and p == "victim":
        o = "anonymous"
        oname = None
    out: dict[str, Any] = {
        "p": p,
        "o": None if _is_hidden_net(o) else o,
        "grade": raw.get("g"),
        "source": skey,
        "source_name": _sanitize_text(smeta.get("name")) or skey,
    }
    if oname and not _is_hidden_net(oname):
        out["oname"] = oname
    if raw.get("sp"):
        out["speaker"] = raw["sp"]
    q = _sanitize_text(raw.get("q"))
    if q:
        out["quote"] = q
    url = _sanitize_text(raw.get("r")) or _sanitize_text(smeta.get("url"))
    if url:
        out["url"] = url
    if raw.get("d"):
        out["date"] = raw["d"]
    if raw.get("rule"):
        out["rule"] = raw["rule"]
    return out


class DatasetAdapter:
    """Read-only MCP backend over published columnar dataset views (zero rdflib)."""

    def __init__(self, data_dir: str | Path, sparql_execute: tools.Execute | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.sparql_execute = sparql_execute
        self.meta: dict[str, Any] = json.loads((self.data_dir / "meta.json").read_text(encoding="utf-8"))
        attacks_doc = json.loads((self.data_dir / "attacks.json").read_text(encoding="utf-8"))
        self.dict_labels: dict[str, dict[str, Any]] = attacks_doc.get("dict") or {}
        self.rows: list[dict[str, Any]] = _decode_rows(attacks_doc)
        self.rows_by_id: dict[str, dict[str, Any]] = {r["id"]: r for r in self.rows if r.get("id")}
        self.entities: dict[str, Any] = json.loads((self.data_dir / "entities.json").read_text(encoding="utf-8"))
        self._shard_cache: dict[str, dict[str, Any] | None] = {}
        self._entity_claims: dict[str, Any] | None | bool = False

    def _load_attack_claims(
        self,
        attack_id: str,
        *,
        hide_victim: bool = False,
        min_grade: str | None = None,
    ) -> list[dict[str, Any]]:
        shards = int(self.meta.get("claim_shards") or 64)
        sh = _claim_shard(attack_id, shards)
        if sh not in self._shard_cache:
            path = self.data_dir / "claims" / f"{sh}.json"
            self._shard_cache[sh] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        shard = self._shard_cache[sh]
        if not shard:
            return []
        sources = shard.get("sources") or {}
        items = (shard.get("attacks") or {}).get(attack_id) or []
        if min_grade is not None:
            items = [c for c in items if _grade_allowed(c.get("g"), min_grade)]
        return [_sanitize_claim(c, sources, hide_victim=hide_victim) for c in items]

    def _load_entity_claims(self, entity_id: str, *, min_grade: str | None = None) -> list[dict[str, Any]]:
        if self._entity_claims is False:
            path = self.data_dir / "claims" / "entities.json"
            self._entity_claims = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        if not isinstance(self._entity_claims, dict):
            return []
        sources = self._entity_claims.get("sources") or {}
        items = (self._entity_claims.get("entities") or {}).get(entity_id) or []
        if min_grade is not None:
            items = [c for c in items if _grade_allowed(c.get("g"), min_grade)]
        return [_sanitize_claim(c, sources) for c in items]

    def _row_visible(self, row: dict[str, Any], min_grade: str) -> bool:
        return _grade_allowed(row.get("victim_grade"), min_grade)

    def _label(self, key: str) -> str:
        for bucket, _kind in _ENTITY_BUCKETS:
            item = (self.entities.get(bucket) or {}).get(key)
            if isinstance(item, dict) and (item.get("name") or item.get("cve")):
                return str(item.get("name") or item.get("cve"))
            if isinstance(item, str) and item:
                return item
        if key in self.dict_labels and self.dict_labels[key].get("name"):
            return str(self.dict_labels[key]["name"])
        return key

    def search_entities(self, query: str, type_: str | None = None, min_grade: str = DEFAULT_MIN_GRADE, limit: int = 15) -> dict[str, Any]:
        ws = tools.words(query)
        if not ws:
            raise ValueError("query must contain at least one search word")
        mg = _norm_grade(min_grade)
        lim = max(1, min(100, int(limit)))
        docs: dict[str, str] = {}
        meta_map: dict[str, dict[str, Any]] = {}

        def _add(eid: str, kind: str, name: str, extra: str = "") -> None:
            if type_ and type_.lower() != kind.lower():
                return
            if _is_hidden_net(name):
                name = "[redacted]"
            docs[eid] = f"{name} {eid} {extra}"
            meta_map[eid] = {"id": eid, "type": kind, "name": name}

        for bucket, kind in _ENTITY_BUCKETS:
            for k, v in (self.entities.get(bucket) or {}).items():
                if isinstance(v, dict):
                    name = v.get("name") or v.get("cve") or k
                    extra = " ".join(str(x) for x in (v.get("aliases") or []) + [v.get("id") or "", v.get("cve") or "", v.get("purl") or "", v.get("product") or ""])
                    _add(k, kind, str(name), extra)
                else:
                    _add(k, kind, str(v))
        for row in self.rows:
            if not self._row_visible(row, mg):
                continue
            aid = row["id"]
            if row.get("named") and row.get("victim"):
                display = str(row["victim"])
                _add(aid, "Attack", display, f"{row.get('sector') or ''} {row.get('country') or ''}")
            else:
                display = _anon_label(row)
                _add(aid, "Attack", display, f"{row.get('sector') or ''} {row.get('country') or ''}")

        ranked = tools.bm25(ws, docs)
        results = [{**meta_map[eid], "score": round(score, 3)} for eid, score in ranked[:lim]]
        return _redact_obj({"query": query, "min_grade": mg, "results": results})

    def get_entity_dossier(self, node: str, min_grade: str = DEFAULT_MIN_GRADE) -> dict[str, Any]:
        if not isinstance(node, str) or not node.strip():
            raise ValueError("node must be a non-empty string")
        mg = _norm_grade(min_grade)
        key = _short_id(node.strip())

        if key in self.rows_by_id:
            row = self.rows_by_id[key]
            if not self._row_visible(row, mg):
                raise ValueError(f"attack {key!r} is below min_grade {mg!r}")
            named = bool(row.get("named"))
            claims = self._load_attack_claims(key, hide_victim=not named, min_grade=mg)
            return _redact_obj({
                "id": key,
                "type": "Attack",
                "victim": row.get("victim") if named else _anon_label(row),
                "named": named,
                "date": row.get("date"),
                "sector": row.get("sector"),
                "country": row.get("country"),
                "victim_grade": row.get("victim_grade"),
                "group_grade": row.get("group_grade"),
                "groups": row.get("groups") or [],
                "vulns": row.get("vulns") or [],
                "vulns_inferred": row.get("vulns_inferred") or [],
                "techniques": row.get("techniques") or [],
                "disputed": row.get("disputed") or [],
                "min_grade": mg,
                "claims": claims,
            })

        for bucket, kind in _ENTITY_BUCKETS:
            ent = (self.entities.get(bucket) or {}).get(key)
            if ent is None:
                continue
            visible_attacks = [r for r in self.rows if self._row_visible(r, mg)]
            fk = _BUCKET_FILTER_KEY[bucket]
            flt_parsed = self._parse_filters({fk: key})
            matched = [r for r in visible_attacks if self._matches_filters(r, {fk: key}, _parsed=flt_parsed)]
            claims = self._load_entity_claims(key, min_grade=mg)
            if isinstance(ent, dict):
                name = ent.get("name") or ent.get("cve") or key
                attrs: dict[str, Any] = ent
            else:
                name = str(ent)
                attrs = {"label": str(ent)}
            return _redact_obj({
                "id": key,
                "type": kind,
                "name": name,
                "attributes": attrs,
                "attack_count": len(matched),
                "min_grade": mg,
                "claims": claims,
            })
        raise ValueError(f"unknown entity {node!r}")

    @staticmethod
    def _parse_filters(filters: dict[str, Any]) -> tuple[dict[str, Any], bool, int | None, int | None]:
        unknown = sorted(set(filters.keys()) - _ALLOWED_FILTER_KEYS)
        if unknown:
            raise ValueError(f"unknown filter key(s): {unknown}; allowed: {sorted(_ALLOWED_FILTER_KEYS)}")
        raw_inf = filters.get("include_inferred", False)
        if raw_inf is not None and not isinstance(raw_inf, bool):
            raise ValueError("include_inferred must be a boolean")
        include_inferred = bool(raw_inf)
        from_year: int | None = None
        if filters.get("from_year") not in (None, "", []):
            from_year = int(filters["from_year"])
        to_year: int | None = None
        if filters.get("to_year") not in (None, "", []):
            to_year = int(filters["to_year"])
        cleaned = {k: v for k, v in filters.items() if k not in ("include_inferred", "from_year", "to_year")}
        return cleaned, include_inferred, from_year, to_year

    def _matches_filters(
        self,
        row: dict[str, Any],
        filters: dict[str, Any],
        *,
        _parsed: tuple[dict[str, Any], bool, int | None, int | None] | None = None,
    ) -> bool:
        cleaned, include_inferred, from_year, to_year = _parsed if _parsed is not None else self._parse_filters(filters)

        if from_year is not None:
            d = (row.get("date") or "")[:4]
            if not d.isdigit() or int(d) < from_year:
                return False
        if to_year is not None:
            d = (row.get("date") or "")[:4]
            if not d.isdigit() or int(d) > to_year:
                return False

        vulns_meta = self.entities.get("vulns") or {}
        pkgs_meta = self.entities.get("packages") or {}
        groups_meta = self.entities.get("groups") or {}
        tech_meta = self.entities.get("techniques") or {}
        camp_meta = self.entities.get("campaigns") or {}

        row_groups = set(row.get("groups") or [])
        row_techs = set(row.get("techniques") or [])
        stated_vulns = set(row.get("vulns") or [])
        bridge_vulns = stated_vulns | set(row.get("vulns_inferred") or []) if include_inferred else stated_vulns

        for fk, raw_val in cleaned.items():
            if raw_val in (None, "", []):
                continue
            vals = raw_val if isinstance(raw_val, list) else [raw_val]
            vals_s = {_short_id(str(v)) for v in vals}
            if fk == "sector":
                if row.get("sector") not in vals_s:
                    return False
            elif fk == "country":
                if row.get("country") not in {str(v).upper() for v in vals}:
                    return False
            elif fk == "group":
                if not (row_groups & vals_s):
                    return False
            elif fk == "vuln":
                if not (stated_vulns & vals_s):
                    return False
            elif fk == "technique":
                if not (row_techs & vals_s):
                    return False
            elif fk == "package":
                pkgs = {p for v in bridge_vulns for p in (vulns_meta.get(v) or {}).get("packages") or []}
                rev_hit = any(bridge_vulns & set((pkgs_meta.get(pk) or {}).get("vulns") or []) for pk in vals_s)
                if not ((pkgs & vals_s) or rev_hit):
                    return False
            elif fk == "weakness":
                cwes = {c for v in bridge_vulns for c in (vulns_meta.get(v) or {}).get("cwe") or []}
                if not (cwes & vals_s):
                    return False
            elif fk == "category":
                cats = {(vulns_meta.get(v) or {}).get("category") for v in bridge_vulns}
                if not (cats & vals_s):
                    return False
            elif fk == "software":
                softs = {s for g in row_groups for s in (groups_meta.get(g) or {}).get("software") or []}
                if not (softs & vals_s):
                    return False
            elif fk == "mitigation":
                mits = {m for t in row_techs for m in (tech_meta.get(t) or {}).get("mitigations") or []}
                mits.update(
                    m
                    for g in row_groups
                    for t in (groups_meta.get(g) or {}).get("techniques") or []
                    for m in (tech_meta.get(t) or {}).get("mitigations") or []
                )
                if not (mits & vals_s):
                    return False
            elif fk == "mcampaign":
                hit = False
                for cid in vals_s:
                    camp = camp_meta.get(cid) or {}
                    if (row_groups & set(camp.get("groups") or [])) or (bridge_vulns & set((camp.get("cves") or {}).keys())):
                        hit = True
                        break
                if not hit:
                    return False
            elif fk == "ai_role":
                if not (set(row.get("ai_roles") or []) & vals_s):
                    return False
        return True

    def aggregate_attacks(
        self,
        group_by: str = "sector",
        min_grade: str = DEFAULT_MIN_GRADE,
        filters: dict[str, Any] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        valid_dims = ("country", "month", "sector", "group", "vuln", "mitigation", "group_x_sector")
        if group_by not in valid_dims:
            raise ValueError(f"invalid group_by {group_by!r}; expected one of {list(valid_dims)}")
        mg = _norm_grade(min_grade)
        lim = max(1, min(100, int(limit)))
        flt = filters or {}
        if not isinstance(flt, dict):
            raise ValueError("filters must be a JSON object")
        parsed_flt = self._parse_filters(flt)
        include_inferred = parsed_flt[1]

        matched = [r for r in self.rows if self._row_visible(r, mg) and self._matches_filters(r, flt, _parsed=parsed_flt)]
        tech_meta = self.entities.get("techniques") or {}

        suggested_map = {
            "country": ["map", "bars", "table"],
            "month": ["trend", "table"],
            "group_x_sector": ["matrix", "table"],
        }
        suggested_views = suggested_map.get(group_by, ["bars", "table"])

        if group_by == "group_x_sector":
            pairs: Counter[tuple[str, str]] = Counter()
            for r in matched:
                sec = r.get("sector") or "unknown"
                for g in set(r.get("groups") or []):
                    pairs[(g, sec)] += 1
            buckets = [
                {"group": g, "group_label": self._label(g), "sector": s, "sector_label": self._label(s), "count": c}
                for (g, s), c in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:lim]
            ]
        else:
            counts: Counter[str] = Counter()
            for r in matched:
                if group_by == "country":
                    keys = [r["country"]] if r.get("country") else []
                elif group_by == "month":
                    d = r.get("date") or ""
                    keys = [d[:7]] if len(d) >= 7 else []
                elif group_by == "sector":
                    keys = [r["sector"]] if r.get("sector") else []
                elif group_by == "group":
                    keys = list(dict.fromkeys(r.get("groups") or []))
                elif group_by == "vuln":
                    keys = list(dict.fromkeys(r.get("vulns") or []))
                else:  # mitigation
                    keys = list(dict.fromkeys(
                        m for t in (r.get("techniques") or []) for m in (tech_meta.get(t) or {}).get("mitigations") or []
                    ))
                for k in keys:
                    counts[k] += 1
            order = (
                sorted(counts.items(), key=lambda kv: kv[0])
                if group_by == "month"
                else sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
            )
            buckets = [{"key": k, "label": self._label(k), "count": c} for k, c in order[:lim]]

        out: dict[str, Any] = {
            "group_by": group_by,
            "min_grade": mg,
            "total_attacks": len(matched),
            "suggested_views": suggested_views,
            "buckets": buckets,
        }
        if include_inferred:
            out["includes_inferred"] = True
        return _redact_obj(out)

    @staticmethod
    def _is_hub(node_id: str) -> bool:
        return node_id.startswith(("product-category/", "country/", "vendor/", "category/"))

    @staticmethod
    def _weakest_grade(grades: list[str | None]) -> str | None:
        known = [g for g in grades if g in GRADE_ORDER]
        if not known:
            return None
        return max(known, key=lambda g: GRADE_ORDER.index(g))

    def _build_adjacency(self, min_grade: str) -> dict[str, list[tuple[str, str, str, str]]]:
        """Map node -> [(direction, predicate, neighbor, grade)]. Excludes broad taxonomy hubs."""
        adj: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)

        def add_edge(u: str, pred: str, v: str, grade: str) -> None:
            if not u or not v or u == v or not _grade_allowed(grade, min_grade):
                return
            adj[u].append(("out", pred, v, grade))
            adj[v].append(("in", pred, u, grade))

        for g_id, g in (self.entities.get("groups") or {}).items():
            for t_id in g.get("techniques") or []:
                add_edge(g_id, "usesTechnique", t_id, "attributed")
            for s_id in g.get("software") or []:
                add_edge(g_id, "usesSoftware", s_id, "attributed")
            for v_id, gr in (g.get("cves") or {}).items():
                add_edge(g_id, "exploits", v_id, str(gr))
            for prev in g.get("rebrand_of") or []:
                add_edge(g_id, "rebrandOf", prev, "attributed")

        for t_id, t in (self.entities.get("techniques") or {}).items():
            for m_id in t.get("mitigations") or []:
                add_edge(m_id, "mitigates", t_id, "attributed")

        for c_id, c in (self.entities.get("campaigns") or {}).items():
            for g_id in c.get("groups") or []:
                add_edge(c_id, "attributedTo", g_id, "attributed")
            for t_id in c.get("techniques") or []:
                add_edge(c_id, "usesTechnique", t_id, "attributed")
            for s_id in c.get("software") or []:
                add_edge(c_id, "usesSoftware", s_id, "attributed")
            for v_id, gr in (c.get("cves") or {}).items():
                add_edge(c_id, "exploits", v_id, str(gr))

        for v_id, v in (self.entities.get("vulns") or {}).items():
            for pkg_id in v.get("packages") or []:
                add_edge(v_id, "affectsPackage", pkg_id, "attributed")
            for cwe_id in v.get("cwe") or []:
                add_edge(v_id, "weakness", cwe_id, "attributed")

        for row in self.rows:
            if not self._row_visible(row, min_grade):
                continue
            aid = row["id"]
            g_grade = row.get("group_grade") or DEFAULT_MIN_GRADE
            for g_id in row.get("groups") or []:
                add_edge(aid, "attackedBy", g_id, g_grade)
            # Summary rows do not store edge-specific grades for techniques or stated CVEs; use neutral defaults.
            for t_id in row.get("techniques") or []:
                add_edge(aid, "usedTechnique", t_id, DEFAULT_MIN_GRADE)
            for v_id in row.get("vulns") or []:
                add_edge(aid, "exploits", v_id, DEFAULT_MIN_GRADE)
            for v_id in row.get("vulns_inferred") or []:
                add_edge(aid, "exploits", v_id, "inferred")
        return adj

    def find_paths(
        self,
        source: str,
        target: str,
        max_hops: int = 4,
        max_paths: int = 5,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]:
        if not isinstance(source, str) or not source.strip() or not isinstance(target, str) or not target.strip():
            raise ValueError("source and target must be non-empty strings")
        mg = _norm_grade(min_grade)
        mh = max(1, min(5, int(max_hops)))
        mp = max(1, min(10, int(max_paths)))
        src = _short_id(source.strip())
        dst = _short_id(target.strip())
        adj = self._build_adjacency(mg)

        if src == dst:
            return _redact_obj({"source": src, "target": dst, "min_grade": mg, "hops": 0, "paths": []})

        paths: list[dict[str, Any]] = []
        queue: deque[tuple[str, list[dict[str, Any]], set[str]]] = deque([(src, [], {src})])
        best_len: int | None = None
        while queue and len(paths) < mp:
            cur, steps, seen = queue.popleft()
            if best_len is not None and len(steps) >= best_len:
                continue
            if len(steps) >= mh:
                continue
            for direction, pred, nxt, grade in adj.get(cur, ()):
                if nxt in seen:
                    continue
                if nxt != dst and self._is_hub(nxt):
                    continue
                step = {
                    "from": cur,
                    "from_name": self._label(cur),
                    "direction": direction,
                    "predicate": pred,
                    "to": nxt,
                    "to_name": self._label(nxt),
                    "grade": grade,
                }
                new_steps = [*steps, step]
                if nxt == dst:
                    if best_len is None:
                        best_len = len(new_steps)
                    paths.append({
                        "steps": new_steps,
                        "weakest_grade": self._weakest_grade([s["grade"] for s in new_steps]),
                    })
                    if len(paths) >= mp:
                        break
                elif len(new_steps) < mh and (best_len is None or len(new_steps) < best_len):
                    queue.append((nxt, new_steps, seen | {nxt}))
        return _redact_obj({
            "source": src,
            "source_name": self._label(src),
            "target": dst,
            "target_name": self._label(dst),
            "min_grade": mg,
            "hops": best_len or 0,
            "paths": paths,
        })

    def inspect_conflicts(
        self,
        node: str | None = None,
        predicate: str | None = None,
        limit: int = 20,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]:
        mg = _norm_grade(min_grade)
        lim = max(1, min(100, int(limit)))
        pred_flt = predicate.removeprefix("cy:").removeprefix(ns.CY) if predicate else None

        def _extract_conflicts(attack_id: str) -> list[dict[str, Any]]:
            row = self.rows_by_id.get(attack_id)
            hide = (row is None) or (not row.get("named"))
            claims = self._load_attack_claims(attack_id, hide_victim=hide, min_grade=mg)
            by_pred: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
            for c in claims:
                p = c.get("p") or ""
                if pred_flt and p != pred_flt:
                    continue
                val = c.get("o")
                if val is None or val == "":
                    continue
                by_pred[p][str(val)].append(c)
            out: list[dict[str, Any]] = []
            for p, vals in sorted(by_pred.items()):
                if len(vals) < 2:
                    continue
                competing = []
                for val, clist in vals.items():
                    clist.sort(key=lambda c: GRADE_ORDER.index(c["grade"]) if c.get("grade") in GRADE_ORDER else 9)
                    competing.append({
                        "value": val,
                        "best_grade": clist[0].get("grade"),
                        "claims": clist,
                    })
                competing.sort(key=lambda e: (GRADE_ORDER.index(e["best_grade"]) if e["best_grade"] in GRADE_ORDER else 9, e["value"]))
                out.append({"predicate": p, "distinct_values": len(competing), "values": competing})
            return out

        if node:
            key = _short_id(node.strip())
            return _redact_obj({"node": key, "min_grade": mg, "conflicts": _extract_conflicts(key)})

        counts: Counter[str] = Counter()
        examples: list[dict[str, Any]] = []
        for row in self.rows:
            if not self._row_visible(row, mg):
                continue
            disputed = [p for p in (row.get("disputed") or []) if not pred_flt or p == pred_flt]
            for p in disputed:
                counts[p] += 1
            if disputed and len(examples) < lim:
                confs = _extract_conflicts(row["id"])
                if confs:
                    examples.append({
                        "node": row["id"],
                        "victim": row.get("victim") if row.get("named") else _anon_label(row),
                        "conflicts": confs,
                    })
        return _redact_obj({
            "min_grade": mg,
            "summary": [{"predicate": p, "entities_with_disagreement": c} for p, c in counts.most_common()],
            "examples": examples,
        })

    def get_schema(self, topic: str | None = None) -> dict[str, Any]:
        return _redact_obj(tools.schema_summary(topic))

    def query_sparql(self, query: str, max_rows: int = 100) -> dict[str, Any]:
        if self.sparql_execute is None:
            raise ValueError("SPARQL fallback is not configured on this DatasetAdapter; pass --sparql-fallback or use --endpoint.")
        return _redact_obj(tools.run_sparql(self.sparql_execute, query, max_rows=max(1, min(500, int(max_rows)))))


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return None if _is_hidden_net(obj) else obj
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


def _to_iri(node: str) -> str:
    s = node.strip()
    if s.startswith(("http://", "https://")):
        return s
    if s.startswith(_VOCAB_PREFIXES):
        return ns.VOCAB + s
    return ns.ID + s


def _allowed_grade_iris(min_grade: str) -> str:
    return ", ".join(f"grade:{g}" for g in GRADE_ORDER[: GRADE_ORDER.index(min_grade) + 1])


def _qlever_filter_clauses(filters: dict[str, Any]) -> tuple[list[str], int | None, int | None]:
    unknown = sorted(set(filters.keys()) - _QLEVER_FILTER_KEYS)
    if unknown:
        raise ValueError(f"unsupported filter key(s) for live graph backend: {unknown}; allowed: {sorted(_QLEVER_FILTER_KEYS)}")
    from_year = int(filters["from_year"]) if filters.get("from_year") not in (None, "", []) else None
    to_year = int(filters["to_year"]) if filters.get("to_year") not in (None, "", []) else None
    clauses: list[str] = []
    if filters.get("sector") not in (None, "", []):
        sec = filters["sector"]
        vals = sec if isinstance(sec, list) else [sec]
        slugs = [f"<{ns.vocab('sector', tools._vocab_slug(str(v), 'sector'))}>" for v in vals]
        clauses.append(f"?a cy:victim ?_fs_v . ?_fs_v cy:sector ?_fs . FILTER (?_fs IN ({', '.join(slugs)}))")
    if filters.get("country") not in (None, "", []):
        cc = filters["country"]
        vals = cc if isinstance(cc, list) else [cc]
        codes = []
        for v in vals:
            code = str(v).strip().upper()
            if not re.fullmatch(r"[A-Z]{2,3}", code):
                raise ValueError(f"invalid country code {v!r}")
            codes.append(f'"{tools._esc(code)}"')
        clauses.append(f"?a cy:victim ?_fc_v . ?_fc_v cy:country ?_fc . FILTER (?_fc IN ({', '.join(codes)}))")
    if filters.get("group") not in (None, "", []):
        grp = filters["group"]
        vals = grp if isinstance(grp, list) else [grp]
        g_iris = [f"<{tools._check_iri(_to_iri(str(v)), 'group')}>" for v in vals]
        clauses.append(f"?a cy:attackedBy ?_fg . FILTER (?_fg IN ({', '.join(g_iris)}))")
    return clauses, from_year, to_year


class QleverAdapter:
    """Read-only MCP backend backed by an injected SPARQL Execute callable (zero rdflib)."""

    def __init__(self, execute: tools.Execute) -> None:
        self.execute = execute
        self.meta: dict[str, Any] = {"backend": "qlever", "grades": list(GRADE_ORDER)}

    def search_entities(self, query: str, type_: str | None = None, min_grade: str = DEFAULT_MIN_GRADE, limit: int = 15) -> dict[str, Any]:
        mg = _norm_grade(min_grade)
        lim = max(1, min(100, int(limit)))
        res = tools.search(self.execute, query, type_=type_, top=lim)
        return {"query": query, "min_grade": mg, "results": _redact_obj(res)}

    def get_entity_dossier(self, node: str, min_grade: str = DEFAULT_MIN_GRADE) -> dict[str, Any]:
        mg = _norm_grade(min_grade)
        res = dict(tools.neighbours(self.execute, _to_iri(node), top=25))
        kept_facts: list[dict[str, Any]] = []
        for fact in res.get("facts") or []:
            claims = [c for c in (fact.get("claims") or []) if _grade_allowed(c.get("grade"), mg)]
            if not claims:
                continue
            best = min(
                (c["grade"] for c in claims if c.get("grade") in GRADE_ORDER),
                key=GRADE_ORDER.index,
                default=None,
            )
            if not _grade_allowed(best, mg):
                continue
            f2 = dict(fact)
            f2["claims"] = claims
            f2["best_grade"] = best
            kept_facts.append(f2)
        res["facts"] = kept_facts
        res["shown"] = len(kept_facts)
        res["min_grade"] = mg
        return _redact_obj(res)

    def find_paths(
        self,
        source: str,
        target: str,
        max_hops: int = 4,
        max_paths: int = 5,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]:
        mg = _norm_grade(min_grade)
        res = dict(tools.connect(self.execute, _to_iri(source), _to_iri(target), max_hops=max_hops, max_paths=max_paths))
        kept_paths: list[dict[str, Any]] = []
        for p in res.get("paths") or []:
            if not _grade_allowed(p.get("weakest_grade"), mg):
                continue
            steps = p.get("steps") or []
            intermediates = [st["to"] for st in steps[:-1]] if len(steps) > 1 else []
            if any(DatasetAdapter._is_hub(_short_id(mid)) for mid in intermediates):
                continue
            kept_paths.append(p)
        res["paths"] = kept_paths
        res["hops"] = min((len(p.get("steps") or []) for p in kept_paths), default=0)
        res["min_grade"] = mg
        return _redact_obj(res)

    def aggregate_attacks(
        self,
        group_by: str = "sector",
        min_grade: str = DEFAULT_MIN_GRADE,
        filters: dict[str, Any] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        valid_dims = ("country", "month", "sector", "group", "vuln", "mitigation", "group_x_sector")
        if group_by not in valid_dims:
            raise ValueError(f"unsupported group_by {group_by!r} for live graph backend")
        mg = _norm_grade(min_grade)
        lim = max(1, min(100, int(limit)))
        flt = filters or {}
        if not isinstance(flt, dict):
            raise ValueError("filters must be a JSON object")
        flt_clauses, from_year, to_year = _qlever_filter_clauses(flt)
        flt_sql = "\n  ".join(flt_clauses)
        yrs_sql = tools._years(from_year, to_year, "?date")
        grade_sql = tools._grade_filter(mg)
        date_sql = tools._attack_date("?a", "?date")

        suggested_map = {
            "country": ["map", "bars", "table"],
            "month": ["trend", "table"],
            "group_x_sector": ["matrix", "table"],
        }
        views = suggested_map.get(group_by, ["bars", "table"])

        if group_by == "month":
            query = tools.PREFIXES + f"""SELECT ?key (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
  BIND (SUBSTR(STR(?date), 1, 7) AS ?key)
}} GROUP BY ?key ORDER BY ?key LIMIT {lim}"""
        elif group_by == "country":
            query = tools.PREFIXES + f"""SELECT ?key (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  ?a cy:victim ?v . ?v cy:country ?key .
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?key ORDER BY DESC(?count) LIMIT {lim}"""
        elif group_by == "sector":
            query = tools.PREFIXES + f"""SELECT ?key (SAMPLE(?lbl) AS ?label) (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  ?a cy:victim ?v . ?v cy:sector ?key .
  OPTIONAL {{ ?key skos:prefLabel ?lbl }}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?key ORDER BY DESC(?count) LIMIT {lim}"""
        elif group_by == "group":
            query = tools.PREFIXES + f"""SELECT ?key (SAMPLE(?lbl) AS ?label) (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  ?a cy:attackedBy ?key .
  OPTIONAL {{ ?key rdfs:label ?lbl }}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?key ORDER BY DESC(?count) LIMIT {lim}"""
        elif group_by == "vuln":
            ok_grades = _allowed_grade_iris(mg)
            query = tools.PREFIXES + f"""SELECT ?key (SAMPLE(?cve) AS ?label) (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  GRAPH ?ec {{ ?a cy:exploits ?key }}
  ?ec cy:evidenceGrade ?eg . FILTER (?eg IN ({ok_grades}))
  OPTIONAL {{ ?key cy:cveId ?cve }}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?key ORDER BY DESC(?count) LIMIT {lim}"""
        elif group_by == "mitigation":
            query = tools.PREFIXES + f"""SELECT ?key (SAMPLE(?lbl) AS ?label) (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  {{ ?a cy:usedTechnique ?tech }} UNION {{ ?a cy:attackedBy ?_mg . ?_mg cy:usesTechnique ?tech }}
  ?key a cy:Mitigation ; cy:mitigates ?tech .
  OPTIONAL {{ ?key rdfs:label ?lbl }}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?key ORDER BY DESC(?count) LIMIT {lim}"""
        else:  # group_x_sector
            query = tools.PREFIXES + f"""SELECT ?group (SAMPLE(?gn) AS ?group_label) ?sector (SAMPLE(?sn) AS ?sector_label) (COUNT(DISTINCT ?a) AS ?count) WHERE {{
  {date_sql}
  ?a cy:attackedBy ?group ; cy:victim ?v . ?v cy:sector ?sector .
  OPTIONAL {{ ?group rdfs:label ?gn }}
  OPTIONAL {{ ?sector skos:prefLabel ?sn }}
  {yrs_sql}
  {flt_sql}
  {grade_sql}
}} GROUP BY ?group ?sector ORDER BY DESC(?count) LIMIT {lim}"""

        rows = self.execute(query)
        return {
            "group_by": group_by,
            "min_grade": mg,
            "suggested_views": views,
            "buckets": _redact_obj(rows),
        }

    def inspect_conflicts(
        self,
        node: str | None = None,
        predicate: str | None = None,
        limit: int = 20,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]:
        mg = _norm_grade(min_grade)
        n_iri = _to_iri(node) if node else None
        res = dict(tools.conflicts(self.execute, node=n_iri, predicate=predicate, limit=limit))
        res["min_grade"] = mg
        if n_iri:
            kept_confs = []
            for conf in res.get("conflicts") or []:
                vals = []
                for v in conf.get("values") or []:
                    cl = [c for c in (v.get("claims") or []) if _grade_allowed(c.get("grade"), mg)]
                    if cl:
                        v2 = dict(v)
                        v2["claims"] = cl
                        v2["best_grade"] = cl[0].get("grade")
                        vals.append(v2)
                if len(vals) >= 2:
                    c2 = dict(conf)
                    c2["values"] = vals
                    c2["distinct_values"] = len(vals)
                    kept_confs.append(c2)
            res["conflicts"] = kept_confs
        else:
            kept_ex = []
            for ex in res.get("examples") or []:
                ex2 = dict(ex)
                v = ex2.get("victim")
                if not isinstance(v, str) or not v.strip() or _is_hidden_net(v):
                    ex2["victim"] = None
                vals = []
                for ve in ex2.get("values") or []:
                    cl = [c for c in (ve.get("claims") or []) if _grade_allowed(c.get("grade"), mg)]
                    if cl:
                        ve2 = dict(ve)
                        ve2["claims"] = cl
                        ve2["best_grade"] = cl[0].get("grade")
                        vals.append(ve2)
                if vals and len(vals) < 2 and "values" in ex2:
                    continue
                if "values" in ex2:
                    ex2["values"] = vals
                    ex2["distinct_values"] = len(vals)
                kept_ex.append(ex2)
            res["examples"] = kept_ex
        return _redact_obj(res)

    def get_schema(self, topic: str | None = None) -> dict[str, Any]:
        return _redact_obj(tools.schema_summary(topic))

    def query_sparql(self, query: str, max_rows: int = 100) -> dict[str, Any]:
        return _redact_obj(tools.run_sparql(self.execute, query, max_rows=max(1, min(500, int(max_rows)))))


class MCPServer:
    """Stateless JSON-RPC 2.0 dispatcher for the read-only cyberattacks-kg MCP Endpoint."""

    def __init__(self, backend: Any = None) -> None:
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


def main(argv: list[str] | None = None) -> int:
    """CLI entry point (`cyberkg-mcp`) over published dataset views or a live SPARQL endpoint."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(prog="cyberkg-mcp", description="Read-only MCP stdio server for cyberattacks-kg.")
    parser.add_argument("--data-dir", help="Path to published dataset view directory (attacks.json, entities.json, meta.json, claims/).")
    parser.add_argument("--endpoint", help="Live QLever/SPARQL endpoint URL.")
    parser.add_argument("--sparql-fallback", help="Optional SPARQL endpoint URL used for query_sparql when running with --data-dir.")
    args = parser.parse_args(argv)

    if args.data_dir:
        fallback_exec = None
        if args.sparql_fallback:
            from .checks import sparql_endpoint
            fb_url = args.sparql_fallback
            fallback_exec = lambda q: sparql_endpoint(fb_url, q)
        backend: Any = DatasetAdapter(args.data_dir, sparql_execute=fallback_exec)
    elif args.endpoint:
        from .checks import sparql_endpoint
        ep_url = args.endpoint
        backend = QleverAdapter(lambda q: sparql_endpoint(ep_url, q))
    else:
        parser.error("provide either --data-dir or --endpoint")
        return 2

    serve_stdio(MCPServer(backend), stdin=sys.stdin, stdout=sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
