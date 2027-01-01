"""Zero-rdflib read-only backend adapters and protocol seam for the MCP Endpoint.

Defines the shared `GraphBackend` protocol alongside `DatasetAdapter` (published
columnar dataset views) and `QleverAdapter` (live SPARQL endpoint), keeping the
MCP protocol/stdio layer cleanly separated from backend storage details (ADR 0049).
"""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from . import ns, tools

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


@runtime_checkable
class GraphBackend(Protocol):
    """Shared read-only backend protocol consumed by MCPServer."""

    meta: dict[str, Any]

    def search_entities(
        self,
        query: str,
        type_: str | None = None,
        min_grade: str = DEFAULT_MIN_GRADE,
        limit: int = 15,
    ) -> dict[str, Any]: ...

    def get_entity_dossier(
        self,
        node: str,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]: ...

    def find_paths(
        self,
        source: str,
        target: str,
        max_hops: int = 4,
        max_paths: int = 5,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]: ...

    def aggregate_attacks(
        self,
        group_by: str = "sector",
        min_grade: str = DEFAULT_MIN_GRADE,
        filters: dict[str, Any] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]: ...

    def inspect_conflicts(
        self,
        node: str | None = None,
        predicate: str | None = None,
        limit: int = 20,
        min_grade: str = DEFAULT_MIN_GRADE,
    ) -> dict[str, Any]: ...

    def get_schema(self, topic: str | None = None) -> dict[str, Any]: ...

    def query_sparql(self, query: str, max_rows: int = 100) -> dict[str, Any]: ...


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


def _decode_columnar(attacks: dict[str, Any]) -> list[dict[str, Any]]:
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


_MAX_JSON_BYTES = 50 * 1024 * 1024
_HF_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_HF_REV_RE = re.compile(r"[A-Za-z0-9_./-]+")


def _default_fetch_json(url: str, *, max_bytes: int = _MAX_JSON_BYTES) -> Any:
    """Fetch JSON over HTTPS with a 30s timeout and size cap; return None on HTTP 404."""
    req = urllib.request.Request(url, headers={"User-Agent": "cyberkg-mcp/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"remote JSON response from {url!r} exceeds {max_bytes} byte limit")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


class DatasetAdapter:
    """Read-only MCP backend over local or remote published columnar dataset views (zero rdflib)."""

    def __init__(
        self,
        data_dir: str | Path,
        sparql_execute: tools.Execute | None = None,
        *,
        fetch_json: Callable[[str], Any] | None = None,
    ) -> None:
        self.sparql_execute = sparql_execute
        self._fetch_json = fetch_json or _default_fetch_json
        self._lock = threading.RLock()
        self._json_cache: dict[str, dict[str, Any] | None] = {}
        self._shard_cache: dict[str, dict[str, Any] | None] = {}
        self._entity_claims: dict[str, Any] | None | bool = False
        self._meta: dict[str, Any] | None = None
        self._entities: dict[str, Any] | None = None
        self._attacks_loaded = False
        self._dict_labels: dict[str, dict[str, Any]] = {}
        self._rows: list[dict[str, Any]] = []
        self._rows_by_id: dict[str, dict[str, Any]] = {}

        if isinstance(data_dir, str) and data_dir.startswith(("https://", "http://")):
            self.base_url: str | None = data_dir.rstrip("/")
            self.data_dir: Path | None = None
        else:
            self.base_url = None
            self.data_dir = Path(data_dir)
            self._meta = json.loads((self.data_dir / "meta.json").read_text(encoding="utf-8"))
            attacks_doc = json.loads((self.data_dir / "attacks.json").read_text(encoding="utf-8"))
            self._set_attacks(attacks_doc)
            self._entities = json.loads((self.data_dir / "entities.json").read_text(encoding="utf-8"))

    @classmethod
    def from_hf_dataset(
        cls,
        repo_id: str,
        revision: str = "main",
        *,
        fetch_json: Callable[[str], Any] | None = None,
        sparql_execute: tools.Execute | None = None,
    ) -> DatasetAdapter:
        """Create a streaming DatasetAdapter pointing at a Hugging Face dataset's views/."""
        repo = repo_id.strip("/")
        rev = revision.strip("/")
        if not _HF_REPO_RE.fullmatch(repo) or ".." in repo:
            raise ValueError(f"invalid Hugging Face dataset repo_id: {repo_id!r}")
        if not rev or not _HF_REV_RE.fullmatch(rev) or ".." in rev:
            raise ValueError(f"invalid Hugging Face dataset revision: {revision!r}")
        base_url = f"https://huggingface.co/datasets/{repo}/resolve/{rev}/views"
        return cls(base_url, sparql_execute=sparql_execute, fetch_json=fetch_json)

    def _set_attacks(self, attacks_doc: dict[str, Any]) -> None:
        self._dict_labels = attacks_doc.get("dict") or {}
        self._rows = _decode_columnar(attacks_doc)
        self._rows_by_id = {r["id"]: r for r in self._rows if r.get("id")}
        self._attacks_loaded = True

    def _load_json(self, rel_path: str) -> dict[str, Any] | None:
        if self.base_url is not None:
            url = f"{self.base_url}/{rel_path.lstrip('/')}"
            with self._lock:
                if url not in self._json_cache:
                    try:
                        doc = self._fetch_json(url)
                    except urllib.error.HTTPError as exc:
                        if exc.code == 404:
                            doc = None
                        else:
                            raise
                    self._json_cache[url] = doc if isinstance(doc, dict) else None
                return self._json_cache[url]
        assert self.data_dir is not None
        path = self.data_dir / rel_path
        with self._lock:
            key = str(path)
            if key not in self._json_cache:
                doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
                self._json_cache[key] = doc if isinstance(doc, dict) else None
            return self._json_cache[key]

    @property
    def meta(self) -> dict[str, Any]:
        with self._lock:
            if self._meta is None:
                doc = self._load_json("meta.json")
                self._meta = doc if isinstance(doc, dict) else {}
            return self._meta

    @property
    def entities(self) -> dict[str, Any]:
        with self._lock:
            if self._entities is None:
                doc = self._load_json("entities.json")
                self._entities = doc if isinstance(doc, dict) else {}
            return self._entities

    def _ensure_attacks(self) -> None:
        if not self._attacks_loaded:
            with self._lock:
                if not self._attacks_loaded:
                    doc = self._load_json("attacks.json")
                    self._set_attacks(doc if isinstance(doc, dict) else {"n": 0, "columns": {}})

    @property
    def dict_labels(self) -> dict[str, dict[str, Any]]:
        self._ensure_attacks()
        return self._dict_labels

    @property
    def rows(self) -> list[dict[str, Any]]:
        self._ensure_attacks()
        return self._rows

    @property
    def rows_by_id(self) -> dict[str, dict[str, Any]]:
        self._ensure_attacks()
        return self._rows_by_id

    def _load_attack_claims(
        self,
        attack_id: str,
        *,
        hide_victim: bool = False,
        min_grade: str | None = None,
    ) -> list[dict[str, Any]]:
        shards = int(self.meta.get("claim_shards") or 64)
        sh = _claim_shard(attack_id, shards)
        with self._lock:
            if sh not in self._shard_cache:
                self._shard_cache[sh] = self._load_json(f"claims/{sh}.json")
            shard = self._shard_cache[sh]
        if not shard:
            return []
        sources = shard.get("sources") or {}
        items = (shard.get("attacks") or {}).get(attack_id) or []
        if min_grade is not None:
            items = [c for c in items if _grade_allowed(c.get("g"), min_grade)]
        return [_sanitize_claim(c, sources, hide_victim=hide_victim) for c in items]

    def _load_entity_claims(self, entity_id: str, *, min_grade: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if self._entity_claims is False:
                self._entity_claims = self._load_json("claims/entities.json")
            ent_claims = self._entity_claims
        if not isinstance(ent_claims, dict):
            return []
        sources = ent_claims.get("sources") or {}
        items = (ent_claims.get("entities") or {}).get(entity_id) or []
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
