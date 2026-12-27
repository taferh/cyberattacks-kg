"""Time the whole-graph checks and the setup 3 tools on a QLever index (ADR 0020's 1M-claim test).

    python bench/qlever_bench.py --endpoint http://localhost:7001 --token TOKEN --out docs/bench/qlever-1m.json

Each query runs once with an empty cache (cold) and three times after (warm); times are wall-clock in
the client, including HTTP and JSON decoding, and QLever's own query time is recorded alongside.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cyberkg import checks, tools  # noqa: E402
from cyberkg.checks import PREFIXES  # noqa: E402


class Client:
    def __init__(self, endpoint: str, token: str | None):
        self.endpoint, self.token = endpoint, token
        self.last_server_ms = 0
        self.server_ms_total = 0

    def clear(self) -> None:
        if self.token:
            urllib.request.urlopen(f"{self.endpoint}?cmd=clear-cache&access-token={self.token}").read()

    def __call__(self, query: str) -> list[dict[str, str]]:
        data = urllib.parse.urlencode({"query": query}).encode()
        req = urllib.request.Request(self.endpoint, data=data, headers={
            "Accept": "application/sparql-results+json", "Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=600) as r:
            res = json.load(r)
        self.last_server_ms = int(res.get("meta", {}).get("query-time-ms", 0))
        self.server_ms_total += self.last_server_ms
        return [{k: v["value"] for k, v in b.items()} for b in res["results"]["bindings"]]


def timed(client: Client, fn, warm_runs: int = 3) -> dict:
    client.clear()
    client.server_ms_total = 0
    t = time.perf_counter()
    result = fn()
    cold = (time.perf_counter() - t) * 1000
    cold_server = client.server_ms_total
    warm = []
    for _ in range(warm_runs):
        t = time.perf_counter()
        fn()
        warm.append((time.perf_counter() - t) * 1000)
    size = len(result) if hasattr(result, "__len__") else None
    return {"cold_ms": round(cold), "cold_server_ms": cold_server, "warm_ms": round(statistics.median(warm)),
            "rows": size, "result": result}


def pick(client: Client) -> dict:
    """Choose realistic arguments from the data: the busiest and a median group, a busy organisation, etc."""
    q = lambda s: client(PREFIXES + s)
    groups = q("""SELECT ?g ?label (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a cy:attackedBy ?g . ?g rdfs:label ?label }
                  GROUP BY ?g ?label ORDER BY DESC(?n)""")
    org = q("""SELECT ?o ?name (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a cy:victim ?o . ?o cy:nameMentioned ?name }
               GROUP BY ?o ?name ORDER BY DESC(?n) LIMIT 1""")[0]
    tech = q("""SELECT ?t (COUNT(DISTINCT ?a) AS ?n) WHERE { ?a cy:usedTechnique ?t } GROUP BY ?t ORDER BY DESC(?n) LIMIT 1""")[0]
    return {"top_group": groups[0], "median_group": groups[len(groups) // 2], "org": org, "technique": tech}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="http://localhost:7001")
    ap.add_argument("--token")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    c = Client(a.endpoint, a.token)
    args = pick(c)
    top, med, org, tech = args["top_group"], args["median_group"], args["org"], args["technique"]
    first_word = org["name"].split()[0]
    print(f"top group {top['label']} ({top['n']} attacks), median group {med['label']} ({med['n']}), "
          f"organisation {org['name']} ({org['n']}), search word {first_word!r}")

    report = {"arguments": args, "checks": {}, "tools": {}}

    for check in checks.CHECKS:
        r = timed(c, lambda check=check: c(PREFIXES + check.query + "\nLIMIT 20"), warm_runs=1)
        r["violations"] = r.pop("rows")
        r.pop("result")
        report["checks"][check.name] = r
        print(f"check {check.name:16} cold {r['cold_ms']:6} ms  warm {r['warm_ms']:5} ms  violations {r['violations']}")

    cases = {
        "search: group name": lambda: tools.search(c, top["label"]),
        "search: organisation word": lambda: tools.search(c, first_word),
        "search: two words, typed": lambda: tools.search(c, f"{first_word} health", "Organisation"),
        "neighbours: organisation": lambda: tools.neighbours(c, org["o"]),
        "neighbours: median group, type Attack": lambda: tools.neighbours(c, med["g"], "Attack"),
        "neighbours: top group, type Attack": lambda: tools.neighbours(c, top["g"], "Attack"),
        "neighbours: top group, type Attack, query 'clinic'": lambda: tools.neighbours(c, top["g"], "Attack", "clinic"),
        "neighbours: top group, all": lambda: tools.neighbours(c, top["g"]),
        "neighbours: technique, type Attack": lambda: tools.neighbours(c, tech["t"], "Attack"),
        "count: attacks_per_year": lambda: tools.count(c, "attacks_per_year"),
        "count: attacks_per_year, confirmed or attributed": lambda: tools.count(c, "attacks_per_year", min_grade="attributed"),
        "count: attacks_per_sector 2024": lambda: tools.count(c, "attacks_per_sector", from_year=2024, to_year=2024),
        "count: top_groups in healthcare": lambda: tools.count(c, "top_groups", sector="healthcare"),
        "count: group_techniques (top group)": lambda: tools.count(c, "group_techniques", group=top["g"]),
        "count: attacks_per_type": lambda: tools.count(c, "attacks_per_type"),
        "count: attacks_per_country 2023-2025": lambda: tools.count(c, "attacks_per_country", from_year=2023, to_year=2025),
        "count: vulnerability_attacks": lambda: tools.count(c, "vulnerability_attacks"),
    }
    for name, fn in cases.items():
        r = timed(c, fn)
        res = r.pop("result")
        if isinstance(res, dict):  # neighbours
            r["rows"] = res["shown"]
            res = res["facts"]
        r["sample"] = res[:2]
        report["tools"][name] = r
        print(f"{name:52} cold {r['cold_ms']:6} ms (server {r['cold_server_ms']:5})  warm {r['warm_ms']:5} ms  rows {r['rows']}")

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(report, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
