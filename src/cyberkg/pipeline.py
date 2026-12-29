"""One pipeline run, from sources to the public graph (ADR 0030: the weekly run and the backfill).

    python -m cyberkg run --work data --from 2026-12-12 --to 2026-12-19 [--config pipeline.json]

Folders under --work (private unless marked public):

    raw/structured/    downloaded structured sources, as published
    raw/candidates/    GDELT candidates per run (JSON lines)
    raw/articles/      fetched article texts (gzipped JSON lines; never published, ADR 0023)
    rdf/               the source of truth: N-Triples 1.2, one file per source and run
    review/            the merge review queue (ADR 0011)
    build/             derived and rebuilt every run: rename map, merges, inferred facts, N-Quads, indexes
    public/            the publication-filtered graph and logos (public)

Steps: structured → discover → triage → fetch → extract → merge → load → infer → load → check →
publish → logos → load public. Each step writes its counts into build/run-report.json.
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
import time
import urllib.request
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import checks, clean_news, discover, extract, feeds, fetch, infer, logos, merge, publish, triage
from .converters import CONVERTERS
from .rdf12 import to_nquads, write_ntriples12
from .validate import ontology_nquads, sample_lines, validate

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_CONFIG = {
    "structured": [
        {"converter": "kev", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
         "mirror": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
        {"converter": "attack-stix",
         "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"},
        {"converter": "misp-threat-actor",
         "url": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"},
        {"converter": "misp-ransomware",
         "url": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json"},
        # leak-site listings since 2020 from yearly archives (feeds.ransomware_live_years; past years cached)
        {"converter": "leaksite", "tracker": "ransomware.live", "fetch": "ransomware-live-years",
         "tracker_url": "https://www.ransomware.live/"},
        # HIPAA breach reports, hacking incidents only (feeds.hhs_breaches)
        {"converter": "hhs-breach", "fetch": "hhs-ocr"},
        # ransomware.live's free API: group profiles and press-reported attacks (ADR 0036)
        {"converter": "rlive-groups", "fetch": "ransomware-live-groups"},
        {"converter": "rlive-press", "fetch": "ransomware-live-press"},
        # AI, LLM and agent security incident datasets (ADR 0044)
        {"converter": "orca-ai",
         "url": "https://raw.githubusercontent.com/Continuum-AI-Corp/Orca-AI-Incident-Archive/main/dist/incidents.json"},
        {"converter": "ai-agent-incidents",
         "url": "https://basitalisandhu.github.io/ai-agent-incidents/incidents.json"},
        # Academic non-commercial backbone datasets (ADR 0023, ADR 0043)
        {"converter": "eurepoc", "fetch": "eurepoc"},
        {"converter": "cissm", "fetch": "cissm"},
        # for the CVEs named by the sources above (and earlier news): CVE records, EPSS scores and OSV packages (ADR 0036, ADR 0047)
        {"converter": "cvelist", "fetch": "cve-list"},
        {"converter": "epss", "fetch": "epss"},
        {"converter": "osv", "fetch": "osv"},
    ],
    "translation": True,
    "fetch_workers": 16,
    "extract_workers": 16,  # calls in flight; a slow provider is the limit, not the CPU
    "triage_workers": 8,
    "per_story": 2,  # articles read per story; other copies of the same story are skipped (ADR 0040)
    "logo_budget": 5000,  # new domains looked up per run (ADR 0035); the rest in later runs
    # time budget (ADR 0039): with a deadline (config "deadline" or CYBERKG_DEADLINE, Unix seconds), fetching and
    # extraction stop this many minutes before it, so loading, rules, checks and publishing still fit; what is
    # left waits in raw/pending/ for the next run
    "reserve_minutes": 90,
    "logo_reserve_minutes": 10,
    "index_timeout_minutes": 30,  # a QLever index build or server start that takes longer fails the run
    "server_wait_seconds": 180,
    "qlever_port_full": 7001,
    "qlever_port_public": 7002,
}


def _ransomware_live(run: "Run", spec: dict, name: str):
    return feeds.ransomware_live_years(run.p(f"raw/structured/{name}"), url=spec.get("url", feeds.RANSOMWARE_LIVE))


def _hhs(run: "Run", spec: dict, name: str):
    return feeds.hhs_breaches(spec.get("url", feeds.HHS_FRONT))


def _rl_groups(run: "Run", spec: dict, name: str):
    return feeds.ransomware_live_groups(url=spec.get("url", feeds.RANSOMWARE_LIVE_GROUPS))


def _rl_press(run: "Run", spec: dict, name: str):
    return feeds.ransomware_live_press(run.p(f"raw/structured/{name}-kept.json"), url=spec.get("url", feeds.RANSOMWARE_LIVE_PRESS))


def _graph_cves(run: "Run") -> set[str]:
    return feeds.cves_in([f for f in run.rdf_files() if f.stem not in ("cvelist", "epss", "osv")])


def _cve_list(run: "Run", spec: dict, name: str):
    return feeds.cve_records(_graph_cves(run), run.p(f"raw/structured/{name}"), url=spec.get("url", feeds.CVE_LIST))


def _epss(run: "Run", spec: dict, name: str):
    return feeds.epss_scores(_graph_cves(run), url=spec.get("url", feeds.EPSS_API))


def _osv(run: "Run", spec: dict, name: str):
    return feeds.osv_advisories(_graph_cves(run), run.p(f"raw/structured/{name}"))


def _eurepoc(run: "Run", spec: dict, name: str):
    return feeds.eurepoc_global(url=spec.get("url", feeds.EUREPOC_ZENODO))


def _cissm(run: "Run", spec: dict, name: str):
    return feeds.cissm_events(url=spec.get("url", feeds.CISSM_XLSX))


FETCHERS = {"ransomware-live-years": _ransomware_live, "hhs-ocr": _hhs, "ransomware-live-groups": _rl_groups,
            "ransomware-live-press": _rl_press, "cve-list": _cve_list, "epss": _epss, "osv": _osv,
            "eurepoc": _eurepoc, "cissm": _cissm}


class Run:
    def __init__(self, work: Path, start: datetime, end: datetime, config: dict | None = None,
                 llm: Callable | None = None, triage_llm: Callable | None = None, log: Callable[[str], None] = print):
        self.work, self.start, self.end = work, start, end
        self.config = {**DEFAULT_CONFIG, **(config or {})}
        for env_key, cfg_key in (("CYBERKG_EXTRACT_WORKERS", "extract_workers"),
                                 ("CYBERKG_TRIAGE_WORKERS", "triage_workers")):
            if os.environ.get(env_key):
                self.config[cfg_key] = int(os.environ[env_key])
        if os.environ.get("CYBERKG_SKIP_NEWS", "").lower() in ("1", "true", "yes"):
            self.config["skip_news"] = True
        if os.environ.get("CYBERKG_REUSE_NEWS", "").lower() in ("0", "false", "no"):
            self.config["reuse_news"] = False
        if llm is None and self.config.get("replay_answers"):
            llm = Replay(self.config["replay_answers"])
        self.llm = llm or extract.LLM()
        self.triage_llm = triage_llm or self.llm
        self.tag = f"{start:%Y%m%d%H%M}-{end:%Y%m%d%H%M}"
        self.report: dict = {"run": self.tag, "started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "steps": {}}
        self.log = log
        deadline = self.config.get("deadline") or os.environ.get("CYBERKG_DEADLINE")
        self.deadline = float(deadline) if deadline else None
        for d in ("raw/structured", "raw/candidates", "raw/articles", "raw/pending", "rdf", "review", "build", "public"):
            (work / d).mkdir(parents=True, exist_ok=True)

    def p(self, rel: str) -> Path:
        return self.work / rel

    def late(self, reserve_key: str = "reserve_minutes") -> bool:
        """Past the point where this stage must stop to leave time for the rest of the run."""
        return self.deadline is not None and time.time() > self.deadline - 60 * float(self.config[reserve_key])

    def progress(self, name: str, done: int, total: int, t0: float, every: int) -> None:
        if done % every and done != total:
            return
        rate = done / max(time.time() - t0, 1e-6)
        eta = f", about {round((total - done) / rate / 60)} min to go" if rate and done < total else ""
        self.log(f"[{name}] {done}/{total}{eta}")

    def pending(self, kind: str) -> list:
        """Work an earlier run left for this one (raw/pending/), taken over: the files are removed here and from
        the private dataset at the next push."""
        out = []
        for f in sorted(self.p("raw/pending").glob(f"{kind}-*")):
            if kind == "articles":
                out.extend(fetch.read_articles(str(f)))
            else:
                out.extend(json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.strip())
            f.unlink()
        return out

    def step(self, name: str, result: dict, t0: float) -> None:
        result = {**result, "seconds": round(time.time() - t0, 1)}
        self.report["steps"][name] = result
        self.log(f"[{name}] {result}")
        self.p("build/run-report.json").write_text(json.dumps(self.report, indent=1, default=str))

    def rdf_files(self) -> list[Path]:
        return sorted(self.p("rdf").glob("*.nt"))

    def lines(self, extra: list[Path] = ()) -> Callable:
        files = [*self.rdf_files(), *extra]

        def open_lines():
            for f in files:
                with open(f, encoding="utf-8") as fh:
                    yield from fh
        return open_lines

    # ---------------------------------------------------------------- steps

    def structured(self, inputs: list[dict] | None = None) -> None:
        t0, out = time.time(), {}
        for spec in inputs if inputs is not None else self.config["structured"]:
            name = spec.get("tracker") or spec["converter"]
            raw = self.p(f"raw/structured/{name}.json")
            fetched = None
            if spec.get("path"):
                shutil.copyfile(spec["path"], raw)
            elif spec.get("fetch"):
                try:
                    records, fetched = FETCHERS[spec["fetch"]](self, spec, name)
                except Exception as e:
                    out[name] = f"download failed: {type(e).__name__}: {e}"
                    continue
                if not records:
                    out[name] = {"download failed": fetched}
                    continue
                raw.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
            else:
                err = None
                for url in (spec["url"], spec.get("mirror")):  # the publisher's file first, then its own mirror
                    if not url:
                        continue
                    try:
                        req = urllib.request.Request(url, headers={"User-Agent": fetch.USER_AGENT})
                        with urllib.request.urlopen(req, timeout=120) as r:
                            raw.write_bytes(r.read())
                        err = None
                        break
                    except Exception as e:
                        err = e
                if err is not None:
                    out[name] = f"download failed: {err}"
                    continue
            kwargs = {"retrieved": datetime.now(timezone.utc).date().isoformat()}
            if spec["converter"] == "leaksite":
                kwargs.update(tracker=spec.get("tracker", "tracker"), tracker_url=spec.get("tracker_url"))
            batch = CONVERTERS[spec["converter"]](json.loads(raw.read_text(encoding="utf-8")), **kwargs)
            lines = _batch_lines(batch)
            if len(batch.claims) > 5000:  # large reference datasets: SHACL on a sample (ADR 0031)
                lines = sample_lines(lambda: iter(lines), subjects=300)
            ok, report = validate(lines)
            if not ok:
                out[name] = "SHACL failed; not loaded: " + report[:500]
                continue
            with _atomic(self.p(f"rdf/{name}.nt")) as f:
                write_ntriples12(batch, f)
            out[name] = {"claims": len(batch.claims), "statements": len(batch.statements),
                         **(getattr(batch, "stats", None) or {}), **({"download": fetched} if fetched else {})}
        self.step("structured", out, t0)

    def discover(self) -> list[dict]:
        t0 = time.time()
        cands = discover.discover(self.start, self.end, translation=self.config["translation"])
        path = self.p(f"raw/candidates/{self.tag}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            discover.write_jsonl(cands, f)
        self.step("discover", {"candidates": len(cands), "by title": sum(c.title_match for c in cands)}, t0)
        return [asdict(c) for c in cands]

    def stories(self, cands: list[dict]) -> list[dict]:
        """Keep the strongest few articles of each story (config "per_story"; ADR 0040)."""
        t0 = time.time()
        if not self.config.get("per_story"):
            return cands
        kept, dropped = discover.same_story(cands, keep=int(self.config["per_story"]))
        self.step("stories", {"in": len(cands), "kept": len(kept), "same story, not read": dropped}, t0)
        return kept

    def triage(self, cands: list[dict]) -> list[dict]:
        t0 = time.time()
        keep = triage.triage([c["title"] or c["url"] for c in cands], self.triage_llm,
                             workers=self.config["triage_workers"], log=self.log)
        kept = [c for c, k in zip(cands, keep) if k]
        with open(self.p(f"build/triage-{self.tag}.jsonl"), "w", encoding="utf-8") as f:  # labels for a title classifier
            for c, k in zip(cands, keep):
                f.write(json.dumps({"title": c["title"], "language": c.get("language"), "title_match": c.get("title_match"),
                                    "keep": k, "model": getattr(self.triage_llm, "model", None), "prompt": triage.PROMPT_VERSION},
                                   ensure_ascii=False) + "\n")
        self.step("triage", {"in": len(cands), "kept": len(kept)}, t0)
        return kept

    def fetch(self, cands: list[dict]) -> list[extract.Article]:
        from concurrent.futures import ThreadPoolExecutor
        t0 = time.time()
        carried = self.pending("candidates")
        seen = {c["url"] for c in cands}
        cands = [c for c in carried if c["url"] not in seen] + cands
        arts, left = [], []

        def one(c):
            return (c, None, True) if self.late() else (c, fetch.fetch_one(c), False)

        with ThreadPoolExecutor(self.config["fetch_workers"]) as ex:
            for n, (c, a, late) in enumerate(ex.map(one, cands), 1):
                if late:
                    left.append(c)
                elif a:
                    arts.append(a)
                self.progress("fetch", n, len(cands), t0, 200)
        fetch.write_articles(arts, str(self.p(f"raw/articles/{self.tag}.jsonl.gz")))
        if left:
            with open(self.p(f"raw/pending/candidates-{self.tag}.jsonl"), "w", encoding="utf-8") as f:
                for c in left:
                    f.write(json.dumps(c, ensure_ascii=False) + "\n")
        self.step("fetch", {"candidates": len(cands), "from earlier runs": len(carried), "articles": len(arts),
                            "left for the next run": len(left)}, t0)
        return arts

    def extract(self, arts: list[extract.Article], name: str | None = None) -> None:
        """name: the output files' suffix (the run's tag by default; a second pass over the same week adds its own)."""
        import threading
        t0, name = time.time(), name or self.tag
        total = extract.Batch()
        reports, left = [], []
        carried = self.pending("articles")
        seen = {a.url for a in arts}
        arts = [a for a in carried if a.url not in seen] + list(arts)
        lock = threading.Lock()
        err_state: dict = {"consec": 0, "ok": 0, "first": None, "aborted": False}

        def one(a):
            with lock:
                if err_state["aborted"]:
                    return a, None, None
            if self.late():
                return a, None, None
            try:
                b, rep = extract.extract(a, self.llm)
                if not rep.skipped:
                    with lock:
                        err_state["ok"] += 1
                        err_state["consec"] = 0
                return a, b, rep
            except Exception as e:
                with lock:
                    if err_state["first"] is None:
                        err_state["first"] = str(e)[:400]
                        self.log(f"[extract] first model error: {err_state['first']}")
                    err_state["consec"] += 1
                    if err_state["consec"] >= 10 and not err_state["aborted"]:
                        err_state["aborted"] = True
                        self.log(f"[extract] aborting after {err_state['consec']} consecutive model errors (e.g. quota exhausted)")
                return a, extract.Batch(), extract.Report(a.url, skipped=f"model error: {e}")

        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(self.config["extract_workers"]) as ex:  # progress as articles finish, in any order
            for n, fut in enumerate(as_completed([ex.submit(one, a) for a in arts]), 1):
                a, b, rep = fut.result()
                if rep is None:
                    left.append(a)
                else:
                    total.extend(b)
                    reports.append(asdict(rep))
                self.progress("extract", n, len(arts), t0, 25)
        if left:
            fetch.write_articles(left, str(self.p(f"raw/pending/articles-{name}.jsonl.gz")))
        with _atomic(self.p(f"rdf/news-{name}.nt")) as f:
            write_ntriples12(total, f)
        with open(self.p(f"build/extract-{name}.jsonl"), "w", encoding="utf-8") as f:
            for r in reports:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        kept = sum(r["kept"] for r in reports)
        failed = sum(r["failed_quotes"] for r in reports)
        step_out = {"articles": len(arts), "from earlier runs": len(carried), "left for the next run": len(left),
                    "skipped": sum(1 for r in reports if r["skipped"]),
                    "incidents": sum(r["incidents"] for r in reports), "claims kept": kept,
                    "quotes not found": failed, "values not fitting": sum(r["bad_values"] for r in reports),
                    "failed quote rate": round(failed / max(1, kept + failed), 3),
                    "model usage": getattr(self.llm, "usage", None)}
        if err_state["first"]:
            step_out["sample error"] = err_state["first"]
        if err_state["aborted"]:
            step_out["aborted"] = "10 consecutive model errors with 0 successes"
        self.step("extract", step_out, t0)

    def clean_news_step(self) -> dict[str, int]:
        t0 = time.time()
        stats = clean_news.clean_dir(self.p("rdf"))
        self.step("clean_news", stats, t0)
        return stats

    def merge(self) -> dict[str, str]:
        t0 = time.time()
        res = merge.merge(self.lines())
        with open(self.p("build/merges.nt"), "w", encoding="utf-8") as f:
            write_ntriples12(res.statements(), f)
        self.p("build/rename.json").write_text(json.dumps(res.rename, indent=0, sort_keys=True))
        with open(self.p("review/review.jsonl"), "w", encoding="utf-8") as f:
            for r in res.review:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        self.step("merge", dict(res.stats), t0)
        return res.rename

    def load(self, name: str, files: list[Path], rename: dict[str, str] | None, port: int) -> str:
        t0 = time.time()
        nq = self.p(f"build/{name}.nq")

        def open_lines():
            for f in files:
                with open(f, encoding="utf-8") as fh:
                    yield from fh
        with open(nq, "w", encoding="utf-8") as out:
            counts = to_nquads(open_lines, out, rename)
            counts["ontology_quads"] = ontology_nquads(out)
        idx = self.p("build/index")
        idx.mkdir(exist_ok=True)
        shutil.move(str(nq), idx / nq.name)
        def tail(log: str) -> str:
            f = idx / f"{name}.{log}.log"
            return f.read_text(encoding="utf-8", errors="replace")[-3000:] if f.exists() else "(no log)"

        self.log(f"[load {name}] {counts['claims']} claims written in {round(time.time() - t0)} s; indexing")
        limit = 60 * float(self.config["index_timeout_minutes"])
        for args in (["index", str(idx), name, str(idx / nq.name)], ["serve", str(idx), name, str(port)]):
            try:
                r = subprocess.run(["bash", str(ROOT / "scripts/qlever.sh"), *args], capture_output=True, text=True, timeout=limit)
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"qlever {args[0]} took more than {limit / 60:.0f} min; index log:\n{tail('index')}") from None
            if r.returncode:
                raise RuntimeError(f"qlever {args[0]} failed: {r.stderr[-2000:]}\nindex log:\n{tail('index')}")
        endpoint = f"http://localhost:{port}"
        for _ in range(int(self.config["server_wait_seconds"])):
            try:
                checks.sparql_endpoint(endpoint, "SELECT * WHERE { ?s ?p ?o } LIMIT 1", timeout=5)
                break
            except Exception:
                time.sleep(1)
        else:
            raise RuntimeError(f"the QLever server for {name} did not answer; server log:\n{tail('server')}")
        self.step(f"load {name}", counts, t0)
        return endpoint

    def infer(self, endpoint: str) -> Path:
        t0 = time.time()
        b, stats = infer.run(lambda q: checks.sparql_endpoint(endpoint, q),
                             retrieved=datetime.now(timezone.utc).date().isoformat())
        path = self.p("build/inferred.nt")
        with open(path, "w", encoding="utf-8") as f:
            write_ntriples12(b, f)
        self.step("infer", stats, t0)
        return path

    def check(self, endpoint: str, extra: list[Path]) -> bool:
        t0 = time.time()
        res = checks.run(lambda q: checks.sparql_endpoint(endpoint, q))
        failed = {c.name: rows[:3] for c, rows in res if rows}
        # inferred facts rest on claims outside any sample; the SPARQL checks cover them (ADR 0031)
        sample = sample_lines(self.lines([e for e in extra if e.name != "inferred.nt"]), subjects=300)
        ok, report = validate(sample)
        self.step("check", {"sparql checks failed": failed, "shacl sample conforms": ok,
                            "shacl report": None if ok else report[:2000]}, t0)
        return not failed and ok

    def publish(self, extra: list[Path], rename: dict[str, str]) -> dict:
        t0 = time.time()
        out = self.p("public/public.nt")
        res = publish.publish(self.lines(extra), str(out), rename)
        self.step("publish", res, t0)
        if res["problems"]:
            raise RuntimeError(f"publication checks failed: {res['problems'][:5]}")
        return res

    def logos(self) -> Path:
        """Logos for the named victims with a web domain, newest attacks first, within the run's budget
        (config "logo_budget"; the rest follow in later runs, the index is kept in the private dataset)."""
        t0 = time.time()
        from .rdf12 import read_ntriples12
        from . import ns
        domains, latest = {}, {}
        victim_of: dict[str, list[str]] = {}
        dated: dict[str, str] = {}
        date_preds = {ns.cy(p) for p in ("attackDate", "listedDate", "disclosureDate", "discoveryDate")}
        with open(self.p("public/public.nt"), encoding="utf-8") as f:
            for s, p, o in read_ntriples12(f):
                if p.value == ns.cy("domain") and "/anon/" not in s.value:
                    domains[s.value] = o.value
                elif p.value == ns.cy("victim"):
                    victim_of.setdefault(s.value, []).append(o.value)
                elif p.value in date_preds and hasattr(o, "value"):
                    dated[s.value] = max(dated.get(s.value, ""), o.value[:10])
        for a, orgs in victim_of.items():
            for org in orgs:
                latest[org] = max(latest.get(org, ""), dated.get(a, ""))
        ordered = dict(sorted(domains.items(), key=lambda kv: latest.get(kv[0], ""), reverse=True))
        b, index = logos.fetch_logos(ordered, self.p("public/logos"), budget=self.config.get("logo_budget"),
                                     stop=lambda: self.late("logo_reserve_minutes"))
        path = self.p("public/logos.nt")
        with open(path, "w", encoding="utf-8") as f:
            write_ntriples12(b, f)
        self.step("logos", {"named organisations with a domain": len(domains), "logos": len(b.statements),
                            "domains not yet looked up": sum(1 for d in domains.values() if d not in index)}, t0)
        return path

    def views(self, endpoint: str) -> None:
        """The dashboard's prepared views, from the public graph only (ADR 0024)."""
        from . import views
        files = views.build(lambda q: checks.sparql_endpoint(endpoint, q))
        self.report["steps"]["views"] = views.write(files, self.p("public/views"))

    # ---------------------------------------------------------------- all of it

    def run(self, structured: list[dict] | None = None, articles: list[extract.Article] | None = None,
            serve: bool = True) -> dict:
        """A failure, or the job's hard stop (SIGTERM), is written into the report with the step it broke in, so
        the report printed at the end of the job says what went wrong (ADR 0039)."""
        import signal
        import threading
        import traceback

        def stopped(signum, frame):
            raise TimeoutError("stopped from outside (out of time)")
        old = signal.signal(signal.SIGTERM, stopped) if threading.current_thread() is threading.main_thread() else None
        try:
            return self._run(structured, articles, serve)
        except BaseException as e:
            done = list(self.report["steps"])
            self.report["failed"] = {"after": done[-1] if done else None, "error": f"{type(e).__name__}: {e}"[-4000:],
                                     "where": traceback.format_exc(limit=-3)[-2000:]}
            self.p("build/run-report.json").write_text(json.dumps(self.report, indent=1, default=str))
            raise
        finally:
            if old is not None:
                signal.signal(signal.SIGTERM, old)

    def _run(self, structured, articles, serve) -> dict:
        self.structured(structured)
        if articles is None and self.config.get("articles"):
            articles = [extract.Article(**a) for a in json.loads(Path(self.config["articles"]).read_text(encoding="utf-8"))]
        news = self.p(f"rdf/news-{self.tag}.nt")
        pending = self.p("raw/pending")
        has_pending = any(pending.glob("candidates-*")) or any(pending.glob("articles-*"))
        if self.config.get("skip_news"):
            self.step("news", {"skipped": "skip_news enabled"}, time.time())
        elif articles is None and news.exists() and (news.stat().st_size > 0 or has_pending) and self.config.get("reuse_news", True):
            # a rerun of the same dates after a failed run: the news was extracted and saved, do not pay for it twice
            self.step("reuse", {"reused": news.name, "claims": sum(1 for line in news.open(encoding="utf-8") if "22-rdf-syntax-ns#reifies>" in line)}, time.time())
            # ... and what that run had no time for: carried-over candidates and articles, into files of their own
            more = self.fetch([]) if any(pending.glob("candidates-*")) else []
            if more or any(pending.glob("articles-*")):
                self.extract(more, name=f"{self.tag}-more-{datetime.now(timezone.utc):%Y%m%d%H%M}")
        else:
            if articles is None:
                cands = self.triage(self.stories(self.discover()))
                articles = self.fetch(cands)
            self.extract(articles)
        self.clean_news_step()
        rename = self.merge()
        merges = self.p("build/merges.nt")
        if serve:
            ep = self.load("full", [*self.rdf_files(), merges], rename, self.config["qlever_port_full"])
            inferred = self.infer(ep)
            ep = self.load("full", [*self.rdf_files(), merges, inferred], rename, self.config["qlever_port_full"])
            if not self.check(ep, [merges, inferred]):
                raise RuntimeError("checks failed; nothing published (see build/run-report.json)")
            self.publish([merges, inferred], rename)
            logo_nt = self.logos()
            pub = self.load("public", [self.p("public/public.nt"), logo_nt], None, self.config["qlever_port_public"])
            self.views(pub)
        self.report["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.p("build/run-report.json").write_text(json.dumps(self.report, indent=1, default=str))
        return self.report


from contextlib import contextmanager


@contextmanager
def _atomic(path: Path):
    """Write to a temporary file and rename it into place, so a run stopped mid-write leaves no truncated file."""
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8") as f:
        yield f
    os.replace(tmp, path)


class Replay:
    """Recorded model answers keyed by article URL, for dry runs and tests (config "replay_answers")."""

    model = "replay"

    def __init__(self, path: str):
        self.answers = json.loads(Path(path).read_text(encoding="utf-8"))
        self.usage = {"calls": 0}

    def __call__(self, system: str, user: str, schema: dict) -> dict:
        self.usage["calls"] += 1
        if "decisions" in schema.get("properties", {}):
            return {"decisions": []}
        return next((a for url, a in self.answers.items() if url in user), {"incidents": []})


def _batch_lines(batch) -> list[str]:
    import io
    buf = io.StringIO()
    write_ntriples12(batch, buf)
    return buf.getvalue().splitlines(keepends=True)
