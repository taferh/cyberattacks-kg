"""ADR 0039: a run past its time budget stops fetching and extracting, and the next run takes the rest over."""

import time
from datetime import datetime

from cyberkg import extract, pipeline, triage


def art(i):
    return extract.Article(url=f"https://news.example/{i}", title=f"Hospital hit by ransomware {i}", text="x " * 50)


def test_late_run_leaves_work_for_the_next(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline.fetch, "fetch_one", lambda c, *a: calls.append(c["url"]) or art(c["url"][-1]))
    late = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(),
                        config={"deadline": time.time() - 1}, log=lambda m: None)
    arts = late.fetch([{"url": f"https://news.example/{i}", "title": "t"} for i in range(3)])
    assert arts == [] and calls == []
    assert late.report["steps"]["fetch"]["left for the next run"] == 3
    late.extract([art(7)])
    assert late.report["steps"]["extract"]["left for the next run"] == 1
    assert sorted(p.name.split("-")[0] for p in (tmp_path / "raw/pending").iterdir()) == ["articles", "candidates"]

    seen = []
    monkeypatch.setattr(pipeline.extract, "extract", lambda a, llm: seen.append(a.url) or (extract.Batch(), extract.Report(a.url)))
    nxt = pipeline.Run(tmp_path, datetime(2026, 12, 21), datetime(2026, 12, 28), llm=object(), log=lambda m: None)
    got = nxt.fetch([])
    assert len(got) == 3 and nxt.report["steps"]["fetch"]["from earlier runs"] == 3
    nxt.extract(got)
    assert "https://news.example/7" in seen and len(seen) == 4
    assert list((tmp_path / "raw/pending").iterdir()) == []


def test_triage_in_parallel_keeps_order_and_failed_batches():
    def llm(system, user, schema):
        if "boom" in user:
            raise RuntimeError("rate limited")
        return {"decisions": [{"id": i, "decision": "drop" if "sports" in line else "keep"} for i, line in enumerate(user.splitlines())]}

    titles = ["ransomware at hospital", "sports results", "boom", "sports again", "breach at bank"]
    assert triage.triage(titles, llm, batch=2, workers=3) == [True, False, True, True, True]


def test_rerun_of_the_same_week_reuses_saved_news(tmp_path, monkeypatch):
    run = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(), log=lambda m: None)
    (tmp_path / f"rdf/news-{run.tag}.nt").write_text("<c> <http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies> <<( <s> <p> <o> )>> .\n")
    monkeypatch.setattr(run, "structured", lambda *a: None)
    monkeypatch.setattr(run, "discover", lambda: (_ for _ in ()).throw(AssertionError("news fetched again")))
    monkeypatch.setattr(run, "merge", lambda: {})
    run.run(serve=False)
    assert run.report["steps"]["reuse"]["claims"] == 1 and "extract" not in run.report["steps"]


def test_rerun_of_the_same_week_extracts_only_what_was_left(tmp_path, monkeypatch):
    first = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(),
                         config={"deadline": time.time() - 1}, log=lambda m: None)
    first.extract([art(1), art(2)])  # out of time: both left for later, nothing extracted
    (tmp_path / f"rdf/news-{first.tag}.nt").write_text("")  # the first run's (here empty) saved news
    seen = []
    monkeypatch.setattr(pipeline.extract, "extract", lambda a, llm: seen.append(a.url) or (extract.Batch(), extract.Report(a.url)))
    again = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(), log=lambda m: None)
    monkeypatch.setattr(again, "structured", lambda *a: None)
    monkeypatch.setattr(again, "discover", lambda: (_ for _ in ()).throw(AssertionError("news fetched again")))
    monkeypatch.setattr(again, "merge", lambda: {})
    again.run(serve=False)
    assert sorted(seen) == ["https://news.example/1", "https://news.example/2"]
    assert (tmp_path / f"rdf/news-{first.tag}.nt").exists() and len(list((tmp_path / "rdf").glob(f"news-{first.tag}-more-*.nt"))) == 1


def test_copies_of_one_story_are_read_twice_at_most():
    from cyberkg.discover import same_story

    def c(title, tm=True, n=1):
        return {"url": "https://x/" + title, "title": title, "title_match": tm, "theme_mentions": n}

    cands = [c("Ransomware attack hits Kettering Health hospitals in Ohio - Dayton Daily News", n=5),
             c("Ransomware attack hits Kettering Health hospitals in Ohio | WHIO"),
             c("Kettering Health hospitals in Ohio hit by ransomware attack", n=3),
             c("Ransomware attack hits Kettering Health hospitals, Ohio - Reuters", tm=False),
             c("Qilin claims attack on Asahi brewery in Japan"),
             c("Data breach at Ohio credit union exposes members")]
    kept, dropped = same_story(cands, keep=2)
    titles = [k["title"] for k in kept]
    assert dropped == 2 and len(kept) == 4
    assert "Qilin claims attack on Asahi brewery in Japan" in titles and "Data breach at Ohio credit union exposes members" in titles
    assert sum("Kettering" in t for t in titles) == 2 and not any("Reuters" in t for t in titles)


def test_a_failed_run_says_where_it_broke_in_the_report(tmp_path, monkeypatch):
    import json
    import pytest

    run = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(), log=lambda m: None)
    monkeypatch.setattr(run, "structured", lambda s: None)
    monkeypatch.setattr(run, "extract", lambda a, name=None: run.step("extract", {}, time.time()))
    monkeypatch.setattr(run, "merge", lambda: run.step("merge", {}, time.time()) or {})

    def load(*a, **k):
        raise RuntimeError("qlever index took more than 30 min; index log: ...")
    monkeypatch.setattr(run, "load", load)
    with pytest.raises(RuntimeError):
        run.run(articles=[art(1)])
    failed = json.loads((tmp_path / "build/run-report.json").read_text())["failed"]
    assert failed["after"] == "merge" and "qlever index took more than 30 min" in failed["error"]


def test_skip_news_and_worker_env_overrides(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERKG_SKIP_NEWS", "1")
    monkeypatch.setenv("CYBERKG_EXTRACT_WORKERS", "6")
    monkeypatch.setenv("CYBERKG_TRIAGE_WORKERS", "3")
    run = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=object(), log=lambda m: None)
    assert run.config["extract_workers"] == 6 and run.config["triage_workers"] == 3
    monkeypatch.setattr(run, "structured", lambda *a: None)
    monkeypatch.setattr(run, "discover", lambda: (_ for _ in ()).throw(AssertionError("should skip news")))
    monkeypatch.setattr(run, "merge", lambda: {})
    run.run(serve=False)
    assert run.report["steps"]["news"]["skipped"] == "skip_news enabled"


def test_extract_aborts_after_ten_consecutive_errors(tmp_path):
    logs = []
    calls = 0

    def broken_llm(system, user, schema):
        nonlocal calls
        calls += 1
        raise RuntimeError("HTTP 400: API_KEY_INVALID")

    run = pipeline.Run(tmp_path, datetime(2026, 12, 14), datetime(2026, 12, 21), llm=broken_llm,
                       config={"extract_workers": 1}, log=logs.append)
    run.extract([art(i) for i in range(15)])
    step = run.report["steps"]["extract"]
    assert calls == 10
    assert step["left for the next run"] == 5
    assert "API_KEY_INVALID" in step["sample error"]
    assert "aborted" in step
    assert any("first model error" in m for m in logs)


def test_empty_news_file_without_pending_is_not_reused(tmp_path, monkeypatch):
    run = pipeline.Run(tmp_path, datetime(2026, 12, 22), datetime(2026, 12, 27), llm=object(), log=lambda m: None)
    (tmp_path / f"rdf/news-{run.tag}.nt").write_text("")
    discovered = []
    monkeypatch.setattr(run, "structured", lambda *a: None)
    monkeypatch.setattr(run, "discover", lambda: discovered.append(True) or [])
    monkeypatch.setattr(run, "stories", lambda c: c)
    monkeypatch.setattr(run, "triage", lambda c: c)
    monkeypatch.setattr(run, "fetch", lambda c: [])
    monkeypatch.setattr(run, "extract", lambda a, name=None: run.step("extract", {}, time.time()))
    monkeypatch.setattr(run, "merge", lambda: {})
    run.run(serve=False)
    assert discovered == [True] and "reuse" not in run.report["steps"]


def test_force_extract_env_disables_reuse_news(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERKG_REUSE_NEWS", "0")
    run = pipeline.Run(tmp_path, datetime(2026, 12, 27), datetime(2026, 12, 28), llm=object(), log=lambda m: None)
    (tmp_path / f"rdf/news-{run.tag}.nt").write_text("<c> <http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies> <<( <s> <p> <o> )>> .\n")
    discovered = []
    monkeypatch.setattr(run, "structured", lambda *a: None)
    monkeypatch.setattr(run, "discover", lambda: discovered.append(True) or [])
    monkeypatch.setattr(run, "stories", lambda c: c)
    monkeypatch.setattr(run, "triage", lambda c: c)
    monkeypatch.setattr(run, "fetch", lambda c: [])
    monkeypatch.setattr(run, "extract", lambda a, name=None: run.step("extract", {}, time.time()))
    monkeypatch.setattr(run, "merge", lambda: {})
    run.run(serve=False)
    assert discovered == [True] and "reuse" not in run.report["steps"]
