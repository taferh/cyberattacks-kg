# Handover, 23 December 2026

The state of the project, how to run it, and what is left. Decisions are in `docs/adr/` (index:
`docs/adr/README.md`); the pipeline step by step is in `docs/pipeline.md`; deployment is in `docs/deploy.md`.

## What it is

A public knowledge graph of cyberattacks since 2020, with a dashboard and a blog post. Its aim is to show what an
ontology and a knowledge graph, combined with AI, add over a list of incidents.

- **Model.** STIX 2.1 plus an extension, as OWL in `ontology/cyber.ttl`, with SHACL shapes. Every claim is an RDF 1.2
  statement in its own named graph, carrying its source, evidence grade, speaker and quote. The grades are
  confirmed, attributed, claimed, speculative and inferred (ADR 0006).
- **Sources.**
  - Structured: HHS OCR, KEV, the CVE List, EPSS, MITRE ATT&CK, the MISP galaxy, and the free API of the leak-site
    tracker (metadata only).
  - News: articles found in GDELT, read by a model. Every fact must rest on a quote found in the article
    (ADR 0012), and its grade is set by rule (`grading.py`).
- **Store and query.** QLever. Inference rules are in `infer.py`; the whole-graph checks are SPARQL (`checks.py`).
- **Dashboard.** `site/`, plain JavaScript, served by the Space: world map, views, explorer, graph view on
  d3-force, and a methods page.

## Where things are

| What | Where |
|---|---|
| Code | `taferh/cyberattacks-kg`, branch `claude/adoring-ramanujan-jbv9yx`. `main` still holds only the first README commit (see open work, item 1) |
| Old repository | `taferh/cyberattack-dashboard`. Keep it: identifiers stay under `https://taferh.github.io/cyberattack-dashboard/`, and its Pages site resolves them (ADR 0042) |
| Private dataset | `<user>/cyberattack-graph-private`: `rdf/` (the source of truth), `raw/articles/` (article texts, never public), `review/`, `build/` reports |
| Public dataset | `<user>/cyberattack-graph`: `public.nt`, `logos/`, `views/`, and a dataset card. CC BY-NC-SA 4.0 from the next push (ADR 0043) |
| Space | `<user>/cyberattack-graph`, Docker on the QLever image. At start it downloads the public dataset, indexes it, serves SPARQL and rebuilds the views |
| Secrets | `HF_TOKEN` and `CYBERKG_PUBLIC_SALT`, in the Hugging Face secret store only. The salt must never change, or public identifiers change |

## State on 23 December

- **Last full run:** HF job `6b2a390ab24e6835cb5f2c93`, which finished on 22 Dec at 09:37 UTC; checks passed and it
  published.
  - Public graph: 354,477 claims; 39,951 attacks; 38,482 named victims; 5,281 inferred CVE links; 4,172 logos.
  - News: 2,221 articles read, giving about 7,850 claims. One week costs about USD 2–7, depending on the provider.
  - Not yet covered: campaigns (0 proposed); 20,618 domains still to look up for logos, at 5,000 per run;
    184 attacks without a date.
- **Space:** deployed by the owner on 22 Dec. It was not checked from the build session, whose network could not
  reach it.
- **GO-KGC job** (ADR 0043): started on 22 Dec. Its output, `rdf/gokgc-<week>.nt` and `review/gokgc-<week>.json`,
  has not been looked at. It reaches the public graph only at the next full run.
- **Tests:** 119 pass. Run `python -m pytest -q` from the repository root, with the package installed or
  `PYTHONPATH=src`.

## How to run

The weekly pipeline, on CPU (time budget: ADR 0039):

```
hf jobs run --flavor cpu-upgrade --timeout 12h --secrets HF_TOKEN --secrets CYBERKG_PUBLIC_SALT \
  -e CYBERKG_REF=claude/adoring-ramanujan-jbv9yx -e RUN_FROM=2026-12-12 -e RUN_TO=2026-12-19 \
  -e CYBERKG_PRIVATE_DATASET=<user>/cyberattack-graph-private -e CYBERKG_PUBLIC_DATASET=<user>/cyberattack-graph \
  -e CYBERKG_SPACE=<user>/cyberattack-graph \
  docker.io/adfreiburg/qlever:latest \
  bash -c 'curl -sSL https://raw.githubusercontent.com/taferh/cyberattacks-kg/$CYBERKG_REF/scripts/hf-job.sh | bash'
```

- **Rerunning the same week** reuses `rdf/news-<tag>.nt` and extracts only what was left in `raw/pending/`.
- **If a run fails**, the work done so far goes to the private dataset only, and `build/run-report.json` says
  after which step it broke (`failed`).
- **GO-KGC on a GPU:** `scripts/gokgc-job.sh` holds the command in its header (`l4x1`, about 1 hour per week).
- **The Space:** `scripts/deploy-space.sh <space> <dataset>`.
- **Locally:** `python -m cyberkg run --work <dir> --from … --to …`. The other commands are listed by
  `python -m cyberkg -h`.

## Open work, in order

1. **Put the project on `main`.** The scheduled weekly job (`docs/deploy.md`) uses `CYBERKG_REF=main`, so it cannot
   run until `main` holds the code. This needs the owner's go-ahead. Then create the schedule.
2. **Christmas deliverables** (ADR 0029: before 24 Dec, at the latest 27 Dec; fallback order in ADR 0030):
   - **The three-setup comparison** on the 26 questions (`eval/questions.json`, `docs/comparison.md`):
     1. check the answers by hand against the loaded data;
     2. run `python -m cyberkg compare` for setups 1, 2 and 3;
     3. score them;
     4. write `results.md`.
     Not run yet.
   - **The blog draft** (a Claude Doc the owner has): fill in the results and what is missing.
   - **The accuracy check on 30 attacks** (plan for 24 Dec).
3. **Check the Space** against the new data:
   - views, map and explorer;
   - names and logos of victims;
   - that the views leave out attacks before 2020;
   - SPARQL and the agent.
4. **Look at the GO-KGC output**, and compare it with gpt-oss on the same week:
   - claims kept and failed quotes;
   - fields both extractors fill;
   - whether its speaker rule (`gokgc.speaker`) gives sensible grades.
   Tune the ontology block or the speaker rule before the next run publishes its claims.
5. **Sources listed but never connected:** EuRepoC and CISSM appear in `docs/sources.md` and ADR 0023 as
   backbone sources, but have no converter.
   - **EuRepoC** is CC BY-NC 4.0, which is allowed now (ADR 0043). It has about 3,400 incidents for 2000–2024,
     with attribution and its basis, sectors and political context. Get it from the Zenodo global dataset, or
     through its API, which needs a token. This is the biggest gain.
   - **CISSM** asks only for a citation.
   - **AI incident data:** the AIAAIC Repository and the AI Incident Database, both CC BY-SA 4.0. Take facts and a
     link only, no text: BY-SA material cannot go, adapted, into a CC BY-NC-SA dataset.
   - **Not checked yet:** the CyberPeace Institute trackers, the CFR Cyber Operations Tracker, Hackmageddon and the
     Maritime Cyber Attack Database. Read their terms first.
6. **Data gaps:**
   - Campaigns: the rule found none. Check `infer.py` rollups against the real data.
   - Logo backlog: raise `logo_budget`, or let the weekly runs work through it.
   - The review queue: `review/review.jsonl`.
7. **January** (ADR 0041):
   - the extraction gold set and benchmark (`bench/extract_bench.py`), now with GO-KGC as a candidate;
   - the triage comparison with a decision model (`bench/triage_bench.py`);
   - training pairs for a small model of our own (`bench/distill_data.py`);
   - Wikidata entity linking for organisations.

## Things to know

- **Time.** The cheapest provider for gpt-oss-120b is slow: about 8.6 articles a minute. A first run of a week takes
  several hours. Use `--timeout 12h`.
- **The QLever serve hang** is fixed (commit 16363d5): `scripts/qlever.sh` no longer leaves a subshell holding the
  caller's pipes.
- **Licence** (ADR 0043). The project is non-commercial, and the public graph is CC BY-NC-SA 4.0 because of GO-KGC.
  If that ever changes, remove the claims whose prompt version starts with `go-kgc-v1`; every claim names its
  extractor. `docs/sources.md` records the terms of each source.
- **Before 2020.** News can bring attacks from before 2020. The views drop them (ADR 0002); the graph keeps them.

## Rules that always hold

- No leak-site links or addresses, and no leaked data, are stored or shown. A leak-site tracker never grades above
  claimed (ADR 0021).
- Individuals are never named. A victim that is a person, a sole trader or a business named after a person is
  withheld (ADR 0021, ADR 0035).
- Article texts, gold labels and training pairs stay in the private dataset, never in this repository.
- Secrets live only in the Hugging Face or GitHub secret stores.
- Free sources only. A commercial tracker's data or branding is never copied.
- Material from the owner's other projects and clients stays out of this repository.
