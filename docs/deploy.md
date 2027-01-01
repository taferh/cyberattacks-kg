# Deploying: the weekly job and the public Space

Everything runs on Hugging Face (ADR 0028) and also runs locally with podman or docker.

## Datasets

- `<user>/cyberattack-graph-private` (private): the RDF 1.2 source of truth, raw articles, review queue, logs.
- `<user>/cyberattack-graph` (public): the publication-filtered graph (`public.nt`), logos (`logos.nt`, `logos/`).

## The weekly job

### Option A: GitHub Actions (free runner + Gemini API)

`.github/workflows/pipeline.yml` runs daily at 02:17 UTC (or manually via workflow dispatch, defaulting to the last
1 day) on a free `ubuntu-latest` runner with Docker QLever (`timeout-minutes: 330`). When `GEMINI_API_KEY` is set
in repository secrets, it automatically uses Google's OpenAI-compatible Gemini endpoint
(`https://generativelanguage.googleapis.com/v1beta/openai/`) with `gemini-3.5-flash-lite`.

- Repository secrets: `HF_TOKEN`, `CYBERKG_PUBLIC_SALT`, and `GEMINI_API_KEY`.
- Repository variables: `CYBERKG_PRIVATE_DATASET`, `CYBERKG_DATASET`, and optionally `CYBERKG_SPACE`,
  `CYBERKG_EXTRACT_MODEL`, `CYBERKG_REASONING_EFFORT`.
- Manual dispatch also supports `skip_news: true` for a fast structured-only refresh (for example after adding
  a new structured converter).

### Option B: Hugging Face Jobs

`scripts/hf-job.sh` runs the pipeline for the last 7 days inside the QLever image, pulls the private dataset
first, pushes both datasets after, and restarts the Space so it loads the new graph. Schedule it once
(the command is in the script's header):

```sh
hf jobs scheduled run "17 2 * * 1" --flavor cpu-upgrade --timeout 12h --name cyberkg-weekly \
  --secrets HF_TOKEN --secrets CYBERKG_PUBLIC_SALT -e CYBERKG_REF=main \
  -e CYBERKG_PRIVATE_DATASET=<user>/cyberattack-graph-private -e CYBERKG_PUBLIC_DATASET=<user>/cyberattack-graph \
  -e CYBERKG_SPACE=<user>/cyberattack-graph docker.io/adfreiburg/qlever:latest \
  bash -c 'curl -sSL https://raw.githubusercontent.com/taferh/cyberattacks-kg/$CYBERKG_REF/scripts/hf-job.sh | bash'
```

`CYBERKG_PUBLIC_SALT` must stay the same on every run; otherwise anonymous victims get new IDs each week.

A run stops fetching and extracting in time to finish before the job's timeout, and leaves the rest for the next
run; if it fails, the work done so far still goes to the private dataset (ADR 0039). The job reads its own `--timeout`
(from `HF_JOB_TIMEOUT`). Rerunning the same dates reuses the news already extracted and extracts only what
was left. Follow a run with `hf jobs logs <job id>`: each step prints a
`[step]` line, and fetching, triage and extraction print their progress with the time left.

## The Space

A Docker Space built from the QLever image (`space/Dockerfile`). On start it downloads the public dataset,
indexes it and serves:

| Path | Who | What |
|---|---|---|
| `/` | everyone | the prepared views (`site/`) |
| `/sparql` | everyone | read-only SPARQL over the public graph; 30 queries a minute per address, 30 s timeout, 20 MB results |
| `/mcp` | everyone | stateless read-only Streamable HTTP MCP Endpoint (entity search, dossiers, path finding, aggregations, conflicts, schema, validated `query_sparql`; ADR 0049) |
| `/api/ask` | invited users signed in with Hugging Face, or anyone sending their own Hugging Face token in `X-HF-Token` | the graph agent; 20 questions a day per invited user, 50 per own token, 200 a day in all on the Space's token; every question logged with its answer and tool calls |
| `/login`, `/logout`, `/api/me` | everyone | Hugging Face sign-in |

The live public MCP endpoint is `https://htafer-cyberattack-graph.hf.space/mcp` (`POST`, Streamable HTTP), and
the zero-config `cyberkg-mcp` CLI streams the published Hugging Face dataset views directly over stdio with
no local clone or `rdflib` required.

Deploy or update it:

```sh
HF_TOKEN=<write token> CYBERKG_INVITED=alice,bob CYBERKG_AGENT_TOKEN=<inference-only token> \
  scripts/deploy-space.sh <user>/cyberattack-graph <user>/cyberattack-graph
```

Own tokens are used for that request only and never stored; logs keep a hash. Set `CYBERKG_LOG_REPO` to the
private dataset (as a Space variable, with a token that can write it) to copy the logs there every hour.

Locally: put the public `.nt` files in `work/public/` and run `podman compose up --build`, then open
http://localhost:7860.

## The dashboard

Each run ends with `views`: fixed queries over the public graph only, written to `public/views/` (attacks,
campaigns, counts of what is known) and pushed with the public dataset. The page (`site/`) loads those files,
filters in the browser and draws plain SVG; it has no build step. It is served twice:

- by the Space, at `/`, with the views at `/data/`, logos at `/logos/`, SPARQL and the live agent beside it;
- by GitHub Pages (`.github/workflows/pages.yml`, on pushes to `main` that touch `site/`), reading the views and
  logos straight from the public dataset and linking to the Space for SPARQL and the agent. Set the repository
  variables `CYBERKG_DATASET` and `CYBERKG_SPACE_URL`, and choose "GitHub Actions" as the Pages source.

To try the page on any public graph: `python -m cyberkg views --endpoint http://localhost:7002 --out site/data`,
then `python -m http.server -d site`.
