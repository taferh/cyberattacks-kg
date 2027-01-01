# cyberattacks-kg

A dashboard of reported cyberattacks, built on a knowledge graph (STIX 2.1 plus an extension, stored as
RDF 1.2) and compared against AI alone and a database alone. The questions it is built to answer are in
`docs/competency-questions.md`, decisions in `docs/adr/`, terms in `GLOSSARY.md`. Where things stand and what is left: `docs/handover.md`.

## Layout

- `ontology/cyber.ttl`: the ontology and its controlled vocabularies (SKOS)
- `shapes/cyber-shapes.ttl`: SHACL shapes checked before indexing
- `src/cyberkg/`: IRI minting, the claim model, the N-Triples 1.2 reader/writer, converters
- `tests/`: tests on small hand-written fixtures and synthetic data
- `scripts/qlever.sh`: build and serve a QLever index (docker or podman)
- `bench/`: the 1M-claim QLever test; results in `docs/bench/`; the extraction benchmark, the triage comparison and the training-pair builder (ADR 0041), run on private data
- `eval/questions.json`: the 26 test questions (q21–q26 from the competency questions); `docs/comparison.md` says how the three setups are run and scored
- `site/`: the dashboard (static; `views.py` exports its data), the explorer with its knowledge-graph browser
  (`graph.js`, shared with the dashboard; `graphview.js`, the expand-on-demand graph, laid out by d3-force in
  `site/vendor/`, ISC) and the methods page; ADR 0037 says how the graph is drawn and why
- `space/`: the public Hugging Face Space (SPARQL, views, live agent); `docs/deploy.md` for it, Pages and the weekly job

## Use

```sh
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m cyberkg convert kev known_exploited_vulnerabilities.json --out data/out/kev.nt
.venv/bin/python -m cyberkg validate data/out/*.nt              # SHACL; add --sample N for large graphs
.venv/bin/python -m cyberkg nquads data/out/*.nt --out data/out/graph.nq   # for QLever
scripts/qlever.sh index data/out graph data/out/graph.nq && QLEVER_TOKEN=secret scripts/qlever.sh serve data/out graph
.venv/bin/python -m cyberkg check --endpoint http://localhost:7001   # whole-graph SPARQL checks
.venv/bin/python -m pytest
```

Converters: `attack-stix` (MITRE ATT&CK bundle: groups, techniques, software, mitigations, campaigns, CVEs
named in descriptions), `misp-threat-actor` (MISP galaxy), `kev` (CISA KEV), `cvelist` (CVE List records),
`epss` (FIRST EPSS scores), `rlive-groups` and `rlive-press` (ransomware.live's free API), `hhs-breach`,
`leaksite` (leak-site tracker listings; graded `claimed`, links to leak sites are never stored).

## Model Context Protocol (MCP)

`cyberattacks-kg` exposes a read-only MCP Endpoint (stateless Streamable HTTP and local `stdio`, ADR 0049) with tools for entity search, provenance-graded dossiers, path finding, attack aggregations, conflict inspection, schema discovery, and validated read-only `query_sparql`.

### Remote Streamable HTTP (`/mcp`)

Point any MCP client at the live public Space endpoint:

```json
{
  "mcpServers": {
    "cyberattacks-kg": {
      "url": "https://htafer-cyberattack-graph.hf.space/mcp"
    }
  }
}
```

### Local `stdio`

With zero flags, `cyberkg-mcp` streams published dataset views directly over HTTPS from `htafer/cyberattack-graph` (or `$CYBERKG_DATASET`):

```json
{
  "mcpServers": {
    "cyberattacks-kg": {
      "command": "cyberkg-mcp"
    }
  }
}
```

You can also target an explicit dataset (`--dataset <owner/repo>`), local downloaded views (`--data-dir path/to/views`), or a live SPARQL endpoint (`--endpoint http://localhost:7001`):

```json
{
  "mcpServers": {
    "cyberattacks-kg": {
      "command": "cyberkg-mcp",
      "args": ["--data-dir", "path/to/views"]
    }
  }
}
```

Without console script installation, run `python -m cyberkg.mcp_server --endpoint http://localhost:7001`.

