# Plan to the target date (ADR 0029, ADR 0030)

Target: before 24 December 2026; at the latest 27 December 2026.
Deliverables: a functional dashboard (interactive views, live graph-plus-AI agent, SPARQL endpoint, weekly
updates, broad news coverage), the three-setup comparison on about 20 questions, and the blog draft.

## First thing on Monday

Decide which parts of the existing platform are reused and how. The platform's code stays out of this public
repository; only cyberattack-specific parts (ontology, converters, views, data, docs) are published here.

## Days

| Day | Work | Done when |
|---|---|---|
| Mon 21 | STIX 2.1 + extension as OWL/Turtle and SHACL shapes; RDF 1.2 file layout; loader to one named graph per claim; converters for structured sources (backbone datasets, leak-site tracker metadata, KEV, NVD, ATT&CK, MISP aliases); organisation register by domain | Structured data since 2020 validates and loads into QLever; default-graph behaviour pinned by a test |
| Tue 22 | News collection (GDELT discovery, article fetch, private storage); extraction with the default model and the quote check; merge rule with review queue; evidence-grade rules; OWL 2 RL and candidate-link rules; publication filter; logos | One full pipeline run end to end; publication filter passes its checks |
| Wed 23 | Agent tools (`search`, `neighbours` with `type`/`query`, `count`) on the cyber graph; 20 test questions with hand-checked answers; run setups 1, 2 and 3 on the same model; HF Space with QLever, agent and SPARQL; scheduled HF Job | Comparison results recorded; live agent answers an invited user |
| Thu 24 | Interactive views on GitHub Pages; accuracy check on 30 attacks; methods page; blog draft for the CTO | Dashboard public; draft states results and what is missing |
| Fri 25 – Sun 27 | Buffer; apply the fallback order in ADR 0030 if needed | |

## Fallback order (ADR 0030)

1. News backfill depth → 2024–2026 only.
2. Weekly schedule → one manual run, schedule after the date.
3. Public SPARQL endpoint → January.
4. Test questions → about 10.

Never dropped: interactive views, live agent, three-setup comparison, blog draft; and always kept: victim
publication rules (ADR 0021), quote check (ADR 0012), evidence grades (ADR 0006), marking of inferred facts (ADR 0017).
