# The three-setup comparison

How the test questions are answered and scored (ADR 0014, ADR 0018). Code: `src/cyberkg/agent.py`,
`src/cyberkg/compare.py`; questions: `eval/questions.json`.

## The setups

| | Setup 1: AI alone | Setup 2: database alone | Setup 3: graph plus AI |
|---|---|---|---|
| Sees | the raw articles (private store) | the graph, through fixed queries | the graph, through three tools |
| At question time | the model searches passages (BM25), reads articles, answers | the fixed queries chosen by the question's author run; no AI | the model calls `search`, `neighbours`, `count`, answers |
| Tools | `search_articles`, `read_article` | the `count` queries | `search`, `neighbours` (with `type` and `query`), `count` |
| Cites | article IDs, with quotes | the queries run | claim IDs (each with grade, speaker, quote, source) or counts |
| Model | same model as setup 3, temperature 0, at most 12 tool calls | none | same model as setup 1 |

Setups 2 and 3 share the same `count` queries, so differences between them come from navigation, not from
better queries. Setup 1 is agentic (it can search as often as it likes, with other words and in other languages), so
it is a fair baseline and not a single-shot retrieval. Setup 2 turns a name into a node with the same search a
dashboard reader would use (the top hit of the right class); where no fixed query fits a question, setup 2
records "no fixed query" with the reason, and that counts as unanswered.

## The questions

26 questions (ADR 0014 asked for about 50; the Christmas plan, ADR 0030, started with 20: 5 lookups, 4 that follow
several links, 7 counts and trends, 2 campaign questions and 2 evidence questions, and q21–q26 were added on
21 December from the competency questions). Together they cover the seven questions of ADR 0004 and the
DevSecOps competency questions. The first 20 were written on 19 December 2026, before any setup ran. Their answers are
checked by hand against the sources on the first real data load, before the first run. Any later change is
listed in the file's `changes`, and in the post.

## Scoring

Each answer is scored by hand against the checked answer: correct (0–2), complete (0–2), backed by a source
(0–2), and for evidence questions whether it states the strength of the evidence (0–1). The runner also
counts, without judgement, how many citations point at something that exists. Failed and unfinished runs
are kept and scored as wrong.

```sh
python -m cyberkg compare --endpoint http://localhost:7001 --articles data/raw/articles/all.jsonl.gz \
    --out eval/results/2026-12-23            # answers.jsonl and scores.json
# fill scores.json by hand, then
python -m cyberkg compare --summary eval/results/2026-12-23   # results.md, including where setup 3 did not win
```

The setup 3 run uses the private graph (all claims), as setup 1 uses the private articles; the public agent
uses the publication-filtered graph.
