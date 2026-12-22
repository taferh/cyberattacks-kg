# 0043: GO-KGC as a second news extractor; the project is non-commercial

- Status: accepted
- Date: 2026-12-22

## Context

FinaPolat/Qwen3-8B-GO-KGC (Qwen3-8B fine-tuned with LoRA; Polat, Tiddi and Groth, 2026) does grounded,
ontology-based graph construction. Given a text and an ontology, it returns typed triples. Their subject,
relation and object are each tied to an exact span of the text. It reports 87.6% triple F1 on its test set, and
its 4-bit GGUF scores about the same. It also links mentions to Wikipedia.

It fits two things this project already does:

- the quote check (ADR 0012): every fact must rest on words found in the article;
- the ontology, which can be given to the model at run time.

What it does not do:

- name the speaker or a grade;
- extract events: an attack with no name has no span;
- use our fixed value lists;
- read languages other than English.

It was trained on short English texts from 19 WebNLG domains, so news about cyberattacks is out of its domain.

The model and its training data are licensed **CC BY-NC-SA 4.0**. Until now, the project kept non-commercial
components out (the rule behind ADR 0037's choice of graph libraries).

## Decision

1. **The project is non-commercial.** The owner decided this on 2026-12-22. Non-commercial (NC) components may
   be used. ADR 0023 already records each source's licence, in case this ever changes.
2. **GO-KGC runs as a second extractor, beside gpt-oss-120b, not in its place** (ADR 0041 stands).
   - `gokgc.py` sends the model's own prompts, copied from its card, with thinking off and greedy decoding.
   - The ontology block is written for our questions. Attack classes carry the attack type and victim classes
     carry the sector, so a span-only model can still fill those two fixed-value fields.
   - Each triple is checked as the other extractor's facts are. The quote is the article sentence that holds its
     spans, and it must be found in the article. Values must fit the ontology.
   - The grade is set by rule (`grading.py`). The speaker comes from a rule over that sentence: attribution verbs
     and who uses them, and the journalist when nobody else is quoted.
   - Its claims carry their own extractor (`FinaPolat/Qwen3-8B-GO-KGC`) and prompt version (`go-kgc-v1+…`). The
     merge step (ADR 0011) folds them with the other extractor's attacks: the same organisation within 60 days.
3. **It runs as a separate GPU job** (`scripts/gokgc-job.sh`):
   - vLLM on an L4, with the model in bf16 and a 10,240-token context;
   - it reads the stored articles of each week from the private dataset;
   - it writes `rdf/gokgc-<week>.nt` and a private report back.

   The next weekly run merges and publishes these claims with everything else in `rdf/`. No hosted provider
   serves the model.
4. **The two extractors are compared fact by fact** in January's benchmark (ADR 0041), on the same gold set:
   - fields both can fill: victim, date, attack type, sector, attacker group, CVE, records, ransom;
   - failed quotes;
   - how often its rule-set speaker matches the other model's.
5. **Licence of what we publish.** The model's licence asks for credit and share-alike. Whether model outputs
   are "adapted material" is unsettled, so we take the cautious reading:
   - the public dataset is declared **CC BY-NC-SA 4.0**;
   - the model and its authors are credited on the methods page and in the dataset card.

## Consequences

- Each week costs a GPU job of about one hour on an L4, about USD 1 by estimate, besides the main run.
- The public graph can no longer be reused commercially. If the project ever becomes commercial, the
  `go-kgc-v1` claims must be removed, which is possible because each claim names its extractor. The dataset's
  licence would then need to be revisited.
- Wikidata entity linking, the model's second task, is not used yet. It would key organisations better than
  names, and would bring their domain, country, sector and parent. It is the next step if the extraction holds up.
- Non-English articles give GO-KGC few triples. The other extractor still covers them.
