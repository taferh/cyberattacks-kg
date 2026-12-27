# The pipeline

One run takes the sources to the public graph. It runs as a Hugging Face Job in the QLever image (ADR 0028),
or anywhere with `scripts/hf-job.sh`. The code is in `src/cyberkg/pipeline.py`, and each step writes its counts
to `build/run-report.json`.

| Step | Module | What it does | Decisions |
|---|---|---|---|
| structured | `converters/` | Downloads KEV, MITRE ATT&CK, MISP, a leak-site tracker, the HHS breach portal and ransomware.live's free group profiles and press list; then the CVE List records and EPSS scores of every CVE the other sources name; converts them to claims (product categories by rule); checks them with SHACL (a sample for large files) | 0012, 0021, 0031, 0036 |
| discover | `discover.py` | GDELT GKG files → candidate stories (title rule or ≥4 cyber themes; syndicated copies collapsed) | 0023, 0032 |
| triage | `triage.py` | The model drops obvious non-incidents by title, 40 at a time; when unsure, it keeps the story | 0032 |
| fetch | `fetch.py` | Fetches the article (2 s between requests to one site), extracts the main text, stores it privately | 0023 |
| extract | `extract.py` | The model fills a fixed form per incident, every fact with a verbatim quote; the code checks every quote, grades by rule, and keeps only values from the ontology's lists | 0012, 0006 |
| extract (2nd) | `gokgc.py`, `scripts/gokgc-job.sh` | A separate GPU job: GO-KGC returns typed triples grounded in text spans, from our ontology block; the code maps them, quotes the sentence that holds them, sets the speaker and grade by rule; `rdf/gokgc-<week>.nt` is merged by the next run | 0043 |
| merge | `merge.py` | Folds organisations, groups and attacks by rule into a rename map; partial matches go to `review/review.jsonl` | 0011 |
| load | `rdf12.py`, `scripts/qlever.sh` | N-Triples 1.2 → N-Quads, one graph per claim, renames applied → QLever | 0019, 0020 |
| infer | `infer.py` | Parent roll-ups, proposed campaigns, possible CVEs of an attack (from its group) and leak-site claims later reported to a regulator, as inferred facts with their rule and premises | 0017, 0036 |
| check | `checks.py`, `validate.py` | SPARQL checks on the whole graph, plus SHACL on a sample; any failure stops publication | 0031 |
| publish | `publish.py` | The public graph: anonymous victims, withheld quotes and sources, a final scan for names and `.onion` addresses | 0021 |
| logos | `logos.py` | Declared site icons, for named victims only, stored with the site | 0025 |

## Rules worth knowing

- **Quote check:** case, whitespace, typographic quotes and dashes are forgiven, and "..." may skip words.
  Paraphrases fail, as do quotes under 20 characters. The victim's name must appear in the victim quote. A
  domain or CVE must appear in its own quote, or it is dropped.
- **Grades:** the lowest of the model's suggestion, a ceiling per speaker (a victim, investigator, government,
  regulator or AI provider can confirm; threat intelligence can attribute only if it gives reasons; journalists
  and attackers only claim), and a ceiling per source kind (leak-site trackers never go above claimed).
  Hedged quotes ("may have", "likely", "vermutlich", "presunto", ...) become speculative. AI involvement is
  confirmed only by those who would know, and only when the quote talks about AI. A state link is confirmed
  only by a government.
- **Inferred facts (ADR 0036):** each records its rule and the claims it rests on, and is graded `inferred`:
  - `product-category`: a product's category (VPN, email server, file transfer…) from keywords in its vendor and
    product name (`categories.py`);
  - `group-exploits-cve`: an attack by a group that a source says exploits a CVE, dated 0–730 days after the CVE
    was published (or listed by CISA), possibly went through that CVE. A lead to check, never shown as a finding;
    speculative group claims are not used;
  - `claim-later-reported`: a leak-site claim against an organisation that the organisation itself reports to a
    regulator between 60 days before and 365 days after the listing; each claim pairs with at most one report,
    the nearest first.
- **Merge:** these are folded together:
  - an organisation keyed by name, into the domain-keyed record with the same name and a compatible country;
  - two name-keyed records with the same name and country;
  - groups whose names or aliases normalise to the same key ("LockBit 3.0" = "lockbit3" = "LockBit", but not APT28 = APT29);
  - attacks on the same organisation within 60 days and with no conflicting group.
  
  Every fold is a `cy:mergedInto` statement, and the files themselves are never rewritten.
- **Publication:**
  - **Who is named:** a victim is named if a claim graded confirmed, attributed or claimed supports the attack
    (leak-site listings count, marked as claims on the pages; ADR 0035), and only if it is not flagged as an
    individual (by the model), its name has no personal title or professional suffix, and it is not a bare
    personal-looking name ("Jane Doe": starts with a given name, no word that marks an organisation).
  - **Anonymous victims:**
    - salted IRIs (`CYBERKG_PUBLIC_SALT`, kept secret), so a domain cannot be hashed and looked up;
    - names, domains, labels, logos and parent links dropped;
    - quotes on their claims withheld, and any other quote that names them withheld too;
    - news sources that mention them published without URL and title;
    - leak-site records stripped of the victim name.
  - **Reference text** (about groups, techniques, malware, CVEs, products, MITRE campaigns, sources) is checked
    for anonymous victims' names of two words or more only: a one-word name there is a common word ("Alpha" in
    the alias "ALPHA SPIDER"), not a victim.

## Running it

```sh
# dry run on the fixtures, no network or model needed
CYBERKG_SRC=$PWD RUN_FROM=2024-03-01 RUN_TO=2024-03-02 CYBERKG_CONFIG=tests/fixtures/dry-run.json \
  podman run --rm -v $PWD:$PWD -w $PWD --entrypoint bash docker.io/adfreiburg/qlever:latest scripts/hf-job.sh

# a real run: see the header of scripts/hf-job.sh for the `hf jobs run` command
```

The model is configured by environment variables:
- `CYBERKG_EXTRACT_MODEL` (default `openai/gpt-oss-120b:cheapest`: the same model through the router's lowest-priced provider; about USD 8 a week through the default routing, about a quarter of that this way);
- `CYBERKG_LLM_BASE_URL` (default Hugging Face Inference Providers);
- `CYBERKG_LLM_API_KEY` or `HF_TOKEN`.
