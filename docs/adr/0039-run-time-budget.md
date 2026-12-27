# 0039: A weekly run has a time budget, carries unfinished work over and never loses what it did

- Status: accepted
- Date: 2026-12-21

## Context

The first real Hugging Face Job ran for more than four hours on one week of news. Two things made that risky:

- The job pushed to the datasets only after the whole pipeline had finished. A job stopped at its timeout (6 h)
  or failing in a late step lost everything, the downloads and model answers included.
- The slow steps wait on the language model, not the CPU: triage sent its title batches one at a time, and each
  article's extraction can wait up to three times 180 s when the model router is slow or rate-limited. Nothing
  was logged while they ran.

## Decision

1. **A deadline.** `scripts/hf-job.sh` sets `CYBERKG_DEADLINE` to 20 minutes before the job's timeout
   (`CYBERKG_TIMEOUT_MIN`, default 360). Fetching and extraction stop starting new work 90 minutes before the
   deadline (config `reserve_minutes`), so loading, rules, checks, publishing and logos still fit; logo lookups stop
   10 minutes before it.
2. **Carry-over.** Candidates not fetched and articles not extracted are written to `raw/pending/`, kept in the
   private dataset, and taken over by the next run, which removes them from the dataset when it pushes.
3. **Nothing lost on failure.** If the pipeline fails, the job still pushes the work folder to the private
   dataset (nothing to the public one, and the Space is not restarted), so a rerun starts from the cached
   downloads and the extractions already made.
4. **No silent hang.** The first job finished merging after 2 h 26 min and then sat in the QLever load (about
   two minutes locally) until its timeout. A QLever index build or server start now fails after 30 minutes
   (`index_timeout_minutes`), a server that does not answer within 3 minutes fails the run instead of being
   ignored, and the error carries the end of QLever's own log. The job script also stops the pipeline 10 minutes
   before the job's own timeout, whatever it is doing. Files in `rdf/` are written to a temporary file and renamed,
   so a stopped run never leaves a truncated source file to push.
5. **No paying twice.** A rerun of the same dates reuses the news extraction a run saved (`reuse_news`) and extracts only the articles carried over, into files of their own. The job reads its timeout from `HF_JOB_TIMEOUT`.
6. **Faster and visible.** Triage sends 8 batches at a time. Fetch, triage and extraction log their progress with
   an estimate of the time left.

## Consequences

- A week with more articles than the budget allows is finished over the following runs; the run report says how
  many were left (`left for the next run`) and how many came from earlier runs.
- Set `CYBERKG_TIMEOUT_MIN` to match `--timeout`; otherwise the job's own timeout can come first and the work is
  lost.
