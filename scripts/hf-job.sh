#!/usr/bin/env bash
# One pipeline run inside the QLever image, as a Hugging Face Job (ADR 0028), or anywhere with that image.
#
#   hf jobs run --flavor cpu-upgrade --timeout 12h \
#     --secrets HF_TOKEN --secrets CYBERKG_PUBLIC_SALT \
#     -e CYBERKG_REF=claude/adoring-ramanujan-jbv9yx -e RUN_FROM=2026-12-12 -e RUN_TO=2026-12-19 \
#     -e CYBERKG_PRIVATE_DATASET=<user>/cyberattack-graph-private -e CYBERKG_PUBLIC_DATASET=<user>/cyberattack-graph \
#     docker.io/adfreiburg/qlever:latest \
#     bash -c 'curl -sSL https://raw.githubusercontent.com/taferh/cyberattacks-kg/$CYBERKG_REF/scripts/hf-job.sh | bash'
#
# Weekly, on a schedule (RUN_FROM and RUN_TO default to the last 7 days; CYBERKG_SPACE is restarted after the
# push so it loads the new public graph):
#
#   hf jobs scheduled run "17 2 * * 1" --flavor cpu-upgrade --timeout 12h --name cyberkg-weekly \
#     --secrets HF_TOKEN --secrets CYBERKG_PUBLIC_SALT -e CYBERKG_REF=main \
#     -e CYBERKG_PRIVATE_DATASET=<user>/cyberattack-graph-private -e CYBERKG_PUBLIC_DATASET=<user>/cyberattack-graph \
#     -e CYBERKG_SPACE=<user>/cyberattack-graph docker.io/adfreiburg/qlever:latest \
#     bash -c 'curl -sSL https://raw.githubusercontent.com/taferh/cyberattacks-kg/$CYBERKG_REF/scripts/hf-job.sh | bash'
#
# Time (ADR 0039): the job's --timeout is read from HF_JOB_TIMEOUT (elsewhere: CYBERKG_TIMEOUT_MIN, default 720).
# The pipeline stops fetching and extracting in time to finish before it, and leaves the rest for the next run;
# rerunning the same dates reuses what was extracted and does only what was left. If the pipeline fails, the
# private dataset still gets what was done (nothing is published), so a rerun does not start from scratch.
#
# Without CYBERKG_PRIVATE_DATASET nothing is pulled or pushed (a dry run). CYBERKG_CONFIG names a JSON file in
# the repository that overrides the default sources (for example tests/fixtures/dry-run.json).
set -euo pipefail
# finish 20 minutes before the job's timeout, to leave time for the push; Hugging Face Jobs set HF_JOB_TIMEOUT
# (seconds) from --timeout, so the two cannot disagree; CYBERKG_TIMEOUT_MIN is for running elsewhere
TIMEOUT_MIN=${CYBERKG_TIMEOUT_MIN:-$(( ${HF_JOB_TIMEOUT:-43200} / 60 ))}
export CYBERKG_DEADLINE=${CYBERKG_DEADLINE:-$(( $(date +%s) + (TIMEOUT_MIN - 20) * 60 ))}
echo "time budget: $TIMEOUT_MIN min; the pipeline finishes by $(date -u -d @"$CYBERKG_DEADLINE" +%H:%M) UTC"
RUN_TO=${RUN_TO:-$(date -u +%F)}
RUN_FROM=${RUN_FROM:-$(date -u -d "$RUN_TO - 7 days" +%F)}
REF=${CYBERKG_REF:-main}
WORK=${CYBERKG_WORK:-/tmp/cyberkg-work}
mkdir -p /tmp/cyberkg && cd /tmp/cyberkg
if [[ -n "${CYBERKG_SRC:-}" ]]; then
  cp -r "$CYBERKG_SRC"/. .           # a local checkout, for testing this script
else
  curl -sSL "https://codeload.github.com/taferh/cyberattacks-kg/tar.gz/refs/heads/$REF" | tar xz --strip-components=1
fi
python3 -m venv /tmp/cyberkg-venv
/tmp/cyberkg-venv/bin/pip install -q --disable-pip-version-check rdflib pyshacl trafilatura huggingface_hub pillow
PY="env PYTHONPATH=/tmp/cyberkg/src /tmp/cyberkg-venv/bin/python"
export ENGINE=native QLEVER_MEMORY=${QLEVER_MEMORY:-4GB}
if [[ -n "${CYBERKG_PRIVATE_DATASET:-}" ]]; then
  $PY -c "from cyberkg import hub; from pathlib import Path; print('pulled', len(hub.pull(Path('$WORK'), '$CYBERKG_PRIVATE_DATASET')), 'files')"
fi
status=0
# a hard stop 10 minutes before the job's own, so even a hung step leaves time to save the work done
timeout --kill-after=60 $(( CYBERKG_DEADLINE + 600 - $(date +%s) )) \
  $PY -m cyberkg run --work "$WORK" --from "${RUN_FROM:?}" --to "${RUN_TO:?}" ${CYBERKG_CONFIG:+--config "$CYBERKG_CONFIG"} || status=$?
[[ $status -eq 124 || $status -eq 137 ]] && echo "the pipeline ran out of time and was stopped"
if [[ -n "${CYBERKG_PRIVATE_DATASET:-}" ]]; then
  if [[ $status -eq 0 ]]; then
    $PY -c "from cyberkg import hub; from pathlib import Path; hub.push(Path('$WORK'), '$CYBERKG_PRIVATE_DATASET', '${CYBERKG_PUBLIC_DATASET:-}', 'run $RUN_FROM to $RUN_TO')"
    if [[ -n "${CYBERKG_SPACE:-}" ]]; then
      $PY -c "from huggingface_hub import HfApi; HfApi().restart_space('$CYBERKG_SPACE')" || echo "Space restart failed"
    fi
  else  # keep what was done in the private dataset; publish nothing
    echo "pipeline failed (exit $status): saving the work done so far to the private dataset only"
    $PY -c "from cyberkg import hub; from pathlib import Path; hub.push(Path('$WORK'), '$CYBERKG_PRIVATE_DATASET', None, 'partial run $RUN_FROM to $RUN_TO (failed, exit $status)')"
  fi
fi
cat "$WORK/build/run-report.json" || true
exit $status
