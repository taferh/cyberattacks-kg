#!/usr/bin/env bash
# GO-KGC over stored articles, on a GPU, as a Hugging Face Job (ADR 0043).
#
#   hf jobs run --flavor l4x1 --timeout 3h --secrets HF_TOKEN \
#     -e CYBERKG_REF=claude/adoring-ramanujan-jbv9yx -e CYBERKG_PRIVATE_DATASET=<user>/cyberattack-graph-private \
#     -e GOKGC_TAGS=202612120000-202612190000 \
#     docker.io/vllm/vllm-openai:latest \
#     bash -c 'curl -sSL https://raw.githubusercontent.com/taferh/cyberattacks-kg/$CYBERKG_REF/scripts/gokgc-job.sh | bash'
#
# It reads raw/articles/<tag>.jsonl.gz from the private dataset (every week that has no rdf/gokgc-<tag>.nt yet,
# or only the weeks in GOKGC_TAGS), serves FinaPolat/Qwen3-8B-GO-KGC with vLLM, and writes
# rdf/gokgc-<tag>.nt (claims) and review/gokgc-<tag>.json (private report) back to the private dataset.
# The next pipeline run picks the claims up with every other file in rdf/, merges and publishes them.
#
# The model is CC BY-NC-SA 4.0: this project is non-commercial (ADR 0043). An 8B model in bf16 needs a 24 GB GPU
# (l4x1 or a10g-small); its context is 10,240 tokens.
set -euo pipefail
: "${CYBERKG_PRIVATE_DATASET:?set CYBERKG_PRIVATE_DATASET}"
REF=${CYBERKG_REF:-main}
MODEL=${GOKGC_MODEL:-FinaPolat/Qwen3-8B-GO-KGC}
TIMEOUT_MIN=${CYBERKG_TIMEOUT_MIN:-$(( ${HF_JOB_TIMEOUT:-10800} / 60 ))}
DEADLINE=$(( $(date +%s) + (TIMEOUT_MIN - 15) * 60 ))
WORK=/tmp/gokgc-work
mkdir -p /tmp/cyberkg "$WORK" && cd /tmp/cyberkg
if [[ -n "${CYBERKG_SRC:-}" ]]; then cp -r "$CYBERKG_SRC"/. .
else curl -sSL "https://codeload.github.com/taferh/cyberattacks-kg/tar.gz/refs/heads/$REF" | tar xz --strip-components=1
fi
python3 -m pip install -q --disable-pip-version-check rdflib huggingface_hub pycountry
PY="env PYTHONPATH=/tmp/cyberkg/src python3"

# which weeks: the articles stored, less those already done (or only GOKGC_TAGS)
TAGS=$($PY - <<PYEOF
import os
from huggingface_hub import HfApi
files = HfApi().list_repo_files("$CYBERKG_PRIVATE_DATASET", repo_type="dataset")
stored = sorted(f[len("raw/articles/"):-len(".jsonl.gz")] for f in files if f.startswith("raw/articles/") and f.endswith(".jsonl.gz"))
done = {f[len("rdf/gokgc-"):-3] for f in files if f.startswith("rdf/gokgc-")}
want = os.environ.get("GOKGC_TAGS", "").split()
print(" ".join(t for t in stored if ((t in want) if want else (t not in done))))
PYEOF
)
[[ -z "$TAGS" ]] && { echo "nothing to do"; exit 0; }
echo "weeks: $TAGS"

vllm serve "$MODEL" --port 8000 --max-model-len 10240 --gpu-memory-utilization 0.92 --max-num-seqs 32 \
  > /tmp/vllm.log 2>&1 &
VLLM=$!
for _ in $(seq 120); do curl -sf localhost:8000/v1/models >/dev/null && break; sleep 10; done
curl -sf localhost:8000/v1/models >/dev/null || { tail -50 /tmp/vllm.log; echo "vLLM did not start"; exit 1; }
echo "vLLM ready: $MODEL"

status=0
for tag in $TAGS; do
  $PY -c "from huggingface_hub import hf_hub_download as d; print(d('$CYBERKG_PRIVATE_DATASET', 'raw/articles/$tag.jsonl.gz', repo_type='dataset', local_dir='$WORK'))"
  mkdir -p "$WORK/rdf" "$WORK/review"
  if $PY -m cyberkg gokgc "$WORK/raw/articles/$tag.jsonl.gz" --model "$MODEL" --workers 32 --deadline "$DEADLINE" \
       --out "$WORK/rdf/gokgc-$tag.nt" --report "$WORK/review/gokgc-$tag.json"; then
    $PY - <<PYEOF
from huggingface_hub import HfApi
api = HfApi()
for p in ("rdf/gokgc-$tag.nt", "review/gokgc-$tag.json"):
    api.upload_file(path_or_fileobj="$WORK/" + p, path_in_repo=p, repo_id="$CYBERKG_PRIVATE_DATASET", repo_type="dataset",
                    commit_message="GO-KGC claims, $tag")
print("uploaded", "$tag")
PYEOF
  else status=1; echo "GO-KGC failed on $tag"; fi
  [[ $(date +%s) -gt $DEADLINE ]] && { echo "out of time; the remaining weeks are left for the next job"; break; }
done
kill $VLLM 2>/dev/null || true
exit $status
