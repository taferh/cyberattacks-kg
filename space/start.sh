#!/usr/bin/env bash
# Start the Space: fetch the public graph, index it, serve QLever on localhost, then the web service.
#   CYBERKG_PUBLIC_REPO   the public dataset (e.g. you/cyberattack-graph); skipped if $CYBERKG_DATA/public has .nt files
set -euo pipefail
DATA=${CYBERKG_DATA:-/data}
cd "$(dirname "$0")"
mkdir -p "$DATA/public" "$DATA/index" "$DATA/logs"
if [[ -n "${CYBERKG_PUBLIC_REPO:-}" ]]; then
  python - <<PY
from huggingface_hub import snapshot_download
snapshot_download("$CYBERKG_PUBLIC_REPO", repo_type="dataset", local_dir="$DATA/public", allow_patterns=["*.nt", "logos/**", "views/**"])
PY
elif ! compgen -G "$DATA/public/*.nt" > /dev/null; then
  echo "set CYBERKG_PUBLIC_REPO or put the public .nt files in $DATA/public" >&2
  exit 1
fi
python -m cyberkg nquads "$DATA"/public/*.nt --out "$DATA/index/public.nq"
ENGINE=native scripts/qlever.sh index "$DATA/index" public "$DATA/index/public.nq"
rm -f "$DATA/index/public.nq"
# A random access token: QLever's updates stay closed, the web service never sends it.
QLEVER_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n') QLEVER_MEMORY=${QLEVER_MEMORY:-4GB} \
  ENGINE=native scripts/qlever.sh serve "$DATA/index" public 7001
for _ in $(seq 120); do
  curl -sf -o /dev/null --data-urlencode 'query=ASK {}' http://127.0.0.1:7001 && break
  sleep 1
done
export CYBERKG_QLEVER=http://127.0.0.1:7001
# Reuse the pre-built views shipped in the public dataset when present so wake-ups stay fast; rebuild only if missing.
export CYBERKG_VIEWS="$DATA/views"
if [[ -f "$DATA/public/views/meta.json" ]]; then
  rm -rf "$CYBERKG_VIEWS"
  cp -r "$DATA/public/views" "$CYBERKG_VIEWS"
else
  python -m cyberkg views --endpoint "$CYBERKG_QLEVER" --out "$CYBERKG_VIEWS"
fi
exec python -m cyberkg.space
