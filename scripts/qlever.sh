#!/usr/bin/env bash
# Build a QLever index from N-Quads and serve it (ADR 0019, ADR 0020).
#   scripts/qlever.sh index DIR NAME FILE.nq     # builds DIR/NAME.* (with a text index over literals)
#   scripts/qlever.sh serve DIR NAME [PORT]      # serves it; QLEVER_TOKEN sets the access token
# ENGINE=podman|docker runs the QLever image; ENGINE=native runs the binaries directly (inside the QLever
# image, as in a Hugging Face Job). Default: native if qlever-index is installed, else podman, else docker.
set -euo pipefail
QBIN=${QLEVER_BIN:-/qlever}
if [[ -z "${ENGINE:-}" ]]; then
  if [[ -x "$QBIN/qlever-index" ]]; then ENGINE=native; else ENGINE=$(command -v podman || command -v docker); fi
fi
IMAGE=${QLEVER_IMAGE:-docker.io/adfreiburg/qlever:latest}
cmd=$1 dir=$(realpath "$2") name=$3
case $cmd in
  index)
    echo '{"num-triples-per-batch": 1000000, "ascii-prefixes-only": false}' > "$dir/$name.settings.json"
    args=(-i "$name" -f "$(basename "$4")" -F nq -p true -s "$name.settings.json" -W)
    if [[ $ENGINE == native ]]; then
      (cd "$dir" && "$QBIN/qlever-index" "${args[@]}" > "$name.index.log" 2>&1)
    else
      chmod a+w "$dir"   # the image runs as a non-root user
      "$ENGINE" run --rm -v "$dir:/data" -w /data --entrypoint /qlever/qlever-index "$IMAGE" "${args[@]}" > "$dir/$name.index.log" 2>&1
    fi ;;
  serve)
    port=${4:-7001}
    args=(-i "$name" -p "$port" -t -a "${QLEVER_TOKEN:-change-me}" -m "${QLEVER_MEMORY:-6GB}" -c 4GB -s 120s)
    if [[ $ENGINE == native ]]; then
      # stop the server an earlier load started on this name, and wait until its port is free
      if [[ -f "$dir/$name.pid" ]]; then
        old=$(cat "$dir/$name.pid"); kill "$old" 2>/dev/null || true
        for _ in $(seq 30); do kill -0 "$old" 2>/dev/null || break; sleep 1; done
      fi
      # the server alone in the background, every stream away from the caller's pipes: a backgrounded
      # `cd && server` list keeps a subshell holding them, and the caller then waits for ever
      cd "$dir"
      nohup "$QBIN/qlever-server" "${args[@]}" < /dev/null > "$name.server.log" 2>&1 &
      echo $! > "$dir/$name.pid"
    else
      chmod a+w "$dir"
      "$ENGINE" rm -f "qlever-$name" > /dev/null 2>&1 || true
      "$ENGINE" run -d --name "qlever-$name" -p "$port:$port" -v "$dir:/data" -w /data \
        --entrypoint /qlever/qlever-server "$IMAGE" "${args[@]}" > /dev/null
    fi ;;
  *) echo "usage: $0 index|serve DIR NAME [FILE.nq|PORT]" >&2; exit 2 ;;
esac
