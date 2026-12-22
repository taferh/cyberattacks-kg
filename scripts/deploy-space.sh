#!/usr/bin/env bash
# Create or update the public Hugging Face Space (ADR 0024, ADR 0028). Needs huggingface_hub and HF_TOKEN
# with write access.
#
#   scripts/deploy-space.sh <user>/cyberattack-graph <user>/cyberattack-graph
#                           (the Space)              (the public dataset it serves)
#
# Settings: the Space's secrets are set from the environment when present:
#   CYBERKG_INVITED         comma-separated Hugging Face usernames allowed to use the live agent (a secret,
#                           so the list is not public)
#   CYBERKG_AGENT_TOKEN     the token the Space uses for invited users' model calls (stored as HF_TOKEN; use a
#                           fine-grained token with "Make calls to Inference Providers" only)
#   CYBERKG_SESSION_SECRET  signs sign-in cookies; generated if missing
# Limits (variables): CYBERKG_USER_DAILY (20), CYBERKG_OWN_KEY_DAILY (50), CYBERKG_SPACE_DAILY (200).
set -euo pipefail
SPACE=${1:?usage: $0 SPACE PUBLIC_DATASET} DATASET=${2:?usage: $0 SPACE PUBLIC_DATASET}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/scripts" "$STAGE/space"
cp -r "$ROOT/src" "$ROOT/ontology" "$ROOT/site" "$STAGE/"
cp "$ROOT/scripts/qlever.sh" "$STAGE/scripts/"
cp "$ROOT/space/start.sh" "$ROOT/space/Dockerfile" "$STAGE/space/"
cp "$ROOT/space/Dockerfile" "$STAGE/Dockerfile"
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
cat > "$STAGE/README.md" <<MD
---
title: Cyberattack knowledge graph
emoji: 🛡️
colorFrom: gray
colorTo: red
sdk: docker
app_port: 7860
hf_oauth: true
hf_oauth_expiration_minutes: 480
pinned: false
license: mit
short_description: Cyberattacks since 2020 as a knowledge graph, with evidence
---

Public views, read-only SPARQL at \`/sparql\` and a graph agent for invited users, over the
publication-filtered graph in [$DATASET](https://huggingface.co/datasets/$DATASET).
Code and methods: https://github.com/taferh/cyberattacks-kg
MD
python3 - "$SPACE" "$DATASET" "$STAGE" <<'PY'
import os, secrets, sys
from huggingface_hub import HfApi
space, dataset, stage = sys.argv[1:]
api = HfApi()
api.create_repo(space, repo_type="space", space_sdk="docker", exist_ok=True)
api.add_space_variable(space, "CYBERKG_PUBLIC_REPO", dataset)
for k in ("CYBERKG_USER_DAILY", "CYBERKG_OWN_KEY_DAILY", "CYBERKG_SPACE_DAILY"):
    if os.environ.get(k):
        api.add_space_variable(space, k, os.environ[k])
if os.environ.get("CYBERKG_INVITED"):
    api.add_space_secret(space, "CYBERKG_INVITED", os.environ["CYBERKG_INVITED"])
if os.environ.get("CYBERKG_AGENT_TOKEN"):
    api.add_space_secret(space, "HF_TOKEN", os.environ["CYBERKG_AGENT_TOKEN"])
if os.environ.get("CYBERKG_SESSION_SECRET") or "CYBERKG_SESSION_SECRET" not in api.get_space_secrets(space):
    api.add_space_secret(space, "CYBERKG_SESSION_SECRET", os.environ.get("CYBERKG_SESSION_SECRET") or secrets.token_hex(32))
api.upload_folder(folder_path=stage, repo_id=space, repo_type="space", commit_message="Deploy from GitHub",
                  delete_patterns=["src/**", "ontology/**", "site/**"])
print(f"https://huggingface.co/spaces/{space}")
PY
