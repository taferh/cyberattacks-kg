"""Sync a pipeline's work folder with Hugging Face datasets (ADR 0028).

- pull: before a run, fetch the source of truth (rdf/), the review queue and the logo cache from the private
  dataset, so merging sees every earlier run.
- push: after a run, upload everything but the derived indexes to the private dataset, and only the
  publication-filtered graph and logos to the public dataset (ADR 0021). Work left for the next run
  (raw/pending/) is replaced, not added to: a run takes over what it pulled (ADR 0039).

Needs huggingface_hub and a token with write access (HF_TOKEN).
"""

from __future__ import annotations

import hashlib
import secrets
from pathlib import Path

PRIVATE_PATTERNS = ["rdf/**", "review/**", "public/logos/**", "raw/structured/*/**", "raw/pending/**"]  # */**: month caches
PUSH_IGNORE = ["build/index/**", "build/*.nq", "**/*.part"]

# The public dataset's card: its licence follows from the GO-KGC extractor's (ADR 0043)
CARD = """---
license: cc-by-nc-sa-4.0
language:
- en
pretty_name: Cyberattack knowledge graph
tags:
- knowledge-graph
- rdf
- cybersecurity
---

# Cyberattack knowledge graph

Cyberattacks since 2020 as an RDF 1.2 graph (STIX 2.1 with an extension). Every claim is a named graph with its
source, evidence grade, speaker and quote. Code, ontology and method: https://github.com/taferh/cyberattacks-kg

- `public.nt`: the public graph, filtered for publication (no leak-site links, no individuals named);
- `views/`: the dashboard's prepared views; `logos/`: victims' logos.

## Licence and credits

CC BY-NC-SA 4.0. Some claims from news articles are extracted with GO-KGC
([FinaPolat/Qwen3-8B-GO-KGC](https://huggingface.co/FinaPolat/Qwen3-8B-GO-KGC), F. Polat, I. Tiddi and P. Groth,
CC BY-NC-SA 4.0); each such claim names it as its extractor. MITRE ATT&CK® © The MITRE Corporation, reproduced with
its permission. CISA KEV is CC0. CVE records per the CVE Program Terms of Use. Group profiles and press reports
courtesy of ransomware.live. EPSS scores by FIRST. Other sources and their terms: docs/sources.md in the repository.
"""


def pull(work: Path, private_repo: str) -> list[str]:
    from huggingface_hub import HfApi, snapshot_download

    api = HfApi()
    if not api.repo_exists(private_repo, repo_type="dataset"):
        return []
    path = snapshot_download(private_repo, repo_type="dataset", local_dir=work, allow_patterns=PRIVATE_PATTERNS)
    return sorted(str(p.relative_to(work)) for p in Path(path).rglob("*") if p.is_file())


FLAT_LOGO_EXTS = ("png", "ico", "svg", "jpg", "jpeg", "webp", "gif")


def push(work: Path, private_repo: str, public_repo: str | None, message: str) -> None:
    from huggingface_hub import HfApi

    api = HfApi()
    api.create_repo(private_repo, repo_type="dataset", private=True, exist_ok=True)
    private_deletes = ["raw/pending/**", *[f"public/logos/*.{ext}" for ext in FLAT_LOGO_EXTS]]
    api.upload_folder(folder_path=work, repo_id=private_repo, repo_type="dataset", ignore_patterns=PUSH_IGNORE,
                      delete_patterns=private_deletes, commit_message=message)
    if public_repo and (work / "public/public.nt").exists():
        (work / "public/README.md").write_text(CARD, encoding="utf-8")
        api.create_repo(public_repo, repo_type="dataset", private=False, exist_ok=True)
        public_deletes = [f"logos/*.{ext}" for ext in FLAT_LOGO_EXTS]
        api.upload_folder(folder_path=work / "public", repo_id=public_repo, repo_type="dataset",
                          delete_patterns=public_deletes, commit_message=message)


def _git_blob_id(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()


def _space_readme(dataset: str) -> bytes:
    return (
        "---\n"
        "title: Cyberattack knowledge graph\n"
        "emoji: 🛡️\n"
        "colorFrom: gray\n"
        "colorTo: red\n"
        "sdk: docker\n"
        "app_port: 7860\n"
        "hf_oauth: true\n"
        "hf_oauth_expiration_minutes: 480\n"
        "pinned: false\n"
        "license: mit\n"
        "short_description: Cyberattacks since 2020 as a knowledge graph, with evidence\n"
        "---\n\n"
        "Public views, read-only SPARQL at `/sparql`, a read-only Streamable HTTP MCP Endpoint at `/mcp`,\n"
        "and a graph agent for invited users, over the\n"
        f"publication-filtered graph in [{dataset}](https://huggingface.co/datasets/{dataset}).\n"
        "Code and methods: https://github.com/taferh/cyberattacks-kg\n"
    ).encode("utf-8")


def collect_space_files(root: Path, public_repo: str) -> dict[str, bytes]:
    """Return the exact Space repository file mapping staged in memory."""
    files: dict[str, bytes] = {}
    src_root = root / "src/cyberkg"
    if src_root.is_dir():
        for p in sorted(src_root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root)
            if "__pycache__" in rel.parts or p.suffix == ".pyc":
                continue
            if p.suffix == ".py" or (len(rel.parts) >= 4 and rel.parts[2] == "data"):
                files[rel.as_posix()] = p.read_bytes()
    ont_root = root / "ontology"
    if ont_root.is_dir():
        for p in sorted(ont_root.glob("*.ttl")):
            if p.is_file():
                files[p.relative_to(root).as_posix()] = p.read_bytes()
    site_root = root / "site"
    if site_root.is_dir():
        for p in sorted(site_root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root)
            if len(rel.parts) >= 2 and rel.parts[1] == "data":
                continue
            files[rel.as_posix()] = p.read_bytes()
    for rel_str in ("scripts/qlever.sh", "space/start.sh", "space/Dockerfile"):
        p = root / rel_str
        if p.is_file():
            files[rel_str] = p.read_bytes()
    if (root / "space/Dockerfile").is_file():
        files["Dockerfile"] = (root / "space/Dockerfile").read_bytes()
    files["README.md"] = _space_readme(public_repo)
    return files


def sync_space(root: Path, space_repo: str, public_repo: str, message: str = "Sync Space from GitHub",
               api=None) -> dict[str, object]:
    """Sync ontology, code, site, and Space config to the Hugging Face Space if any file changed."""
    if api is None:
        from huggingface_hub import CommitOperationAdd, CommitOperationDelete, HfApi
        api = HfApi()
    else:
        from huggingface_hub import CommitOperationAdd, CommitOperationDelete

    api.create_repo(space_repo, repo_type="space", space_sdk="docker", exist_ok=True)
    api.add_space_variable(space_repo, "CYBERKG_PUBLIC_REPO", public_repo)
    if "CYBERKG_SESSION_SECRET" not in api.get_space_secrets(space_repo):
        api.add_space_secret(space_repo, "CYBERKG_SESSION_SECRET", secrets.token_hex(32))

    desired = collect_space_files(root, public_repo)
    remote: dict[str, str | None] = {}
    for entry in api.list_repo_tree(space_repo, repo_type="space", recursive=True):
        path = getattr(entry, "path", None)
        if not path or getattr(entry, "blob_id", None) is None:
            continue
        remote[path] = entry.blob_id

    ops = []
    for path, data in sorted(desired.items()):
        if remote.get(path) != _git_blob_id(data):
            ops.append(CommitOperationAdd(path_in_repo=path, path_or_fileobj=data))
    for path in sorted(remote):
        if path.startswith(("src/", "ontology/", "site/")) and path not in desired:
            ops.append(CommitOperationDelete(path_in_repo=path))

    if not ops:
        return {"updated": 0, "rebuilt": False}
    api.create_commit(repo_id=space_repo, operations=ops, commit_message=message, repo_type="space")
    return {"updated": len(ops), "rebuilt": True}
