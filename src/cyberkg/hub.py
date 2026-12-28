"""Sync a pipeline's work folder with Hugging Face datasets (ADR 0028).

- pull: before a run, fetch the source of truth (rdf/), the review queue and the logo cache from the private
  dataset, so merging sees every earlier run.
- push: after a run, upload everything but the derived indexes to the private dataset, and only the
  publication-filtered graph and logos to the public dataset (ADR 0021). Work left for the next run
  (raw/pending/) is replaced, not added to: a run takes over what it pulled (ADR 0039).

Needs huggingface_hub and a token with write access (HF_TOKEN).
"""

from __future__ import annotations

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
