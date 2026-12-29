"""Tests for retrospective news RDF cleaning (clean_news.py) and Space sync (hub.sync_space)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
from types import SimpleNamespace

from cyberkg import clean_news, hub, ns
from cyberkg.model import IRI, Batch, Claim, Literal, date_lit
from cyberkg.rdf12 import to_nquads, write_ntriples12
from cyberkg.sources import Source
from cyberkg.validate import validate


def _legacy_batch() -> Batch:
    b = Batch()
    src_ru = Source("news-ru-1", "RU roundup", "news", "https://ru.example/1")
    src_it = Source("news-it-1", "IT notice", "news", "https://it.example/1")
    src_dd = Source("news-dd-1", "DoorDash report", "news", "https://dd.example/1")
    for s in (src_ru, src_it, src_dd):
        s.describe(b)
    b.state(src_ru.iri, ns.cy("publishedDate"), date_lit("2026-12-25"))
    b.state(src_it.iri, ns.cy("publishedDate"), date_lit("2026-12-25"))
    b.state(src_dd.iri, ns.cy("publishedDate"), date_lit("2026-12-25"))

    # Legacy collided org/name/x--us holding two unrelated Cyrillic victims
    legacy_org = IRI(f"{ns.ID}org/name/x--us")
    b.typed(legacy_org, "Organisation")
    a_fbi = IRI(ns.attack_iri("news", "fbi"))
    a_cia = IRI(ns.attack_iri("news", "cia"))
    b.typed(a_fbi, "Attack")
    b.typed(a_cia, "Attack")
    q_fbi = "ФБР подтвердило атаку на внутренние системы."
    q_cia = "ЦРУ заявило об инциденте безопасности в сети."
    b.claim(Claim(a_fbi, IRI(ns.cy("victim")), legacy_org, src_ru.iri, "confirmed", "llm:m", quote=q_fbi))
    b.claim(Claim(legacy_org, IRI(ns.cy("nameMentioned")), Literal("ФБР"), src_ru.iri, "confirmed", "llm:m", quote=q_fbi))
    b.claim(Claim(a_cia, IRI(ns.cy("victim")), legacy_org, src_ru.iri, "confirmed", "llm:m", quote=q_cia))
    b.claim(Claim(legacy_org, IRI(ns.cy("nameMentioned")), Literal("ЦРУ"), src_ru.iri, "confirmed", "llm:m", quote=q_cia))

    # Legacy /group/x with declared label matching quote + unresolvable /group/x
    legacy_grp = IRI(f"{ns.ID}group/x")
    b.typed(legacy_grp, "AttackerGroup")
    b.label(legacy_grp, "Артекс")
    b.claim(Claim(a_fbi, IRI(ns.cy("attackedBy")), legacy_grp, src_ru.iri, "claimed", "llm:m",
                  quote="Группа Артекс взяла на себя ответственность за атаку."))
    b.claim(Claim(a_cia, IRI(ns.cy("attackedBy")), legacy_grp, src_ru.iri, "claimed", "llm:m",
                  quote="Неизвестные злоумышленники проникли в систему."))

    # Bad ransom (Binance theft) + bad recordsLeaked (Fidelity AUM, Principal outage) + off-by-one Italian date + month-only date
    it_org = IRI(ns.org_iri(name="Esempio Spa", country="IT"))
    a_it = IRI(ns.attack_iri("news", "it"))
    b.typed(it_org, "Organisation")
    b.typed(a_it, "Attack")
    b.claim(Claim(a_it, IRI(ns.cy("victim")), it_org, src_it.iri, "confirmed", "llm:m",
                  quote="Esempio Spa ha comunicato un incidente informatico."))
    b.claim(Claim(it_org, IRI(ns.cy("nameMentioned")), Literal("Esempio Spa"), src_it.iri, "confirmed", "llm:m",
                  quote="Esempio Spa ha comunicato un incidente informatico."))
    b.claim(Claim(a_it, IRI(ns.cy("attackDate")), date_lit("2025-12-10"), src_it.iri, "confirmed", "llm:m",
                  quote="Desideriamo informare che lo scorso 10 dicembre abbiamo rilevato un accesso non autorizzato."))
    b.claim(Claim(a_it, IRI(ns.cy("disclosureDate")), date_lit("2025-12-01"), src_it.iri, "confirmed", "llm:m",
                  quote="Omaha officials confirm data was stolen during December cyberattack."))
    b.claim(Claim(a_it, IRI(ns.cy("ransomDemandedUSD")), Literal("6360000000", ns.XSD + "integer"), src_it.iri, "claimed", "llm:m",
                  quote="Experts point out that this year's total is skewed by the record $6.36 billion theft from Binance in October."))
    b.claim(Claim(a_it, IRI(ns.cy("recordsLeaked")), Literal("1700000", ns.XSD + "integer"), src_it.iri, "claimed", "llm:m",
                  quote="Fidelity International, which manages $153 billion on behalf of around 1.7 million UK customers, confirmed unauthorized access."))
    b.claim(Claim(a_it, IRI(ns.cy("recordsLeaked")), Literal("10000000", ns.XSD + "integer"), src_it.iri, "claimed", "llm:m",
                  quote="Principal Financial desconectó sus sistemas, lo que dejó a más de 10 millones de participantes en planes 401(k) sin acceso a sus cuentas durante 12 días."))

    # Valid DoorDash competing claims must survive intact
    dd_org = IRI(ns.org_iri(domain="doordash.com"))
    a_dd = IRI(ns.attack_iri("news", "dd"))
    b.typed(dd_org, "Organisation")
    b.state(dd_org, ns.cy("domain"), Literal("doordash.com"))
    b.typed(a_dd, "Attack")
    b.claim(Claim(a_dd, IRI(ns.cy("victim")), dd_org, src_dd.iri, "confirmed", "llm:m",
                  quote="DoorDash confirmed unauthorized access affecting user data."))
    b.claim(Claim(dd_org, IRI(ns.cy("nameMentioned")), Literal("DoorDash"), src_dd.iri, "confirmed", "llm:m",
                  quote="DoorDash confirmed unauthorized access affecting user data."))
    for val, q in (
        ("300000000", "The group said that it stole more than 300 million rows of data"),
        ("274000000", "Les piratages associés à ces deux entreprises auraient exposé respectivement environ 274 millions et un million d’adresses e-mail uniques."),
        ("273900000", "Cybersecurity website Have I Been Pwned ... estimates that the Cabal obtained 273.9 million unique email addresses."),
        ("6900000", "In the DoorDash attack, the group published a sample of 6.9 million customer records containing names, email addresses, phone numbers and physical addresses."),
    ):
        b.claim(Claim(a_dd, IRI(ns.cy("recordsLeaked")), Literal(val, ns.XSD + "integer"), src_dd.iri, "claimed", "llm:m", quote=q))
    return b


def test_clean_file_repairs_legacy_news_and_is_idempotent(tmp_path: Path):
    nt = tmp_path / "news-20261225.nt"
    with nt.open("w", encoding="utf-8") as fh:
        write_ntriples12(_legacy_batch(), fh)

    stats = clean_news.clean_file(nt)
    assert stats["changed"] == 1
    assert stats["orgs_rekeyed"] == 2
    assert stats["groups_rekeyed"] == 1
    assert stats["groups_dropped"] == 1
    assert stats["dates_repaired"] == 1
    assert stats["dates_dropped"] == 1
    assert stats["ransom_dropped"] == 1
    assert stats["records_dropped"] == 2

    text = nt.read_text(encoding="utf-8")
    assert "org/name/x--us" not in text
    assert ns.org_iri(name="ФБР", country="US") in text
    assert ns.org_iri(name="ЦРУ", country="US") in text
    assert ns.org_iri(name="ФБР", country="US") != ns.org_iri(name="ЦРУ", country="US")
    assert ns.group_iri("Артекс") in text
    assert f"<{ns.ID}group/x>" not in text
    assert '"2026-12-10"^^<http://www.w3.org/2001/XMLSchema#date>' in text
    assert '"2025-12-10"' not in text
    assert '"2025-12-01"' not in text
    assert "6360000000" not in text
    assert "1700000" not in text
    assert "10000000" not in text
    for keep in ("300000000", "274000000", "273900000", "6900000"):
        assert f'"{keep}"' in text

    # Valid N-Quads conversion and SHACL conformance
    lines = text.splitlines(keepends=True)
    nq = io.StringIO()
    counts = to_nquads(lines, nq)
    assert counts["claims"] > 0
    ok, report = validate(lines)
    assert ok, report

    # Second pass must be a no-op (idempotent)
    stats2 = clean_news.clean_file(nt)
    assert stats2["changed"] == 0
    assert stats2["claims_dropped"] == 0
    assert nt.read_text(encoding="utf-8") == text


def test_sync_space_diffs_git_blob_ids_and_skips_when_clean(tmp_path: Path):
    (tmp_path / "ontology").mkdir()
    (tmp_path / "src/cyberkg/data").mkdir(parents=True)
    (tmp_path / "site/data").mkdir(parents=True)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "space").mkdir()

    (tmp_path / "ontology/loze-alignment.ttl").write_bytes(b"new-loze")
    (tmp_path / "src/cyberkg/ns.py").write_bytes(b"ns-code")
    (tmp_path / "src/cyberkg/data/given_names.txt").write_bytes(b"alice\n")
    (tmp_path / "site/index.html").write_bytes(b"<html></html>")
    (tmp_path / "site/data/ignore.json").write_bytes(b"{}")
    (tmp_path / "scripts/qlever.sh").write_bytes(b"#!/bin/sh\n")
    (tmp_path / "space/start.sh").write_bytes(b"#!/bin/sh\n")
    (tmp_path / "space/Dockerfile").write_bytes(b"FROM scratch\n")

    def oid(b: bytes) -> str:
        return hashlib.sha1(f"blob {len(b)}\0".encode("ascii") + b).hexdigest()

    class FakeApi:
        def __init__(self):
            self.commits = []
            self.vars = []
            self.secrets = []
            self.tree = [
                SimpleNamespace(path="ontology/loze-alignment.ttl", blob_id=oid(b"old-loze")),
                SimpleNamespace(path="src/cyberkg/ns.py", blob_id=oid(b"ns-code")),
                SimpleNamespace(path="src/cyberkg/stale.py", blob_id=oid(b"stale")),
                SimpleNamespace(path="README.md", blob_id=oid(b"other")),
            ]

        def create_repo(self, *a, **kw):
            pass

        def add_space_variable(self, repo, k, v):
            self.vars.append((repo, k, v))

        def get_space_secrets(self, repo):
            return {"CYBERKG_SESSION_SECRET": "present"}

        def add_space_secret(self, repo, k, v):
            self.secrets.append((repo, k, v))

        def list_repo_tree(self, repo, repo_type, recursive):
            return self.tree

        def create_commit(self, repo_id, operations, commit_message, repo_type):
            self.commits.append((repo_id, repo_type, commit_message, operations))

    api = FakeApi()
    res = hub.sync_space(tmp_path, "u/space", "u/dataset", "Sync test", api=api)
    assert res["rebuilt"] is True
    assert len(api.commits) == 1
    assert not api.secrets  # existing secret kept untouched
    ops = api.commits[0][3]
    added_paths = {op.path_in_repo for op in ops if hasattr(op, "path_or_fileobj")}
    deleted_paths = {op.path_in_repo for op in ops if not hasattr(op, "path_or_fileobj")}
    assert "ontology/loze-alignment.ttl" in added_paths
    assert "src/cyberkg/ns.py" not in added_paths  # unchanged blob_id skipped
    assert "site/data/ignore.json" not in added_paths  # site/data excluded
    assert "Dockerfile" in added_paths
    assert deleted_paths == {"src/cyberkg/stale.py"}

    # When remote matches desired, sync_space performs zero commits
    desired = hub.collect_space_files(tmp_path, "u/dataset")
    api.tree = [SimpleNamespace(path=p, blob_id=oid(d)) for p, d in desired.items()]
    api.commits.clear()
    res2 = hub.sync_space(tmp_path, "u/space", "u/dataset", "Noop", api=api)
    assert res2 == {"updated": 0, "rebuilt": False}
    assert api.commits == []
