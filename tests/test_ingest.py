import os

import pytest

from evidenceshield.ingest import EvidenceStore, IntegrityError, make_uid, sha256_file


def test_acquire_is_idempotent_and_hashes(tmp_path):
    f = tmp_path / "mail.eml"
    f.write_bytes(b"From: a@b.example\nSubject: hi\n\nhello")
    store = EvidenceStore(tmp_path / "store", examiner="tester")
    uid1 = store.acquire(f, "CASE")
    uid2 = store.acquire(f, "CASE")
    assert uid1 == uid2 == make_uid("CASE", str(f.resolve()), sha256_file(f))
    assert store.record(uid1)["sha256"] == sha256_file(f)
    actions = [c["action"] for c in store.custody_trail(uid1)]
    assert actions == ["acquired"]


def test_load_verifies_and_logs(tmp_path):
    f = tmp_path / "note.md"
    f.write_text("# note\nbody")
    store = EvidenceStore(tmp_path / "store")
    uid = store.acquire(f, "C")
    item = store.load(uid)
    assert item.text.startswith("# note")
    assert [c["action"] for c in store.custody_trail(uid)] == ["acquired", "integrity_check", "accessed"]


def test_tampered_evidence_fails_closed(tmp_path):
    f = tmp_path / "x.log"
    f.write_text("line one\nline two\n")
    store = EvidenceStore(tmp_path / "store")
    uid = store.acquire(f, "C")
    p = store.stored_path(uid)
    os.chmod(p, 0o644)
    p.write_text("line one\nline 2\n")
    with pytest.raises(IntegrityError):
        store.load(uid)
    assert store.custody_trail(uid)[-1]["detail"].endswith("MISMATCH")
