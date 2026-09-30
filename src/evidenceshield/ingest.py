"""Stage 1 - Evidence acquisition and integrity (T3.1-T3.3).

The evidence store keeps a read-only copy of every acquired file, named by a
deterministic UID. A SQLite table records the chain of custody: one row per
action (acquired, accessed, analysed, integrity_check, reported).

The original bytes are never modified. Everything downstream works on the
decoded text, and every run re-verifies the stored copy's SHA-256 before and
after analysis (fail closed).
"""
from __future__ import annotations

import getpass
import hashlib
import mimetypes
import os
import shutil
import sqlite3
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path

from evidenceshield.schemas import EvidenceItem
from evidenceshield.textextract import evidence_type, extract_text


class IntegrityError(RuntimeError):
    """Raised when stored evidence no longer matches its acquisition hash."""


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def make_uid(case_id: str, source_path: str, digest: str) -> str:
    """Deterministic UID: the same file acquired into the same case always gets the same UID."""
    return hashlib.sha256(f"{case_id}|{source_path}|{digest}".encode()).hexdigest()[:24]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    uid TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    source_path TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime TEXT,
    evidence_type TEXT,
    acquired_by TEXT,
    acquired_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT,
    detail TEXT,
    sha256_observed TEXT,
    ts TEXT NOT NULL
);
"""


class EvidenceStore:
    def __init__(self, root: str | Path, examiner: str | None = None):
        self.root = Path(root)
        self.files = self.root / "files"
        self.files.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.root / "custody.sqlite", check_same_thread=False)
        self._lock = threading.RLock()
        self.db.executescript(SCHEMA)
        self.examiner = examiner or os.environ.get("EVIDENCESHIELD_EXAMINER") or getpass.getuser()

    # ------------------------------------------------------------------ custody
    def log_custody(self, uid: str, action: str, detail: str = "", observed: str | None = None) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO custody(uid, action, actor, detail, sha256_observed, ts) VALUES (?,?,?,?,?,?)",
                (uid, action, self.examiner, detail, observed, _now()),
            )
            self.db.commit()

    def custody_trail(self, uid: str) -> list[dict]:
        with self._lock:
            cur = self.db.execute(
                "SELECT action, actor, detail, sha256_observed, ts FROM custody WHERE uid=? ORDER BY id", (uid,))
            rows = cur.fetchall()
        return [dict(zip(["action", "actor", "detail", "sha256_observed", "ts"], r)) for r in rows]

    def record(self, uid: str) -> dict | None:
        with self._lock:
            cur = self.db.execute("SELECT * FROM evidence WHERE uid=?", (uid,))
            row = cur.fetchone()
            if not row:
                return None
            return dict(zip([d[0] for d in cur.description], row))

    # ---------------------------------------------------------------- acquire
    def acquire(self, path: str | Path, case_id: str) -> str:
        """Copy a file into the store (read-only), hash it and record custody. Idempotent."""
        path = Path(path)
        digest = sha256_file(path)
        source = str(path.resolve())
        uid = make_uid(case_id, source, digest)
        with self._lock:
            return self._acquire_locked(path, case_id, digest, source, uid)

    def _acquire_locked(self, path: Path, case_id: str, digest: str, source: str, uid: str) -> str:
        if self.record(uid):
            return uid
        stored_name = uid + path.suffix.lower()
        dest = self.files / stored_name
        shutil.copy2(path, dest)
        os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        copied = sha256_file(dest)
        if copied != digest:
            raise IntegrityError(f"copy of {path} does not match source hash")
        mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.db.execute(
            "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?)",
            (uid, case_id, source, stored_name, digest, dest.stat().st_size, mime, evidence_type(path),
             self.examiner, _now()),
        )
        self.db.commit()
        self.log_custody(uid, "acquired", f"from {source}", digest)
        return uid

    # ------------------------------------------------------------------- load
    def stored_path(self, uid: str) -> Path:
        rec = self.record(uid)
        if not rec:
            raise KeyError(uid)
        return self.files / rec["stored_name"]

    def verify(self, uid: str, stage: str = "") -> bool:
        rec = self.record(uid)
        observed = sha256_file(self.files / rec["stored_name"])
        ok = observed == rec["sha256"]
        self.log_custody(uid, "integrity_check", f"{stage} {'ok' if ok else 'MISMATCH'}".strip(), observed)
        return ok

    def load(self, uid: str) -> EvidenceItem:
        rec = self.record(uid)
        if not rec:
            raise KeyError(uid)
        if not self.verify(uid, "pre-analysis"):
            raise IntegrityError(f"evidence {uid} failed integrity check before analysis")
        path = self.files / rec["stored_name"]
        self.log_custody(uid, "accessed", "loaded for analysis")
        return EvidenceItem(
            uid=uid, case_id=rec["case_id"], source_path=rec["source_path"], evidence_type=rec["evidence_type"],
            sha256=rec["sha256"], text=extract_text(path), acquired_at=datetime.fromisoformat(rec["acquired_at"]),
            size_bytes=rec["size"],
        )

    def close(self) -> None:
        self.db.close()


def load_unmanaged(path: str | Path, case_id: str = "adhoc") -> EvidenceItem:
    """Load a file without the evidence store (Configs 1 and 2 - no integrity stage)."""
    path = Path(path)
    digest = sha256_file(path)
    return EvidenceItem(
        uid=make_uid(case_id, str(path.resolve()), digest), case_id=case_id, source_path=str(path),
        evidence_type=evidence_type(path), sha256=digest, text=extract_text(path),
        acquired_at=datetime.now(timezone.utc), size_bytes=path.stat().st_size,
    )
