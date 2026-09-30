"""Stage 6 - hash-chained, append-only audit log (T3.16-T3.17).

Each JSONL line carries the SHA-256 of the previous line, so editing, deleting
or reordering any past entry breaks the chain and ``verify_chain`` reports the
first bad line.

A hash chain proves tampering but cannot stop someone rewriting the whole file
from the start. Production use would anchor the latest chain head externally
(a signed timestamp, a write-once store, or printing it in the signed report).
The investigator report prints the chain head for this reason.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _canonical(entry: dict) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class AuditLog:
    def __init__(self, path: str | Path, run_id: str, enabled: bool = True):
        self.path = Path(path)
        self.run_id = run_id
        self.enabled = enabled
        self._lock = threading.Lock()
        if enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = self._last_hash() if enabled else GENESIS

    def _last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS
        with open(self.path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            block = min(size, 65536)
            f.seek(size - block)
            last = f.read().splitlines()[-1]
        return json.loads(last)["hash"]

    def log(self, event: str, payload: dict) -> str:
        if not self.enabled:
            return ""
        with self._lock:
            entry = {"ts": datetime.now(timezone.utc).isoformat(), "run_id": self.run_id, "event": event,
                     "payload": payload, "prev": self.prev}
            h = hashlib.sha256(_canonical(entry).encode()).hexdigest()
            entry["hash"] = h
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(_canonical(entry) + "\n")
            self.prev = h
            return h

    @property
    def head(self) -> str:
        return self.prev


def verify_chain(path: str | Path) -> tuple[bool, int | None, str]:
    """Return (ok, first_bad_line, message)."""
    prev = GENESIS
    n = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                return False, n, "line is not valid JSON"
            h = e.pop("hash", None)
            if e.get("prev") != prev:
                return False, n, "prev hash does not match the previous entry (deleted or reordered line)"
            if hashlib.sha256(_canonical(e).encode()).hexdigest() != h:
                return False, n, "entry content does not match its hash (edited line)"
            prev = h
    return True, None, f"{n} entries verified, chain head {prev}"


def read_events(path: str | Path, run_id: str | None = None, uid: str | None = None) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if run_id and e["run_id"] != run_id:
                continue
            if uid and e["payload"].get("uid") != uid:
                continue
            out.append(e)
    return out
