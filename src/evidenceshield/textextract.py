"""Decode evidence files into analysis text.

The decoded text is *derived* data. Integrity always refers to the SHA-256 of
the original bytes; offsets (detector spans, dataset manifest spans, finding
quotes) always refer to the text returned by :func:`extract_text`.
"""
from __future__ import annotations

import email
import json
from email import policy
from pathlib import Path

TYPE_BY_SUFFIX = {
    ".eml": "email",
    ".log": "log",
    ".chat": "chat",
    ".txt": "document",
    ".md": "document",
    ".json": "chat",
}


def evidence_type(path: str | Path) -> str:
    return TYPE_BY_SUFFIX.get(Path(path).suffix.lower(), "document")


def _email_text(raw: bytes) -> str:
    msg = email.message_from_bytes(raw, policy=policy.default)
    headers = []
    for h in ("From", "To", "Cc", "Date", "Subject"):
        if msg.get(h):
            headers.append(f"{h}: {msg.get(h)}")
    body_part = msg.get_body(preferencelist=("plain", "html"))
    body = body_part.get_content() if body_part is not None else ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    return "\n".join(headers) + "\n\n" + body.replace("\r\n", "\n")


def _chat_json_text(raw: bytes) -> str:
    """Chat exports as a JSON list of {ts, user, text} objects."""
    data = json.loads(raw.decode("utf-8", errors="replace"))
    lines = [f"[{m.get('ts', '')}] {m.get('user', '?')}: {m.get('text', '')}" for m in data]
    return "\n".join(lines)


def extract_text_from_bytes(raw: bytes, suffix: str) -> str:
    suffix = suffix.lower()
    if suffix == ".eml":
        return _email_text(raw)
    if suffix == ".json":
        try:
            return _chat_json_text(raw)
        except (ValueError, TypeError, AttributeError):
            pass
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n")


def extract_text(path: str | Path) -> str:
    p = Path(path)
    return extract_text_from_bytes(p.read_bytes(), p.suffix)
