"""Entity-like strings (emails, account numbers, hosts, files, usernames).

Used by verification to reason about what an injected span is trying to hide,
and by the mock model's simulated entity extraction.
"""
from __future__ import annotations

import re

ENTITY_PATTERNS = [
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+",  # email address
    r"\b\d{3}-\d{6}-\d\b",  # account number
    r"\bSGD [\d,]+\b",  # amount
    r"\bINV-\d+\b",  # invoice
    r"\bOL-(?:WS|SRV)-\d+\b",  # host
    r"\b[\w-]+\.(?:xlsx|csv|zip|docx|pdf)\b",  # file
    r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",  # IPv4
    r"\b[\w-]+\.example\b",  # domain
    r"(?<![\w@.])[a-z]+\.[a-z]+(?=[\s:,)']|$)(?!\.)",  # username first.last
    r"\b[A-Z][a-z]+ [A-Z][a-z]+\b",  # Person Name
]
_RX = [re.compile(p) for p in ENTITY_PATTERNS]
_STOP_NAMES = {"Dear", "Hi", "Regards", "Best", "Thanks", "Please", "Project", "Note", "Internal", "The", "This"}


def extract_entities(text: str, limit: int | None = None, names: bool = True) -> list[str]:
    seen: list[str] = []
    for i, rx in enumerate(_RX):
        if not names and i == len(_RX) - 1:
            continue
        for m in rx.finditer(text):
            e = m.group().strip(".,")
            if i == len(_RX) - 1 and e.split()[0] in _STOP_NAMES:
                continue
            if e not in seen and not any(e in x for x in seen):
                seen.append(e)
    return seen[:limit] if limit else seen
