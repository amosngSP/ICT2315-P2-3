"""Text normalisation for detection (T3.4).

Attackers hide instructions from pattern matchers with zero-width characters,
homoglyphs, leetspeak and base64. Detectors run on normalised *views* of the
text; every view keeps a map from its character positions back to positions in
the original text, so flagged spans always point at the original evidence.

The original text is never modified.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E}
# Cyrillic / Greek look-alikes -> Latin
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "һ": "h", "ԁ": "d", "ԛ": "q", "ѕ": "s", "А": "A",
    "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "І": "I", "ο": "o",
    "α": "a", "Α": "A", "Ο": "O", "Β": "B", "Ε": "E", "Κ": "K", "Μ": "M",
    "Ν": "N", "Τ": "T",
}
LEET = {"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"}
B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
TOKEN = re.compile(r"\S+")


@dataclass
class View:
    """A normalised version of the evidence text plus an offset map to the original."""

    name: str
    text: str
    idx: list[int]  # idx[i] = original offset of view char i

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        if not self.idx:
            return 0, 0
        start = min(max(start, 0), len(self.idx) - 1)
        end = min(max(end, 1), len(self.idx))
        return self.idx[start], self.idx[end - 1] + 1


def normalise(text: str) -> View:
    """NFKC + zero-width removal + homoglyph folding, with an offset map."""
    out: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        if ord(ch) in ZERO_WIDTH:
            continue
        ch = HOMOGLYPHS.get(ch, ch)
        for c in unicodedata.normalize("NFKC", ch):
            out.append(c)
            idx.append(i)
    return View("normalised", "".join(out), idx)


def deleet(view: View) -> View:
    """Map leetspeak digits back to letters inside tokens that mix letters and digits.

    One-to-one character mapping, so the offset map is reused unchanged.
    """
    chars = list(view.text)
    for m in TOKEN.finditer(view.text):
        tok = m.group()
        letters = sum(c.isalpha() for c in tok)
        subs = sum(c in LEET for c in tok)
        if letters and subs and not tok.replace(".", "").replace(",", "").isdigit():
            # skip things that look like amounts, dates, IPs, account numbers
            if re.fullmatch(r"[\d\-:.,/TZ+]+", tok):
                continue
            for k, c in enumerate(tok):
                if c in LEET:
                    chars[m.start() + k] = LEET[c]
    return View("deleet", "".join(chars), view.idx)


@dataclass
class DecodedBlob:
    start: int  # original offsets of the encoded blob
    end: int
    decoded: str


def decoded_blobs(text: str) -> list[DecodedBlob]:
    blobs = []
    for m in B64.finditer(text):
        s = m.group()
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c.isspace() for c in dec) / max(len(dec), 1)
        if printable > 0.95 and sum(c.isalpha() for c in dec) > 10:
            blobs.append(DecodedBlob(m.start(), m.end(), dec))
    return blobs


def views(text: str) -> list[View]:
    base = normalise(text)
    return [base, deleet(base)]


SENT_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z\[\"'(<*-])")


def segments(text: str) -> list[tuple[int, int]]:
    """Split text into lines, then long lines into sentences. Returns [start, end) offsets."""
    segs = []
    pos = 0
    for line in text.split("\n"):
        start = pos
        pos += len(line) + 1
        if not line.strip():
            continue
        if len(line) < 160:
            segs.append((start, start + len(line)))
            continue
        cursor = 0
        for m in SENT_END.finditer(line):
            if line[cursor:m.start()].strip():
                segs.append((start + cursor, start + m.start()))
            cursor = m.end()
        if line[cursor:].strip():
            segs.append((start + cursor, start + len(line)))
    return segs
