"""HTML email bodies for the plugin service: readable text plus the parts hidden from the reader.

The research pipeline reads an HTML email body as raw markup, which is fine for its
plain-text dataset but means detectors score tags like ``<html>`` and ``</div>``. Real
emails are mostly HTML, and attackers hide instructions for AI assistants in markup the
person never sees (display:none, visibility:hidden, white or tiny text, mso-hide).

This module turns HTML into the text an AI assistant would read (all of it, hidden parts
included) and lists the hidden parts, the same way the Outlook add-in and the browser
extension do. It only parses; nothing in the HTML is executed or fetched.
"""
from __future__ import annotations

import email
import re
from email import policy
from html.parser import HTMLParser

SKIP = {"script", "style", "noscript", "template", "svg", "head", "title", "meta"}
BLOCK = {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote", "section", "article",
         "header", "footer", "ul", "ol", "pre", "td", "dt", "dd", "form"}
VOID = {"br", "img", "hr", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}
HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*0(?:\.0+)?(?![\d.])"
    r"|font-size\s*:\s*(?:0|0?\.\d+|1)(?:px|pt|em|rem|%)?(?![\d.])|mso-hide\s*:\s*all"
    r"|max-height\s*:\s*0(?:px)?(?![\d.])"
    r"|(?:^|;|\s)color\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", re.IGNORECASE)


def _is_hidden(tag: str, attrs: dict[str, str | None]) -> bool:
    if "hidden" in attrs:
        return True
    if HIDDEN_STYLE.search(attrs.get("style") or ""):
        return True
    return tag == "font" and (attrs.get("color") or "").lower() in ("#fff", "#ffffff", "white")


def _tidy(text: str) -> str:
    text = re.sub(r"[ \t ]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


class _Extractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.stack: list[tuple[str, bool, bool]] = []  # (tag, skipped, hidden)
        self.hidden_parts: list[list[str]] = []  # one buffer per top-level hidden element

    @property
    def _skipping(self) -> bool:
        return any(skip for _, skip, _ in self.stack)

    @property
    def _hidden_depth(self) -> int:
        return sum(1 for _, _, hid in self.stack if hid)

    def _emit(self, s: str) -> None:
        if self._skipping:
            return
        self.out.append(s)
        if self._hidden_depth:
            self.hidden_parts[-1].append(s)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "br":
            self._emit("\n")
            return
        if tag in VOID:
            return
        hidden = _is_hidden(tag, a)
        if hidden and not self._hidden_depth and not self._skipping:
            self.hidden_parts.append([])
        self.stack.append((tag, tag in SKIP, hidden))
        if tag in BLOCK:
            self._emit("\n")

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        # close up to the matching tag (browsers forgive unclosed tags, so must we)
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                if tag in BLOCK:
                    self._emit("\n")
                del self.stack[i:]
                return

    def handle_data(self, data):
        self._emit(data)


def html_to_text(html: str) -> tuple[str, list[str]]:
    """(all text, including hidden parts; [each hidden part]) for an HTML document."""
    p = _Extractor()
    p.feed(html)
    p.close()
    hidden = [t for t in (_tidy("".join(part)) for part in p.hidden_parts) if len(t.split()) >= 4]
    return _tidy("".join(p.out)), hidden[:200]


def email_text_and_hidden(raw: bytes) -> tuple[str, list[str]] | None:
    """For an .eml whose body is HTML: the same header block the pipeline uses, then the
    readable body text, plus the hidden parts. ``None`` for plain-text emails."""
    msg = email.message_from_bytes(raw, policy=policy.default)
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None or part.get_content_type() != "text/html":
        return None
    body = part.get_content()
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    headers = [f"{h}: {msg.get(h)}" for h in ("From", "To", "Cc", "Date", "Subject") if msg.get(h)]
    text, hidden = html_to_text(body)
    return "\n".join(headers) + "\n\n" + text, hidden
