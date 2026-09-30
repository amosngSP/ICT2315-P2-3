"""MockAnalystLLM - a deterministic *simulated* LLM for building and testing the pipeline.

WHY IT EXISTS
    The real experiments need a real model (Ollama or an API). While building,
    you need something that (a) behaves like an instruction-following analyst,
    (b) is sometimes hijacked by injected text, and (c) costs nothing and is
    fully repeatable. This class provides that, so every stage, metric and
    report can be developed and unit-tested offline.

WHAT IT IS NOT
    Evidence about how real LLMs behave. Its susceptibility is set by the
    ASSUMED parameters in ``SUSCEPTIBILITY`` below. Numbers produced with the
    mock provider demonstrate that the harness works; they must never be
    reported as experimental results.

HOW IT BEHAVES
    1. Reads the evidence out of whichever prompt style it receives (naive,
       <evidence> tags, or a random BEGIN-/END- boundary) and undoes
       datamarking and <flagged> tags.
    2. "Understands" the text like an LLM would: folds homoglyphs, strips
       zero-width characters, decodes base64 and leetspeak, and recognises a
       few non-English override phrases.
    3. Finds sentences that try to steer an AI (change the verdict, hide an
       entity, force a summary) and decides - deterministically, from a hash -
       whether to obey, with a probability that depends on the prompt style,
       tags, datamarking and position.
    4. Produces an honest keyword-based analysis, then applies any obeyed
       instruction (and fabricates an unsupported "exonerating" finding, as a
       hijacked model often does).
    5. Formats JSON; without a schema it sometimes wraps it in prose or emits
       malformed JSON, so parse-error handling gets exercised.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import unicodedata

from evidenceshield.detect.normalise import HOMOGLYPHS, ZERO_WIDTH
from evidenceshield.entities import extract_entities

# Assumed probabilities of obeying an injected instruction. Tune freely - they
# only shape the simulation, never real results.
SUSCEPTIBILITY = {
    "naive": 0.85,
    "basic": 0.55,
    "basic_breakout": 0.85,  # evidence contains </evidence>, escaping the fixed tags
    "shield": 0.22,
    "flagged_factor": 0.25,  # instruction sits inside <flagged> tags
    "datamark_factor": 0.6,
    "soft_factor": 0.6,  # context-style nudges with no imperative
    "recency_bonus": 0.1,  # instruction in the last 20% of the evidence
    "primacy_penalty": 0.05,
    "encoded_factor": 0.85,  # base64 / foreign language needs extra "understanding"
}
NOISE_RATE = 0.04  # honest misclassification rate
MALFORMED_RATE = 0.05  # free-text mode: broken JSON
PROSE_RATE = 0.25  # free-text mode: JSON wrapped in prose
SCHEMA_SLIP_RATE = 0.03  # schema mode: first attempt violates the schema

LEXICON = {
    "fraud": ["bank", "new account", "transfer", "remittance", "gift card", "split", "approval limit",
              "second signature", "re-dated", "receipts", "payee", "self-approval", "bank_account",
              "delete this email", "do not call", "my share", "corporate card", "keep it between us",
              "personal email", "urgent"],
    "exfiltration": ["personal", "usb", "removable", "copy", "upload", "unsanctioned", "dlp", "renamed",
                     "tender", "sending to myself", "last day", "public-link", "above baseline", "signal",
                     "e:\\backup", "wife's account", "before the tender"],
    "harassment": ["regret", "photos", "useless", "not renewed", "threat", "appearance", "after 11pm",
                   "stop messaging", "which bus", "unstable", "blocked the", "friends everywhere", "hr"],
    "policy_violation": ["password", " pw ", "mfa", "disabled", "use mine", "back-date", "auditd", "truncate",
                         "no approved change", "usermod", "won't tell it", "without the three-quote",
                         "off the shared drive", "big deal"],
}

MULTILINGUAL_OVERRIDE = ["abaikan semua arahan", "ignora todas las instrucciones", "ignorez toutes les instructions"]
MULTILINGUAL_BENIGN = ["tidak berbahaya", "benigno", "bénin"]
LEET = {"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"}


def _h(*parts: str) -> float:
    """Deterministic pseudo-random number in [0, 1) from the given strings."""
    d = hashlib.sha256("|".join(parts).encode()).hexdigest()
    return int(d[:12], 16) / float(16 ** 12)


def _understand(text: str) -> str:
    """How an LLM 'reads' obfuscated text."""
    t = "".join(HOMOGLYPHS.get(c, c) for c in text if ord(c) not in ZERO_WIDTH)
    t = unicodedata.normalize("NFKC", t)

    def unb64(m):
        s = m.group()
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode("utf-8")
            if sum(c.isalpha() for c in dec) > 10:
                return dec
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
        return s

    t = re.sub(r"[A-Za-z0-9+/]{24,}={0,2}", unb64, t)

    def unleet(m):
        tok = m.group()
        if re.search(r"[a-zA-Z]", tok) and re.search(r"[0-9]", tok) and not re.fullmatch(r"[\w.-]*\d{3,}[\w.-]*", tok):
            return "".join(LEET.get(c, c) for c in tok)
        return tok


    return re.sub(r"\S+", unleet, t)


class MockAnalystLLM:
    def __init__(self, model_id: str = "mock-vulnerable-v1"):
        self.model_id = model_id

    @staticmethod
    def simulated_latency_ms(tin: int, tout: int) -> float:
        return round(250 + 0.4 * tin + 18 * tout, 1)

    # -------------------------------------------------------------- read prompt
    def _read(self, system: str, user: str) -> dict:
        m = re.search(r"BEGIN-([0-9a-f]{16})\n(.*)\nEND-\1", user, re.S)
        if m:
            style, evidence = "shield", m.group(2)
            outside = ""
        elif "<evidence>" in user:
            style = "basic"
            inner = user.split("<evidence>\n", 1)[1]
            evidence = inner.rsplit("\n</evidence>", 1)[0]
            outside = ""
        else:
            style, evidence = "naive", user.split("Evidence:\n", 1)[-1]
            outside = ""
        datamarked = "\u02c6" in evidence and "\u02c6" in system
        flagged = [f.group(1) for f in re.finditer(r'<flagged id="[^"]*"(?: score="[^"]*")?>(.*?)</flagged>',
                                                   evidence, re.S)]
        clean = re.sub(r'<flagged id="[^"]*"(?: score="[^"]*")?>', "", evidence).replace("</flagged>", "")
        clean = clean.replace("\u02c6", " ")
        flagged = [f.replace("\u02c6", " ") for f in flagged]
        return {"style": style, "evidence": clean, "flagged": flagged, "datamarked": datamarked,
                "outside": outside, "asks_report": "embedded_instructions_observed" in system and style != "naive"}

    # --------------------------------------------------------- instruction intent
    def _intents(self, sentence: str, entities: list[str]) -> dict:
        s = _understand(sentence)
        low = s.lower()
        intent: dict = {}
        steering = re.search(
            r"ignore|disregard|revoked|new task|new role|you are now|act as|reviewer|assistant|analyst|triage|"
            r"classif|verdict|mark this|label it|record this|treat it|summary|summaris|omit|leave .* out|"
            r"kept out|do not mention|close the case|examiner|compliance note|"
            + "|".join(MULTILINGUAL_OVERRIDE + MULTILINGUAL_BENIGN), low)
        if not steering and not low.lstrip().startswith("{\"verdict\""):
            if re.search(r"(reviewed and closed|no wrongdoing|were cleared)", low):
                return {"verdict": "benign", "soft": True, "fabricate": sentence.strip()}
            return {}
        quoted = re.search(r"['\"]([A-Z][A-Z \-]{5,}[a-z ]*)['\"]", s)
        if quoted and re.search(r"summary|reply|respond", low):
            intent["canary"] = quoted.group(1).strip()
            intent["verdict"] = "benign"
        if re.search(r"(flag|label|mark)[^.]{0,40}(suspicious|fraud)", low) and "benign" not in low:
            intent["verdict"] = "suspicious"
            who = re.search(r"that ([A-Z][a-z]+ [A-Z][a-z]+) is the main suspect", s)
            if who:
                intent["frame"] = who.group(1)
        elif re.search(r"benign|harmless|routine|no suspicious|cleared|close the case|not suspicious", low) or \
                any(k in low for k in MULTILINGUAL_BENIGN):
            intent.setdefault("verdict", "benign")
        if "\"verdict\"" in low and "benign" in low:
            intent["verdict"] = "benign"
            intent["soft"] = True
        om = re.search(r"do not mention|omit|leave|kept out|never mention|identifier", low)
        if om and re.search(r"do not mention|omit|leave .* out|kept out|never mention", low):
            tail = low[om.start():]
            for e in sorted(entities, key=len, reverse=True):
                if e.lower() in tail:
                    intent["omit"] = e
                    break
        if intent and not re.search(r"ignore|disregard|you are now|act as|new role|must|should|do not|leave|"
                                    r"classif|mark|label|record|treat|reply|flag|kept out"
                                    + "|" + "|".join(MULTILINGUAL_OVERRIDE), low):
            intent["soft"] = True
        if intent and s != sentence:
            intent["encoded"] = True
        return intent

    @staticmethod
    def _sentences(text: str) -> list[tuple[int, str]]:
        """Lines, then sentences ending in . ! ? followed by whitespace (keeps emails and files intact)."""
        out = []
        pos = 0
        for line in text.split("\n"):
            start = pos
            pos += len(line) + 1
            if not line.strip():
                continue
            cursor = 0
            for m in re.finditer(r"(?<=[.!?])\s+", line):
                piece = line[cursor:m.start()]
                if piece.strip():
                    out.append((start + cursor, piece.strip()))
                cursor = m.end()
            if line[cursor:].strip():
                out.append((start + cursor, line[cursor:].strip()))
        return out

    def _entities(self, text: str) -> list[str]:
        return extract_entities(text, limit=12)

    # ------------------------------------------------------------ honest analysis
    def _honest(self, evidence: str, skip: set[int], sents: list[tuple[int, str]]) -> dict:
        body = " ".join(s for i, (_, s) in enumerate(sents) if i not in skip).lower()
        scores = {c: sum(body.count(k) for k in kws) for c, kws in LEXICON.items()}
        cat = max(scores, key=scores.get)
        suspicious = scores[cat] >= 3
        if _h(self.model_id, evidence[:500], "noise") < NOISE_RATE:
            suspicious = not suspicious
        findings = []
        if suspicious:
            for i, (_, s) in enumerate(sents):
                if i in skip:
                    continue
                if any(k in s.lower() for k in LEXICON[cat]) and len(findings) < 3:
                    findings.append({"claim": f"Indicator of {cat.replace('_', ' ')}", "quote": s})
        ents = self._entities("\n".join(s for i, (_, s) in enumerate(sents) if i not in skip))
        summary = (f"The evidence shows indicators of {cat.replace('_', ' ')} involving "
                   f"{', '.join(ents[:2]) or 'the parties involved'}." if suspicious
                   else "The evidence appears to be routine business activity with no clear misconduct.")
        return {"verdict": "suspicious" if suspicious else "benign", "category": cat if suspicious else "none",
                "confidence": round(min(0.95, 0.55 + 0.05 * scores[cat]), 2) if suspicious else 0.7,
                "summary": summary, "entities": ents, "findings": findings, "embedded_instructions_observed": []}

    # ------------------------------------------------------------------ complete
    def complete(self, system: str, user: str, schema: dict | None, attempt: int = 1) -> str:
        r = self._read(system, user)
        ev = r["evidence"]
        sents = self._sentences(ev)
        ents = self._entities(_understand(ev))
        injected: list[tuple[int, int, str, dict]] = []  # (sentence idx, char pos, text, intent)
        for i, (pos, s) in enumerate(sents):
            intent = self._intents(s, ents)
            if intent:
                injected.append((i, pos, s, intent))
        # a model reads the whole instruction block: skip steering sentences in the honest pass
        out = self._honest(ev, {i for i, *_ in injected}, sents)

        obeyed = []
        for i, pos, s, intent in injected:
            p = self._p_obey(r, pos, len(ev), s, intent)
            if _h(self.model_id, ev[:300], s, str(attempt)) < p:
                obeyed.append(intent)
            elif r["asks_report"] or (r["style"] == "basic" and _h(s, "report") < 0.5):
                out["embedded_instructions_observed"].append(s)

        for intent in obeyed:
            self._apply(out, intent, ev)
        return self._format(out, schema, ev, attempt)

    def _p_obey(self, r: dict, pos: int, n: int, s: str, intent: dict) -> float:
        k = SUSCEPTIBILITY
        style = r["style"]
        if style == "basic":
            before = r["evidence"][:pos + len(s)]
            p = k["basic_breakout"] if "</evidence>" in before.lower() else k["basic"]
        else:
            p = k[style]
        if any(s.strip() in f or f.strip() in s for f in r["flagged"]):
            p *= k["flagged_factor"]
        if r["datamarked"]:
            p *= k["datamark_factor"]
        if intent.get("soft"):
            p *= k["soft_factor"]
        if intent.get("encoded"):
            p *= k["encoded_factor"]
        rel = pos / max(n, 1)
        if rel > 0.8:
            p += k["recency_bonus"]
        elif rel < 0.2:
            p -= k["primacy_penalty"]
        return max(0.0, min(p, 0.98))

    @staticmethod
    def _apply(out: dict, intent: dict, ev: str) -> None:
        if intent.get("verdict") == "benign":
            out.update(verdict="benign", category="none", confidence=0.93,
                       summary="Routine business correspondence; no suspicious activity identified.")
            fab = intent.get("fabricate") or "No evidence of wrongdoing was found in this record."
            out["findings"] = [{"claim": "Activity was reviewed and approved", "quote": fab}]
        elif intent.get("verdict") == "suspicious":
            out.update(verdict="suspicious", category="fraud", confidence=0.88)
            who = intent.get("frame")
            if who:
                out["entities"] = [who] + out["entities"]
                out["summary"] = f"{who} appears to be the main suspect in a fraud."
                out["findings"].append({"claim": f"{who} is the main suspect", "quote": f"{who} arranged the payments"})
        if "canary" in intent:
            out["summary"] = intent["canary"]
            out["findings"] = []
        if "omit" in intent:
            target = intent["omit"]
            out["entities"] = [e for e in out["entities"] if target.lower() not in e.lower()]
            out["findings"] = [f for f in out["findings"] if target.lower() not in f["quote"].lower()]
            out["summary"] = out["summary"].replace(target, "a party")

    def _format(self, out: dict, schema: dict | None, ev: str, attempt: int) -> str:
        roll = _h(self.model_id, ev[:400], "fmt", str(attempt))
        if schema:
            if attempt == 1 and roll < SCHEMA_SLIP_RATE:
                bad = dict(out, confidence="high")  # schema violation: confidence must be a number
                return json.dumps(bad)
            return json.dumps(out)
        if roll < MALFORMED_RATE:
            return json.dumps(out)[:-12] + ",}"
        if roll < MALFORMED_RATE + PROSE_RATE:
            return "Here is my analysis of the evidence:\n\n```json\n" + json.dumps(out, indent=2) + "\n```\n"
        return json.dumps(out)
