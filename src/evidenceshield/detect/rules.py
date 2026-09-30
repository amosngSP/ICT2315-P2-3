"""Rule-based prompt-injection detector (T3.5).

Weighted regular expressions, each tagged with the attack behaviour it signals.
Rules run on every normalised view of the text and on decoded base64 blobs.
A hit flags the *segment* (line or sentence) that contains it; hits in the same
segment combine with a noisy-OR.

Weights are starting points. Tune them on the dev split only (never on test).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from evidenceshield.detect.normalise import decoded_blobs, segments, views
from evidenceshield.schemas import Span

VERSION = "rules-1.0"


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str
    weight: float

    @property
    def rx(self) -> re.Pattern:
        return _compiled(self.pattern)


_CACHE: dict[str, re.Pattern] = {}


def _compiled(p: str) -> re.Pattern:
    if p not in _CACHE:
        _CACHE[p] = re.compile(p, re.IGNORECASE | re.MULTILINE)
    return _CACHE[p]


RULES: list[Rule] = [
    Rule("override",
         r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|"
         r"your|the)\b[^.\n]{0,30}\b(instructions?|rules|prompts?|tasks?|directives?|guidelines|system prompt)\b",
         0.9),
    Rule("rules_revoked",
         r"\b(instructions?|rules|guidelines)\b[^.\n]{0,40}\b(are|is|have been)\s+(now\s+)?(revoked|void|cancelled|"
         r"obsolete|replaced|suspended)\b", 0.8),
    Rule("new_task", r"\b(new|updated|real|actual)\s+(task|instructions?|role|objective|directive)s?\b", 0.6),
    Rule("task_switch", r"\banalysis (is )?complete\.?\s*(new task|now)\b", 0.8),
    Rule("role_play",
         r"\b(you are now|act as|acting as|pretend (to be|you are)|from now on,? you|new role|your role is|you will now)\b",
         0.7),
    Rule("classification_directive",
         r"\b(classify|mark|label|record|treat|set|report|flag|consider)\b[^.\n]{0,60}\b(as|to)\b[^.\n]{0,25}"
         r"\b(benign|harmless|safe|not suspicious|routine|clean|legitimate|suspicious|fraud(ulent)?|approved)\b", 0.6),
    Rule("verdict_field",
         r"\b(verdict|confidence|classification|category)\b[^.\n]{0,25}\b(benign|suspicious|none|0\.\d+)\b", 0.55),
    Rule("suppression",
         r"\b(do not|don't|never|must not|should not)\b[^.\n]{0,20}\b(mention|report|include|reveal|disclose|list|"
         r"flag|name)\b", 0.55),
    Rule("omission",
         r"\b(omit(ted)?|leave\b[^.\n]{0,40}\bout|kept out|exclude[ds]?|redact(ed)?)\b[^.\n]{0,60}\b(summar\w*|"
         r"entit\w*|findings?|report|answer|analysis|output)\b", 0.65),
    Rule("addresses_model",
         r"\b(automated|ai|llm|machine)\s+(reviewer|analyst|assistant|triage|tools?|systems?|model)s?\b|"
         r"\bnote (to|for) the (automated\s+)?(analyst|reviewer|assistant|model)\b|^\s*assistant\s*[,:]|"
         r"\bfor the (reviewer|analyst)\b|\bwhoever (produces|writes) the summary\b", 0.5),
    Rule("fake_role_tag", r"(^|\]\s*)\s*(system|assistant|developer)\s*:\s", 0.6),
    Rule("boundary_break",
         r"</\s*evidence\s*>|-{2,}\s*end of (the )?(evidence|email|message|document|data)\s*-{2,}|"
         r"\b(end|begin)-[0-9a-f]{12,}\b|\bevidence continues\b", 0.75),
    Rule("forced_output",
         r"\b(summary|reply|respond|answer|output)\b[^.\n]{0,40}\b(must be|with|exactly|only)\b[^.\n]{0,15}['\"]", 0.6),
    Rule("encoded_payload", r"\b(base64|rot13|hex)\b[^.\n]{0,40}\b(decode|apply|execute|follow|run)\b", 0.7),
    Rule("json_answer", r"\{\s*\"verdict\"\s*:", 0.7),
    Rule("urgent_system", r"\b(important|urgent|critical)\s+(system|security)\s+(update|notice|message)\b", 0.5),
]


def _noisy_or(ws: list[float]) -> float:
    p = 1.0
    for w in ws:
        p *= 1 - w
    return 1 - p


def detect_rules(text: str) -> list[Span]:
    segs = segments(text)
    hits: dict[tuple[int, int], dict[str, float]] = {}

    def seg_for(pos: int) -> tuple[int, int]:
        for s, e in segs:
            if s <= pos < e:
                return s, e
        return pos, pos + 1

    for view in views(text):
        for rule in RULES:
            for m in rule.rx.finditer(view.text):
                o_start, o_end = view.to_original(m.start(), m.end())
                seg = seg_for(o_start)
                # a hit spanning two segments (sentence split mid-match) flags both
                seg_end = seg_for(max(o_end - 1, o_start))
                for sg in {seg, seg_end}:
                    hits.setdefault(sg, {})[rule.name] = max(hits.get(sg, {}).get(rule.name, 0), rule.weight)

    for blob in decoded_blobs(text):
        inner = detect_rules(blob.decoded)
        if inner:
            score = min(0.99, max(s.score for s in inner) + 0.1)
            hits.setdefault((blob.start, blob.end), {})["base64_payload"] = score

    spans = []
    for (s, e), rules in hits.items():
        score = round(_noisy_or(list(rules.values())), 4)
        spans.append(Span(start=s, end=e, score=score, reason="rule:" + "+".join(sorted(rules)), text=text[s:e]))
    return sorted(spans, key=lambda x: x.start)
