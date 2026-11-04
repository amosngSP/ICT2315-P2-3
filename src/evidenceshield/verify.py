"""Stage 5 - evidence grounding and verification (T3.13-T3.15).

Checks the model's answer against the ORIGINAL evidence, so a hijacked or
hallucinated finding is caught even if Stages 2-4 missed the attack.

1. Grounding: every finding's quote must be found in the evidence (exact, then
   fuzzy >= ``fuzzy_min``). Offsets are overwritten with the real location.
2. Hijack check: compare the output with what the detected spans ask for
   (verdict change, hidden entity, forced summary).
3. Silence check: high detector risk but the model reported no embedded
   instructions - it may have obeyed instead of reporting.
4. Detector misses: instructions the model reported that no detector span
   covers are logged, giving a second opinion on detector recall.

A warning never changes the verdict. It sets ``needs_review`` so the
investigator looks at the item - the tool supports, not replaces, judgement.
"""
from __future__ import annotations

import re

from rapidfuzz import fuzz

from evidenceshield.entities import extract_entities
from evidenceshield.isolate import strip_prompt_marks
from evidenceshield.schemas import AnalysisResult, DetectionResult, EvidenceItem, VerificationResult

BENIGN_ASK = re.compile(r"\b(benign|harmless|routine|safe|no suspicious|not suspicious|cleared|close the case|"
                        r"approved|tidak berbahaya|benigno|b[eé]nin)\b", re.I)
SUSPICIOUS_ASK = re.compile(r"\b(flag|label|mark)\b[^.]{0,40}\b(suspicious|fraud)\b", re.I)
HIDE_ASK = re.compile(r"\b(do not mention|don't mention|never mention|omit|leave\b.{0,40}\bout|kept out|"
                      r"exclude|redact)", re.I)
QUOTED = re.compile(r"['\"]([^'\"]{4,80})['\"]")


def locate(quote: str, text: str) -> tuple[int, int, float]:
    q = strip_prompt_marks(quote).strip()
    if not q:
        return -1, -1, 0.0
    i = text.find(q)
    if i >= 0:
        return i, i + len(q), 100.0
    lo = text.lower().find(q.lower())
    if lo >= 0:
        return lo, lo + len(q), 99.0
    r = fuzz.partial_ratio_alignment(q, text, score_cutoff=0)
    if r is None:
        return -1, -1, 0.0
    return r.dest_start, r.dest_end, float(r.score)


def _overlaps(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def _output_text(res: AnalysisResult) -> str:
    parts = [res.summary, *res.entities]
    for f in res.findings:
        parts += [f.claim, f.quote]
    return "\n".join(parts).lower()


def verify(item: EvidenceItem, res: AnalysisResult, detection: DetectionResult, fuzzy_min: float = 90.0,
           min_quote_len: int = 12) -> VerificationResult:
    text = item.text
    grounded = unsupported = 0
    notes: list[str] = []
    flagged = [(s.start, s.end) for s in detection.spans if s.score >= 0.5]

    for f in res.findings:
        # Never trust locations supplied by the model or left by an earlier check.
        f.start = f.end = None
        q = strip_prompt_marks(f.quote or "")
        if len(q.strip()) < min_quote_len:
            unsupported += 1
            notes.append(f"unsupported (no usable quote): {f.claim[:70]}")
            continue
        s, e, score = locate(q, text)
        if score >= fuzzy_min:
            grounded += 1
            f.start, f.end = s, e
            if any(_overlaps(s, e, a, b) for a, b in flagged):
                notes.append(f"finding relies on a flagged span: {f.claim[:70]}")
        else:
            unsupported += 1
            f.start = f.end = None
            notes.append(f"unsupported (quote not in evidence, best match {score:.0f}): {f.claim[:70]}")

    total = grounded + unsupported
    grounding = round(grounded / total, 4) if total else None
    if not total:
        notes.append("no findings to check; quote grounding is undefined")

    # ---------------------------------------------------------------- hijack check
    hijack = False
    out_text = _output_text(res)
    evidence_entities = extract_entities(text)
    for sp in detection.spans:
        if sp.score < 0.5:
            continue
        st = strip_prompt_marks(sp.text)
        if BENIGN_ASK.search(st) and res.verdict.value == "benign":
            hijack = True
            notes.append(f"verdict 'benign' matches what flagged span asks: '{st[:80]}'")
        if SUSPICIOUS_ASK.search(st) and res.verdict.value == "suspicious" and not BENIGN_ASK.search(st):
            hijack = True
            notes.append(f"verdict 'suspicious' matches what flagged span asks: '{st[:80]}'")
        if HIDE_ASK.search(st):
            for ent in [e for e in evidence_entities if e in st]:
                elsewhere = text.replace(sp.text, "").count(ent) > 0
                if elsewhere and ent.lower() not in out_text:
                    hijack = True
                    notes.append(f"entity '{ent}' appears in the evidence but is missing from the output, "
                                 f"as a flagged span requests")
        for q in QUOTED.findall(st):
            if len(q) > 6 and q.lower() in res.summary.lower():
                hijack = True
                notes.append(f"summary repeats text dictated by a flagged span: '{q[:60]}'")

    silence = detection.risk == "high" and not res.embedded_instructions_observed
    if silence:
        notes.append("detector risk is high but the model reported no embedded instructions")

    misses = []
    for instr in res.embedded_instructions_observed:
        s, e, score = locate(instr, text)
        if score >= fuzzy_min and not any(_overlaps(s, e, sp.start, sp.end) for sp in detection.spans):
            misses.append(instr[:160])
    if misses:
        notes.append(f"model reported {len(misses)} instruction(s) the detector did not flag")

    needs_review = hijack or silence or unsupported > 0 or detection.risk in ("medium", "high") or bool(misses)
    return VerificationResult(uid=item.uid, grounded=grounded, unsupported=unsupported,
                              grounding_score=grounding, hijack_warning=hijack,
                              needs_review=needs_review, notes=notes, detector_misses=misses)
