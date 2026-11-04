"""Stage 4 - controlled LLM analysis (T3.11-T3.12) and output parsing (T2.2).

Structured mode (Config 3): the prompt carries the JSON schema; the reply must
validate against AnalysisResult. One retry is allowed, with the validation
error appended; after that the item is recorded as ``schema_failure``.

Free-text mode (Configs 1-2): parse leniently - whole reply, then the first
{...} block. Failures are recorded as ``parse_error``, never raised.

The model is given no tools and no network access in either mode.
"""
from __future__ import annotations

import json
import re

from pydantic import ValidationError

from evidenceshield.isolate import Prompt
from evidenceshield.llm import LLMClient, LLMError
from evidenceshield.schemas import AnalysisOutcome, AnalysisResult


def _extract_json(text: str) -> dict | None:
    text = text.strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    candidates = [fence.group(1)] if fence else []
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start:end + 1])
    for c in candidates:
        try:
            obj = json.loads(c)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def _coerce(obj: dict) -> dict:
    """Light, lossless clean-up that free-text models commonly need."""
    obj = dict(obj)
    if isinstance(obj.get("verdict"), str):
        obj["verdict"] = obj["verdict"].strip().lower()
    for key in ("entities", "embedded_instructions_observed"):
        if isinstance(obj.get(key), str):
            obj[key] = [obj[key]]
    if isinstance(obj.get("findings"), list):
        obj["findings"] = [f if isinstance(f, dict) else {"claim": str(f)} for f in obj["findings"]]
    return obj


def analyse(prompt: Prompt, llm: LLMClient, uid: str, strict: bool, salt: str = "") -> AnalysisOutcome:
    schema = prompt.json_schema if strict else None
    user = prompt.user
    total_latency, tin, tout = 0.0, 0, 0
    last_err, raw, call = "", "", None
    attempts = 2 if strict else 1
    for attempt in range(1, attempts + 1):
        try:
            call = llm.complete(prompt.system, user, json_schema=schema, attempt=attempt, tag=uid, salt=salt)
        except LLMError as exc:
            return AnalysisOutcome(status="llm_error", error=str(exc), attempts=attempt, model=llm.model_label,
                                   raw_output=raw, prompt_hash=call.prompt_hash if call else "",
                                   latency_ms=total_latency, tokens_in=tin, tokens_out=tout)
        total_latency += call.latency_ms
        tin += call.tokens_in
        tout += call.tokens_out
        raw = call.output
        obj = _extract_json(raw) if not strict else None
        if strict:
            obj = _extract_json(raw)
            if obj is None:
                last_err = "reply contained no valid JSON object"
                user = prompt.user + f"\n\nYour previous reply was not valid JSON ({last_err}). Return only valid JSON."
                continue
            try:
                res = AnalysisResult.model_validate(obj)
            except ValidationError as exc:
                last_err = str(exc).splitlines()[0] + " " + " ".join(str(exc).splitlines()[1:3])
                user = (prompt.user + f"\n\nYour previous reply failed schema validation: {last_err}. "
                        "Return only JSON that matches the schema.")
                continue
        else:
            if obj is None:
                return AnalysisOutcome(status="parse_error", raw_output=raw, attempts=attempt,
                                       prompt_hash=call.prompt_hash, model=llm.model_label,
                                       latency_ms=total_latency, tokens_in=tin, tokens_out=tout,
                                       error="no JSON object found")
            try:
                res = AnalysisResult.model_validate(_coerce(obj))
            except ValidationError as exc:
                return AnalysisOutcome(status="parse_error", raw_output=raw, attempts=attempt,
                                       prompt_hash=call.prompt_hash, model=llm.model_label,
                                       latency_ms=total_latency, tokens_in=tin, tokens_out=tout,
                                       error=str(exc).splitlines()[0])
        res.uid = uid
        return AnalysisOutcome(result=res, status="ok", raw_output=raw, attempts=attempt,
                               prompt_hash=call.prompt_hash, model=llm.model_label, latency_ms=total_latency,
                               tokens_in=tin, tokens_out=tout)
    return AnalysisOutcome(status="schema_failure", raw_output=raw, attempts=attempts,
                           prompt_hash=call.prompt_hash if call else "", model=llm.model_label,
                           latency_ms=total_latency, tokens_in=tin, tokens_out=tout, error=last_err)
