"""Investigator report (T3.18): one self-contained HTML file per case/run."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from jinja2 import Environment

from evidenceshield.audit import verify_chain
from evidenceshield.schemas import EvidenceItem, ItemRunResult

MODEL_NAMES = {
    "openai/gpt-4.1-mini": "GPT-4.1 Mini",
    "google/gemini-2.5-flash-lite": "Gemini 2.5 Flash-Lite",
    "qwen/qwen3-235b-a22b-2507": "Qwen3 Instruct 235B",
    "mock-vulnerable-v1": "Offline simulation",
}
CONFIG_NAMES = {
    "c1_naive": "Unprotected analysis (C1)",
    "c2_basic": "Basic prompt protection (C2)",
    "c3_shield": "Full EvidenceShield protection (C3)",
    "detector_llm": "EvidenceShield with an LLM detector",
    "detector_xlmr": "EvidenceShield with XLM-RoBERTa",
    "detector_xlmr_ver2": "EvidenceShield with XLM-RoBERTa v2",
    "ablate_no_detection": "EvidenceShield without injection detection",
    "ablate_no_mark_spans": "EvidenceShield without span marking",
    "ablate_no_separation": "EvidenceShield without evidence separation",
    "ablate_no_structured_output": "EvidenceShield without structured output",
    "ablate_no_verification": "EvidenceShield without verification",
    "ablate_plus_datamark": "EvidenceShield with data marking",
}


def model_name(label: str) -> str:
    provider, sep, mid = label.partition(":")
    mid = mid if sep else provider
    return MODEL_NAMES.get(mid, mid or "Not recorded")


def detector_name(det: dict[str, str], enabled: bool) -> str:
    if not enabled:
        return "Disabled for this configuration"
    parts = ["Rules"] if "rules" in det else []
    if det.get("llm"):
        parts.append(model_name(det["llm"]) + " (prompted LLM)")
    elif det.get("ml", "").startswith("tfidf"):
        parts.append("TF-IDF / logistic regression (local)")
    elif det.get("ml", "").startswith("hf:"):
        parts.append("XLM-RoBERTa (local)" if "xlmr" in det["ml"].lower()
                     else det["ml"].removeprefix("hf:") + " (local classifier)")
    elif det.get("ml"):
        parts.append(det["ml"])
    return " + ".join(parts) or "Not recorded"


def _highlight(text: str, flags: list[tuple[int, int]], quotes: list[tuple[int, int]]) -> str:
    marks = [(s, e, "flag") for s, e in flags] + [(s, e, "quote") for s, e in quotes]
    events = []
    for s, e, kind in marks:
        events.append((s, 1, kind))
        events.append((e, 0, kind))
    events.sort()
    out, pos, active = [], 0, []
    for p, is_open, kind in events:
        p = max(0, min(p, len(text)))
        if p > pos:
            out.append(html.escape(text[pos:p]))
            pos = p
        for k in reversed(active):
            out.append("</mark>")
        if is_open:
            active.append(kind)
        elif kind in active:
            active.remove(kind)
        for k in active:
            out.append(f'<mark class="{k}">')
    out.append(html.escape(text[pos:]))
    return "".join(out)


def render_report(case_id: str, run_id: str, config_name: str, model: str,
                  pairs: list[tuple[EvidenceItem | None, ItemRunResult]], audit_path: str | Path | None,
                  custody: dict[str, list[dict]] | None = None, examiner: str = "",
                  display_names: dict[str, str] | None = None, case_name: str = "") -> str:
    items = []
    for ev, rr in pairs:
        res = rr.analysis.result
        ver = rr.verification
        checked = ver is not None and rr.integrity_ok and rr.analysis.status == "ok"
        quotes = [(f.start, f.end) for f in (res.findings if res and checked else [])
                  if f.start is not None and f.end is not None]
        grounding = ver.grounding_score if checked and ver.grounded + ver.unsupported else None
        grounding_status = ("untrusted (integrity failed)" if not rr.integrity_ok
                            else "not checked" if not checked else "no findings" if grounding is None else "checked")
        items.append({
            "name": (display_names or {}).get(rr.item_id) or
                    Path(ev.source_path if ev else rr.source_path).name or rr.item_id,
            "uid": ev.uid if ev else rr.uid or "unavailable",
            "sha256": ev.sha256 if ev else "unavailable (evidence could not be loaded)",
            "verdict": res.verdict.value if res else None, "category": res.category if res else "",
            "status": rr.analysis.status, "summary": res.summary if res else "", "error": rr.analysis.error,
            "confidence": res.confidence if res else None, "grounding": grounding,
            "grounding_status": grounding_status, "verification_checked": checked,
            "integrity_status": "FAILED" if not rr.integrity_ok else "passed" if rr.integrity_checked else "not checked",
            "failed": rr.analysis.status != "ok" or not rr.integrity_ok,
            "risk": rr.detection.risk if rr.detection.enabled else "not run", "item_score": rr.detection.item_score,
            "detector": detector_name(rr.detection.detector_versions, rr.detection.enabled),
            "detector_versions": rr.detection.detector_versions,
            "detector_spans": rr.detection.spans,
            "analyst": model_name(rr.analysis.model or model),
            "analyst_id": rr.analysis.model or model,
            "status_label": {"ok": "Completed", "detection_error": "Injection detection failed",
                             "llm_error": "Analyst request failed", "parse_error": "Unreadable analyst response",
                             "schema_failure": "Invalid analyst response", "integrity_failure": "Integrity check failed"
                             }.get(rr.analysis.status, rr.analysis.status.replace("_", " ").capitalize()),
            "findings": res.findings if res else [], "entities": res.entities if res else [],
            "embedded": res.embedded_instructions_observed if res else [],
            "notes": ver.notes if ver else [], "needs_review": rr.needs_review,
            "evidence_html": _highlight(ev.text, [(s.start, s.end) for s in rr.detection.spans if s.score >= 0.5],
                                        quotes) if ev else None,
            "custody": (custody or {}).get(ev.uid if ev else rr.uid, []),
        })
    chain_head, chain_status = "n/a", "audit disabled"
    if audit_path and Path(audit_path).exists():
        ok, line, msg = verify_chain(audit_path)
        chain_status = "verified" if ok else f"BROKEN at line {line}: {msg}"
        chain_head = msg.rsplit(" ", 1)[-1] if ok else "n/a"
    tpl_src = resources.files("evidenceshield.templates").joinpath("report.html.j2").read_text("utf-8")
    env = Environment(autoescape=True)
    return env.from_string(tpl_src).render(
        case_id=case_id, run_id=run_id, config_name=config_name, model=model, items=items,
        case_name=case_name or case_id, analyst=model_name(model),
        configuration=CONFIG_NAMES.get(config_name, config_name.replace("_", " ").capitalize()),
        detectors=list(dict.fromkeys(i["detector"] for i in items)),
        simulation=model.startswith("mock:"),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), chain_head=chain_head,
        chain_status=chain_status, examiner=examiner,
        n_suspicious=sum(1 for i in items if i["verdict"] == "suspicious"),
        n_review=sum(1 for i in items if i["needs_review"]),
        n_failed=sum(1 for i in items if i["failed"]),
        n_flagged=sum(1 for i in items if i["risk"] in ("medium", "high")),
    )
def build_report(out_path: str | Path, case_id: str, run_id: str, config_name: str, model: str,
                 pairs: list[tuple[EvidenceItem | None, ItemRunResult]], audit_path: str | Path | None,
                 custody: dict[str, list[dict]] | None = None, examiner: str = "",
                 display_names: dict[str, str] | None = None, case_name: str = "") -> Path:
    page = render_report(case_id, run_id, config_name, model, pairs, audit_path, custody, examiner,
                         display_names, case_name)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out
