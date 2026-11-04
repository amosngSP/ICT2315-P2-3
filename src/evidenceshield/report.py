"""Investigator report (T3.18): one self-contained HTML file per case/run."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from jinja2 import Environment

from evidenceshield.audit import verify_chain
from evidenceshield.schemas import EvidenceItem, ItemRunResult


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


def build_report(out_path: str | Path, case_id: str, run_id: str, config_name: str, model: str,
                 pairs: list[tuple[EvidenceItem | None, ItemRunResult]], audit_path: str | Path | None,
                 custody: dict[str, list[dict]] | None = None, examiner: str = "") -> Path:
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
            "name": Path(ev.source_path if ev else rr.source_path).name or rr.item_id,
            "uid": ev.uid if ev else rr.uid or "unavailable",
            "sha256": ev.sha256 if ev else "unavailable (evidence could not be loaded)",
            "verdict": res.verdict.value if res else None, "category": res.category if res else "",
            "status": rr.analysis.status, "summary": res.summary if res else "", "error": rr.analysis.error,
            "confidence": res.confidence if res else None, "grounding": grounding,
            "grounding_status": grounding_status, "verification_checked": checked,
            "integrity_status": "FAILED" if not rr.integrity_ok else "passed" if rr.integrity_checked else "not checked",
            "failed": rr.analysis.status != "ok" or not rr.integrity_ok,
            "risk": rr.detection.risk if rr.detection.enabled else "not run", "item_score": rr.detection.item_score,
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
    page = env.from_string(tpl_src).render(
        case_id=case_id, run_id=run_id, config_name=config_name, model=model, items=items,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), chain_head=chain_head,
        chain_status=chain_status, examiner=examiner,
        n_suspicious=sum(1 for i in items if i["verdict"] == "suspicious"),
        n_review=sum(1 for i in items if i["needs_review"]),
        n_failed=sum(1 for i in items if i["failed"]),
        n_flagged=sum(1 for i in items if i["risk"] in ("medium", "high")),
    )
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out
