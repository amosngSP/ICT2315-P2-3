"""Offline quote scoring shared by every experimental arm; never changes its defence output."""
from __future__ import annotations

from evidenceshield.schemas import AnalysisResult, DetectionResult, EvidenceItem
from evidenceshield.verify import verify


def score_grounding(item: EvidenceItem | None, result: AnalysisResult | None, integrity_ok: bool) -> dict:
    empty = {"grounding_evaluated": False, "grounded": None, "unsupported": None, "grounding_score": None}
    if item is None or result is None or not integrity_ok:
        return empty
    # Verification writes finding offsets. Copy the answer so scoring cannot alter
    # model output, operational warnings, or the no-verification ablation.
    scored = verify(item, result.model_copy(deep=True), DetectionResult.empty(item.uid))
    return {"grounding_evaluated": True, "grounded": scored.grounded, "unsupported": scored.unsupported,
            "grounding_score": scored.grounding_score}
