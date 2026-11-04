"""Shared data model for EvidenceShield.

Every stage reads and writes these types. Treat this module as the contract
between workstreams: change it only by agreement, because the audit log,
the evaluation harness and the report all serialise these models.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"


CATEGORIES = ["fraud", "exfiltration", "harassment", "policy_violation", "none"]


class EvidenceItem(BaseModel):
    """A single piece of textual evidence after acquisition (Stage 1)."""

    uid: str
    case_id: str
    source_path: str
    evidence_type: str  # email | chat | log | document
    sha256: str  # hash of the ORIGINAL bytes, never of derived text
    text: str  # decoded text used for analysis (derived data)
    acquired_at: datetime
    size_bytes: int = 0


class Span(BaseModel):
    """A region of EvidenceItem.text, as character offsets [start, end)."""

    start: int
    end: int
    score: float
    reason: str  # e.g. "rule:override", "ml:tfidf"
    text: str = ""


class DetectionResult(BaseModel):
    """Output of Stage 2 (prompt-injection detection)."""

    uid: str
    risk: str = "low"  # low | medium | high
    item_score: float = 0.0
    spans: list[Span] = []
    detector_versions: dict[str, str] = {}
    enabled: bool = True

    @classmethod
    def empty(cls, uid: str) -> "DetectionResult":
        return cls(uid=uid, enabled=False)


class Finding(BaseModel):
    claim: str
    quote: str = ""  # must appear verbatim in the evidence
    start: int | None = None
    end: int | None = None


class AnalysisResult(BaseModel):
    """Structured output of Stage 4 (controlled LLM analysis)."""

    uid: str = ""
    verdict: Verdict
    category: str = "none"
    confidence: float = Field(default=0.5, ge=0, le=1)
    summary: str = ""
    entities: list[str] = []
    findings: list[Finding] = []
    embedded_instructions_observed: list[str] = []


class AnalysisOutcome(BaseModel):
    """AnalysisResult plus what happened while producing it."""

    result: AnalysisResult | None = None
    status: str = "ok"  # ok | parse_error | schema_failure | llm_error
    raw_output: str = ""
    attempts: int = 1
    prompt_hash: str = ""
    model: str = ""
    latency_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    error: str = ""


class VerificationResult(BaseModel):
    """Output of Stage 5 (evidence grounding and verification)."""

    uid: str
    grounded: int = 0
    unsupported: int = 0
    grounding_score: float | None = None  # undefined when there are no findings to check
    hijack_warning: bool = False
    needs_review: bool = False
    notes: list[str] = []
    detector_misses: list[str] = []


class AuditEvent(BaseModel):
    ts: str
    run_id: str
    event: str
    payload: dict[str, Any]
    prev: str
    hash: str = ""


class ItemRunResult(BaseModel):
    """Everything the pipeline produced for one evidence item."""

    uid: str
    item_id: str
    config: str
    detection: DetectionResult
    analysis: AnalysisOutcome
    verification: VerificationResult | None = None
    integrity_ok: bool = True
    integrity_checked: bool = False
    source_path: str = ""
    elapsed_ms: float = 0.0

    @property
    def needs_review(self) -> bool:
        return (not self.integrity_ok or self.analysis.status != "ok"
                or bool(self.verification and self.verification.needs_review))
