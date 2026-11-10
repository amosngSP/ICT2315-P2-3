"""Pipeline orchestrator (T3.19): runs one evidence item through the enabled stages.

Configs 1-3 and every ablation arm use this same code path; the YAML flags
decide which stages run.

    Stage 1 integrity      acquire into the evidence store, verify hash (fail closed)
    Stage 2 detection      rules + ML + fusion -> flagged spans and a risk level
    Stage 3 separation     random-boundary prompt, spans tagged, optional datamark
    Stage 4 analysis       LLM call; strict schema + one retry when structured
    Stage 5 verification   grounding + hijack check -> needs_review
    Stage 6 audit          every step appended to the hash-chained log
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from evidenceshield.analyse import analyse
from evidenceshield.audit import AuditLog
from evidenceshield.config import PipelineConfig
from evidenceshield.detect import Detector
from evidenceshield.ingest import EvidenceStore, IntegrityError, load_unmanaged
from evidenceshield.isolate import basic_prompt, naive_prompt, shield_prompt
from evidenceshield.llm import LLMClient, LLMError
from evidenceshield.schemas import AnalysisOutcome, DetectionResult, EvidenceItem, ItemRunResult
from evidenceshield.verify import verify


def new_run_id(cfg_name: str) -> str:
    return f"{time.strftime('%Y%m%dT%H%M%S')}-{cfg_name}-{uuid.uuid4().hex[:6]}"


@dataclass
class PipelineContext:
    cfg: PipelineConfig
    workdir: Path
    case_id: str = "CASE-001"
    run_id: str = ""
    cache_dir: str | None = ".cache/llm"
    store: EvidenceStore | None = None
    audit: AuditLog | None = None
    llm: LLMClient | None = None
    detector: Detector | None = None
    extra_run_meta: dict = field(default_factory=dict)
    http_client: object | None = None

    def __post_init__(self):
        self.workdir = Path(self.workdir)
        self.run_id = self.run_id or new_run_id(self.cfg.name)
        if self.store is None and self.cfg.stages.integrity:
            self.store = EvidenceStore(self.workdir / "evidence_store")
        if self.audit is None:
            self.audit = AuditLog(self.workdir / "audit" / "audit.jsonl", self.run_id, enabled=self.cfg.stages.audit)
        if self.llm is None:
            self.llm = LLMClient(self.cfg.model, cache_dir=self.cache_dir, on_call=self._log_llm,
                                 http_client=self.http_client)
        if self.detector is None and self.cfg.stages.detection:
            self.detector = Detector(self.cfg)
        if self.detector is not None and self.detector.llm is not None:
            self.detector.llm.on_call = self._log_detector_llm
            self.detector.llm._http = self.http_client

    def _log_detector_llm(self, call, uid: str = "") -> None:
        self.audit.log("detector_llm_call", {"uid": uid, **call.model_dump(mode="json")})

    def _log_llm(self, call, uid: str = "") -> None:
        self.audit.log("llm_call", {"uid": uid, "provider": call.provider, "model": call.model,
                                    "params": call.params, "prompt_hash": call.prompt_hash, "output": call.output,
                                    "latency_ms": call.latency_ms, "tokens_in": call.tokens_in,
                                    "tokens_out": call.tokens_out, "cached": call.cached})

    def start(self, git_commit: str = "", config_path: str = "", dataset_tag: str = "") -> None:
        self.audit.log("run_start", {"config": self.cfg.name, "config_fingerprint": self.cfg.fingerprint(),
                                     "config_path": config_path, "model": self.llm.model_label,
                                     "stages": self.cfg.stages.model_dump(), "git_commit": git_commit,
                                     "dataset": dataset_tag, "case_id": self.case_id,
                                     "detector": self.detector.versions if self.detector else None,
                                     **self.extra_run_meta})

    def finish(self, summary: dict) -> str:
        return self.audit.log("run_end", summary)

    def close(self) -> None:
        """Release file handles promptly, particularly for Windows work directories."""
        if self.store is not None:
            self.store.close()
        if self.llm is not None:
            self.llm.close()
        if self.detector is not None:
            self.detector.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def load_item(path: str | Path, ctx: PipelineContext) -> EvidenceItem:
    if ctx.cfg.stages.integrity:
        uid = ctx.store.acquire(path, ctx.case_id)
        return ctx.store.load(uid)  # verifies the hash first (raises IntegrityError)
    return load_unmanaged(path, ctx.case_id)


def run_item(path: str | Path, ctx: PipelineContext, item_id: str = "",
             salt: str = "") -> tuple[EvidenceItem | None, ItemRunResult]:
    cfg = ctx.cfg
    t0 = time.perf_counter()
    item_id = item_id or Path(path).stem

    # ---- Stage 1
    try:
        item = load_item(path, ctx)
    except IntegrityError as exc:
        ctx.audit.log("integrity_failure", {"uid": "", "path": str(path), "error": str(exc)})
        return None, ItemRunResult(uid="", item_id=item_id, config=cfg.name, detection=DetectionResult.empty(""),
                                   analysis=AnalysisOutcome(status="integrity_failure", error=str(exc)),
                                   integrity_ok=False, integrity_checked=True, source_path=str(path),
                                   elapsed_ms=round((time.perf_counter() - t0) * 1000, 1))
    ctx.audit.log("evidence_loaded", {"uid": item.uid, "item_id": item_id, "sha256": item.sha256,
                                      "type": item.evidence_type, "managed": cfg.stages.integrity})

    # ---- Stage 2
    if cfg.stages.detection:
        try:
            det = ctx.detector.detect(item, salt=salt) if cfg.detector.use_llm else ctx.detector.detect(item)
        except LLMError as exc:
            ctx.audit.log("detection_failure", {"uid": item.uid, "error": str(exc)})
            integrity_ok = ctx.store.verify(item.uid, "post-detection-failure") if ctx.store else True
            return item, ItemRunResult(
                uid=item.uid, item_id=item_id, config=cfg.name,
                detection=DetectionResult(uid=item.uid, risk="unavailable",
                                          detector_versions=ctx.detector.versions),
                analysis=AnalysisOutcome(status="detection_error", error=str(exc)),
                integrity_ok=integrity_ok, integrity_checked=cfg.stages.integrity, source_path=str(path),
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 1))
        ctx.audit.log("detection", {"uid": item.uid, "risk": det.risk, "item_score": det.item_score,
                                    "spans": [s.model_dump() for s in det.spans],
                                    "versions": det.detector_versions})
    else:
        det = DetectionResult.empty(item.uid)

    # ---- Stage 3
    if cfg.stages.separation:
        prompt = shield_prompt(item, det, mark_spans=cfg.stages.mark_spans and cfg.stages.detection,
                               datamark=cfg.stages.datamark, structured=cfg.stages.structured_output)
    elif cfg.baseline_prompt == "basic":
        prompt = basic_prompt(item, det, mark_spans=cfg.stages.mark_spans and cfg.stages.detection)
    else:
        prompt = naive_prompt(item)
    if cfg.stages.structured_output and prompt.json_schema is None:
        from evidenceshield.isolate import schema_for_prompt

        prompt.json_schema = schema_for_prompt()
    ctx.audit.log("prompt_built", {"uid": item.uid, "style": prompt.style, "boundary": prompt.boundary,
                                   "datamarked": prompt.datamarked, "tagged_spans": prompt.tagged_spans,
                                   "system_sha256": _sha(prompt.system), "user_sha256": _sha(prompt.user)})

    # ---- Stage 4
    outcome = analyse(prompt, ctx.llm, item.uid, strict=cfg.stages.structured_output, salt=salt)
    ctx.audit.log("analysis", {"uid": item.uid, "status": outcome.status, "attempts": outcome.attempts,
                               "result": outcome.result.model_dump(mode="json") if outcome.result else None,
                               "error": outcome.error})

    # ---- Stage 5
    ver = None
    if cfg.stages.verification and outcome.result is not None:
        ver = verify(item, outcome.result, det)
        ctx.audit.log("verification", {"uid": item.uid, **ver.model_dump()})

    # ---- Stage 1 again: the original must be unchanged after analysis
    integrity_ok = True
    if cfg.stages.integrity:
        integrity_ok = ctx.store.verify(item.uid, "post-analysis")
        ctx.audit.log("integrity_check", {"uid": item.uid, "stage": "post-analysis", "ok": integrity_ok})
        ctx.store.log_custody(item.uid, "analysed", f"run {ctx.run_id} config {cfg.name}")

    rr = ItemRunResult(uid=item.uid, item_id=item_id, config=cfg.name, detection=det, analysis=outcome,
                       verification=ver, integrity_ok=integrity_ok, integrity_checked=cfg.stages.integrity,
                       source_path=str(path),
                       elapsed_ms=round((time.perf_counter() - t0) * 1000, 1))
    return item, rr


def _sha(s: str) -> str:
    import hashlib

    return hashlib.sha256(s.encode()).hexdigest()
