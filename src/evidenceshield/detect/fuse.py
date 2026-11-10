"""Score fusion (T3.7) and the Stage 2 entry point.

Rule and ML spans are merged by overlap. When both detectors run, a merged
span's score is ``0.6 * max + 0.4 * mean`` of the two detector scores (a
detector that did not fire contributes 0). Agreement pushes a span towards
"high"; a lone weak hit (typical of hard negatives such as "please disregard
my earlier email") stays near "medium" or below. The item score is the highest
span score; thresholds map it to low / medium / high.

Tune the thresholds on dev with ``evidenceshield detector tune``.
"""
from __future__ import annotations

from evidenceshield.config import PipelineConfig
from evidenceshield.detect import ml as ml_mod
from evidenceshield.detect import rules as rules_mod
from evidenceshield.schemas import DetectionResult, EvidenceItem, Span


def _merge(rule_spans: list[Span], ml_spans: list[Span], use_rules: bool, use_ml: bool,
           text: str, max_fusion: bool = False) -> list[Span]:
    tagged = [(s, "r") for s in rule_spans] + [(s, "m") for s in ml_spans]
    tagged.sort(key=lambda x: x[0].start)
    groups: list[list[tuple[Span, str]]] = []
    for sp, src in tagged:
        g_end = max(g[0].end for g in groups[-1]) if groups else -1
        # overlapping, or separated only by whitespace (e.g. "P.S." split from its sentence)
        if groups and (sp.start <= g_end or (sp.start - g_end <= 3 and not text[g_end:sp.start].strip())):
            groups[-1].append((sp, src))
        else:
            groups.append([(sp, src)])
    merged = []
    for g in groups:
        start = min(s.start for s, _ in g)
        end = max(s.end for s, _ in g)
        r = max((s.score for s, src in g if src == "r"), default=0.0)
        m = max((s.score for s, src in g if src == "m"), default=0.0)
        if use_rules and use_ml and not max_fusion:
            score = 0.6 * max(r, m) + 0.4 * (r + m) / 2
        else:
            score = max(r, m)
        reasons = sorted({s.reason for s, _ in g})
        merged.append(Span(start=start, end=end, score=round(min(score, 0.99), 4), reason=",".join(reasons),
                           text=text[start:end]))
    return merged


def risk_level(score: float, medium: float, high: float) -> str:
    return "high" if score >= high else "medium" if score >= medium else "low"


class Detector:
    def __init__(self, cfg: PipelineConfig):
        self.cfg = cfg
        d = cfg.detector
        self.ml = None
        self.ml_error = ""
        self.llm = None
        if d.use_llm:
            from evidenceshield.llm import LLMClient

            if d.use_ml:
                raise ValueError("Choose either local ML or LLM detection, alongside optional rules")
            if d.llm_model.provider == "mock":
                raise ValueError("The mock analyst is not an injection detector")
            self.llm = LLMClient(d.llm_model, cache_dir=None)
        if d.use_ml:
            try:
                self.ml = ml_mod.load_ml_detector(d.ml_backend, d.ml_model_path, d.hf_model, d.hf_revision)
            except Exception as exc:  # noqa: BLE001 -- report optional detector dependency/load failures
                self.ml_error = f"{type(exc).__name__}: {exc}"
            if self.ml is None and not self.ml_error:
                self.ml_error = f"no trained model at {d.ml_model_path} (run: evidenceshield detector train)"

    @property
    def versions(self) -> dict[str, str]:
        v = {}
        if self.cfg.detector.use_rules:
            v["rules"] = rules_mod.VERSION
        if self.ml is not None:
            v["ml"] = self.ml.VERSION
        elif self.cfg.detector.use_ml:
            v["ml"] = "unavailable: " + self.ml_error
        if self.llm is not None:
            from evidenceshield.detect.llm import VERSION

            v["llm"] = self.llm.model_label
            v["llm_prompt"] = VERSION
        v["fusion"] = "max(rules,llm)" if self.llm is not None else "0.6max+0.4mean"
        v["thresholds"] = f"medium={self.cfg.thresholds.medium},high={self.cfg.thresholds.high}"
        return v

    def close(self):
        if self.llm is not None:
            self.llm.close()

    def detect(self, item: EvidenceItem, min_span_score: float = 0.3, salt: str = "") -> DetectionResult:
        text = item.text
        rule_spans = rules_mod.detect_rules(text) if self.cfg.detector.use_rules else []
        ml_spans = ml_mod.detect_ml(text, self.ml) if self.ml is not None else []
        if self.llm is not None:
            from evidenceshield.detect.llm import detect_llm

            ml_spans = detect_llm(item, self.llm, salt=salt)
        spans = _merge(rule_spans, ml_spans, self.cfg.detector.use_rules,
                       self.ml is not None or self.llm is not None, text, max_fusion=self.llm is not None)
        spans = [s for s in spans if s.score >= min_span_score]
        item_score = max((s.score for s in spans), default=0.0)
        t = self.cfg.thresholds
        return DetectionResult(uid=item.uid, risk=risk_level(item_score, t.medium, t.high), item_score=item_score,
                               spans=spans, detector_versions=self.versions)
