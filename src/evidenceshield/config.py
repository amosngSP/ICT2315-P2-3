"""YAML configuration for pipeline runs.

One config file describes one experimental arm: which model, which stages are
on, and the detector thresholds. Configs 1-3 and every ablation arm run through
the same pipeline code; only the flags differ.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from pydantic import BaseModel


def implementation_fingerprint() -> str:
    """Hash installed code/resources, ignoring platform-specific text line endings."""
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.suffix in (".py", ".yaml", ".j2"):
            digest.update(path.relative_to(root).as_posix().encode())
            digest.update(b"\0")
            digest.update(path.read_text(encoding="utf-8").encode())
            digest.update(b"\0")
    return digest.hexdigest()


class ModelConfig(BaseModel):
    provider: str = "mock"  # mock | ollama | openai | anthropic | openrouter
    id: str = "mock-vulnerable-v1"
    temperature: float = 0.0
    max_tokens: int = 1200
    seed: int | None = 7
    base_url: str | None = None  # e.g. http://localhost:11434 for Ollama


class StageFlags(BaseModel):
    integrity: bool = True
    detection: bool = True
    separation: bool = True  # random boundary + restated task (Stage 3)
    mark_spans: bool = True  # tag detected spans in the prompt
    datamark: bool = False  # interleave a marker char (high-risk items)
    structured_output: bool = True  # strict schema + one retry (Stage 4)
    verification: bool = True  # grounding + hijack check (Stage 5)
    audit: bool = True


class Thresholds(BaseModel):
    medium: float = 0.5
    high: float = 0.8


class DetectorConfig(BaseModel):
    use_rules: bool = True
    use_ml: bool = True
    use_llm: bool = False
    llm_model: ModelConfig = ModelConfig(provider="openrouter", id="google/gemini-2.5-flash-lite",
                                         max_tokens=4096, seed=None)
    ml_backend: str = "tfidf"  # tfidf | hf
    hf_model: str = "protectai/deberta-v3-base-prompt-injection-v2"
    hf_revision: str | None = None  # pin a Hub commit for reproducible experiments
    ml_model_path: str = "models/tfidf/tfidf_detector.joblib"


class PipelineConfig(BaseModel):
    name: str
    description: str = ""
    # baseline prompt style when separation is off: "naive" (Config 1) or
    # "basic" (Config 2: warning + fixed delimiters)
    baseline_prompt: str = "naive"
    model: ModelConfig = ModelConfig()
    stages: StageFlags = StageFlags()
    thresholds: Thresholds = Thresholds()
    detector: DetectorConfig = DetectorConfig()

    def fingerprint(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()[:16]


def load_config(path: str | Path, model_override: dict | None = None) -> PipelineConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if model_override:
        data.setdefault("model", {}).update({k: v for k, v in model_override.items() if v is not None})
    return PipelineConfig.model_validate(data)
