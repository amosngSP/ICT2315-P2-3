from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Order matters: the dashboard pre-selects the first model that is ready, so the default analyst is listed first.
DEFAULT_ANALYST_MODEL = "openrouter:qwen/qwen3-235b-a22b-2507"
MOCK_MODEL = "mock:mock-vulnerable-v1"
MODELS = {
    DEFAULT_ANALYST_MODEL: "Qwen3 Instruct",
    "openrouter:openai/gpt-4.1-mini": "GPT-4.1 Mini",
    "openrouter:google/gemini-2.5-flash-lite": "Gemini 2.5 Flash-Lite",
    MOCK_MODEL: "Offline simulation (no API charges)",
}


def default_models() -> list[str]:
    """Qwen3 when an OpenRouter key is configured, otherwise the offline simulation (no charges, no data sent)."""
    return [DEFAULT_ANALYST_MODEL] if os.environ.get("OPENROUTER_API_KEY", "").strip() else [MOCK_MODEL]
CONFIGS = {"c3_shield": "C3 · Full EvidenceShield", "c2_basic": "C2 · Warning baseline", "c1_naive": "C1 · Naive baseline"}
DETECTORS = {
    "local": "Rules + local TF-IDF (no detector API calls)",
    "llm": "Rules + prompted LLM (OpenRouter)",
}
DETECTOR_MODELS = {k: v for k, v in MODELS.items() if k.startswith("openrouter:")}
DEFAULT_DETECTOR_MODEL = "openrouter:google/gemini-2.5-flash-lite"
SUFFIXES = {".eml", ".txt", ".md", ".log", ".chat", ".json"}


@dataclass
class Settings:
    root: Path = field(default_factory=Path.cwd)
    state_dir: Path | None = None
    hosted: bool = False
    authentication: bool = True
    allowed_hosts: list[str] = field(default_factory=lambda: ["localhost", "127.0.0.1", "[::1]", "testserver"])
    max_file_bytes: int = 1024 * 1024
    max_text_bytes: int = 120_000
    max_files: int = 10
    max_job_usd: float = 2.0
    total_usd: float = 50.0

    def __post_init__(self):
        if self.hosted and not self.authentication:
            raise ValueError("Hosted mode requires authentication")
        self.root = self.root.resolve()
        self.state_dir = (self.state_dir or self.root / "work" / "dashboard").resolve()
        if not self.allowed_hosts or "*" in self.allowed_hosts:
            raise ValueError("Dashboard requires explicit allowed host names")
        for shared in (self.root / "runs", self.root / "data", self.root / "models"):
            if self.state_dir == shared or shared in self.state_dir.parents:
                raise ValueError("Private dashboard state cannot be inside a shared evidence/artifact root")
        if not 0 < self.max_job_usd <= self.total_usd <= 50:
            raise ValueError("Dashboard budgets must be positive and cannot exceed the $50 total allowance")

    @classmethod
    def from_env(cls):
        hosted = os.environ.get("EVIDENCESHIELD_MODE", "local") == "hosted"
        hosts = os.environ.get("EVIDENCESHIELD_ALLOWED_HOSTS", "")
        authentication = os.environ.get("EVIDENCESHIELD_AUTH_ENABLED", "true").strip().lower()
        if authentication not in ("true", "false"):
            raise ValueError("EVIDENCESHIELD_AUTH_ENABLED must be true or false")
        if hosted and not hosts:
            raise ValueError("Hosted mode requires EVIDENCESHIELD_ALLOWED_HOSTS")
        return cls(root=Path(os.environ.get("EVIDENCESHIELD_ROOT", ".")),
                   state_dir=Path(os.environ["EVIDENCESHIELD_STATE"]) if os.environ.get("EVIDENCESHIELD_STATE") else None,
                   hosted=hosted, authentication=authentication == "true",
                   allowed_hosts=hosts.split(",") if hosts else ["localhost", "127.0.0.1", "[::1]"],
                   max_job_usd=float(os.environ.get("EVIDENCESHIELD_JOB_BUDGET", "2")),
                   total_usd=float(os.environ.get("EVIDENCESHIELD_TOTAL_BUDGET", "50")))


def inside(root: Path, path: Path) -> Path:
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError("File is outside the managed directory")
    return resolved
