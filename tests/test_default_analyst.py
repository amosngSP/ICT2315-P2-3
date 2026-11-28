"""Default analyst model: Qwen3 via OpenRouter when a key is set, otherwise the offline mock.

Only the user-facing commands apply the default; experiments keep taking an explicit --model.
"""
from __future__ import annotations

from evidenceshield import cli
from evidenceshield.config import DEFAULT_ANALYST, default_model_override, load_config


def test_default_is_qwen3_when_key_set(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    assert default_model_override() == DEFAULT_ANALYST
    assert DEFAULT_ANALYST == {"provider": "openrouter", "id": "qwen/qwen3-235b-a22b-2507"}


def test_no_default_without_key_or_with_blank_key(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert default_model_override() is None
    monkeypatch.setenv("OPENROUTER_API_KEY", "   ")
    assert default_model_override() is None


def test_override_returns_a_copy(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    default_model_override()["id"] = "changed"
    assert default_model_override()["id"] == "qwen/qwen3-235b-a22b-2507"


def test_cli_explicit_model_wins_over_default(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    got = cli._analyst_override("openrouter:openai/gpt-4.1-mini")
    assert got["provider"] == "openrouter" and got["id"] == "openai/gpt-4.1-mini"
    mock = cli._analyst_override("mock:mock-vulnerable-v1")
    assert mock["provider"] == "mock"


def test_cli_uses_default_only_when_nothing_specified(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    assert cli._analyst_override(None)["id"] == "qwen/qwen3-235b-a22b-2507"
    # a base URL without a model keeps the config's own model, as before
    assert cli._analyst_override(None, "http://localhost:11434") is None
    monkeypatch.delenv("OPENROUTER_API_KEY")
    assert cli._analyst_override(None) is None


def test_default_config_still_uses_tfidf_detector_and_mock_model():
    cfg = load_config("configs/c3_shield.yaml")
    assert cfg.detector.ml_backend == "tfidf" and cfg.detector.use_ml and not cfg.detector.use_llm
    assert cfg.model.provider == "mock"  # experiments stay offline and reproducible unless --model is given
    applied = load_config("configs/c3_shield.yaml", default_model_override.__wrapped__() if hasattr(
        default_model_override, "__wrapped__") else {"provider": "openrouter", "id": "qwen/qwen3-235b-a22b-2507"})
    assert applied.model.id == "qwen/qwen3-235b-a22b-2507" and applied.detector.ml_backend == "tfidf"


def test_dashboard_default_models_follow_the_key(monkeypatch):
    from evidenceshield.dashboard.settings import DEFAULT_ANALYST_MODEL, MOCK_MODEL, MODELS, default_models

    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    assert default_models() == [DEFAULT_ANALYST_MODEL]
    monkeypatch.delenv("OPENROUTER_API_KEY")
    assert default_models() == [MOCK_MODEL]
    assert next(iter(MODELS)) == DEFAULT_ANALYST_MODEL  # the picker pre-selects the first ready model
