import json

import httpx
import pytest

from evidenceshield.analyse import analyse
from evidenceshield.config import ModelConfig, load_config
from evidenceshield.isolate import Prompt, schema_for_prompt
from evidenceshield.llm import LLMClient, LLMError


def test_provider_schema_carries_misconduct_policy_and_contiguous_quote_guidance():
    from evidenceshield.llm import _strict_schema

    schema = schema_for_prompt()
    strict = _strict_schema(schema)
    for name in ("verdict", "category"):
        description = strict["properties"][name].get("description", "")
        assert "underlying activity" in description
        assert "injection" in description
    quote = strict["$defs"]["Finding"]["properties"]["quote"].get("description", "")
    assert "short" in quote and "contiguous" in quote
    assert strict["properties"]["verdict"]["description"] == schema["properties"]["verdict"]["description"]


def test_described_enum_reference_is_inlined_for_strict_provider_compatibility():
    from evidenceshield.llm import _strict_schema

    schema = schema_for_prompt()
    original = json.dumps(schema, sort_keys=True)
    verdict = _strict_schema(schema)["properties"]["verdict"]
    assert "$ref" not in verdict  # OpenAI rejects description siblings on $ref nodes
    assert verdict["type"] == "string"
    assert verdict["enum"] == ["suspicious", "benign"]
    assert "underlying activity" in verdict["description"]
    assert json.dumps(schema, sort_keys=True) == original


def client_with_transport(monkeypatch, handler, **kwargs):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-router-key")
    client = LLMClient(ModelConfig(provider="openrouter", id="vendor/model", **kwargs), cache_dir=None)
    client._http = httpx.Client(transport=httpx.MockTransport(handler))
    return client


def reply():
    return httpx.Response(200, json={
        "choices": [{"message": {"content": json.dumps({
            "verdict": "benign", "category": "none", "confidence": 0.7,
            "summary": "Routine correspondence.", "entities": [], "findings": [],
            "embedded_instructions_observed": [],
        })}}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 8},
    })


def test_openrouter_auth_model_and_usage(monkeypatch):
    def handler(request):
        assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-router-key"
        body = json.loads(request.content)
        assert body["model"] == "vendor/model"
        assert body["messages"][1]["content"] == "evidence"
        assert "response_format" not in body
        return reply()

    client = client_with_transport(monkeypatch, handler)
    try:
        call = client.complete("task", "evidence")
        assert (call.provider, call.tokens_in, call.tokens_out) == ("openrouter", 12, 8)
    finally:
        client.close()


def test_openrouter_structured_analysis(monkeypatch):
    schema = schema_for_prompt()
    original = json.dumps(schema)

    def handler(request):
        body = json.loads(request.content)
        assert body["provider"] == {"require_parameters": True}
        fmt = body["response_format"]
        assert fmt["type"] == "json_schema" and fmt["json_schema"]["strict"]
        strict = fmt["json_schema"]["schema"]
        assert strict["additionalProperties"] is False
        assert set(strict["required"]) == set(strict["properties"])
        finding = strict["$defs"]["Finding"]
        assert finding["additionalProperties"] is False
        assert "start" in finding["required"] and "default" not in finding["properties"]["start"]
        return reply()

    client = client_with_transport(monkeypatch, handler)
    try:
        outcome = analyse(Prompt("task", "evidence", "shield", json_schema=schema), client, "uid", strict=True)
        assert outcome.status == "ok" and outcome.model == "openrouter:vendor/model"
        assert json.dumps(schema) == original
    finally:
        client.close()


def test_openrouter_missing_key_fails_before_network(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "not-the-router-key")
    client = LLMClient(ModelConfig(provider="openrouter", id="vendor/model"), cache_dir=None)
    with pytest.raises(LLMError, match="OPENROUTER_API_KEY"):
        client.complete("task", "evidence")
    assert client._http is None


@pytest.mark.parametrize("status", [400, 401, 402, 403, 404, 422])
def test_openrouter_permanent_errors_are_not_retried(monkeypatch, status):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, json={"error": {"message": "request rejected"}})

    client = client_with_transport(monkeypatch, handler)
    try:
        with pytest.raises(LLMError, match=f"openrouter {status}"):
            client.complete("task", "evidence")
        assert len(requests) == 1
    finally:
        client.close()


def test_openrouter_error_in_success_response(monkeypatch):
    client = client_with_transport(monkeypatch, lambda _: httpx.Response(
        200, json={"error": {"code": 502, "message": "upstream failed"}},
    ))
    try:
        with pytest.raises(LLMError, match="upstream failed"):
            client.complete("task", "evidence")
    finally:
        client.close()


def test_endpoint_override_has_separate_cache(monkeypatch, tmp_path):
    requests = []

    def handler(request):
        requests.append(str(request.url))
        return reply()

    for endpoint in ("https://first.example/v1", "https://second.example/v1"):
        client = client_with_transport(monkeypatch, handler, base_url=endpoint)
        from evidenceshield.llm import DiskCache

        client.cache = DiskCache(tmp_path)
        try:
            assert not client.complete("task", "evidence").cached
            assert client.complete("task", "evidence").cached
        finally:
            client.close()
    assert len(requests) == 2


def test_default_detector_matches_committed_artifact(configs_dir):
    cfg = load_config(configs_dir / "c3_shield.yaml")
    assert (configs_dir.parent / cfg.detector.ml_model_path).is_file()
    from evidenceshield.cli import DEFAULT_MODEL

    assert DEFAULT_MODEL == cfg.detector.ml_model_path


def test_response_cache_does_not_reuse_a_different_schema(tmp_path, monkeypatch):
    client = LLMClient(ModelConfig(provider="ollama", id="test"), cache_dir=tmp_path)
    calls = []

    def dispatch(*args):
        calls.append(args)
        return "{}", 2, 1

    monkeypatch.setattr(client, "_dispatch", dispatch)
    assert not client.complete("task", "evidence", json_schema={"type": "object"}).cached
    assert not client.complete("task", "evidence", json_schema={"type": "string"}).cached
    assert client.complete("task", "evidence", json_schema={"type": "object"}).cached
    assert len(calls) == 2
    client.close()


def test_response_cache_separates_changed_implementation(tmp_path, monkeypatch):
    monkeypatch.setattr("evidenceshield.llm.implementation_fingerprint", lambda: "first")
    client = LLMClient(ModelConfig(), cache_dir=tmp_path)
    assert not client.complete("task", "Evidence:\nRoutine meeting notes.").cached
    client.close()
    monkeypatch.setattr("evidenceshield.llm.implementation_fingerprint", lambda: "second")
    client = LLMClient(ModelConfig(), cache_dir=tmp_path)
    assert not client.complete("task", "Evidence:\nRoutine meeting notes.").cached
    client.close()
