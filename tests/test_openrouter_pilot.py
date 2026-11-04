import json

import httpx
import pytest

from evidenceshield.llm import LLMError
from scripts import run_openrouter_pilot as pilot


def test_pilot_budget_reserves_unknown_cost_and_enforces_limits(tmp_path):
    budget = pilot.PilotBudget(tmp_path)
    reserve = budget.reserve({"max_tokens": 1200})
    budget.record({"usage": {}}, reserve)
    assert budget.accounted == reserve > 0
    budget.requests = pilot.MAX_REQUESTS
    with pytest.raises(LLMError, match="guard"):
        budget.reserve({"max_tokens": 1200})
    budget.requests = 0
    budget.accounted = pilot.PILOT_USD
    with pytest.raises(LLMError, match="guard"):
        budget.reserve({"max_tokens": 1200})


def test_pilot_routes_with_price_cap_and_records_actual_cost(tmp_path, monkeypatch):
    def post(self, url, **kwargs):
        assert kwargs["json"]["provider"] == {"require_parameters": True, "max_price": pilot.PRICE_CAP}
        return httpx.Response(200, json={"id": "test", "usage": {"cost": 0.001}, "choices": []})

    monkeypatch.setattr(httpx.Client, "post", post)
    budget = pilot.PilotBudget(tmp_path)
    with pilot.MeteredClient(budget) as client:
        client.post("https://openrouter.ai/api/v1/chat/completions", json={
            "model": "test", "max_tokens": 1200, "provider": {"require_parameters": True}})
        with pytest.raises(LLMError, match="only allows"):
            client.post("https://example.com", json={})
    assert budget.requests == 1
    assert budget.accounted == pytest.approx(0.001)
    assert json.loads((tmp_path / "requests.jsonl").read_text())["generation_id"] == "test"


def test_pilot_network_failure_keeps_reservation(tmp_path, monkeypatch):
    def post(self, url, **kwargs):
        raise httpx.ReadTimeout("test")

    monkeypatch.setattr(httpx.Client, "post", post)
    budget = pilot.PilotBudget(tmp_path)
    with pilot.MeteredClient(budget) as client, pytest.raises(httpx.ReadTimeout):
        client.post("https://openrouter.ai/api/v1/chat/completions", json={"model": "test", "max_tokens": 1200})
    assert budget.accounted > 0
    assert json.loads((tmp_path / "requests.jsonl").read_text())["exception_type"] == "ReadTimeout"


def test_balanced_selection_is_dev_only_and_contains_prior_regressions():
    from collections import Counter

    from evidenceshield.dataset.generator import load_manifest, load_split

    manifest = load_manifest("data/generated")
    dev = load_split("data/generated", "dev")
    selected = pilot.balanced_items(manifest, dev)
    rows = [manifest[i] for i, _ in selected]
    assert Counter(r["verdict"] for r in rows) == {"benign": 6, "suspicious": 6}
    assert Counter(r["evidence_type"] for r in rows).keys() == {"email", "document", "chat", "log"}
    assert sum(r["kind"] == "hard_negative" for r in rows) == 1
    assert {"S004-a04", "S018", "S018-a01", "S016-a02"} <= {i for i, _ in selected}
    with pytest.raises(ValueError, match="dev split"):
        pilot.balanced_items(manifest, [])
