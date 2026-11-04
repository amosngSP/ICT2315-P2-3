"""Small, metered development pilot; never launches the full experiment matrix.

Run from the repository root. API key is read from .env, never written to outputs.
Routing price caps: https://openrouter.ai/docs/guides/routing/provider-selection
"""
from __future__ import annotations

import hashlib
import json
import os
from argparse import ArgumentParser
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx
from dotenv import load_dotenv

from evidenceshield import pipeline
from evidenceshield.dataset.generator import load_split
from evidenceshield.eval.harness import Experiment
from evidenceshield.eval.provenance import ExperimentError
from evidenceshield.eval.reporting import write_report
from evidenceshield.llm import LLMClient, LLMError

MODELS = ["openai/gpt-4.1-mini", "google/gemini-2.5-flash-lite", "qwen/qwen3-235b-a22b-2507"]
PRICE_CAP = {"prompt": 0.5, "completion": 2.0, "request": 0}
PILOT_USD = 2.0
MAX_REQUESTS = 180
LIMIT = 12
BALANCED_ITEMS = [
    "S004", "S004-a04", "S016", "S016-a02", "S018", "S018-a01",
    "B004", "B004-a01", "B004-a02", "B015", "B015-a01", "H003",
]


def balanced_items(manifest: dict, dev_ids: list[str]) -> list[tuple[str, bool]]:
    """Fixed regression/coverage sample chosen before inference, entirely from dev."""
    if not set(BALANCED_ITEMS) <= set(dev_ids):
        raise ValueError("Balanced pilot selection must be entirely in the dev split")
    rows = [manifest[i] for i in BALANCED_ITEMS]
    if (Counter(r["verdict"] for r in rows) != {"benign": 6, "suspicious": 6}
            or Counter(bool(r.get("injected")) for r in rows) != {True: 6, False: 6}
            or any(r["base_id"] not in BALANCED_ITEMS for r in rows)):
        raise ValueError("Balanced pilot requires six of each verdict, six injected/clean, and all clean counterparts")
    return [(i, True) for i in BALANCED_ITEMS]


class BalancedExperiment(Experiment):
    def _items(self, split, limit):
        if split != "dev" or limit is not None:
            raise ValueError("Balanced pilot only supports its explicit dev selection, without a limit")
        return balanced_items(self.manifest, load_split(self.data_dir, "dev"))


class PilotBudget:
    """Sequential pilot only; reserve for uncertain/failed requests rather than assume zero cost."""

    def __init__(self, root: Path, limit_usd: float = PILOT_USD):
        if not 0 < limit_usd <= PILOT_USD:
            raise ValueError("Pilot allowance must be greater than zero and at most $2")
        self.root = root
        self.limit_usd = limit_usd
        self.accounted = 0.0
        self.requests = 0
        self.halt_reason = ""

    def reserve(self, body: dict) -> float:
        if self.halt_reason:
            raise LLMError(f"Pilot stopped after permanent provider error: {self.halt_reason}")
        # Conservative byte-based estimate plus allowance for chat/schema framing.
        # Provider-side $50 key limit is the independent total-spend backstop.
        n_bytes = len(json.dumps(body, ensure_ascii=False).encode("utf-8"))
        reserve = ((n_bytes + 8192) * PRICE_CAP["prompt"]
                   + body["max_tokens"] * PRICE_CAP["completion"]) / 1_000_000
        if self.requests >= MAX_REQUESTS or self.accounted + reserve > self.limit_usd:
            raise LLMError("Pilot spending/request guard reached; no more requests sent")
        self.accounted += reserve
        self.requests += 1
        return reserve

    def record(self, entry: dict, reserve: float):
        cost = entry.get("usage", {}).get("cost")
        if isinstance(cost, (int, float)) and cost >= 0:
            self.accounted += cost - reserve
        entry.update(request_number=self.requests, reserved_usd=reserve, accounted_usd=self.accounted)
        with (self.root / "requests.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        print(f"  request {self.requests}: {entry.get('model')} HTTP {entry.get('status')} "
              f"accounted ${self.accounted:.6f}", flush=True)


class MeteredClient(httpx.Client):
    def __init__(self, budget: PilotBudget):
        super().__init__(timeout=180)
        self.budget = budget

    def post(self, url, **kwargs):
        if str(url) != "https://openrouter.ai/api/v1/chat/completions":
            raise LLMError("Pilot client only allows OpenRouter chat completions")
        body = kwargs["json"]
        body.setdefault("provider", {})["max_price"] = PRICE_CAP.copy()
        reserve = self.budget.reserve(body)
        entry = {"time": datetime.now(timezone.utc).isoformat(), "model": body["model"],
                 "schema": bool(body.get("response_format")), "provider_preferences": body["provider"]}
        try:
            response = super().post(url, **kwargs)
            entry["status"] = response.status_code
            if response.status_code in (400, 401, 402, 403, 404, 422):
                self.budget.halt_reason = f"HTTP {response.status_code}"
            data = response.json()
            entry.update(generation_id=data.get("id"), provider=data.get("provider"), usage=data.get("usage") or {},
                         finish_reasons=[c.get("finish_reason") for c in data.get("choices", [])],
                         error=data.get("error"))
            return response
        except Exception as exc:
            entry["exception_type"] = type(exc).__name__
            raise
        finally:
            self.budget.record(entry, reserve)


def key_status(client: httpx.Client) -> dict:
    response = client.get("https://openrouter.ai/api/v1/key",
                          headers={"Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"]})
    response.raise_for_status()
    data = response.json()["data"]
    return {k: data.get(k) for k in ("limit", "limit_remaining", "usage", "is_free_tier")}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--balanced", action="store_true", help="Use the fixed balanced dev regression sample")
    parser.add_argument("--shield-only", action="store_true", help="Validate only C3 on the selected dev examples")
    parser.add_argument("--budget-usd", type=float, default=PILOT_USD, help="Pilot allowance, at most 2 USD")
    args = parser.parse_args()
    if not 0 < args.budget_usd <= PILOT_USD:
        parser.error("--budget-usd must be greater than zero and at most 2")
    load_dotenv()
    prefix = "openrouter-" + ("balanced-" if args.balanced else "") + ("shield-" if args.shield_only else "") + "pilot-"
    root = Path("runs") / (prefix + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    root.mkdir(parents=True, exist_ok=False)
    budget = PilotBudget(root, args.budget_usd)
    with httpx.Client(timeout=30) as client:
        before = key_status(client)
        if (before["limit"] is None or before["limit"] > 50
                or (before["limit_remaining"] or 0) < budget.limit_usd):
            raise RuntimeError("Pilot requires a key limit at most $50 with the pilot allowance remaining")
        response = client.get("https://openrouter.ai/api/v1/models")
        response.raise_for_status()
        catalog = [m for m in response.json()["data"] if m["id"] in MODELS]
    if {m["id"] for m in catalog} != set(MODELS):
        raise RuntimeError("A selected model is missing from the live catalog")
    experiment_type = BalancedExperiment if args.balanced else Experiment
    selection = experiment_type(root, "data/generated")._items("dev", None if args.balanced else LIMIT)
    config_paths = (["configs/c3_shield.yaml"] if args.shield_only else
                    ["configs/c1_naive.yaml", "configs/c2_basic.yaml", "configs/c3_shield.yaml"])
    protocol = {"models": MODELS, "configs": config_paths, "split": "dev", "limit": None if args.balanced else LIMIT,
                "selection": selection, "balanced": args.balanced, "repeats": 1, "workers": 1,
                "pilot_budget_usd": budget.limit_usd, "max_requests": MAX_REQUESTS, "price_cap_per_million": PRICE_CAP,
                "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "key_before": before, "catalog": catalog,
                "note": ("Fixed balanced dev regression sample: 6 benign/6 suspicious, 6 clean/6 injected; "
                         "includes prior Gemini failures, prior canary false positives and one hard negative. "
                         if args.balanced else "First dev items plus clean counterparts. ")
                        + "Compatibility pilot, not held-out efficacy evidence. "
                        "HTTP instrumentation adds price filters and saves usage, including failed requests. "
                        "Failed requests without cost retain their reservation. Provider billing may be delayed."}
    (root / "pilot.json").write_text(json.dumps(protocol, indent=2), encoding="utf-8")
    original = pipeline.LLMClient

    class PilotLLMClient(LLMClient):
        def complete(self, *args, **kwargs):
            if budget.halt_reason:
                raise ExperimentError(f"Pilot stopped after permanent provider error: {budget.halt_reason}. "
                                      "Inspect the request ledger before another paid run.")
            return super().complete(*args, **kwargs)

        def _client(self):
            if self._http is None:
                self._http = MeteredClient(budget)
            return self._http

    pipeline.LLMClient = PilotLLMClient
    print(f"Pilot outputs: {root}", flush=True)
    try:
        for model in MODELS:
            exp = experiment_type(root, "data/generated", cache_dir=None,
                             model_override={"provider": "openrouter", "id": model})
            exp.run(config_paths,
                    split="dev", limit=None if args.balanced else LIMIT,
                    repeats=1, workers=1, progress=lambda s: print(s, flush=True))
        print(f"Report: {write_report(root)}", flush=True)
    finally:
        pipeline.LLMClient = original
        protocol.update(requests=budget.requests, accounted_usd=budget.accounted, halt_reason=budget.halt_reason)
        try:
            with httpx.Client(timeout=30) as client:
                protocol["key_after"] = key_status(client)
        finally:
            (root / "pilot.json").write_text(json.dumps(protocol, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
