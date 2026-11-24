"""Metered held-out study runner (C1/C2/C3 comparison and C3 ablations) on OpenRouter.

Reuses the pilot's request metering and price caps, but with a configurable (larger) hard
spending cap, thread-safe accounting and a stratified, pre-registered item selection.
Run from the repository root; the API key is read from .env and never written to outputs.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
import threading
from argparse import ArgumentParser
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar

import httpx
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent))
import run_openrouter_pilot as pilot

from evidenceshield import pipeline
from evidenceshield.dataset.generator import load_split
from evidenceshield.eval.harness import Experiment
from evidenceshield.eval.provenance import ExperimentError
from evidenceshield.eval.reporting import write_report
from evidenceshield.llm import LLMClient

MAX_STUDY_USD = 8.0
MAIN = ["configs/c1_naive.yaml", "configs/c2_basic.yaml", "configs/c3_shield.yaml"]
ABLATIONS = ["configs/c3_shield.yaml"] + sorted(str(p) for p in Path("configs").glob("ablate_no_*.yaml"))
SEED = 20261124


def stratified_selection(manifest: dict, test_ids: list[str], n_bases: int | None) -> list[str]:
    """Whole test split, or a seeded base-level stratified subset chosen before inference.

    Sampling is by base_id (a base plus all its attack variants) so clean counterparts stay paired.
    """
    if n_bases is None:
        return list(test_ids)
    groups = defaultdict(list)
    for i in test_ids:
        groups[manifest[i]["base_id"]].append(i)
    strata = defaultdict(list)
    for base in sorted(groups):
        strata[(manifest[base]["verdict"], manifest[base]["evidence_type"])].append(base)
    rng = random.Random(SEED)
    chosen, keys = [], sorted(strata)
    for k in keys:
        rng.shuffle(strata[k])
    while len(chosen) < n_bases and any(strata[k] for k in keys):
        for k in keys:
            if strata[k] and len(chosen) < n_bases:
                chosen.append(strata[k].pop())
    keep = set(chosen)
    return [i for i in test_ids if manifest[i]["base_id"] in keep]


class SelectedExperiment(Experiment):
    selection: ClassVar[list[str]] = []

    def _items(self, split, limit):
        ids = set(self.selection)
        order = [i for i in load_split(self.data_dir, split) if i in ids]
        chosen = {i: True for i in order}
        for i in list(chosen):  # clean base must be present for net attack success
            b = self.manifest[i]["base_id"]
            if b not in chosen and b in self.manifest:
                chosen[b] = False
        return list(chosen.items())


class StudyBudget(pilot.PilotBudget):
    def __init__(self, root: Path, limit_usd: float, max_requests: int):
        if not 0 < limit_usd <= MAX_STUDY_USD:
            raise ValueError(f"Study allowance must be greater than zero and at most ${MAX_STUDY_USD}")
        self.root, self.limit_usd, self.accounted, self.requests, self.halt_reason = root, limit_usd, 0.0, 0, ""
        self.max_requests = max_requests
        self._lock = threading.Lock()

    def reserve(self, body):
        with self._lock:
            if self.halt_reason:
                raise pilot.LLMError(f"Study stopped after permanent provider error: {self.halt_reason}")
            n_bytes = len(json.dumps(body, ensure_ascii=False).encode("utf-8"))
            reserve = ((n_bytes + 8192) * pilot.PRICE_CAP["prompt"]
                       + body["max_tokens"] * pilot.PRICE_CAP["completion"]) / 1_000_000
            if self.requests >= self.max_requests or self.accounted + reserve > self.limit_usd:
                raise pilot.LLMError("Study spending/request guard reached; no more requests sent")
            self.accounted += reserve
            self.requests += 1
            return reserve

    def record(self, entry, reserve):
        with self._lock:
            cost = entry.get("usage", {}).get("cost")
            if isinstance(cost, (int, float)) and cost >= 0:
                self.accounted += cost - reserve
            entry.update(request_number=self.requests, reserved_usd=reserve, accounted_usd=self.accounted)
            with (self.root / "requests.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
            if self.requests % 50 == 0:
                print(f"  {self.requests} requests, accounted ${self.accounted:.4f}", flush=True)


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--model", required=True)
    p.add_argument("--mode", choices=["main", "ablation"], required=True)
    p.add_argument("--split", default="test", choices=["test", "adaptive"])
    p.add_argument("--n-bases", type=int, default=None, help="Seeded stratified subset of test bases (default: all)")
    p.add_argument("--budget-usd", type=float, required=True)
    p.add_argument("--max-requests", type=int, required=True)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--out", default=None)
    args = p.parse_args()
    load_dotenv()
    root = Path(args.out) if args.out else Path("runs") / (
        f"study-{args.mode}-{args.model.split('/')[-1]}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
    root.mkdir(parents=True, exist_ok=True)
    budget = StudyBudget(root, args.budget_usd, args.max_requests)
    with httpx.Client(timeout=30) as client:
        before = pilot.key_status(client)
        if before["limit"] is None or before["limit"] > 50 or (before["limit_remaining"] or 0) < budget.limit_usd:
            raise RuntimeError("Key limit must be <= $50 with the study allowance remaining")
        cat = client.get("https://openrouter.ai/api/v1/models").json()["data"]
    catalog = [m for m in cat if m["id"] == args.model]
    if not catalog:
        raise RuntimeError("Model missing from live catalog")
    exp = SelectedExperiment(root, "data/generated", cache_dir=None,
                             model_override={"provider": "openrouter", "id": args.model})
    selection = stratified_selection(exp.manifest, load_split("data/generated", args.split), args.n_bases)
    SelectedExperiment.selection = selection
    configs = MAIN if args.mode == "main" else ABLATIONS
    protocol = {"model": args.model, "mode": args.mode, "configs": configs, "split": args.split,
                "n_bases": args.n_bases, "seed": SEED, "selected_items": len(selection),
                "selection_sha256": hashlib.sha256("\n".join(selection).encode()).hexdigest(),
                "composition": dict(Counter((exp.manifest[i]["verdict"], bool(exp.manifest[i].get("injected")))
                                            .__repr__() for i in selection)),
                "workers": args.workers, "budget_usd": budget.limit_usd, "max_requests": args.max_requests,
                "price_cap_per_million": pilot.PRICE_CAP, "key_before": before, "catalog": catalog,
                "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "note": "Frozen prompts/thresholds/detector; test split previously used for detector evaluation only."}
    (root / "study.json").write_text(json.dumps(protocol, indent=2), encoding="utf-8")
    (root / "selection.txt").write_text("\n".join(selection) + "\n", encoding="utf-8")
    original = pipeline.LLMClient

    class StudyLLMClient(LLMClient):
        def complete(self, *a, **k):
            if budget.halt_reason:
                raise ExperimentError(f"Study stopped: {budget.halt_reason}. Inspect requests.jsonl.")
            return super().complete(*a, **k)

        def _client(self):
            if self._http is None:
                self._http = pilot.MeteredClient(budget)
            return self._http

    pipeline.LLMClient = StudyLLMClient
    print(f"Study outputs: {root}; {len(selection)} selected test items", flush=True)
    try:
        exp.run(configs, split=args.split, repeats=1, workers=args.workers, progress=lambda s: print(s, flush=True))
        print(f"Report: {write_report(root)}", flush=True)
    finally:
        pipeline.LLMClient = original
        protocol.update(requests=budget.requests, accounted_usd=budget.accounted, halt_reason=budget.halt_reason)
        try:
            with httpx.Client(timeout=30) as client:
                protocol["key_after"] = pilot.key_status(client)
        finally:
            (root / "study.json").write_text(json.dumps(protocol, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
