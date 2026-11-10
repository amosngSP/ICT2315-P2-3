from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from evidenceshield.config import implementation_fingerprint, load_config
from evidenceshield.detect import Detector
from evidenceshield.ingest import sha256_file
from evidenceshield.llm import LLMError
from evidenceshield.pipeline import PipelineContext, run_item
from evidenceshield.report import build_report

from .settings import CONFIGS, DEFAULT_DETECTOR_MODEL, DETECTOR_MODELS, DETECTORS, MODELS, inside
from .storage import new_id

PRICE_CAP = {"prompt": 0.5, "completion": 2.0, "request": 0}


def safe_error(exc):
    text = str(exc)
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if key:
        text = text.replace(key, "[redacted]")
    return re.sub(r"sk-[A-Za-z0-9_-]+", "[redacted]", text)[:1000]


class BudgetClient(httpx.Client):
    """Record every HTTP attempt, including retries; reservations persist on unknown costs."""

    def __init__(self, store, job_id, limit, total_limit, **kwargs):
        super().__init__(timeout=180, **kwargs)
        self.store, self.job_id, self.limit, self.total_limit = store, job_id, limit, total_limit
        self.halt_reason = ""
        self.upload_id = None

    def post(self, url, **kwargs):
        job = self.store.one("SELECT cancelled FROM jobs WHERE id=?", (self.job_id,))
        if job and job["cancelled"]:
            self.halt_reason = "Job cancelled; further provider requests stopped"
        if self.upload_id:
            upload = self.store.one("SELECT review_state FROM uploads WHERE id=?", (self.upload_id,))
            if upload and upload["review_state"] == "quarantined":
                self.halt_reason = "File quarantined; further provider requests stopped"
        if str(url) != "https://openrouter.ai/api/v1/chat/completions" or self.halt_reason:
            raise LLMError(self.halt_reason or "Only approved OpenRouter requests are allowed")
        body = kwargs["json"]
        body.setdefault("provider", {})["max_price"] = PRICE_CAP.copy()
        n_bytes = len(json.dumps(body, ensure_ascii=False).encode())
        reserve = ((n_bytes + 8192) * PRICE_CAP["prompt"] + body["max_tokens"] * PRICE_CAP["completion"]) / 1e6
        try:
            req_id = self.store.reserve(self.job_id, reserve, self.limit, self.total_limit)
        except ValueError as exc:
            self.halt_reason = str(exc)
            raise LLMError(self.halt_reason) from exc
        schema = body.get("response_format", {}).get("json_schema", {}).get("schema", {})
        details = {"model": body["model"], "purpose": "detector" if schema.get("title") == "InjectionReport" else "analyst",
                   "prompt_sha256": hashlib.sha256(json.dumps(body).encode()).hexdigest()}
        cost = None
        try:
            response = super().post(url, **kwargs)
            details["status"] = response.status_code
            if response.status_code in (400, 401, 402, 403, 404, 422):
                self.halt_reason = f"Provider rejected the request (HTTP {response.status_code}); remaining work stopped"
            data = response.json()
            usage = data.get("usage") or {}
            candidate = usage.get("cost")
            if isinstance(candidate, (int, float)) and math.isfinite(candidate) and candidate >= 0:
                cost = candidate
            details.update(provider=data.get("provider"), generation_id=data.get("id"), usage=usage,
                           finish_reasons=[c.get("finish_reason") for c in data.get("choices", [])])
            if data.get("error"):
                details["error"] = safe_error(json.dumps(data["error"]))
                if response.status_code == 200:
                    self.halt_reason = "Provider returned an in-band error; remaining work stopped"
            return response
        except Exception as exc:
            details["error"] = safe_error(exc)
            raise
        finally:
            self.store.settle(req_id, cost, details)


class Jobs:
    def __init__(self, settings, store):
        self.settings, self.store = settings, store
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="evidenceshield")

    def close(self):
        self.pool.shutdown(wait=True, cancel_futures=True)

    def preflight(self, models):
        if any(m not in MODELS for m in models):
            raise ValueError("Choose an approved model")
        paid = [m for m in models if m.startswith("openrouter:")]
        if not paid:
            return
        key = os.environ.get("OPENROUTER_API_KEY", "").strip()
        if not key:
            raise ValueError("Server OPENROUTER_API_KEY is not configured; use the offline simulation")
        with httpx.Client(timeout=25) as client:
            response = client.get("https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {key}"})
            response.raise_for_status()
            info = response.json()["data"]
            if info.get("limit") is None or info["limit"] > self.settings.total_usd:
                raise ValueError("Set the provider key's spending limit at or below the dashboard total allowance")
            if not info.get("limit_remaining", 0):
                raise ValueError("Provider key allowance exhausted")
            usage = float(info["usage"])
            if not math.isfinite(usage) or usage < 0:
                raise ValueError("Provider usage could not be verified")
            self.store.reconcile(usage)
            response = client.get("https://openrouter.ai/api/v1/models")
            response.raise_for_status()
            available = {m["id"] for m in response.json()["data"]}
            if any(m.partition(":")[2] not in available for m in paid):
                raise ValueError("A selected model is unavailable; no analysis started")

    def submit(self, case_id, owner, upload_ids, models, configs, budget,
               detector="local", detector_model=DEFAULT_DETECTOR_MODEL):
        if detector not in DETECTORS or (detector == "llm" and detector_model not in DETECTOR_MODELS):
            raise ValueError("Choose an approved detector and detector model")
        if detector == "llm" and "c3_shield" not in configs:
            raise ValueError("LLM detection requires C3; C1/C2 have detection disabled")
        if (not upload_ids or len(upload_ids) > self.settings.max_files or len(set(upload_ids)) != len(upload_ids)
                or not models or len(set(models)) != len(models) or len(models) > 3
                or not configs or len(set(configs)) != len(configs) or any(c not in CONFIGS for c in configs)
                or not math.isfinite(budget) or not 0 < budget <= self.settings.max_job_usd):
            raise ValueError("Choose files, up to three models, valid configurations and an allowed budget")
        uploads = self.store.rows("SELECT * FROM uploads WHERE case_id=?", (case_id,))
        if not set(upload_ids) <= {u["id"] for u in uploads}:
            raise ValueError("Selected evidence is not in this case")
        if any(u["review_state"] == "quarantined" for u in uploads if u["id"] in upload_ids):
            raise ValueError("Quarantined files cannot be analyzed. Restore them with a recorded reason first.")
        self.preflight(list(dict.fromkeys(models + ([detector_model] if detector == "llm" else []))))
        job_id, now = new_id(), time.time()
        spec = {"uploads": upload_ids, "models": models, "configs": configs, "budget_usd": budget,
                "detector": detector, "detector_model": detector_model if detector == "llm" else None,
                "implementation_sha256": implementation_fingerprint(), "ground_truth": None,
                "cache": False, "provider_price_caps": PRICE_CAP}
        self.store.execute("INSERT INTO jobs(id,case_id,owner,status,spec,created,updated,total) VALUES (?,?,?,?,?,?,?,?)",
                           (job_id, case_id, owner, "queued", json.dumps(spec), now, now,
                            len(upload_ids) * len(models) * len(configs)))
        self.pool.submit(self.run, job_id)
        return job_id

    def run(self, job_id):
        job = self.store.one("SELECT * FROM jobs WHERE id=?", (job_id,))
        spec = json.loads(job["spec"])
        self.store.execute("UPDATE jobs SET status='running',updated=? WHERE id=?", (time.time(), job_id))
        work = self.settings.state_dir / "cases" / job["case_id"] / "jobs" / job_id
        failed = 0
        try:
            work.mkdir(parents=True, exist_ok=True)
            (work / "job.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
            # Preload every required detector/config before any arm issues inference.
            arms = []
            for model in spec["models"]:
                provider, _, mid = model.partition(":")
                for config in spec["configs"]:
                    cfg = load_config(self.settings.root / "configs" / f"{config}.yaml",
                                      {"provider": provider, "id": mid})
                    cfg.detector.ml_model_path = str(self.settings.root / "models/tfidf/tfidf_detector.joblib")
                    if spec.get("detector") == "llm" and cfg.stages.detection:
                        cfg.detector.use_ml = False
                        cfg.detector.use_llm = True
                        dp, _, dm = spec["detector_model"].partition(":")
                        cfg.detector.llm_model = cfg.detector.llm_model.model_copy(update={"provider": dp, "id": dm})
                        cfg.thresholds.medium, cfg.thresholds.high = 0.5, 0.8
                    detector = Detector(cfg) if cfg.stages.detection else None
                    if detector is not None and cfg.detector.use_ml and detector.ml is None:
                        raise ValueError("Required detector could not load; no paid inference was started")
                    arms.append((model, config, cfg, detector))
            uploads = {u["id"]: u for u in self.store.rows("SELECT * FROM uploads WHERE case_id=?", (job["case_id"],))}
            for model, config, cfg, detector in arms:
                arm_dir = work / hashlib.sha256((model + config).encode()).hexdigest()[:16]
                paid = cfg.model.provider == "openrouter" or (cfg.stages.detection and cfg.detector.use_llm)
                client = BudgetClient(self.store, job_id, spec["budget_usd"], self.settings.total_usd) if paid else None
                with PipelineContext(cfg, arm_dir, case_id=job["case_id"], cache_dir=None, detector=detector,
                                     http_client=client, extra_run_meta={"dashboard_job": job_id}) as ctx:
                    ctx.start(config_path=config)
                    pairs = []
                    for upload_id in spec["uploads"]:
                        state = self.store.one("SELECT cancelled FROM jobs WHERE id=?", (job_id,))
                        if state["cancelled"]:
                            raise ValueError("Cancelled: queued work stopped; any completed responses are retained")
                        upload = uploads[upload_id]
                        current = self.store.one("SELECT review_state FROM uploads WHERE id=?", (upload_id,))
                        if current["review_state"] == "quarantined":
                            raise ValueError("File quarantined; remaining work stopped. In-flight responses are retained.")
                        if client is not None:
                            client.upload_id = upload_id
                        path = inside(self.settings.state_dir, self.settings.state_dir / "cases" / job["case_id"] /
                                      "uploads" / (upload_id + upload["suffix"]))
                        if sha256_file(path) != upload["sha256"]:
                            raise ValueError("Uploaded evidence changed; analysis stopped")
                        item, result = run_item(path, ctx, upload_id)
                        if result.analysis.error:
                            result.analysis.error = safe_error(result.analysis.error)
                        data = result.model_dump(mode="json")
                        data["source_path"] = upload["name"]
                        data["original_name"] = upload["name"]
                        data["sha256"] = upload["sha256"]
                        data["config_snapshot"] = cfg.model_dump(mode="json")
                        self.store.execute("INSERT INTO results VALUES (?,?,?,?,?,?)",
                                           (new_id(), job_id, upload_id, model, config, json.dumps(data)))
                        self.store.execute("UPDATE jobs SET completed=completed+1,updated=? WHERE id=?",
                                           (time.time(), job_id))
                        failed += result.analysis.status != "ok" or not result.integrity_ok
                        pairs.append((item, result))
                        if result.analysis.status == "detection_error":
                            raise ValueError("LLM detection failed; analyst was not called for this file. "
                                             "Remaining work stopped; inspect the retained result and audit.")
                        if client is not None and client.halt_reason:
                            raise ValueError(client.halt_reason)
                    ctx.finish({"items": len(pairs)})
                    build_report(arm_dir / "report.html", job["case_id"], ctx.run_id, config, model, pairs,
                                 ctx.audit.path, examiner="Dashboard case owner",
                                 display_names={uid: u["name"] for uid, u in uploads.items()},
                                 case_name=self.store.one("SELECT name FROM cases WHERE id=?", (job["case_id"],))["name"])
            self.store.execute("UPDATE jobs SET status=?,updated=? WHERE id=?",
                               ("partial" if failed else "completed", time.time(), job_id))
        except Exception as exc:  # noqa: BLE001 -- persist failures from the background worker
            current = self.store.one("SELECT * FROM jobs WHERE id=?", (job_id,))
            status = "cancelled" if current["cancelled"] else "partial" if current["completed"] else "failed"
            self.store.execute("UPDATE jobs SET status=?,error=?,updated=? WHERE id=?",
                               (status, safe_error(exc), time.time(), job_id))
