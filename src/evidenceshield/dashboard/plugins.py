"""Browser extension, Outlook add-in and Autopsy module, served by the dashboard.

``evidenceshield dashboard --plugins`` runs one app for both: the dashboard UI on port
8000 and the plugin API (``/health``, ``/scan``, ``/analyse``, ``/addin``) on the same app,
also listening on the plugins' usual ports (8765, and 8766 over HTTPS for Outlook).

* Fast scans work exactly as with ``evidenceshield serve``: Stage 2 only, nothing stored.
* A plugin **deep analysis** becomes dashboard evidence. The email is saved as an upload
  in the owner's "Plugin inbox" case, the analysis is a dashboard job with its own audit
  log and report, and the plugin links straight to it (``/#cases/<case>/<job>``), where it
  can be reviewed, flagged, quarantined, re-analysed with other models and exported.

Plugin routes are local-only: never installed in hosted mode, answer only loopback
clients, and accept browser requests only from extensions or localhost pages.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from fastapi import HTTPException

from evidenceshield.config import implementation_fingerprint
from evidenceshield.ingest import sha256_file
from evidenceshield.report import build_report

from .jobs import PRICE_CAP, BudgetClient, safe_error
from .settings import SUFFIXES, inside
from .storage import new_id

INBOX = "Plugin inbox"
LOCAL_USER = "local-development"
PLUGIN_PATHS = ("/scan", "/analyse")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def is_plugin_path(path: str) -> bool:
    return path in PLUGIN_PATHS or path.startswith("/addin/") or path == "/addin"


def _display_name(req, inp) -> str:
    subject = (req.headers.get("Subject") or req.headers.get("subject") or "").strip()
    base = subject or Path(inp.name).stem or "plugin-evidence"
    base = re.sub(r"[\\/\x00-\x1f]+", " ", base).strip()[:80] or "plugin-evidence"
    return base + inp.suffix


class DashboardRecorder:
    """Runs plugin deep analyses as dashboard jobs in the owner's Plugin inbox case."""

    def __init__(self, settings, store, plugin_user: str | None = None, dashboard_url: str = ""):
        self.settings, self.store = settings, store
        self.plugin_user = plugin_user
        self.dashboard_url = dashboard_url.rstrip("/")

    # ---------------------------------------------------------------- whose case
    def owner(self) -> str:
        if not self.settings.authentication:
            return LOCAL_USER
        if self.plugin_user:
            user = self.store.one("SELECT id FROM users WHERE username=? AND active=1", (self.plugin_user,))
            if not user:
                raise HTTPException(409, f"Dashboard account '{self.plugin_user}' not found or disabled")
            return user["id"]
        users = self.store.rows("SELECT id FROM users WHERE active=1 AND id!=?", (LOCAL_USER,))
        if len(users) == 1:
            return users[0]["id"]
        raise HTTPException(
            409,
            "Several dashboard accounts exist: start the dashboard with --plugin-user "
            "<username> to choose whose Plugin inbox receives plugin evidence",
        )

    def inbox(self, owner: str) -> str:
        case = self.store.one(
            "SELECT id FROM cases WHERE owner=? AND name=? ORDER BY created LIMIT 1", (owner, INBOX)
        )
        if case:
            return case["id"]
        case_id = new_id()
        self.store.execute("INSERT INTO cases VALUES (?,?,?,?)", (case_id, owner, INBOX, time.time()))
        return case_id

    # ---------------------------------------------------------------- evidence
    def _save_upload(self, case_id: str, req, inp) -> tuple[str, Path, str]:
        s = self.settings
        if inp.suffix not in SUFFIXES:
            raise HTTPException(
                422,
                f"The dashboard stores {', '.join(sorted(SUFFIXES))} evidence; "
                f"{inp.suffix} files can be fast-scanned but not deep-analysed here",
            )
        if len(inp.raw) > s.max_file_bytes or len(inp.text.encode()) > s.max_text_bytes:
            raise HTTPException(413, "Evidence exceeds the dashboard's upload allowance; nothing was stored")
        uid, name = new_id(), _display_name(req, inp)
        dest = s.state_dir / "cases" / case_id / "uploads"
        dest.mkdir(parents=True, exist_ok=True)
        path = inside(s.state_dir, dest / (uid + inp.suffix))
        path.write_bytes(inp.raw)
        path.chmod(0o444)
        self.store.execute(
            "INSERT INTO uploads(id,case_id,name,suffix,sha256,size,created) VALUES (?,?,?,?,?,?,?)",
            (uid, case_id, name, inp.suffix, inp.sha256, len(inp.raw), time.time()),
        )
        return uid, path, name

    # ---------------------------------------------------------------- analysis
    def analyse(self, svc, req, inp, hidden: list[str]) -> dict:
        from evidenceshield.pipeline import PipelineContext, run_item

        owner = self.owner()
        case_id = self.inbox(owner)
        cfg = svc.deep_cfg
        model, config = svc.deep_label, cfg.name
        budget = min(1.0, self.settings.max_job_usd)
        with svc._deep_lock:
            upload_id, path, name = self._save_upload(case_id, req, inp)
            job_id, now = new_id(), time.time()
            spec = {
                "uploads": [upload_id],
                "models": [model],
                "configs": [config],
                "budget_usd": budget,
                "detector": "plugin",
                "detector_model": None,
                "source": req.source,
                "detector_versions": svc.detector.versions,
                "thresholds": cfg.thresholds.model_dump(),
                "implementation_sha256": implementation_fingerprint(),
                "ground_truth": None,
                "cache": False,
                "provider_price_caps": PRICE_CAP,
            }
            self.store.execute(
                "INSERT INTO jobs(id,case_id,owner,status,spec,created,updated,total) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (job_id, case_id, owner, "running", json.dumps(spec), now, now, 1),
            )
            work = self.settings.state_dir / "cases" / case_id / "jobs" / job_id
            arm_dir = work / hashlib.sha256((model + config).encode()).hexdigest()[:16]
            paid = cfg.model.provider == "openrouter"
            client = BudgetClient(self.store, job_id, budget, self.settings.total_usd) if paid else None
            if client is not None:
                client.upload_id = upload_id
            if hidden:
                svc.detector.hidden_by_sha[inp.sha256] = hidden
            try:
                work.mkdir(parents=True, exist_ok=True)
                (work / "job.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
                with PipelineContext(
                    cfg,
                    arm_dir,
                    case_id=case_id,
                    cache_dir=None,
                    detector=svc.detector if cfg.stages.detection else None,
                    http_client=client,
                    extra_run_meta={"dashboard_job": job_id, "source": req.source},
                ) as ctx:
                    ctx.start(config_path=config)
                    if sha256_file(path) != inp.sha256:
                        raise ValueError("Saved evidence changed before analysis")
                    item, result = run_item(path, ctx, upload_id)
                    if result.analysis.error:
                        result.analysis.error = safe_error(result.analysis.error)
                    data = result.model_dump(mode="json")
                    attempt = bool(
                        result.detection.risk != "low"
                        or (result.analysis.result and result.analysis.result.embedded_instructions_observed)
                    )
                    data.update(
                        source_path=name,
                        original_name=name,
                        sha256=inp.sha256,
                        config_snapshot=cfg.model_dump(mode="json"),
                        injection_attempt=attempt,
                        # read by the case view's "review recommended" flag and the CSV export
                        needs_review=bool(
                            attempt or (result.verification and result.verification.needs_review)
                        ),
                    )
                    self.store.execute(
                        "INSERT INTO results VALUES (?,?,?,?,?,?)",
                        (new_id(), job_id, upload_id, model, config, json.dumps(data)),
                    )
                    ctx.finish({"items": 1})
                    build_report(
                        arm_dir / "report.html",
                        case_id,
                        ctx.run_id,
                        config,
                        model,
                        [(item, result)],
                        ctx.audit.path,
                        examiner="Plugin (local)",
                        display_names={upload_id: name},
                        case_name=INBOX,
                    )
                    head = ctx.audit.head
                failed = result.analysis.status != "ok" or not result.integrity_ok
                self.store.execute(
                    "UPDATE jobs SET status=?,completed=1,updated=? WHERE id=?",
                    ("partial" if failed else "completed", time.time(), job_id),
                )
            except Exception as exc:
                self.store.execute(
                    "UPDATE jobs SET status='failed',error=?,updated=? WHERE id=?",
                    (safe_error(exc), time.time(), job_id),
                )
                raise
            finally:
                svc.detector.hidden_by_sha.pop(inp.sha256, None)
        link = f"{self.dashboard_url}/#cases/{case_id}/{job_id}"
        out = svc.result_dict(item, result, model, link, head)
        out.update(case_id=case_id, job_id=job_id, upload_id=upload_id, dashboard_url=link, case_name=INBOX)
        return out
