"""Local EvidenceShield service for plugins (browser extension, Outlook add-in, Autopsy).

Every plugin is a thin client. It sends text (or raw file bytes) to this service,
which runs on the investigator's own machine and never listens on the network.

    GET  /health            service status, detector versions, deep-analysis model
    POST /scan              Stage 2 only (rules + ML detector). Fast, no LLM.
    POST /analyse           Full six-stage pipeline (acquire, detect, separate, LLM,
                            verify, audit) plus an investigator HTML report.
    GET  /reports/{name}    HTML report written by /analyse
    GET  /addin/...         Outlook add-in task pane (served over HTTPS)

Design notes
- Fast scans never store the text. The service audit log records only the SHA-256,
  source, risk and span count, so scanning someone's inbox leaves no copy of it.
- Deep analysis is forensic acquisition: the text is written to the intake folder,
  acquired into the read-only evidence store, hashed before and after analysis,
  and every step goes to the hash-chained audit log, exactly as `evidenceshield
  analyse` does.
- Local-only by design: binds to 127.0.0.1, rejects any Host header that is not
  localhost (DNS-rebinding defence) and any browser Origin that is not a browser
  extension or a localhost page (stops ordinary websites from calling it).

Start it with ``evidenceshield serve`` (see integrations/README.md).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from importlib import resources
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from evidenceshield import __version__
from evidenceshield.audit import AuditLog
from evidenceshield.config import PipelineConfig
from evidenceshield.detect import Detector
from evidenceshield.plugin_html import email_text_and_hidden, html_to_text
from evidenceshield.plugin_rules import PluginDetector
from evidenceshield.schemas import EvidenceItem
from evidenceshield.textextract import TYPE_BY_SUFFIX, extract_text_from_bytes

MAX_BYTES = 2_000_000  # larger inputs are rejected; plugins send one message/file at a time
EVIDENCE_TYPES = ("email", "chat", "log", "document")
SUFFIX_BY_TYPE = {"email": ".eml", "chat": ".chat", "log": ".log", "document": ".txt"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}
ALLOWED_ORIGIN = re.compile(
    r"^(chrome-extension|extension|moz-extension)://[A-Za-z0-9_-]+$"
    r"|^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"
)
REPORT_NAME = re.compile(r"^[A-Za-z0-9_-]+\.html$")


# ----------------------------------------------------------------- request models
class ScanRequest(BaseModel):
    """Either ``text`` or ``content_b64`` (raw file bytes, e.g. an .eml) must be given."""

    text: str | None = None
    content_b64: str | None = None
    filename: str | None = None  # used for the file type when content_b64 is given
    evidence_type: str | None = None  # email | chat | log | document
    source: str = Field("plugin", max_length=80)  # e.g. "chrome:gmail", "outlook", "autopsy"
    headers: dict[str, str] = {}  # optional email headers (From, To, Subject, Date) for deep analysis
    # text the plugin found hidden from the reader (display:none, white-on-white, tiny font ...);
    # it is also inside ``text``. Hidden text that gives instructions is a strong injection signal.
    hidden_text: list[str] = Field(default_factory=list, max_length=200)


class _Input:
    """The decoded request: raw bytes (what gets hashed and preserved) plus analysis text."""

    def __init__(self, raw: bytes, text: str, evidence_type: str, suffix: str, name: str,
                 hidden: list[str] | None = None):
        self.raw = raw
        self.text = text
        self.hidden = hidden or []  # parts of an HTML file hidden from the reader
        self.evidence_type = evidence_type
        self.suffix = suffix
        self.name = name
        self.sha256 = hashlib.sha256(raw).hexdigest()


def _decode(req: ScanRequest) -> _Input:
    if req.content_b64:
        try:
            raw = base64.b64decode(req.content_b64, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(400, "content_b64 is not valid base64")
        if len(raw) > MAX_BYTES:
            raise HTTPException(413, f"input larger than {MAX_BYTES} bytes")
        name = Path(req.filename or "item.txt").name
        suffix = Path(name).suffix.lower() or ".txt"
        etype = req.evidence_type or TYPE_BY_SUFFIX.get(suffix, "document")
        # HTML emails/pages: scan the readable text (not the markup) and find hidden parts here,
        # so raw files (Autopsy, scripts) get the same hidden-text check as the plugins.
        html = email_text_and_hidden(raw) if suffix == ".eml" else None
        if html is None and suffix in (".html", ".htm"):
            html = html_to_text(raw.decode("utf-8", errors="replace"))
        if html is not None:
            return _Input(raw, html[0], etype, suffix, name, hidden=html[1])
        return _Input(raw, extract_text_from_bytes(raw, suffix), etype, suffix, name)

    if req.text is None or not req.text.strip():
        raise HTTPException(400, "send text or content_b64")
    etype = req.evidence_type if req.evidence_type in EVIDENCE_TYPES else "document"
    text = req.text.replace("\r\n", "\n")
    if etype == "email" and req.headers:
        # Rebuild a minimal RFC 822 message so deep analysis treats it as an email (.eml),
        # with the headers the plugin read from the mail client.
        msg = EmailMessage()
        for h in ("From", "To", "Cc", "Date", "Subject"):
            v = req.headers.get(h) or req.headers.get(h.lower())
            if v:
                msg[h] = " ".join(str(v).split())[:500]
        msg.set_content(text)
        raw = bytes(msg)
        suffix = ".eml"
        text = extract_text_from_bytes(raw, suffix)
    else:
        raw = text.encode("utf-8")
        suffix = SUFFIX_BY_TYPE[etype] if etype != "email" else ".txt"
    if len(raw) > MAX_BYTES:
        raise HTTPException(413, f"input larger than {MAX_BYTES} bytes")
    name = Path(req.filename).name if req.filename else f"{req.source.replace(':', '-')}{suffix}"
    return _Input(raw, text, etype, suffix, name)


# --------------------------------------------------------------------- the service
class ShieldService:
    def __init__(self, scan_cfg: PipelineConfig, deep_cfg: PipelineConfig, workdir: str | Path,
                 case_id: str = "PLUGIN-001", config_path: str = "", cache_dir: str | None = ".cache/llm",
                 medium_threshold: float | None = None):
        if medium_threshold is not None:
            # The research thresholds were tuned for zero false alarms on synthetic data; a mail
            # plugin should warn earlier, so the plugins use a lower "medium" cut-off by default.
            scan_cfg, deep_cfg = (_with_medium(c, medium_threshold) for c in (scan_cfg, deep_cfg))
        self.scan_cfg = scan_cfg
        self.deep_cfg = deep_cfg
        self.workdir = Path(workdir)
        self.case_id = case_id
        self.config_path = config_path
        self.cache_dir = cache_dir
        self.workdir.mkdir(parents=True, exist_ok=True)
        (self.workdir / "intake").mkdir(exist_ok=True)
        (self.workdir / "reports").mkdir(exist_ok=True)
        self.detector = PluginDetector(Detector(scan_cfg), scan_cfg.thresholds)
        self.scan_audit = AuditLog(self.workdir / "audit" / "scan_audit.jsonl",
                                   f"service-{time.strftime('%Y%m%dT%H%M%S')}")
        self._ctx = None
        self._deep_lock = threading.Lock()
        self.recorder = None  # set by the dashboard to record deep analyses as case files and jobs
        self.scan_audit.log("service_start", {"version": __version__, "config": scan_cfg.name,
                                              "detector": self.detector.versions,
                                              "deep_model": self.deep_label, "case_id": case_id})

    @property
    def deep_label(self) -> str:
        return f"{self.deep_cfg.model.provider}:{self.deep_cfg.model.id}"

    # ---- fast scan (Stage 2 only)
    def scan(self, req: ScanRequest) -> dict:
        t0 = time.perf_counter()
        inp = _decode(req)
        item = EvidenceItem(uid=inp.sha256[:24], case_id=self.case_id, source_path=inp.name,
                            evidence_type=inp.evidence_type, sha256=inp.sha256, text=inp.text,
                            acquired_at=datetime.now(timezone.utc), size_bytes=len(inp.raw))
        hidden = list(dict.fromkeys(h for h in req.hidden_text + inp.hidden if h.strip()))
        if hidden:
            self.detector.hidden_by_sha[inp.sha256] = hidden
        try:
            det = self.detector.detect(item)
        finally:
            if hidden:
                self.detector.hidden_by_sha.pop(inp.sha256, None)
        t = self.scan_cfg.thresholds
        spans = [{"start": s.start, "end": s.end, "score": s.score, "reason": s.reason, "text": s.text,
                  "level": "high" if s.score >= t.high else "medium" if s.score >= t.medium else "low"}
                 for s in det.spans]
        self.scan_audit.log("scan", {"sha256": inp.sha256, "source": req.source, "type": inp.evidence_type,
                                     "chars": len(inp.text), "risk": det.risk, "item_score": det.item_score,
                                     "n_spans": len(spans), "n_hidden": len(hidden)})
        return {"sha256": inp.sha256, "evidence_type": inp.evidence_type, "chars": len(inp.text),
                "risk": det.risk, "item_score": det.item_score, "thresholds": t.model_dump(),
                "spans": spans, "detector": det.detector_versions, "hidden_text_found": len(hidden),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}

    # ---- deep analysis (all six stages)
    def _context(self):
        if self._ctx is None:
            from evidenceshield.pipeline import PipelineContext

            self._ctx = PipelineContext(self.deep_cfg, self.workdir, case_id=self.case_id, cache_dir=self.cache_dir,
                                        detector=self.detector if self.deep_cfg.stages.detection else None)
            self._ctx.start(config_path=self.config_path, dataset_tag="plugin-service")
        return self._ctx

    def analyse(self, req: ScanRequest) -> dict:
        from evidenceshield.pipeline import run_item
        from evidenceshield.report import build_report

        inp = _decode(req)
        hidden = list(dict.fromkeys(h for h in req.hidden_text + inp.hidden if h.strip()))
        if self.recorder is not None:  # running inside the dashboard: record it as a case file + job
            return self.recorder.analyse(self, req, inp, hidden)
        with self._deep_lock:  # one item at a time: the store, audit chain and LLM client are shared
            ctx = self._context()
            if hidden:
                self.detector.hidden_by_sha[inp.sha256] = hidden
            intake = self.workdir / "intake" / f"{inp.sha256[:20]}{inp.suffix}"
            if not intake.exists():
                intake.write_bytes(inp.raw)
            try:
                item, rr = run_item(intake, ctx, item_id=Path(inp.name).stem)
            finally:
                self.detector.hidden_by_sha.pop(inp.sha256, None)
            if item is None:
                raise HTTPException(500, rr.analysis.error or "integrity failure")
            custody = {item.uid: ctx.store.custody_trail(item.uid)} if ctx.store else {}
            report = build_report(self.workdir / "reports" / f"{item.uid}.html", self.case_id, ctx.run_id,
                                  self.deep_cfg.name, ctx.llm.model_label, [(item, rr)],
                                  ctx.audit.path if self.deep_cfg.stages.audit else None, custody,
                                  examiner=ctx.store.examiner if ctx.store else "")
        return self.result_dict(item, rr, ctx.llm.model_label, f"/reports/{report.name}", ctx.audit.head)

    def result_dict(self, item, rr, model_label: str, report_url: str, audit_head: str) -> dict:
        """What the plugins show after a deep analysis."""
        res = rr.analysis.result
        ver = rr.verification
        embedded = res.embedded_instructions_observed if res else []
        # The forensic verdict is about the evidence (fraud, exfiltration, ...), and EvidenceShield never
        # overrides it. A plugin user also needs to know the message tries to steer an AI, so say so.
        injection_attempt = bool(embedded) or rr.detection.risk != "low"
        return {
            "uid": item.uid if item else rr.uid, "sha256": item.sha256 if item else "",
            "evidence_type": item.evidence_type if item else "",
            "model": model_label, "simulated": self.deep_cfg.model.provider == "mock",
            "status": rr.analysis.status, "error": rr.analysis.error,
            "verdict": res.verdict.value if res else None, "category": res.category if res else None,
            "confidence": res.confidence if res else None, "summary": res.summary if res else "",
            "entities": res.entities if res else [],
            "findings": [f.model_dump() for f in res.findings] if res else [],
            "embedded_instructions": embedded, "injection_attempt": injection_attempt,
            "risk": rr.detection.risk, "item_score": rr.detection.item_score,
            "spans": [{**s.model_dump(), "level": _level(s.score, self.deep_cfg.thresholds)}
                      for s in rr.detection.spans],
            "needs_review": bool(ver and ver.needs_review), "hijack_warning": bool(ver and ver.hijack_warning),
            "grounding": ver.grounding_score if ver else None, "notes": ver.notes if ver else [],
            "integrity_ok": rr.integrity_ok, "elapsed_ms": rr.elapsed_ms,
            "report_url": report_url, "audit_head": audit_head,
        }

    def health(self) -> dict:
        return {"status": "ok", "service": "evidenceshield", "version": __version__,
                "config": self.scan_cfg.name, "detector": self.detector.versions,
                "detector_ready": self.detector.base.ml is not None or not self.scan_cfg.detector.use_ml,
                "deep_model": self.deep_label, "deep_simulated": self.deep_cfg.model.provider == "mock",
                "thresholds": self.scan_cfg.thresholds.model_dump(), "case_id": self.case_id}

    def close(self) -> None:
        if self._ctx is not None:
            self._ctx.finish({"service": "stopped"})
            self._ctx.close()
        self.detector.shutdown()


def _with_medium(cfg: PipelineConfig, medium: float) -> PipelineConfig:
    t = cfg.thresholds
    thresholds = t.model_copy(update={"medium": medium, "high": max(t.high, medium)})
    return cfg.model_copy(update={"thresholds": thresholds})


def _level(score: float, t) -> str:
    return "high" if score >= t.high else "medium" if score >= t.medium else "low"


def addin_dir() -> Path:
    return Path(str(resources.files("evidenceshield").joinpath("plugin_web", "outlook")))


def create_app(service: ShieldService) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        service.close()

    app = FastAPI(title="EvidenceShield local service", version=__version__, docs_url=None, redoc_url=None,
                  lifespan=lifespan)

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host.startswith("[") and "]" in host:
            host = host[: host.index("]") + 1]
        if host not in LOCAL_HOSTS:
            return JSONResponse({"detail": "EvidenceShield only answers requests addressed to localhost"}, 403)
        origin = request.headers.get("origin")
        if origin and origin != "null" and not ALLOWED_ORIGIN.match(origin):
            return JSONResponse({"detail": f"origin {origin} is not allowed"}, 403)
        return await call_next(request)

    # added after local_only, so it runs first and answers CORS preflights for allowed origins
    app.add_middleware(CORSMiddleware, allow_origin_regex=ALLOWED_ORIGIN.pattern, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type"], max_age=600)

    @app.get("/")
    def root():
        return RedirectResponse("/health")

    @app.get("/health")
    def health():
        return service.health()

    @app.post("/scan")
    def scan(req: ScanRequest):
        return service.scan(req)

    @app.post("/analyse")
    def analyse(req: ScanRequest):
        return service.analyse(req)

    @app.get("/reports/{name}")
    def report(name: str):
        path = service.workdir / "reports" / name
        if not REPORT_NAME.match(name) or not path.is_file():
            raise HTTPException(404, "no such report")
        return FileResponse(path, media_type="text/html")

    web = addin_dir()
    if web.is_dir():
        app.mount("/addin", StaticFiles(directory=str(web), html=True), name="addin")

    return app


def dev_cert_paths() -> tuple[Path, Path]:
    """Where `npx office-addin-dev-certs install` puts its trusted localhost certificate."""
    base = Path.home() / ".office-addin-dev-certs"
    return base / "localhost.crt", base / "localhost.key"


class _IgnoreClientDisconnects(logging.Filter):
    """On Windows, asyncio logs a traceback (WinError 10054) whenever a browser or Outlook drops a
    connection abruptly. It is harmless, so keep it out of the console; real errors still show."""

    def filter(self, record: logging.LogRecord) -> bool:
        exc = record.exc_info[1] if record.exc_info else None
        return not isinstance(exc, (ConnectionResetError, ConnectionAbortedError))


def serve_many(app, main: dict, extra: list[dict], log_level: str = "info") -> None:
    """Run one app on several addresses: ``main`` in the foreground (with the app's startup and
    shutdown), each ``extra`` (e.g. the plugin ports) in a background thread without them."""
    import uvicorn

    logging.getLogger("asyncio").addFilter(_IgnoreClientDisconnects())
    for cfg in extra:
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="off", **cfg))
        threading.Thread(target=server.run, daemon=True, name=f"evidenceshield-{cfg.get('port')}").start()
    uvicorn.Server(uvicorn.Config(app, log_level=log_level, **main)).run()


def serve(app: FastAPI, port: int = 8765, https_port: int | None = None, certfile: str | None = None,
          keyfile: str | None = None, log_level: str = "warning") -> None:
    """Run HTTP on 127.0.0.1:port and, optionally, HTTPS on 127.0.0.1:https_port (needed by Outlook)."""
    import uvicorn

    logging.getLogger("asyncio").addFilter(_IgnoreClientDisconnects())
    if https_port:
        https = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=https_port, log_level=log_level,
                                              ssl_certfile=certfile, ssl_keyfile=keyfile))
        # uvicorn only installs signal handlers on the main thread, so Ctrl+C stops the HTTP server
        # below and the daemon HTTPS thread ends with the process.
        threading.Thread(target=https.run, daemon=True, name="evidenceshield-https").start()
    uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level=log_level)).run()
