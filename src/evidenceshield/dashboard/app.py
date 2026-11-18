from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from evidenceshield.eval.provenance import experiment_lock
from evidenceshield.ingest import sha256_file
from evidenceshield.report import render_report
from evidenceshield.schemas import EvidenceItem, ItemRunResult
from evidenceshield.service import ALLOWED_ORIGIN, ScanRequest, addin_dir
from evidenceshield.textextract import evidence_type, extract_text_from_bytes

from .catalog import Catalog
from .jobs import Jobs, safe_error
from .plugins import LOOPBACK, DashboardRecorder, is_plugin_path
from .settings import (
    CONFIGS,
    DEFAULT_DETECTOR_MODEL,
    DETECTOR_MODELS,
    DETECTORS,
    MODELS,
    SUFFIXES,
    Settings,
    inside,
)
from .storage import PASSWORDS, Store, new_id

ASSETS = Path(__file__).parent


def clean_json(value):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {str(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_json(v) for v in value]
    return value


class Login(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class NewUser(Login):
    admin: bool = False


class NewCase(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class Analysis(BaseModel):
    uploads: list[str]
    models: list[str] = Field(default_factory=lambda: ["openrouter:openai/gpt-4.1-mini"])
    configs: list[str] = Field(default_factory=lambda: ["c3_shield"])
    budget_usd: float = 1.0
    consent: bool = False
    detector: str = "local"
    detector_model: str = DEFAULT_DETECTOR_MODEL


class ReviewAction(BaseModel):
    state: str
    reason: str = Field(min_length=3, max_length=1000)


def create_app(settings: Settings | None = None, plugins=None, plugin_user: str | None = None,
               dashboard_url: str = ""):
    """``plugins``: an ``evidenceshield.service.ShieldService`` to also serve the browser extension,
    Outlook add-in and Autopsy module from this app (local mode only)."""
    settings = settings or Settings.from_env()
    if plugins is not None and settings.hosted:
        raise ValueError("Plugins are local-only and cannot run in hosted mode")
    store = Store(settings.state_dir / "dashboard.sqlite")
    catalog = Catalog(settings.root)
    jobs = Jobs(settings, store)
    local_user = None
    if not settings.authentication:
        # Separate persistent owner: existing accounts and their private cases remain intact.
        if not store.one("SELECT id FROM users WHERE id='local-development'"):
            store.execute("INSERT INTO users(id,username,password,admin) VALUES (?,?,?,1)",
                          ("local-development", "Local development", PASSWORDS.hash(secrets.token_urlsafe(32))))
        local_user = {"id": "local-development", "username": "Local development", "admin": 1,
                      "csrf": secrets.token_urlsafe(32)}

    @asynccontextmanager
    async def lifespan(app):
        with experiment_lock(settings.state_dir):
            store.recover()
            try:
                yield
            finally:
                jobs.close()
                if plugins is not None:
                    plugins.close()

    app = FastAPI(title="EvidenceShield", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store, app.state.settings, app.state.jobs = store, settings, jobs
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    @app.middleware("http")
    async def boundaries(request: Request, call_next):
        limit = settings.max_file_bytes * settings.max_files + 1024 * 1024
        try:
            if int(request.headers.get("content-length", "0")) > limit:
                return JSONResponse({"detail": "Request exceeds upload allowance"}, status_code=413)
        except ValueError:
            return JSONResponse({"detail": "Invalid content length"}, status_code=400)
        received = 0
        original_receive = request._receive

        async def limited_receive():
            nonlocal received
            message = await original_receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(413, "Request exceeds upload allowance")
            return message

        request._receive = limited_receive
        if plugins is not None and is_plugin_path(request.url.path):
            # Plugin API: no dashboard sign-in (extensions and Outlook cannot hold one), so it
            # only answers this computer, and browsers only from extensions or localhost pages.
            client = request.client.host if request.client else ""
            origin = request.headers.get("origin")
            if client not in LOOPBACK:
                return JSONResponse({"detail": "Plugins only answer requests from this computer"}, status_code=403)
            if origin and origin != "null" and not ALLOWED_ORIGIN.match(origin):
                return JSONResponse({"detail": f"origin {origin} is not allowed"}, status_code=403)
            request.state.user = None
            response = await call_next(request)
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-store"
            # The Outlook task pane loads office.js from Microsoft and is framed by Outlook,
            # so the dashboard's own Content-Security-Policy is not applied to /addin.
            return response
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin:
                parsed = urlsplit(origin)
                if parsed.netloc != request.headers.get("host") or parsed.scheme not in (
                    ("https",) if settings.hosted else ("http", "https")
                ):
                    return JSONResponse({"detail": "Cross-origin action rejected"}, status_code=403)
        public = {"/api/session", "/api/login", "/health"}
        user = local_user if local_user is not None else store.session(request.cookies.get("es_session"))
        request.state.user = user
        if request.url.path.startswith("/api/") and request.url.path not in public:
            if not user:
                return JSONResponse({"detail": "Sign in to continue"}, status_code=401)
            if request.method not in ("GET", "HEAD", "OPTIONS") and not secrets.compare_digest(
                request.headers.get("x-csrf-token", ""), user["csrf"]
            ):
                return JSONResponse({"detail": "Invalid request token; refresh and try again"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ValueError)
    async def value_error(request, exc):
        return JSONResponse({"detail": safe_error(exc)}, status_code=400)

    @app.exception_handler(KeyError)
    async def key_error(request, exc):
        return JSONResponse({"detail": "Resource not found"}, status_code=404)

    @app.get("/health")
    def health():
        # With plugins, the extension and add-in read their status (detector, model) here.
        return {**plugins.health(), "dashboard": True} if plugins is not None else {"status": "ok"}

    if plugins is not None:
        plugins.recorder = DashboardRecorder(settings, store, plugin_user, dashboard_url)

        @app.post("/scan")
        def plugin_scan(req: ScanRequest):
            return plugins.scan(req)

        @app.post("/analyse")
        def plugin_analyse(req: ScanRequest):
            return plugins.analyse(req)

        if addin_dir().is_dir():
            app.mount("/addin", StaticFiles(directory=str(addin_dir()), html=True), name="addin")

    @app.get("/", response_class=HTMLResponse)
    def index():
        env = Environment(loader=FileSystemLoader(ASSETS / "templates"), autoescape=select_autoescape())
        return env.get_template("index.html").render()

    app.mount("/static", StaticFiles(directory=ASSETS / "static"), name="static")

    @app.get("/api/session")
    def session(request: Request):
        return {"user": request.state.user, "setup_required": not bool(store.one("SELECT id FROM users LIMIT 1")),
                "hosted": settings.hosted, "authentication": settings.authentication}

    @app.post("/api/login")
    def login(body: Login, request: Request):
        try:
            token = store.authenticate(body.username, body.password, request.client.host if request.client else "local")
        except ValueError as exc:
            raise HTTPException(429, str(exc)) from exc
        if not token:
            raise HTTPException(401, "Username or password is incorrect")
        response = JSONResponse({"user": store.session(token)})
        response.set_cookie("es_session", token, httponly=True, secure=settings.hosted,
                            samesite="strict", max_age=8 * 3600, path="/")
        return response

    @app.post("/api/logout")
    def logout(request: Request):
        if not settings.authentication:
            return {"ok": True}
        store.execute("DELETE FROM sessions WHERE token=?",
                      (hashlib.sha256(request.cookies["es_session"].encode()).hexdigest(),))
        response = JSONResponse({"ok": True})
        response.delete_cookie("es_session", path="/")
        return response

    @app.get("/api/settings")
    def configuration():
        return {"models": [{"id": mid, "name": name, "ready": mid.startswith("mock:") or
                            bool(os.environ.get("OPENROUTER_API_KEY", "").strip())} for mid, name in MODELS.items()],
                "configs": CONFIGS, "extensions": sorted(SUFFIXES), "max_file_bytes": settings.max_file_bytes,
                "detectors": DETECTORS, "detector_models": DETECTOR_MODELS,
                "default_detector_model": DEFAULT_DETECTOR_MODEL,
                "max_text_bytes": settings.max_text_bytes, "max_files": settings.max_files,
                "max_job_usd": settings.max_job_usd, "total_usd": settings.total_usd,
                "wallet": store.wallet(), "hosted": settings.hosted, "authentication": settings.authentication,
                "privacy": "Extracted text is sent to OpenRouter and its provider only when you start paid analysis. "
                           "Provider retention controls must be approved separately. The offline simulation sends no data."}

    def admin(request):
        if not request.state.user["admin"]:
            raise HTTPException(403, "Administrator account required")

    @app.get("/api/users")
    def users(request: Request):
        admin(request)
        return store.rows("SELECT id,username,admin,active FROM users ORDER BY username")

    @app.post("/api/users")
    def add_user(body: NewUser, request: Request):
        admin(request)
        try:
            uid = store.create_user(body.username, body.password, body.admin)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Username already exists") from exc
        return {"id": uid, "username": body.username}

    @app.post("/api/users/{uid}/disable")
    def disable_user(uid: str, request: Request):
        admin(request)
        if uid == request.state.user["id"]:
            raise HTTPException(400, "You cannot disable your own account")
        store.execute("UPDATE users SET active=0 WHERE id=?", (uid,))
        store.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        return {"ok": True}

    @app.get("/api/runs")
    def runs():
        return clean_json(catalog.list_runs())

    @app.get("/api/runs/{rid}")
    def run(rid: str):
        return clean_json(catalog.run(rid))

    @app.get("/api/runs/{rid}/evidence/{row_id}")
    def run_evidence(rid: str, row_id: int):
        return catalog.run_evidence(rid, row_id)[1]

    @app.get("/api/runs/{rid}/evidence/{row_id}/download")
    def run_evidence_download(rid: str, row_id: int):
        path, data = catalog.run_evidence(rid, row_id)
        return FileResponse(path, filename=data["filename"], media_type="application/octet-stream")

    @app.get("/api/runs/{rid}/artifacts/{aid}")
    def artifact(rid: str, aid: str, preview: bool = False):
        path = catalog.artifact(rid, aid)
        if preview and path.suffix == ".png":
            return FileResponse(path, media_type="image/png")
        return FileResponse(path, filename=path.name, media_type="application/octet-stream")

    @app.get("/api/evidence")
    def evidence():
        return list(catalog.manifest().values())

    @app.get("/api/evidence/{item_id}")
    def evidence_item(item_id: str):
        return catalog.evidence(item_id)[1]

    @app.get("/api/evidence/{item_id}/download")
    def evidence_download(item_id: str):
        path, data = catalog.evidence(item_id)
        return FileResponse(path, filename=data["filename"], media_type="application/octet-stream")

    def owned_case(case_id, request):
        case = store.one("SELECT * FROM cases WHERE id=? AND owner=?", (case_id, request.state.user["id"]))
        if not case:
            raise HTTPException(404, "Case not found")
        return case

    def owned_job(job_id, request):
        job = store.one("SELECT * FROM jobs WHERE id=? AND owner=?", (job_id, request.state.user["id"]))
        if not job:
            raise HTTPException(404, "Job not found")
        return job

    def upload_path(case_id, uid, request):
        owned_case(case_id, request)
        upload = store.one("SELECT * FROM uploads WHERE id=? AND case_id=?", (uid, case_id))
        if not upload:
            raise HTTPException(404, "File not found")
        path = inside(settings.state_dir, settings.state_dir / "cases" / case_id / "uploads" / (uid + upload["suffix"]))
        if not path.is_file() or sha256_file(path) != upload["sha256"]:
            raise ValueError("File missing or changed; preview and download withheld")
        return path, upload

    @app.get("/api/cases")
    def cases(request: Request):
        return store.rows("SELECT c.*, (SELECT COUNT(*) FROM uploads u WHERE u.case_id=c.id) AS files "
                          "FROM cases c WHERE owner=? ORDER BY created DESC", (request.state.user["id"],))

    @app.post("/api/cases")
    def create_case(body: NewCase, request: Request):
        if not body.name.strip():
            raise ValueError("Case name cannot be blank")
        case_id = new_id()
        store.execute("INSERT INTO cases VALUES (?,?,?,?)", (case_id, request.state.user["id"], body.name.strip(), time.time()))
        return {"id": case_id}

    @app.get("/api/cases/{case_id}")
    def case_detail(case_id: str, request: Request):
        case = owned_case(case_id, request)
        uploads = store.rows("SELECT * FROM uploads WHERE case_id=? ORDER BY created", (case_id,))
        recommendations = {}
        for row in store.rows("SELECT r.upload_id,r.data FROM results r JOIN jobs j ON j.id=r.job_id "
                              "WHERE j.case_id=? ORDER BY j.created,r.rowid", (case_id,)):
            result = json.loads(row["data"])
            model_result = result.get("analysis", {}).get("result") or {}
            if (model_result.get("verdict") == "suspicious" or model_result.get("embedded_instructions_observed")
                    or result.get("needs_review") or result.get("analysis", {}).get("status") != "ok"):
                recommendations[row["upload_id"]] = True
        for upload in uploads:
            upload["review_recommended"] = recommendations.get(upload["id"], False)
        return {**case, "uploads": uploads,
                "jobs": store.rows("SELECT * FROM jobs WHERE case_id=? ORDER BY created DESC", (case_id,))}

    @app.post("/api/cases/{case_id}/uploads")
    async def upload_files(case_id: str, request: Request):
        owned_case(case_id, request)
        staged = []
        # Form parsing is bounded before any files are committed to the evidence area.
        async with request.form(max_files=settings.max_files, max_fields=2, max_part_size=settings.max_file_bytes) as form:
            files = form.getlist("files")
            if not files or len(files) > settings.max_files:
                raise ValueError("Choose one to ten supported evidence files")
            for file in files:
                if not hasattr(file, "filename"):
                    raise ValueError("Invalid uploaded file")
                name = file.filename or ""
                if any(c in name for c in ("/", "\\", "\x00", "\r", "\n")) or len(name) > 200:
                    raise ValueError("File names cannot contain paths or control characters")
                suffix = Path(name).suffix.lower()
                if suffix not in SUFFIXES:
                    raise ValueError("Supported formats: EML, TXT, MD, LOG, CHAT and JSON chat")
                raw = await file.read(settings.max_file_bytes + 1)
                if not raw or len(raw) > settings.max_file_bytes:
                    raise ValueError("Empty file or file exceeds the one MiB upload allowance")
                if b"\x00" in raw:
                    raise ValueError("Binary content is not a supported text evidence format")
                if suffix == ".json":
                    data = json.loads(raw.decode("utf-8"))
                    if (not isinstance(data, list) or not data or
                            any(not isinstance(m, dict) or not isinstance(m.get("text"), str) or
                                any(not isinstance(m.get(k, ""), str) for k in ("ts", "user")) for m in data)):
                        raise ValueError("JSON chat must be a list of objects with text and optional ts/user strings")
                text = extract_text_from_bytes(raw, suffix)
                if not text.strip() or len(text.encode()) > settings.max_text_bytes:
                    raise ValueError("Extracted text is empty or exceeds 120,000 bytes; no evidence is silently truncated")
                staged.append((name, suffix, raw))
        dest = settings.state_dir / "cases" / case_id / "uploads"
        dest.mkdir(parents=True, exist_ok=True)
        ids, created = [], []
        try:
            with store.connection(immediate=True) as db:
                for name, suffix, raw in staged:
                    uid = new_id()
                    path = inside(settings.state_dir, dest / (uid + suffix))
                    path.write_bytes(raw)
                    created.append(path)
                    path.chmod(0o444)
                    db.execute("INSERT INTO uploads(id,case_id,name,suffix,sha256,size,created) VALUES (?,?,?,?,?,?,?)",
                               (uid, case_id, name, suffix, hashlib.sha256(raw).hexdigest(), len(raw), time.time()))
                    ids.append(uid)
        except BaseException:
            for path in created:
                path.chmod(0o600)
                path.unlink(missing_ok=True)
            raise
        return {"ids": ids}

    @app.get("/api/cases/{case_id}/uploads/{uid}")
    def preview_upload(case_id: str, uid: str, request: Request):
        path, data = upload_path(case_id, uid, request)
        history = store.rows("SELECT a.previous,a.state,a.reason,a.created,u.username AS actor FROM file_actions a "
                             "JOIN users u ON u.id=a.actor WHERE a.upload_id=? ORDER BY a.created,a.rowid", (uid,))
        return {**data, "text": extract_text_from_bytes(path.read_bytes(), data["suffix"]), "verified": True,
                "history": history}

    @app.post("/api/cases/{case_id}/uploads/{uid}/review")
    def review_upload(case_id: str, uid: str, body: ReviewAction, request: Request):
        upload_path(case_id, uid, request)
        store.review_file(uid, request.state.user["id"], body.state, body.reason)
        return {"ok": True, "state": body.state}

    @app.get("/api/cases/{case_id}/uploads/{uid}/download")
    def download_upload(case_id: str, uid: str, request: Request):
        path, data = upload_path(case_id, uid, request)
        return FileResponse(path, filename=data["name"], media_type="application/octet-stream")

    @app.post("/api/cases/{case_id}/analyze")
    def analyze(case_id: str, body: Analysis, request: Request):
        owned_case(case_id, request)
        if (any(m.startswith("openrouter:") for m in body.models) or body.detector == "llm") and not body.consent:
            raise ValueError("Confirm sending the selected extracted evidence to OpenRouter before paid analysis")
        try:
            job_id = jobs.submit(case_id, request.state.user["id"], body.uploads, body.models, body.configs,
                                 body.budget_usd, body.detector, body.detector_model)
        except httpx_error_types() as exc:
            raise HTTPException(400, "Provider readiness check failed; no inference was started") from exc
        return {"id": job_id}

    @app.get("/api/jobs/{job_id}")
    def job_detail(job_id: str, request: Request):
        job = owned_job(job_id, request)
        results = store.rows("SELECT * FROM results WHERE job_id=? ORDER BY rowid", (job_id,))
        for result in results:
            result["data"] = json.loads(result["data"])
        usage = store.rows("SELECT reserved,actual,details FROM requests WHERE job_id=? ORDER BY created", (job_id,))
        for entry in usage:
            entry["details"] = json.loads(entry["details"])
        reviews = store.rows("SELECT id,name,sha256,review_state FROM uploads WHERE case_id=?", (job["case_id"],))
        return clean_json({**job, "spec": json.loads(job["spec"]), "results": results, "requests": usage,
                           "file_review": reviews})

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel_job(job_id: str, request: Request):
        owned_job(job_id, request)
        store.execute("UPDATE jobs SET cancelled=1 WHERE id=? AND status IN ('queued','running')", (job_id,))
        return {"ok": True, "message": "Remaining work will stop; in-flight provider work may still complete and bill"}

    @app.get("/api/jobs/{job_id}/export")
    def export_job(job_id: str, request: Request, format: str = "json"):
        data = job_detail(job_id, request)
        if format == "csv":
            stream = io.StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(["file", "model", "config", "status", "verdict", "category", "injection_reported", "review", "summary"])
            for row in data["results"]:
                rr = row["data"]
                res = rr["analysis"].get("result") or {}
                cells = [rr["original_name"], row["model"], row["config"], rr["analysis"]["status"],
                         res.get("verdict", ""), res.get("category", ""), bool(res.get("embedded_instructions_observed")),
                         rr.get("needs_review"), res.get("summary", "")]
                writer.writerow([("'" + str(c)) if str(c).startswith(("=", "+", "-", "@", "\t", "\r")) else c for c in cells])
            return Response(stream.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{job_id}.csv"'})
        return Response(json.dumps(data, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{job_id}.json"'})

    @app.get("/api/jobs/{job_id}/artifacts")
    def job_artifacts(job_id: str, request: Request):
        job = owned_job(job_id, request)
        root = settings.state_dir / "cases" / job["case_id"] / "jobs" / job_id
        return [{"id": hashlib.sha256(p.relative_to(root).as_posix().encode()).hexdigest()[:24],
                 "name": p.relative_to(root).as_posix()} for p in sorted(root.rglob("*"))
                if p.is_file() and p.suffix in (".html", ".json", ".jsonl") and p.resolve().is_relative_to(root)]

    @app.get("/api/jobs/{job_id}/report")
    def readable_report(job_id: str, model: str, config: str, request: Request):
        job = owned_job(job_id, request)
        case = owned_case(job["case_id"], request)
        rows = store.rows("SELECT * FROM results WHERE job_id=? AND model=? AND config=? ORDER BY rowid",
                          (job_id, model, config))
        if not rows:
            raise HTTPException(404, "No saved results for this model and configuration")
        pairs, names = [], {}
        for row in rows:
            saved = json.loads(row["data"])
            rr = ItemRunResult.model_validate(saved)
            path, upload = upload_path(job["case_id"], row["upload_id"], request)
            if saved.get("sha256") != upload["sha256"]:
                raise ValueError("Saved result does not match the original evidence hash; report withheld")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != upload["sha256"]:
                raise ValueError("Original evidence changed while reading; report withheld")
            ev = EvidenceItem(uid=rr.uid, case_id=job["case_id"], source_path=upload["name"],
                              evidence_type=evidence_type(path), sha256=upload["sha256"],
                              text=extract_text_from_bytes(raw, upload["suffix"]),
                              acquired_at=datetime.fromtimestamp(upload["created"], timezone.utc))
            names[rr.item_id] = upload["name"]
            pairs.append((ev, rr))
        arm = hashlib.sha256((model + config).encode()).hexdigest()[:16]
        audit = inside(settings.state_dir, settings.state_dir / "cases" / job["case_id"] /
                       "jobs" / job_id / arm / "audit" / "audit.jsonl")
        run_id = job_id
        if audit.is_file():
            with audit.open(encoding="utf-8") as source:
                first = source.readline()
            if first:
                try:
                    run_id = json.loads(first).get("run_id", job_id)
                except ValueError:
                    pass  # The report's audit verifier will expose a malformed chain.
        page = render_report(job["case_id"], run_id, config, model, pairs, audit,
                             examiner="Dashboard case owner", display_names=names, case_name=case["name"])
        return HTMLResponse(page, headers={"Content-Disposition": 'attachment; filename="evidenceshield-report.html"'})

    @app.get("/api/jobs/{job_id}/artifacts/{aid}")
    def job_artifact(job_id: str, aid: str, request: Request):
        job = owned_job(job_id, request)
        root = settings.state_dir / "cases" / job["case_id"] / "jobs" / job_id
        for entry in job_artifacts(job_id, request):
            if entry["id"] == aid:
                path = inside(root, root / entry["name"])
                return FileResponse(path, filename=path.name, media_type="application/octet-stream")
        raise HTTPException(404, "Artifact not found")

    return app


def httpx_error_types():
    import httpx

    return (httpx.HTTPError, KeyError)
