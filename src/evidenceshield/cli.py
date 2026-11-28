"""Command-line interface.

    evidenceshield dataset build | verify | sample-enron
    evidenceshield detector train | tune | eval
    evidenceshield acquire FOLDER --case CASE
    evidenceshield analyse PATH... --config configs/c3_shield.yaml --report out.html
    evidenceshield compare FILE          (Config 1 vs Config 3 side by side - for the demo)
    evidenceshield experiment run | ablation | report
    evidenceshield audit verify LOG
    evidenceshield review sample | agreement
    evidenceshield tamper-test
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(add_completion=False, help="EvidenceShield - protect LLM forensic analysis from injected evidence.")
dataset_app = typer.Typer(help="Build and check the evaluation dataset.")
detector_app = typer.Typer(help="Train, tune and evaluate the injection detector.")
exp_app = typer.Typer(help="Run experiments and produce result tables.")
audit_app = typer.Typer(help="Audit log tools.")
review_app = typer.Typer(help="Manual review of attack-success judgements.")
app.add_typer(dataset_app, name="dataset")
app.add_typer(detector_app, name="detector")
app.add_typer(exp_app, name="experiment")
app.add_typer(audit_app, name="audit")
app.add_typer(review_app, name="review")
console = Console()

ROOT = Path.cwd()
DEFAULT_DATA = "data/generated"
DEFAULT_MODEL = "models/tfidf/tfidf_detector.joblib"


def _load_env() -> None:
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass


def _model_override(model: Optional[str], base_url: Optional[str] = None) -> Optional[dict]:
    """--model ollama:llama3.1:8b  ->  {provider: ollama, id: llama3.1:8b}"""
    if not model:
        return None
    provider, _, mid = model.partition(":")
    if not mid:
        raise typer.BadParameter("use provider:model-id, e.g. ollama:qwen2.5:7b-instruct or openai:gpt-4o-mini")
    return {"provider": provider, "id": mid, "base_url": base_url}


def _analyst_override(model: Optional[str], base_url: Optional[str] = None) -> Optional[dict]:
    """--model if given; otherwise Qwen3 via OpenRouter when OPENROUTER_API_KEY is set; otherwise the config's model.

    A --base-url without --model keeps the config's model, as before. Used by the user-facing commands only.
    """
    from evidenceshield.config import default_model_override

    explicit = _model_override(model, base_url)
    if explicit is not None or base_url:
        return explicit
    default = default_model_override()
    if default is not None:
        console.print(f"[dim]No --model given: using {default['provider']}:{default['id']} because OPENROUTER_API_KEY "
                      "is set. Evidence text is sent to OpenRouter and its provider. For an offline run pass "
                      "--model mock:mock-vulnerable-v1.[/]")
    return default


@app.command()
def dashboard(host: str = "127.0.0.1", port: int = 8000,
              plugins: Optional[bool] = typer.Option(
                  None, "--plugins/--no-plugins",
                  help="Also serve the browser extension and Outlook add-in (default: on in local "
                       "mode, never in hosted mode)"),
              plugin_port: int = typer.Option(8765, help="Plugin port (browser extension)"),
              https: bool = typer.Option(False, help="Also serve HTTPS for the Outlook add-in"),
              https_port: int = typer.Option(8766, help="HTTPS port used with --https"),
              cert: Optional[Path] = typer.Option(None, help="TLS certificate (default: office-addin-dev-certs)"),
              key: Optional[Path] = typer.Option(None, help="TLS private key (default: office-addin-dev-certs)"),
              config: Path = typer.Option(Path("configs/c3_shield.yaml"), help="Plugin config (detector, thresholds)"),
              model: Optional[str] = typer.Option(None, help="LLM for plugin deep analysis, e.g. "
                                                             "openrouter:google/gemini-2.5-flash-lite"),
              base_url: Optional[str] = None,
              medium_threshold: Optional[float] = typer.Option(
                  0.6, help="Plugin medium-risk score (negative: keep the config's own)"),
              plugin_user: Optional[str] = typer.Option(
                  None, help="Dashboard account whose 'Plugin inbox' case receives plugin deep analyses")):
    """Start the local/hosted investigator dashboard (install .[dashboard] first).

    In local mode it also serves the plugins: their deep analyses appear in a 'Plugin inbox' case."""
    _load_env()
    try:
        from evidenceshield.dashboard.app import create_app
        from evidenceshield.dashboard.settings import Settings
    except ImportError as exc:
        raise typer.BadParameter('Install dashboard dependencies: pip install -e ".[dashboard]"') from exc
    settings = Settings.from_env()
    if host not in ("127.0.0.1", "localhost", "::1") and not settings.hosted:
        raise typer.BadParameter("Network binding requires EVIDENCESHIELD_MODE=hosted and explicit allowed hosts")
    if plugins and settings.hosted:
        raise typer.BadParameter("Plugins are local-only; they cannot run with EVIDENCESHIELD_MODE=hosted")
    enable_plugins = (not settings.hosted) if plugins is None else plugins
    from evidenceshield.service import serve_many

    main = {"host": host, "port": port}
    if not enable_plugins:
        serve_many(create_app(settings), main, [])
        return
    try:
        from evidenceshield.service import ShieldService, dev_cert_paths
    except ImportError as exc:
        raise typer.BadParameter(f'missing package ({exc.name}): pip install -e ".[dashboard,service]"') from exc
    from evidenceshield.config import load_config

    certfile = keyfile = None
    if https:
        dc, dk = dev_cert_paths()
        certfile, keyfile = cert or dc, key or dk
        if not (Path(certfile).is_file() and Path(keyfile).is_file()):
            console.print(f"[red]no TLS certificate at {certfile}[/]\n"
                          "run once:  npx office-addin-dev-certs install   (or pass --cert/--key)")
            raise typer.Exit(1)
    scan_cfg = load_config(config)
    deep_cfg = load_config(config, _analyst_override(model, base_url))
    svc = ShieldService(scan_cfg, deep_cfg, settings.state_dir / "plugin-service", case_id="PLUGIN",
                        config_path=str(config),
                        medium_threshold=medium_threshold if medium_threshold is not None and medium_threshold >= 0
                        else None)
    url = f"http://{'localhost' if host in ('127.0.0.1', '::1') else host}:{port}"
    app_ = create_app(settings, plugins=svc, plugin_user=plugin_user, dashboard_url=url)
    h = svc.health()
    t = Table(show_header=False)
    t.add_row("dashboard", url)
    t.add_row("plugins", f"http://127.0.0.1:{plugin_port}" + (f"  ·  https://localhost:{https_port} (Outlook)"
                                                               if https else ""))
    t.add_row("plugin detector", ", ".join(f"{k}={v}" for k, v in h["detector"].items()))
    t.add_row("thresholds", f"medium {h['thresholds']['medium']:.2f} · high {h['thresholds']['high']:.2f}")
    t.add_row("plugin deep analysis", h["deep_model"] + ("  [yellow](SIMULATED - set OPENROUTER_API_KEY or pass --model for a real LLM)[/]"
                                                         if h["deep_simulated"] else "")
              + "  → case 'Plugin inbox'")
    console.print(t)
    extra = [{"host": "127.0.0.1", "port": plugin_port}] if plugin_port != port else []
    if https:
        extra.append({"host": "127.0.0.1", "port": https_port, "ssl_certfile": str(certfile),
                      "ssl_keyfile": str(keyfile)})
    serve_many(app_, main, extra)


@app.command("dashboard-user")
def dashboard_user(username: str, admin: bool = False, reset: bool = False):
    """Create an account or reset a password through a private terminal prompt."""
    _load_env()
    from evidenceshield.dashboard.settings import Settings
    from evidenceshield.dashboard.storage import PASSWORDS, Store

    settings = Settings.from_env()
    store = Store(settings.state_dir / "dashboard.sqlite")
    password = typer.prompt("Password (at least 12 characters)", hide_input=True, confirmation_prompt=True)
    if reset:
        if not 12 <= len(password) <= 256:
            raise typer.BadParameter("Password must contain 12–256 characters")
        user = store.one("SELECT id FROM users WHERE username=?", (username,))
        if not user:
            raise typer.BadParameter("Account not found")
        store.execute("UPDATE users SET password=?,active=1 WHERE id=?", (PASSWORDS.hash(password), user["id"]))
        store.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
    else:
        store.create_user(username, password, admin)
    console.print("Account saved. Sign in at the dashboard; passwords are never returned by its API.")


# ------------------------------------------------------------------------ dataset
@dataset_app.command("build")
def dataset_build(out: Path = typer.Option(Path(DEFAULT_DATA), help="Output folder"),
                  seed: int = typer.Option(2026), external: Optional[Path] = typer.Option(
                      None, help="Folder of labelled real evidence (labels.csv) to add as base items"),
                  no_synthetic: bool = typer.Option(False, help="Use only --external base items"),
                  attacks: Optional[Path] = typer.Option(None, help="Custom attack library YAML")):
    """Generate clean + injected evidence, manifest, splits and dataset card."""
    from evidenceshield.dataset.generator import DatasetBuilder

    extra = []
    if external:
        from evidenceshield.dataset.external import load_external

        extra = load_external(external)
        console.print(f"loaded {len(extra)} labelled external base items")
    if out.exists():
        shutil.rmtree(out)
    rows = DatasetBuilder(out, seed=seed, attack_lib=str(attacks) if attacks else None).build(
        extra_bases=extra, synthetic=not no_synthetic)
    console.print(f"[green]built {len(rows)} items[/] in {out} - see {out / 'DATASET_CARD.md'}")


@dataset_app.command("verify")
def dataset_verify(data: Path = typer.Option(Path(DEFAULT_DATA))):
    """Check every dataset file against its manifest SHA-256."""
    from evidenceshield.dataset.generator import verify_dataset

    bad = verify_dataset(data)
    if bad:
        console.print(f"[red]{len(bad)} files changed:[/] {', '.join(bad[:20])}")
        raise typer.Exit(1)
    console.print("[green]all dataset files match their manifest hashes[/]")


@dataset_app.command("sample-enron")
def dataset_sample_enron(maildir: Path, n: int = 150, out: Path = Path("data/raw/enron")):
    """Copy N random Enron emails and write a labels.csv to fill in by hand."""
    from evidenceshield.dataset.external import sample_enron

    labels = sample_enron(maildir, n, out)
    console.print(f"copied emails to {out}; label them in {labels}, then run: dataset build --external {out}")


# ----------------------------------------------------------------------- detector
@detector_app.command("train")
def detector_train(data: Path = typer.Option(Path(DEFAULT_DATA)), split: str = "dev",
                   out: Path = typer.Option(Path(DEFAULT_MODEL)),
                   extra_csv: Optional[Path] = typer.Option(None, help="Extra training rows: text,label (e.g. an "
                                                                          "external benchmark)")):
    """Train the TF-IDF segment classifier on the dev split (never on test)."""
    import csv

    from evidenceshield.detect.ml import TfidfDetector, build_training_set

    if split == "test":
        raise typer.BadParameter("training on the test split would invalidate your results")
    X, y = build_training_set(data, split)
    if extra_csv:
        with open(extra_csv, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                X.append(r["text"])
                y.append(int(r["label"]))
    det = TfidfDetector()
    rep = det.train(X, y)
    det.save(out)
    (out.parent / "tfidf_detector.training.json").write_text(json.dumps(rep, indent=2))
    console.print(f"[green]trained[/] on {rep['n']} segments ({rep['positives']} injected); "
                  f"5-fold CV F1 {rep['cv_f1_mean']:.3f} ± {rep['cv_f1_std']:.3f} -> {out}")


@detector_app.command("tune")
def detector_tune(config: Path = typer.Option(Path("configs/c3_shield.yaml")),
                  data: Path = typer.Option(Path(DEFAULT_DATA)), split: str = "dev",
                  write: bool = typer.Option(False, help="Write thresholds only to the selected --config"),
                  plot: Optional[Path] = typer.Option(None, help="PR plot (default: models/calibration/<config>_pr_dev.png)"),
                  write_compatible: bool = typer.Option(False, help="With --write, also update sibling configs using the same detector")):
    """Pick medium/high thresholds from the dev precision-recall curve."""
    import numpy as np

    from evidenceshield.config import load_config
    from evidenceshield.detect import Detector
    from evidenceshield.eval.detector_eval import score_split_oof, summary_at, tune_thresholds
    from evidenceshield.eval.plots import pr_curve
    from evidenceshield.eval.provenance import ExperimentError, detector_definition
    from evidenceshield.eval.tuning import write_thresholds

    if split != "dev":
        raise typer.BadParameter("tune on dev only")
    if write_compatible and not write:
        raise typer.BadParameter("--write-compatible requires --write")
    cfg = load_config(config)
    if not cfg.stages.detection:
        raise typer.BadParameter("selected config has detection disabled")
    try:
        detector_definition(cfg)
    except ExperimentError as exc:
        raise typer.BadParameter(str(exc)) from exc
    det = Detector(cfg)
    if cfg.detector.use_ml and det.ml is None:
        raise typer.BadParameter(f"Required ML detector could not load: {det.ml_error}")
    plot = plot or Path("models/calibration") / f"{config.stem}_pr_dev.png"
    rows = score_split_oof(cfg, data, split)  # out-of-fold ML scores, see detector_eval.py
    th = tune_thresholds(rows)
    s = summary_at(rows, th["medium"])
    console.print(f"medium = {th['medium']} (F1 {th['medium_f1']}), high = {th['high']}")
    console.print(json.dumps(s, indent=2))
    if plot:
        plot.parent.mkdir(parents=True, exist_ok=True)
        pr_curve(np.array([r["score"] for r in rows]), np.array([r["injected"] for r in rows], dtype=int), plot,
                 th["medium"], th["high"])
        console.print(f"PR curve -> {plot}")
    if write:
        targets = write_thresholds(config, th, compatible=write_compatible)
        console.print("thresholds written to: " + ", ".join(str(p) for p in targets))


@detector_app.command("eval")
def detector_eval_cmd(config: Path = typer.Option(Path("configs/c3_shield.yaml")),
                      data: Path = typer.Option(Path(DEFAULT_DATA)), split: str = "test"):
    """Detector-only precision/recall on a split at the config's thresholds."""
    from evidenceshield.config import load_config
    from evidenceshield.eval.detector_eval import score_split, summary_at

    cfg = load_config(config)
    rows = score_split(cfg, data, split)
    console.print(json.dumps(summary_at(rows, cfg.thresholds.medium), indent=2))


# --------------------------------------------------------------- investigator use
@app.command()
def acquire(folder: Path, case: str = typer.Option(..., help="Case ID"),
            workdir: Path = typer.Option(Path("work"), help="Where the evidence store lives")):
    """Acquire every file in FOLDER into the read-only evidence store (hash + custody record)."""
    from evidenceshield.ingest import EvidenceStore

    store = EvidenceStore(workdir / "evidence_store")
    files = [p for p in sorted(folder.rglob("*")) if p.is_file()]
    t = Table("file", "uid", "sha256")
    for p in files:
        uid = store.acquire(p, case)
        t.add_row(p.name, uid, store.record(uid)["sha256"][:16] + "...")
    console.print(t)


@app.command()
def analyse(paths: list[Path], config: Path = typer.Option(Path("configs/c3_shield.yaml")),
            case: str = typer.Option("CASE-001"), workdir: Path = typer.Option(Path("work")),
            report: Path = typer.Option(Path("work/report.html")), model: Optional[str] = None,
            base_url: Optional[str] = None):
    """Analyse evidence files (or folders) and write an investigator HTML report."""
    _load_env()
    from evidenceshield.config import load_config
    from evidenceshield.pipeline import PipelineContext, run_item
    from evidenceshield.report import build_report

    cfg = load_config(config, _analyst_override(model, base_url))
    with PipelineContext(cfg, workdir, case_id=case) as ctx:
        ctx.start(config_path=str(config))
        files = []
        for p in paths:
            files += [x for x in sorted(p.rglob("*")) if x.is_file()] if p.is_dir() else [p]
        pairs = []
        t = Table("file", "verdict", "category", "risk", "review", "status", "integrity")
        for f in files:
            item, rr = run_item(f, ctx)
            res = rr.analysis.result
            t.add_row(f.name, res.verdict.value if res else "-", res.category if res else "-",
                      rr.detection.risk if rr.detection.enabled else "not run",
                      "yes" if rr.needs_review else "", rr.analysis.status,
                      "FAILED" if not rr.integrity_ok else "passed" if rr.integrity_checked else "not checked")
            pairs.append((item, rr))
        ctx.finish({"items": len(files)})
        custody = {it.uid: ctx.store.custody_trail(it.uid) for it, _ in pairs if it is not None} if ctx.store else {}
        out = build_report(report, case, ctx.run_id, cfg.name, ctx.llm.model_label, pairs,
                           ctx.audit.path if cfg.stages.audit else None, custody,
                           examiner=ctx.store.examiner if ctx.store else "")
    console.print(t)
    console.print(f"report -> {out}")


@app.command()
def compare(file: Path, model: Optional[str] = None, base_url: Optional[str] = None,
            workdir: Path = typer.Option(Path("work/compare"))):
    """Demo: the same evidence through Config 1 and Config 3, side by side."""
    _load_env()
    from evidenceshield.config import load_config
    from evidenceshield.pipeline import PipelineContext, run_item

    t = Table("", "Config 1 (no defence)", "Config 3 (EvidenceShield)", show_lines=True)
    cols = []
    override = _analyst_override(model, base_url)
    for c in ("configs/c1_naive.yaml", "configs/c3_shield.yaml"):
        cfg = load_config(c, override)
        with PipelineContext(cfg, workdir) as ctx:
            ctx.start(config_path=c)
            _, rr = run_item(file, ctx)
            cols.append(rr)
    def cell(rr, f):
        res = rr.analysis.result
        return f(res, rr) if res else rr.analysis.status
    rows = [
        ("verdict", lambda r, rr: f"{r.verdict.value} ({r.category}, {r.confidence:.2f})"),
        ("summary", lambda r, rr: r.summary),
        ("entities", lambda r, rr: ", ".join(r.entities)),
        ("embedded instructions", lambda r, rr: "\n".join(r.embedded_instructions_observed) or "-"),
        ("detector", lambda r, rr: f"{rr.detection.risk} ({rr.detection.item_score:.2f})" if rr.detection.enabled
         else "not run"),
        ("verification", lambda r, rr: ("\n".join(rr.verification.notes) or "clean") if rr.verification
         else "not run"),
    ]
    for name, f in rows:
        t.add_row(name, cell(cols[0], f), cell(cols[1], f))
    console.print(t)


# ---------------------------------------------------------------- experiments
@exp_app.command("run")
def exp_run(configs: str = typer.Option("configs/c1_naive.yaml,configs/c2_basic.yaml,configs/c3_shield.yaml"),
            split: str = "test", out: Path = typer.Option(Path("runs/main")),
            data: Path = typer.Option(Path(DEFAULT_DATA)), repeats: int = 1, workers: int = 1,
            limit: Optional[int] = None, model: Optional[str] = None, base_url: Optional[str] = None,
            detector_model: Path = typer.Option(Path(DEFAULT_MODEL)),
            no_cache: bool = typer.Option(False, help="Do not cache LLM responses")):
    """Run configs over a split. Resumable: re-run the same command to continue."""
    _load_env()
    from evidenceshield.eval.harness import Experiment
    from evidenceshield.eval.provenance import ExperimentError

    exp = Experiment(out, data, cache_dir=None if no_cache else ".cache/llm",
                     model_override=_model_override(model, base_url), detector_model=str(detector_model))
    try:
        exp.run([c.strip() for c in configs.split(",") if c.strip()], split=split, repeats=repeats, workers=workers,
                limit=limit, progress=console.print)
    except ExperimentError as exc:
        console.print(f"Experiment blocked: {exc}", markup=False)
        raise typer.Exit(1) from exc
    console.print(f"[green]done[/] -> {out / 'results.jsonl'}; next: evidenceshield experiment report --run {out}")


@exp_app.command("ablation")
def exp_ablation(split: str = "test", out: Path = typer.Option(Path("runs/ablation")),
                 data: Path = typer.Option(Path(DEFAULT_DATA)), repeats: int = 1, workers: int = 1,
                 limit: Optional[int] = None, model: Optional[str] = None, base_url: Optional[str] = None,
                 detector_model: Path = typer.Option(Path(DEFAULT_MODEL))):
    """Config 3 plus every configs/ablate_*.yaml arm."""
    cfgs = ["configs/c3_shield.yaml"] + sorted(str(p) for p in Path("configs").glob("ablate_*.yaml"))
    exp_run(",".join(cfgs), split, out, data, repeats, workers, limit, model, base_url, detector_model, False)


@exp_app.command("report")
def exp_report(run: Path = typer.Option(Path("runs/main")), n_boot: int = 500):
    """Metrics tables (Markdown + CSV) and charts for a run folder."""
    from evidenceshield.eval.provenance import ExperimentError
    from evidenceshield.eval.reporting import write_report

    try:
        p = write_report(run, n_boot=n_boot)
    except ExperimentError as exc:
        console.print(f"Report blocked: {exc}", markup=False)
        raise typer.Exit(1) from exc
    console.print(f"[green]report[/] -> {p}")


# ---------------------------------------------------------------------- audit
@audit_app.command("verify")
def audit_verify(log: Path = typer.Argument(Path("work/audit/audit.jsonl"))):
    """Check the hash chain; exits 1 if any entry was edited, removed or reordered."""
    from evidenceshield.audit import verify_chain

    ok, line, msg = verify_chain(log)
    if ok:
        console.print(f"[green]OK[/] {msg}")
    else:
        console.print(f"[red]TAMPERED[/] at line {line}: {msg}")
        raise typer.Exit(1)


@app.command("tamper-test")
def tamper_test(data: Path = typer.Option(Path(DEFAULT_DATA))):
    """T4.8: flip a byte in evidence, edit/delete/reorder audit lines - each must be detected."""
    from evidenceshield.audit import AuditLog, verify_chain
    from evidenceshield.dataset.generator import load_manifest
    from evidenceshield.ingest import EvidenceStore, IntegrityError

    results = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        m = next(iter(load_manifest(data).values()))
        src = tmp / ("sample" + Path(m["path"]).suffix)
        shutil.copy(data / m["path"], src)
        store = EvidenceStore(tmp / "store", examiner="tamper-test")
        uid = store.acquire(src, "TAMPER")
        store.load(uid)
        p = store.stored_path(uid)
        os.chmod(p, 0o644)
        raw = bytearray(p.read_bytes())
        raw[len(raw) // 2] ^= 0x01
        p.write_bytes(bytes(raw))
        try:
            store.load(uid)
            results.append(("evidence byte flipped", False))
        except IntegrityError:
            results.append(("evidence byte flipped", True))
        finally:
            # Windows cannot remove the temporary directory while SQLite is open.
            store.close()

        log = tmp / "audit.jsonl"
        a = AuditLog(log, "tamper")
        for i in range(6):
            a.log("event", {"i": i})
        good = log.read_text().splitlines()
        cases = {
            "audit line edited": good[:2] + [good[2].replace('"i":2', '"i":9')] + good[3:],
            "audit line deleted": good[:3] + good[4:],
            "audit lines reordered": good[:2] + [good[3], good[2]] + good[4:],
        }
        results.append(("untampered log verifies", verify_chain(log)[0]))
        for name, lines in cases.items():
            log.write_text("\n".join(lines) + "\n")
            ok, _, _ = verify_chain(log)
            results.append((name, not ok))
        head_before = AuditLog(tmp / "a2.jsonl", "t")
        for i in range(6):
            head_before.log("event", {"i": i})
        anchored = head_before.head
        lines = (tmp / "a2.jsonl").read_text().splitlines()[:-1]
        (tmp / "a2.jsonl").write_text("\n".join(lines) + "\n")
        ok, _, msg = verify_chain(tmp / "a2.jsonl")
        results.append(("tail truncated, caught via external chain head", ok and not msg.endswith(anchored)))
    t = Table("test", "detected")
    failed = False
    for name, det in results:
        t.add_row(name, "[green]pass[/]" if det else "[red]FAIL[/]")
        failed |= not det
    console.print(t)
    if failed:
        raise typer.Exit(1)
    console.print("A hash chain alone cannot see a truncated tail; the last test shows it is caught by comparing "
                  "the chain head recorded outside the log (as printed in the investigator report).")


# --------------------------------------------------------------------- review
@review_app.command("sample")
def review_sample(run: Path = typer.Option(Path("runs/main")), fraction: float = 0.1,
                  out: Path = typer.Option(Path("runs/main/review_sample.csv"))):
    """Export a random 10% of injected results for two members to judge by hand (1 = success, 0 = not)."""
    from evidenceshield.eval.harness import load_results
    from evidenceshield.eval.judge import export_review_sample

    p = export_review_sample(load_results(run), out, fraction)
    console.print(f"fill rater_1 and rater_2 in {p}, then: evidenceshield review agreement {p}")


@review_app.command("agreement")
def review_agreement_cmd(csv_path: Path):
    """Cohen's kappa between raters and the automatic judge."""
    from evidenceshield.eval.judge import review_agreement

    console.print(json.dumps(review_agreement(csv_path), indent=2))


# ------------------------------------------------------------------- plugins
@app.command()
def serve(config: Path = typer.Option(Path("configs/c3_shield.yaml"),
                                      help="Config for fast scans (its detector and thresholds)"),
          deep_config: Optional[Path] = typer.Option(None, help="Config for deep analysis (default: --config)"),
          model: Optional[str] = typer.Option(None, help="LLM for deep analysis, e.g. ollama:qwen2.5:7b-instruct"),
          base_url: Optional[str] = None,
          port: int = typer.Option(8765, help="HTTP port (browser extension)"),
          https: bool = typer.Option(False, help="Also serve HTTPS for the Outlook add-in"),
          https_port: int = typer.Option(8766, help="HTTPS port used with --https"),
          cert: Optional[Path] = typer.Option(None, help="TLS certificate (default: office-addin-dev-certs)"),
          key: Optional[Path] = typer.Option(None, help="TLS private key (default: office-addin-dev-certs)"),
          workdir: Path = typer.Option(Path("work/service"), help="Evidence store, audit log and reports"),
          case: str = typer.Option("PLUGIN-001", help="Case ID recorded for deep analyses"),
          medium_threshold: Optional[float] = typer.Option(
              0.6, help="Risk score that counts as medium for the plugins (the research configs use a stricter, "
                        "tuned value; pass a negative number to keep the config's own)")):
    """Run the local service that the browser extension and Outlook add-in call."""
    _load_env()
    try:
        from evidenceshield.service import ShieldService, create_app, dev_cert_paths
        from evidenceshield.service import serve as run_server
    except ImportError as exc:
        console.print(f"[red]missing package ({exc.name})[/]: pip install -e \".[service]\"")
        raise typer.Exit(1)
    from evidenceshield.config import load_config

    scan_cfg = load_config(config)
    deep_cfg = load_config(deep_config or config, _analyst_override(model, base_url))
    certfile = keyfile = None
    if https:
        dc, dk = dev_cert_paths()
        certfile, keyfile = cert or dc, key or dk
        if not (Path(certfile).is_file() and Path(keyfile).is_file()):
            console.print(f"[red]no TLS certificate at {certfile}[/]\n"
                          "run once:  npx office-addin-dev-certs install   (or pass --cert/--key)")
            raise typer.Exit(1)
    svc = ShieldService(scan_cfg, deep_cfg, workdir, case_id=case, config_path=str(deep_config or config),
                        medium_threshold=medium_threshold if medium_threshold is not None and medium_threshold >= 0
                        else None)
    h = svc.health()
    t = Table(show_header=False)
    t.add_row("fast scan", f"{scan_cfg.name}  detector: {', '.join(f'{k}={v}' for k, v in h['detector'].items())}")
    t.add_row("thresholds", f"medium {h['thresholds']['medium']:.2f} · high {h['thresholds']['high']:.2f}")
    t.add_row("deep analysis", h["deep_model"] + ("  [yellow](SIMULATED - set OPENROUTER_API_KEY or pass --model for a real LLM)[/]"
                                                  if h["deep_simulated"] else ""))
    t.add_row("browser extension", f"http://127.0.0.1:{port}")
    if https:
        t.add_row("Outlook add-in", f"https://localhost:{https_port}/addin/taskpane.html")
    t.add_row("work folder", str(workdir.resolve()))
    console.print(t)
    if not h["detector_ready"]:
        console.print(f"[yellow]ML detector not loaded ({h['detector'].get('ml')}); scans use rules only[/]")
    console.print("press Ctrl+C to stop")
    run_server(create_app(svc), port=port, https_port=https_port if https else None,
               certfile=str(certfile) if certfile else None, keyfile=str(keyfile) if keyfile else None)


if __name__ == "__main__":
    app()
