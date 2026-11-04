# EvidenceShield dashboard — implementation plan

Status: approved by the user's ‘Ok go aheaed’; implemented and verified; container runtime verification recorded in CODEX.md. See dashboard.md for operations and CODEX.md for verification evidence.

## Confirmed requirements

- Support both local development on Linux/Windows and an online hosted interface.
- Browse the existing experiment results and their evidence files.
- Upload and analyse the existing supported formats: EML, TXT, MD, LOG, CHAT and the supported JSON chat structure.
- Default analysis to C3, with a model picker and optional model/config comparisons.
- Reuse the existing forensic pipeline, detector, output schema, verification, audit and reporting.
- Document decisions, limitations, changes and verification in CODEX.md.

Adopted recommended defaults following approval: administrator-created username/password accounts, shared research results and owner-private uploaded cases. User subsequently requested flag/quarantine support after dashboard implementation; implemented as a second phase with original preservation, owner controls and persistent reason/action history.

## User experience

Visual direction: an investigator console with a dark navigation rail, light evidence workspace, restrained teal accents and amber review warnings. Clear tables, line-numbered evidence, generous reading space, accessible contrast and keyboard controls. Misconduct, injection, review and analysis failure have separate labels/icons; meaning never depends on color alone. The interface adapts to smaller screens.

Navigation:

1. **Overview** — select an experiment and see its scope, model/config groups, verdict quality, attack results, quote coverage, failures, latency and recorded costs. Plain-language help explains metrics and denominators.
2. **Experiments** — browse existing run folders; filter by model, config, split, status and real/simulated execution. Inspect results, charts, grader versions, saved settings and reports. Compare compatible groups without merging different protocols or policy revisions.
3. **Evidence** — search the generated evidence catalogue and evidence associated with a selected run. Preview source/extracted text, clean/injected relationships, hashes and file metadata. Open an evidence item beside findings, quotes, detector spans, observed instructions, failures and review notes.
4. **Analyze files / Cases** — create a named case, upload one or several supported files, review their previews, choose a model and use C3 by default. Optional comparison selects approved models and C1/C2/C3 explicitly, with cost/call implications shown before submission. Show queued/running/completed/partial/failed/interrupted jobs, per-file progress and retained results.
5. **Settings / Administration** — model readiness, server-side key presence, analysis/spending limits, and user management subject to the selected authentication design. Credentials are never returned to the browser or written into public artifacts.

No PDF/DOCX/OCR, mail archive/attachment traversal, arbitrary public registration, full experiment/ablation launching, model training, remote model downloads, or live deployment is included in the first version. Existing ablation/adaptive results remain viewable.

## Architecture

- Python FastAPI application with Jinja templates, locally served CSS and lightweight browser JavaScript. Reuse Jinja/Pydantic already present in the project. No Node.js requirement for development or runtime; Node/npm are absent in the current environment.
- Optional dashboard dependencies keep the existing CLI usable independently. Package templates/static assets with the Python application.
- A command such as `evidenceshield dashboard` starts the local interface on loopback. Hosted mode uses the same application with explicit configuration, mandatory authentication, HTTPS at the reverse proxy, allowed-host/session settings and persistent storage.
- First hosted target is one application instance with durable SQLite metadata and a persistent case/artifact directory. Provide a container/deployment configuration and environment example. Horizontal scaling, external object storage and institutional SSO are not assumed; adapt if the user selects SSO.
- Approved container packaging: ship a Dockerfile and Docker Compose configuration for a consistent application environment, development source mounts/reload, and hosted operation without reload. Keep native Python startup supported for local debugging. The initial app/background-worker/SQLite design does not require Kubernetes or separate database/queue services. Mount existing experiment/evidence/model artifacts read-only and keep mutable accounts/jobs/uploads/audits/results in persistent storage with documented backup/restore. Supply secrets at runtime, never bake `.env` or confidential case data into the image. Pin/test the application/dependency versions. Containerization does not freeze remote model weights, replace access controls, provide forensic write-blocking, or make evidence storage intrinsically tamper-proof.
- A bounded background worker runs analyses through PipelineContext/run_item. Browser requests remain responsive; refresh/browser closure does not discard jobs. Persist job state and mark in-progress jobs interrupted after a server restart; never silently repeat paid inference.
- Stored metadata covers accounts/sessions, cases, uploads, jobs, run settings, per-file results and spending reservations. Use generated identifiers and separate per-case work/cache/audit directories. Experimental benchmark folders remain a separate read-only catalogue.
- Extract reusable request-level budget/usage recording from the pilot approach rather than monkeypatching global pipeline classes in web workers. Capture retries, provider/generation identifiers, reported costs and uncertain reservations. Preserve backward compatibility for existing CLI/model adapters.

## Evidence and result correctness

- Existing result/protocol/audit files and detector weights must remain unchanged when browsing. Do not regenerate reports, regrade or start inference just because a page loads.
- Show saved report/grading provenance and distinguish recorded from derived/current labels when applicable. Legacy/incomplete runs, unavailable costs, missing C1 references and unscored quotes remain explicitly unavailable, not zero or 100%.
- Real models, simulation, selected development pilots and held-out/adaptive datasets are visibly distinguished. All aggregates retain run/model/config identity. Incompatible experiments are never silently pooled into a success-rate card.
- Resolve previews against the selected run's preserved evidence when available. Dataset fallbacks require matching hashes; a changed/missing source is shown as unavailable instead of displaying unrelated current bytes.
- Uploaded material has no assumed ground truth. Show the model's verdict, injection findings, quote checks, review flags and operational status; do not invent accuracy/ASR or correctness badges for unknown real evidence.
- Preserve uploaded originals and extraction provenance. Render untrusted evidence, filenames and model outputs as escaped text; email HTML and Markdown are not executed as active content.

## Uploads, accounts and spending

- Validate supported suffixes/content, JSON chat structure, filenames and configurable size/count limits. Reject unsupported or oversized analysis inputs with an explanation; never silently truncate evidence. No archive extraction in version one.
- File download/preview routes resolve managed IDs inside approved roots and apply the chosen ownership/access policy. Never accept arbitrary filesystem paths. Protect web mutations/session handling, and test hostile HTML/script content and cross-user access.
- A user explicitly clicks Analyze after seeing model/config selections and that extracted text will be sent to the configured provider. Uploading or previewing a file does not trigger inference.
- API keys stay in server environment/configuration. Hosted users choose from administrator-approved model/config options; they cannot supply arbitrary endpoints or read server secrets.
- Keep the existing $50 total API allowance/provider key limit in scope, reconciling current provider usage rather than resetting the budget when the dashboard starts. Add configurable per-job limits and a persistent reservation ledger; preserve uncertain costs after failures. Do not claim that estimated token reservations are a certified billing bound.
- Cancellation stops queued/remaining work, retains completed results and explains any already in-flight provider request. Missing credentials, detector artifacts, invalid configurations or permanent provider errors are surfaced before further paid work.

## Planned implementation sequence

1. Approval received; adopt the recommended account/privacy defaults.
2. Add the application structure, configuration, account/session/storage foundation and local startup command.
3. Implement the read-only experiment/evidence catalogue and responsive browsing/detail pages using actual repository artifacts.
4. Add managed uploads, cases, background analysis, model/config comparisons and durable spend controls through the existing pipeline.
5. Add exports, job/error/review handling, settings and hosted configuration.
6. Run backend and browser verification, update Linux/Windows CI/setup instructions, and document exact commands and remaining platform limitations in CODEX.md/README.

## Acceptance checks

- All existing runs, including legacy/mock/provider-error runs, can be browsed with truthful labels; reading them leaves original artifact hashes unchanged.
- A selected evidence file displays the correct original/derived content and associated findings, quotes, verdict, injection status, review reasons and provenance.
- Supported single/multiple uploads can be analysed with the explicit offline simulation without network/API charges; progress and results survive browser refresh. Unsupported files and malformed chat JSON have clear errors.
- C3 is the default; selected comparison arms retain their distinct settings and outputs. Unknown uploaded evidence never receives fabricated benchmark accuracy.
- Account/session/ownership behavior matches the user's chosen policy, including preview, downloads, job polling and exports. Server credentials and files outside managed roots remain inaccessible.
- Budget reservations are atomic, survive restarts, count retries/uncertain failures and prevent new requests after a limit or permanent error. Tests use mocked providers; no paid calls are made automatically during development.
- Browser tests cover navigating existing results, evidence preview, upload-to-offline-analysis, comparison, failure/review displays and exports; include responsive/keyboard checks and safe handling of hostile evidence strings.
- Existing project tests continue to pass. New checks target meaningful integration, persistence and access boundaries. Provide reproducible local Linux/Windows instructions and hosted/container setup; report native-platform/deployment verification honestly.

No deployment, external account configuration, credential changes or dashboard implementation has been performed while preparing this plan.
