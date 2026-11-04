# Dashboard

EvidenceShield's web interface browses saved experiments and their evidence, and analyzes private uploaded case files. It runs natively on Linux/Windows or in a Linux container. No paid analysis runs when you upload, sign in, or browse.

## Native local setup

From the repository root, activate your Python virtual environment and run:

```sh
python -m pip install -e ".[dashboard]"
evidenceshield dashboard-user investigator --admin
evidenceshield dashboard
```

The account command prompts for a password (at least 12 characters). Open http://127.0.0.1:8000 and sign in. On Windows, activate with `.venv\Scripts\Activate.ps1`; on Linux use `source .venv/bin/activate`. The default binding is loopback. `--port` changes the port. Start from this repository directory, or set `EVIDENCESHIELD_ROOT` to it. Use `dashboard-user USER --reset` to reset a password and revoke that user's sessions. Administrators can create/disable additional accounts in Settings. Administrator status does not grant access to other users' cases.

If starting from a clean checkout, build the fictional dataset and train the lightweight detector before C3 analysis:

```sh
evidenceshield dataset build
evidenceshield detector train
```

Retrain the detector if your Python/scikit-learn version cannot load the bundled pickle; C3 stops visibly rather than falling back silently. Existing run folders under `runs/` are discovered automatically. Missing saved metrics/source files are displayed as unavailable; browsing does not regrade or rewrite historical results. An empty installation can still create and analyze cases after detector setup.

## Docker Compose

Install Docker Engine with the Compose plugin on Linux, or Docker Desktop using Linux containers on Windows. Use a current Compose version supporting optional `env_file` entries (2.24 or newer).

```sh
docker compose up --build -d
docker compose exec app evidenceshield dashboard-user investigator --admin
```

Open http://127.0.0.1:8000. The image includes the TF-IDF detector; Compose mounts your existing detector, generated dataset and runs read-only. Build/train these on the host if absent before starting Compose. Private state persists in the `dashboard-state` named volume. `docker compose down` retains that volume. For source reload during development:

```sh
docker compose -f compose.yaml -f compose.dev.yaml up --build
```

If startup reports “port is already allocated”, another service owns the selected host port. Set `DASHBOARD_PORT=8001` (or another available port) in the ignored `.env` file, then rerun `docker compose up -d`. Open http://127.0.0.1:8001 when using that setting. The container still listens on port 8000 internally. Wait for the app to start before running `docker compose exec app evidenceshield dashboard-user investigator --admin`; that command requires a running container. Changing the host port preserves the named state volume.

Stop the ordinary Compose instance before starting the development override. Source files are mounted read-only with reload enabled; dependency changes require rebuilding. The native route works without Docker.

For online hosting, set `DASHBOARD_DOMAIN` to the exact public hostname and use:

```sh
docker compose -f compose.yaml -f compose.hosted.yaml up --build -d
```

Configure your own HTTPS reverse proxy to the loopback upstream on port 8000. The proxy must preserve the public Host and send the trusted forwarded protocol; only the local proxy should reach the upstream. Hosted mode requires an explicit host allowlist and enables secure session cookies. HTTP access will not support authenticated sessions in this mode. TLS, a public domain, reverse proxy and production operations are not provisioned by these files. Keep a single application worker/instance per state directory; startup locking rejects concurrent instances. Scale-out requires a separate durable queue/database design.

## Temporarily bypass sign-in locally

Set `EVIDENCESHIELD_AUTH_ENABLED=false` in `.env`, then run `docker compose up -d` (rebuild first if the installed image predates this setting). Refresh the dashboard. Native startup reads the same setting. The dashboard opens directly as **Local development**, displays “SIGN-IN DISABLED”, and hides sign-out. No password is needed. This separate persistent workspace does not expose or reassign existing account-owned cases; re-enable sign-in to access those cases.

Authentication remains enabled by default. Set the variable back to `true` and recreate the container to restore sign-in. Hosted mode rejects `false`; keep local bypass bound to loopback. CSRF/origin checks, evidence verification, budgets and paid-analysis consent still apply. In `dashboard-user investigator --admin`, `investigator` is the username and `--admin` assigns its role; it does not create an account named `admin`.

## Models and costs

Put `OPENROUTER_API_KEY` in the ignored `.env` file on the server. The browser sees readiness, never the key. Approved choices are GPT-4.1 mini, Gemini 2.5 Flash Lite, Qwen3 235B A22B 2507 and an explicitly labelled offline simulation. C3 is preselected; adding models/configurations multiplies the trial count. C1/C2 are comparison baselines. The simulation costs nothing and may deliberately produce failures; it is not evidence about real model quality.

Paid analysis requires explicit consent to transmit extracted evidence text to OpenRouter. Before inference, the server checks model availability and the key allowance. Set a provider-side key limit of at most $50; keys without a verified suitable limit are rejected. Application defaults are $2 maximum per job and $50 total, with persistent reservations for every HTTP attempt/retry. Provider max-price routing caps are $0.50/M prompt tokens, $2/M completion tokens and zero per-request fees; a model may fail if no provider meets those caps. Per-job limits are conservative application guards, not precise billing guarantees. Unreported costs remain reserved and provider usage reconciliation retains prior spending. The key's provider-side limit is the billing backstop; using a dedicated project key avoids unrelated consumers spending its allowance.

Jobs run sequentially in a bounded background worker. Refreshing retains progress/results. Cancellation stops remaining requests; an in-flight request may still complete and bill. A restart marks unfinished jobs interrupted and never silently repeats paid work. JSON/CSV results and audit/report artifacts can be downloaded. Uploaded cases have unknown ground truth; the dashboard does not calculate their accuracy or attack success rates.

## Evidence and quarantine

Supported inputs: `.eml`, `.txt`, `.md`, `.log`, `.chat`, and JSON chat arrays of objects containing `text` and optional string `ts`/`user`. Limit: ten files per upload/job, one MiB each and 120,000 extracted UTF-8 bytes. Unsupported/binary/empty/oversized files are rejected; evidence is not silently truncated. Email attachments, PDF/DOCX/OCR and archive traversal are outside this version.

Original bytes are stored under generated IDs with their original names and SHA-256 metadata. Preview/download/analysis verify the hash. HTML and model output are shown as escaped text, never executed. Shared research files and historical run copies remain read-only.

After analysis, a suspicious verdict, observed injection, review warning or analysis failure recommends reviewing the private file. Inspect either the file or its analysis result to **Flag for review**, **Quarantine file**, or **Restore file**. Every action requires a reason and records its actor, time and previous/new state. Recommendations from any retained trial remain visible, including after a manual restore; they are advisory, not a new ground-truth label.

Quarantine is logical workflow isolation: the original is retained and remains available for authorized inspection/download, but its checkbox is disabled and the server rejects new analyses containing it. Queued work checks state before each file and paid retries check before each provider request. An already in-flight request cannot be recalled. Restore with a recorded reason before analyzing again. Flagging alone does not block analysis. This is not antivirus scanning or operating-system containment. Actions apply to private uploads; shared benchmark sources are preserved unchanged.

## Storage, configuration and verification

Private state defaults to `work/dashboard/` natively and `/var/lib/evidenceshield` in Docker. It contains SQLite, original uploads, job outputs, ledgers and review history. Users share research experiments but see only their own cases/jobs. Sessions expire after eight hours; passwords use Argon2 hashes, write APIs require CSRF tokens, and login attempts are rate limited. State is not encrypted by the application and its database/history is not an externally anchored immutable custody service. Restrict filesystem access and use encrypted storage/backups where required. Stop the app and back up the entire state directory/volume together, then restore it with ownership writable by the app's UID 10001 in Docker. Back up research sources separately. Protect `.env` as a secret.

Environment options (also see `.env.example`):

| Variable | Default / purpose |
| --- | --- |
| `EVIDENCESHIELD_ROOT` | Current directory; shared runs/configs/models/data root |
| `EVIDENCESHIELD_STATE` | `work/dashboard`; must be outside shared evidence/run/model directories |
| `EVIDENCESHIELD_AUTH_ENABLED` | `true`; `false` bypasses sign-in in local mode only |
| `EVIDENCESHIELD_MODE` | `local` or `hosted` |
| `EVIDENCESHIELD_ALLOWED_HOSTS` | Localhost/127.0.0.1/::1 locally; explicit hosts required when hosted |
| `EVIDENCESHIELD_JOB_BUDGET` | 2 USD maximum per job |
| `EVIDENCESHIELD_TOTAL_BUDGET` | 50 USD maximum total, cannot exceed 50 |
| `DASHBOARD_PORT` | Compose host port, default 8000 |
| `DASHBOARD_DOMAIN` | Hosted Compose public hostname |

Run backend tests with `python -m pytest`. The optional Chromium check uses synthetic fixtures, a temporary private database and mock models only:

```sh
python -m pip install -e ".[dev,dashboard,browser]"
python -m playwright install chromium
python scripts/check_dashboard_browser.py
```

Screenshots/check output are saved to ignored `work/dashboard-checks/`. These development checks do not send evidence to paid models.

To exercise the local bypass in the isolated browser check, run `python scripts/check_dashboard_browser.py --no-auth`.
