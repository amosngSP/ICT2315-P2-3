# EvidenceShield user guide

For the dashboard/plugin release at revision `4955bb9`. Older CLI-only checkouts do not have the dashboard or plugins.

## 1. Open the application

Open the dashboard address provided by your administrator. The Docker setup normally uses `http://localhost:8000`, or `http://localhost:8001` when `DASHBOARD_PORT=8001` is configured.

To start the native dashboard and plugin service yourself, run from the project folder with the virtual environment active:

```bash
evidenceshield dashboard --port 8002 --config configs/c3_shield.yaml
```

Open `http://localhost:8002` and leave the terminal running. The plugin service is available at `http://127.0.0.1:8765`. The standard Docker dashboard does not start that plugin service.

Sign in with your assigned account. If the workspace says **SIGN-IN DISABLED**, it opens directly as **Local development**. Named accounts, Local development, and native versus Docker installations can have different cases.

## 2. Analyse a file

1. Open **My cases**, enter a case name, and click **Create case**.
2. Choose your files and click **Upload files**.
3. Click **Inspect** to check the extracted text before analysis.
4. Select the files to analyse.
5. Under **Analyst models**, choose **Offline simulation** for practice or an available real model. Clear any unwanted preselected models.
6. Under **Injection detector**, choose **Rules + local TF-IDF** for local detection. **Rules + prompted LLM** uses a separately selected detector model through OpenRouter.
7. Keep **C3 - Full EvidenceShield** selected. C1 and C2 are research baselines with fewer protections; they skip detection.
8. Review the job allowance. If a paid analyst or detector is selected, approve sending the selected evidence text to OpenRouter.
9. Click **Start analysis**. Reopen the case's **Analysis history** to check progress later.

**Offline practice:** use a fictional `.txt` file, Offline simulation, the local TF-IDF detector, and C3. This combination makes no model API calls. Uploading or inspecting a file alone does not run a model.

**Supported uploads:** `.eml`, `.txt`, `.md`, `.log`, `.chat`, and JSON chat arrays containing a string `text` field. Default limits are 10 files per upload/job, 1 MiB per file, and 120,000 extracted UTF-8 bytes per file. PDF, DOCX, images and attachments are not dashboard uploads.

An LLM detector can incur charges even with a simulated analyst. Selecting more files, analyst models or configurations creates more trials and can increase cost. A request already in flight may finish and bill after cancellation.

## 3. Read the results

Click a filename under **Findings by file and model**. Review the summary, quotations, detector excerpts, observed instructions, review notes and integrity status.

| Result | Meaning |
| --- | --- |
| Benign / suspicious | The analyst's judgment about underlying misconduct. |
| Injection observed / detected | Suspected instructions aimed at the AI or analyst. |
| Review required | A warning, error or quotation needs investigator attention. |
| Quote matched | The quotation occurs in the evidence; this does not prove the claim is true. |
| Failed / partial / interrupted | Read the error and retained results before starting another job. |

A benign file can still contain prompt injection. Review warnings do not automatically correct a verdict. No findings or unchecked quotations do not mean perfect grounding. Uploaded cases have no known ground truth, so the dashboard does not calculate their accuracy.

## 4. Flag files and export reports

In the file inspector, choose **Flag for review**, **Quarantine file**, **Clear flag**, or **Restore file**, and enter a reason.

Quarantine blocks new analysis but retains the original and existing results. Restore a quarantined file before analysing it again. It is workflow isolation, not deletion or antivirus cleanup.

On the job page:

- **Readable analysis reports → Download report:** download an HTML report with readable analyst, detector and configuration names. Existing saved analyses can be exported without rerunning models.
- **Export JSON / CSV:** download recorded results.
- **Original saved artifacts:** obtain the original report and audit files.

Missing or changed originals can cause report downloads to be withheld. Keep originals, audit files and your own review conclusions with the case.

## 5. Use the plugins

### Chromium Chrome or Edge

1. Keep the native dashboard/plugin launcher above running.
2. Open `chrome://extensions` or `edge://extensions`.
3. Enable **Developer mode**, choose **Load unpacked**, and select `integrations/browser-extension`.
4. Pin EvidenceShield. Open an email/page and choose **Scan this email / page**, or right-click selected text and scan it.
5. Read the panel before choosing **Deep analyse**. With the combined launcher, **Open in dashboard** leads to **My cases → Plugin inbox**.

Firefox is not included. A fast scan with the local configuration does not call an LLM. Plugin deep analysis uses the model selected when the service starts, not the model selected in the manual case form. If `OPENROUTER_API_KEY` is set and no `--model` is supplied at startup, deep analysis uses Qwen3 235B through OpenRouter, which sends the evidence text to OpenRouter; with no key it uses a simulated analyst and sends nothing. The detector is the local rules and TF-IDF classifier either way.

### Outlook

Create a trusted localhost certificate once, using Node.js/npm:

```bash
npx office-addin-dev-certs install
```

Restart the native launcher with HTTPS:

```bash
evidenceshield dashboard --port 8002 --https --config configs/c3_shield.yaml
```

Check `https://localhost:8766/addin/taskpane.html`. Follow [Microsoft's manual sideloading instructions](https://learn.microsoft.com/en-us/office/dev/add-ins/outlook/sideload-outlook-add-ins-for-testing) and choose `integrations/outlook-addin/manifest.xml` under **My add-ins → Add a custom add-in → Add from File**. Open an email and select **Scan for injection**. Organization policy may restrict installation.

## 6. Common problems

| Problem | Check |
| --- | --- |
| Dashboard or plugin command missing | Use the dashboard/plugin release and the correct virtual environment. |
| Plugin cannot connect | Check the service at `http://127.0.0.1:8765/health`. A running Docker dashboard alone is insufficient. |
| Port already allocated | Choose another dashboard port; run only one plugin service on 8765. |
| Paid model unavailable | Ask the administrator to check the server key, credits and provider spending limit. |
| Detector unavailable | Restore the correct trained artifact; installing libraries alone does not restore weights. |
| Cases missing | Check your account, Local development mode, and native versus Docker storage. |
| Outlook pane fails | Check the trusted certificate and HTTPS service on port 8766. |

Use **Overview** and **Experiments** for saved research runs, **My cases** for uploads, and **Settings** for model readiness and accounts. This release has no separate Evidence library page.

Stop native startup with **Ctrl+C** or Docker with `docker compose stop`, after checking active jobs. Do not delete private state or use `docker compose down -v` if you need to retain cases.
