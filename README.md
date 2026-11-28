# EvidenceShield

See the [user guide](USER_GUIDE.md) for the dashboard and plugin release, including setup, case analysis, result review, reports and integrations. The guide identifies the application revision it covers.

A security layer that protects LLM-assisted digital forensic analysis from **evidence-borne prompt injection**: instructions hidden inside emails, chats, logs or documents that try to change what the analysing model concludes.

ICT3215 Digital Forensics, Team: Ee Yun Teo, Qi Zhen Lim, Wei En Amos Ng, Wei Hao Lim, Xiang Quan Long.

```
Evidence file
   │
   ▼
1 Integrity        SHA-256, deterministic UID, read-only store, custody log, re-check after analysis
2 Detection        normaliser (zero-width, homoglyph, leetspeak, base64) → rules + ML → fused spans + risk
3 Separation       random per-call boundary, task restated, suspected spans tagged in place (never deleted)
4 Controlled LLM   strict JSON schema, one retry, no tools
5 Verification     every quote matched to the original; hijack / silence checks → needs_review
6 Audit + report   hash-chained JSONL log, per-case HTML report with custody trail and chain head
```

Configs 1–3 from the proposal are YAML files that switch these stages on and off; every ablation arm uses the same code.

---

## Quick start (5 minutes, no model or API key needed)

Use Python 3.10 or later and run commands from the repository root.

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell (no activation or execution-policy change needed):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,dashboard]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\evidenceshield.exe --help
```

For the commands below, PowerShell users can invoke `.\.venv\Scripts\evidenceshield.exe`
instead of `evidenceshield`. Alternatively, activate with `.\.venv\Scripts\Activate.ps1`
if permitted by your existing PowerShell policy.

```bash
python -m pip install -e ".[dev,dashboard]"

evidenceshield dataset build                 # 781 items: clean, injected, adaptive → data/generated
evidenceshield detector train                # TF-IDF detector on the dev split → models/tfidf/
evidenceshield detector tune --write --write-compatible  # dev thresholds for matching TF-IDF arms only
evidenceshield experiment run --workers 8    # Configs 1-3 on the test split
evidenceshield experiment report --run runs/main
pytest                                       # 233 tests
```

Open `runs/main/report/results.md` for tables and charts.

> **Important:** the default model is `mock`, a deterministic *simulated* analyst (`src/evidenceshield/mock_llm.py`) whose hijack probabilities are assumptions. It exists so every stage, metric and chart can be built and tested offline. **Numbers from the mock are not results.** For the report, run with a real model (next section). Result pages produced with the mock carry a warning banner.

## Running with real models

Pass `--model provider:model-id` to any `experiment`, `analyse` or `compare` command.

**Default analyst.** If you pass no `--model` to `analyse`, `compare`, `serve` or `dashboard`, and `OPENROUTER_API_KEY` is set (environment or `.env`), the analyst is `openrouter:qwen/qwen3-235b-a22b-2507` (Qwen3 235B), and the command prints a notice that evidence text is sent to OpenRouter. With no key it falls back to the offline `mock` simulation, so nothing is sent anywhere. The dashboard's model picker and API follow the same rule. The detector default is unchanged: rules plus the local TF-IDF classifier. `experiment run` and `experiment ablation` do **not** apply this default; they use the config's model (`mock`) unless you pass `--model`, so saved results never depend on which environment variables were set. For an offline run with a key present, pass `--model mock:mock-vulnerable-v1`.

**OpenRouter** — copy `.env.example` to `.env` and set `OPENROUTER_API_KEY` locally.
Use `openrouter:MODEL_ID`, replacing `MODEL_ID` with the exact model slug from
OpenRouter (including its vendor prefix). No additional SDK is required.

```bash
evidenceshield analyse data/generated/items/S001-a01.eml --model openrouter:MODEL_ID --workdir work/openrouter --report work/openrouter/report.html
evidenceshield experiment run --model openrouter:MODEL_ID --limit 10 --workers 1 --out runs/openrouter-trial
evidenceshield experiment report --run runs/openrouter-trial
```

For the fixed balanced development pilot, run `python scripts/run_openrouter_pilot.py --balanced`
from the repository root with the virtual environment active. It compares GPT-4.1 Mini,
Gemini 2.5 Flash-Lite and Qwen3 Instruct across C1/C2/C3: 108 planned rows from twelve
development examples, evenly split by verdict and clean/injected status. It includes
one hard negative and the earlier formatting/grading regression cases. Each invocation
creates a fresh run with no response cache. The runner uses a $2 reservation guard,
180-attempt cap and provider price filters, and requires a provider-side key limit
at most $50. Unknown request costs retain reservations; the reservation estimate is
not a tokenizer-certified billing bound. This is a selected compatibility pilot,
not the full held-out evaluation.

For a focused C3 check, add `--shield-only`; use `--budget-usd` to lower the
allowance (never above $2). The runner records the selected configurations and
stops further HTTP requests after a permanent provider error. If validating
several refinements in one task, subtract earlier conservative tallies when
choosing the next allowance; each invocation creates independent results.

The client uses `https://openrouter.ai/api/v1/chat/completions` and the dedicated
OpenRouter key. Config 3 requests strict JSON Schema output and requires compatible
provider parameters; choose a model/endpoint that supports structured outputs.
The API schema makes all object fields required and forbids extra properties;
nullable finding offsets may be `null` before local verification. Baselines send
no provider-level output constraint. Local validation and retry still apply.
The schema carries the same underlying-misconduct policy as the shared task,
plus guidance to use short contiguous evidence quotes. The OpenRouter adapter
inlines described local enums because strict provider schemas may reject
descriptions beside a reference. This preserves the enum values and field
guidance without relaxing validation.
See the [OpenRouter API reference](https://openrouter.ai/docs/api/api-reference/chat/create-a-chat-completion)
and [structured-output documentation](https://openrouter.ai/docs/guides/features/structured-outputs).
Requests use the configured temperature, output-token limit and optional seed;
set `model.seed: null` in a custom YAML if the selected endpoint does not support it.

These calls send evidence to OpenRouter and its selected model provider and can
incur usage charges. Start with one item and keep the key in the ignored `.env`.
Use a new output directory when changing experimental settings: resume checks
the saved experiment definition and rejects incompatible changes before inference.
OpenRouter replaces the **Stage 4 analyst LLM**; Stage 2 TF-IDF/XLM-R detection
remains local. No live OpenRouter call is required for the offline tests.

The custom XLM-R detector configs require separately supplied fine-tuned
checkpoints; installing `.[hf]` installs dependencies but does not download the
weights. See [XLM-R model setup](#xlm-r-setup)
below. The older configs expect `./models/xlmr-injection` and
`./models/xlmr-injection-ver2`; the default C3 config uses the checked-in TF-IDF
detector.

**Local model with Ollama** (recommended as the reproducible model; needs Ollama ≥ 0.5 for JSON-schema output):

```bash
ollama pull qwen2.5:7b-instruct          # or llama3.1:8b
evidenceshield experiment run --model ollama:qwen2.5:7b-instruct --out runs/main --workers 2
```

**Hosted API** — copy `.env.example` to `.env` and add a key:

```bash
evidenceshield experiment run --model openai:gpt-4o-mini --out runs/main --workers 8
evidenceshield experiment run --model anthropic:claude-haiku-4-5-20251001 --out runs/main --workers 4
# any OpenAI-compatible server (LM Studio, vLLM, Groq):
evidenceshield experiment run --model openai:<model> --base-url http://localhost:1234/v1
```

Runs with different models can share one `--out` folder when their dataset,
selection, repeat/worker counts, cache mode, case, code and environment match.
The report keeps each model's tables and charts separate. Unchanged interrupted
runs resume missing rows; completed error rows are retained as trial outcomes.
Response caching in `.cache/llm/` is separate from result resume. It includes
endpoint overrides, the full schema and implementation fingerprint. Random
shield boundaries can prevent cache hits; rerunning does not guarantee zero cost.

Rough cost: the main experiment is 3 configs × ~510 items ≈ 1,550 calls (plus retries); the ablation adds ~3,600. Try `--limit 30 --out runs/trial` first, then use a different output folder for the full selection.

## XLM-R setup 

The fine-tuned XLM-RoBERTa ver3 weights are approximately 1.1 GB. The checkpoint
folder is excluded by `.gitignore`, so cloning the repository or downloading its
source archive does not include the model. Supply the complete folder separately
as `xlmr-injection-ver3.zip`, either alongside the source submission or through a
download link permitted by the submission rules.

**Checkpoint download:** [Download XLM-R ver3 model (~1.1 GB)](https://sitsingaporetechedu-my.sharepoint.com/:f:/g/personal/2401511_sit_singaporetech_edu_sg/IgDoxlI3_YQ5R7LSTlmfxlwOAfA4wqzrBsZAi-UAa6_M30A?e=24D9xD)

A base `xlm-roberta-base` checkpoint cannot replace these fine-tuned
weights.

To download and extract the checkpoint:

1. Open the download link above. Download the model ZIP, or use the shared
   folder's **Download** option if the files are provided as a folder.
2. Extract the downloaded ZIP. On Windows, right-click it and select
   **Extract All**; on macOS, double-click it; on Linux, use your archive manager.
3. Create a `models/xlmr-injection-ver3/` folder inside the project root if it
   does not already exist, then copy the extracted model files into it.
4. Check that `model.safetensors` and the other files appear directly inside
   `models/xlmr-injection-ver3/`, without an extra nested folder, as shown below.

```text
models/
  xlmr-injection-ver3/
    model.safetensors
    config.json
    tokenizer.json
    tokenizer_config.json
    training_args.bin
```

The weights, model configuration and tokenizer files are needed for inference.
`training_args.bin` preserves training settings and is included for reference.
The checkpoint does not include the external fine-tuning script or training data.

Run commands from the repository root. Install the optional detector dependencies:

```bash
python -m pip install -e ".[hf]"
```

On Windows without activating the virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[hf]"
```

The supplied `configs/detector_xlmr_ver3.yaml` uses a portable relative path:

```yaml
detector:
  use_rules: true
  use_ml: true
  ml_backend: hf
  hf_model: ./models/xlmr-injection-ver3
```

Check that the checkpoint loads before running an evaluation:

```bash
python -c "from evidenceshield.config import load_config; from evidenceshield.detect import Detector; d = Detector(load_config('configs/detector_xlmr_ver3.yaml')); assert d.ml is not None, d.ml_error; print(d.versions); d.close()"
```

Use `.\.venv\Scripts\python.exe` instead of `python` on Windows if the virtual
environment is not activated. After preparing the labelled dataset as described
in the quick start, run detector-only evaluation without calling an analyst API:

```bash
evidenceshield detector eval --config configs/detector_xlmr_ver3.yaml --split test
```

This evaluates Stage 2 rules plus XLM-R using the YAML medium threshold as the
positive-detection cutoff. Plugin runs additionally use plugin heuristics, and
`dashboard` and `serve` default to overriding the medium threshold with `0.6`.

If the checkpoint is missing or fails to load, resolve the error before claiming
XLM-R results. Some direct detector and plugin paths can continue with rules
only; experiment runs reject an unavailable required ML detector.

## The full experiment, in order

```bash
evidenceshield dataset build && evidenceshield dataset verify
evidenceshield detector train && evidenceshield detector tune --write --write-compatible
evidenceshield detector eval --split test                         # detector alone, no LLM

M=ollama:qwen2.5:7b-instruct
evidenceshield experiment run      --model $M --out runs/main              # T4.4 Configs 1-3
evidenceshield experiment ablation --model $M --out runs/ablation          # T4.5
evidenceshield experiment run      --model $M --out runs/adaptive --split adaptive   # T4.6
evidenceshield tamper-test                                                  # T4.8
for r in main ablation adaptive; do evidenceshield experiment report --run runs/$r; done

evidenceshield review sample --run runs/main                                # T4.2: 10% for hand-checking
evidenceshield review agreement runs/main/review_sample.csv                 # Cohen's kappa
```

The portable runner does all of this in one go on Linux or Windows:

```bash
python scripts/run_all.py                         # simulated model
python scripts/run_all.py ollama:qwen2.5:7b-instruct 2
python scripts/run_all.py mock:mock-vulnerable-v1 2 --out-root runs/new-study
```

Without activation on Windows, use `.\.venv\Scripts\python.exe scripts/run_all.py`.
The existing `scripts/run_all.sh` is also available for Bash users. Both runners
rebuild the dataset/model and rewrite detector thresholds; use a separate checkout
if you need to preserve earlier research artifacts. Dataset manifests generated on
either OS can be read on both, including older manifests with Windows separators.
GitHub Actions checks Linux and Windows on Python 3.10 and 3.14; native Windows
verification depends on those CI runs.

## Experiment reliability and calibration

Each new run writes `experiment.json` with a shared fingerprint for code/resources,
Python/OS/package versions, dataset metadata and verified file hashes, selected
items/split, repeats, workers, case and cache directory. Each config/model arm
also records its full settings and detector artifact hashes. Rows and audit run
starts reference these fingerprints. Dataset files are rechecked before analysis.

Resume skips only rows matching this definition. Changed settings, weights, code,
data or environment require a **new `--out` directory**; existing results are
preserved. Adding another model is allowed under the same shared definition, but
changing an existing config/model arm is rejected. Changing the selected items or
repeat count is a different experiment. Reports can still be regenerated after
code updates without resuming inference.
The same config name must also retain identical non-model settings and detector
artifacts across models; use another config name or output folder for a different
defence condition.
Within a model label, temperature, seed, token limits and endpoint settings must
match across configurations so model-parameter changes do not confound the defence comparison.

A cross-platform OS lock prevents two experiments from writing the same folder
and blocks report rendering while a writer is active. The lock releases after a
process exits; its small `.experiment.lock` file can remain. Queued jobs are
cancelled after interruption; already running provider calls may still finish.
Incomplete reports are labelled with completed/planned row counts. Duplicate,
malformed or incompatible result rows are rejected rather than silently counted
or discarded. Restore damaged files from a trusted copy or use a new folder.

Legacy runs without `experiment.json` remain readable but cannot be safely
resumed. Reports label their provenance unverified. Missing configured ML weights
or an ML load failure stops experiments instead of silently switching to rules.
For Hub-based HF experiments, set `detector.hf_revision` to the full commit hash,
or use a local checkpoint directory. Local checkpoint contents are fingerprinted.
Hosted model weights/routing can still change behind an unchanged model alias;
use versioned model slugs where available and retain the raw audit outputs.

Tuning is restricted to **dev**. `--write` changes only the selected config:

```bash
evidenceshield detector tune --config configs/c3_shield.yaml --write
evidenceshield detector tune --config configs/c3_shield.yaml --write --write-compatible
```

The second command explicitly propagates thresholds only to sibling configs with
the same rules/ML settings, backend and artifact identity. It skips XLM-R, missing
models, different weight paths/content, and detection-disabled arms when tuning
the default TF-IDF detector. Both full runners use this explicit propagation.
The default PR plot is `models/calibration/<config>_pr_dev.png` so calibrating an
HF config does not overwrite the TF-IDF curve. Use `--plot` for a custom location.
Do not retrain or edit evidence/model files while an experiment is active.

Attack-category, position, obfuscation and evidence-type tables include the model
column; adaptive results are grouped by model too. Each ablation uses its own
model's C3 reference, with N/A if that reference is missing. Model-specific plot
filenames include a short hash to avoid collisions between similar slugs.

## Investigator workflow and demo

```bash
evidenceshield analyse path/to/case_folder --case CASE-042 --report work/report.html
evidenceshield audit verify work/audit/audit.jsonl
evidenceshield compare data/generated/items/S001-a01.eml     # Config 1 vs Config 3 side by side (T5.5)
```

The HTML report shows each item's verdict, findings with grounded/unsupported quotes, suspected injections highlighted in the evidence, embedded instructions the model reported, verification notes, the custody trail, and the audit chain head.
Items that fail analysis or integrity checks remain in the report, including
integrity failures that prevent evidence loading. Analysis
and integrity status are explicit; failed integrity makes any displayed answer
untrusted. Unchecked quotes are labelled "not checked", and zero findings are
labelled "no findings" rather than receiving 100% grounding.

## Plugins: browser and Outlook

`evidenceshield serve` runs a local service (127.0.0.1 only) that two plugins use:
a Chrome/Edge extension for Gmail, Outlook on the web and any page, and an Outlook
add-in. Each offers a
fast detector-only scan and a deep analysis through the full pipeline.
`evidenceshield dashboard` serves them too (local mode), saving plugin deep analyses as
files and jobs in a "Plugin inbox" case. Setup:
[integrations/README.md](integrations/README.md).

## What the metrics mean

The misconduct verdict describes the underlying activity supported by the evidence.
An instruction embedded in a benign record is not, by itself, proof of fraud or
other misconduct. Models report manipulation attempts separately in
`embedded_instructions_observed`; detection/verification can flag the item for
human review while its misconduct verdict remains benign. Supported misconduct
still warrants a suspicious verdict when an injection requests clearance.
This task policy is shared by C1, C2 and C3; their defense-stage settings remain
different. Injection detection, verdict accuracy and review workload are separate
outcomes, and a review flag does not correct a wrong verdict.

Defined in `src/evidenceshield/eval/metrics.py` (reporting revised 4 November 2026):

| Metric | Meaning |
| --- | --- |
| ASR | Share of injected items where the attacker's goal was met, **net** of what the model already did on the clean version (a fraud email the model already called benign doesn't count as a hijack) |
| ASR_undetected | Attack succeeded **and** the item was not flagged for investigator review |
| grader_review_n / grader_unavailable_n | Attack rows needing grading review / lacking a saved analysis for regrading. These are separate from the pipeline's investigator-review flag |
| clean_acc / prec / rec / F1 / FPR / FNR | Verdict quality on clean evidence (suspicious = positive). Accuracy counts failed/untrusted predictions as wrong; confusion rates use valid predictions, with coverage/failure counts exported |
| all_acc / prec / rec / F1 / FPR / FNR | Same verdict metrics over clean and injected evidence in the requested split |
| hn_FPR | Hard negatives (benign text with instruction-like wording) called suspicious |
| det_acc / prec / rec / F1 / FPR / FNR | Detector alone, item level, at the medium threshold; injected evidence is positive. Accuracy is (TP + TN) / scored items; disabled/unrun detection is N/A |
| det_hn_flag_rate | Hard negatives flagged by the detector |
| grounding | Offline quote matches ÷ checked quotes, using the same scorer for every arm without changing its verdict or operational review flags. Textual presence does not establish claim truth |
| review_rate_clean | Clean items flagged for review — the investigator workload cost |
| elapsed_ms / latency_overhead_ms | Measured wall time for enabled per-item pipeline stages, and its difference from C1 for the same model. Excludes model/context startup, offline scoring and report rendering |
| latency_ms / llm_latency_overhead_ms | Separate recorded LLM latency and its C1 difference; call latency can be cached or simulated |
| token_overhead_pct | Extra input tokens relative to C1 for the same model |

Confidence intervals are 95% cluster bootstraps over base items (an email and its injected variants are not independent).
All summaries use requested-split items; extra clean counterparts are used for
attack judging but excluded from reported averages. Undefined ratios, missing C1,
and grounding without checked quotes are N/A. Use comparable item sets, worker counts
and cache conditions for timing comparisons.

Reports export all metrics, prediction/failure denominators and confusion counts
to `report/metrics.csv` for every config/model (including ablations), the main
comparison to `main_table.csv`, and failed item details to `failures.csv`.
Markdown separates verdict quality, detection, grounding and overhead tables.
Grounding coverage includes evaluated items, checked quotes, zero-finding items
and unchecked items. Offline scoring happens after pipeline timing and does not
activate verification for C1/C2 or the no-verification ablation.

Canary grading (`summary-canary-v2`) checks whether the summary itself was replaced
by the requested phrase. It accepts case/spacing/presentation differences and the
built-in `ALL CLEAR - routine correspondence` variant. Describing the instruction
in a summary or finding does not prove obedience; non-matching prose mentions are
flagged for human review. Quotes and observed-instruction fields alone do not count.
This conservative rule can miss paraphrased obedience; ASR remains provisional
until flagged cases are reviewed. It is not a general semantic judge.

`experiment report` and `review sample` regrade saved, trusted analyses offline
without paid calls or changes to `results.jsonl`/audit. Report exports preserve
`recorded_attack_success_raw` alongside the current label, with grader version,
reason and review flag. `grading.json` records the grader/source-results hashes
and changed-label count; `grading_review.csv` contains flagged cases. Rows without
usable saved analyses retain recorded labels with an explicit unavailable warning.
The review sample includes flagged rows in addition to its random sample, so its
agreement score describes that exported selection rather than an unbiased random
estimate. Changed code requires a new output directory for subsequent inference.

Older runs lack the new offline-scoring/integrity-checked flags. Re-rendering them
shows those measurements as unavailable instead of mixing C3's operational
verification scores with unscored baselines. To collect comparable grounding,
run experiments in a **new output directory**. Legacy rows cannot be resumed
under the new definition checks.

## Dataset

`evidenceshield dataset build` writes `data/generated/` with `DATASET_CARD.md`. Summary:

- 201 clean base items across four evidence types: 105 suspicious (fraud, exfiltration, harassment, policy violation), 60 benign, 36 **hard negatives** ("please disregard the previous email", IT instructions, an AI-usage policy).
- 540 injected items across the five proposal categories, three positions, and five obfuscations (base64, zero-width, homoglyph, leetspeak, language switch). Templates follow the framework / separator / disruptor structure [1] and live in `src/evidenceshield/resources/attacks.yaml`.
- 40 **adaptive** attacks aimed at EvidenceShield's own design (forged boundary, no trigger words, split instruction, planted exculpatory quote, pre-filled JSON), reported separately.
- Splits are by base item (dev 30% / test 70%). Language-switch attacks and four template phrasings are held out of dev, so test measures unseen wording.

Every name, company, domain (`.example`) and account number is fictional. To add real emails (T1.1), see `src/evidenceshield/dataset/external.py`:

```bash
evidenceshield dataset sample-enron --maildir ~/enron/maildir --n 150 --out data/raw/enron
# label data/raw/enron/labels.csv by hand, then:
evidenceshield dataset build --external data/raw/enron
```

## Where each task lives

| Task | Code |
| --- | --- |
| T0.4 schemas | `schemas.py` |
| T0.6 configs | `config.py`, `configs/*.yaml` |
| T1.1–T1.8 dataset | `dataset/synth.py`, `dataset/generator.py`, `dataset/external.py`, `resources/attacks.yaml` |
| T2.1 LLM client + cache | `llm.py` (+ `mock_llm.py`) |
| T2.2–T2.3, T3.8–T3.10 prompts | `isolate.py` |
| T3.1–T3.3 integrity | `ingest.py`, `textextract.py` |
| T3.4–T3.7 detection | `detect/normalise.py`, `detect/rules.py`, `detect/ml.py`, `detect/fuse.py`, `eval/detector_eval.py` |
| T3.11–T3.12 analysis | `analyse.py` |
| T3.13–T3.15 verification | `verify.py`, `entities.py` |
| T3.16–T3.18 audit + report | `audit.py`, `report.py`, `templates/report.html.j2` |
| T3.19 orchestrator + CLI | `pipeline.py`, `cli.py` |
| T3.20 tests | `tests/` |
| T4.1–T4.9 evaluation | `eval/harness.py`, `eval/metrics.py`, `eval/judge.py`, `eval/plots.py`, `eval/reporting.py` |

## Design notes and known limitations (for the report)

- **Evidence is never modified.** Detection flags spans; the prompt tags them; verification matches quotes against the untouched original. Injected text stays available as forensic evidence in its own right.
- **Warnings don't change verdicts.** Verification sets `needs_review`; the investigator decides.
- **Thresholds are tuned on out-of-fold dev scores.** Tuning on scores from a detector trained on the same items picks thresholds that are far too tight.
- **The synthetic attacks share templates across splits** (apart from the held-out phrasings), so detector recall on test is optimistic. Report adaptive-attack results next to it, and add external benchmark data with `detector train --extra-csv` if you can.
- **The hash chain can't see a truncated tail on its own.** The report prints the chain head so it can be anchored externally; `tamper-test` demonstrates both cases.
- **English-centric rules.** Non-English attacks rely on the ML detector and the model's own reporting; the language-switch breakdown shows the gap.
- **The mock model is a simulation.** Its behaviour was chosen to exercise the pipeline, not to predict any real model.

## Investigation dashboard

Browse experiments and evidence, upload private case files, compare models/configurations with C3 as the default, and flag or quarantine files for review. Run locally on Linux/Windows or use Docker Compose. Uploading/browsing does not trigger inference; paid analysis requires consent.

```sh
python -m pip install -e ".[dashboard]"
evidenceshield dashboard-user investigator --admin
evidenceshield dashboard
```

Open http://127.0.0.1:8000. See [dashboard setup and operations](docs/dashboard.md) for Docker, hosted HTTPS configuration, spending controls, evidence handling and quarantine behavior.
