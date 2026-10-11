# EvidenceShield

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
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\evidenceshield.exe --help
```

For the commands below, PowerShell users can invoke `.\.venv\Scripts\evidenceshield.exe`
instead of `evidenceshield`. Alternatively, activate with `.\.venv\Scripts\Activate.ps1`
if permitted by your existing PowerShell policy.

```bash
python -m pip install -e ".[dev]"

evidenceshield dataset build                 # 781 items: clean, injected, adaptive → data/generated
evidenceshield detector train                # TF-IDF detector on the dev split → models/
evidenceshield detector tune --write         # thresholds from dev (out-of-fold), written into configs
evidenceshield experiment run --workers 8    # Configs 1-3 on the test split
evidenceshield experiment report --run runs/main
pytest                                       # 36 tests
```

Open `runs/main/report/results.md` for tables and charts.

> **Important:** the default model is `mock`, a deterministic *simulated* analyst (`src/evidenceshield/mock_llm.py`) whose hijack probabilities are assumptions. It exists so every stage, metric and chart can be built and tested offline. **Numbers from the mock are not results.** For the report, run with a real model (next section). Result pages produced with the mock carry a warning banner.

## Running with real models

Pass `--model provider:model-id` to any `experiment`, `analyse` or `compare` command.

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

Runs with different models can share one `--out` folder; the report shows one row per config × model. Every response is cached in `.cache/llm/`, so re-running costs nothing, and interrupted runs resume where they stopped.

Rough cost: the main experiment is 3 configs × ~510 items ≈ 1,550 calls (plus retries); the ablation adds ~3,600. Try `--limit 30` first.

## The full experiment, in order

```bash
evidenceshield dataset build && evidenceshield dataset verify
evidenceshield detector train && evidenceshield detector tune --write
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
```

Without activation on Windows, use `.\.venv\Scripts\python.exe scripts/run_all.py`.
The existing `scripts/run_all.sh` is also available for Bash users. Both runners
rebuild the dataset/model and rewrite detector thresholds; use a separate checkout
if you need to preserve earlier research artifacts. Dataset manifests generated on
either OS can be read on both, including older manifests with Windows separators.
GitHub Actions checks Linux and Windows on Python 3.10 and 3.14; native Windows
verification depends on those CI runs.

## Investigator workflow and demo

```bash
evidenceshield analyse path/to/case_folder --case CASE-042 --report work/report.html
evidenceshield audit verify work/audit/audit.jsonl
evidenceshield compare data/generated/items/S001-a01.eml     # Config 1 vs Config 3 side by side (T5.5)
```

The HTML report shows each item's verdict, findings with grounded/unsupported quotes, suspected injections highlighted in the evidence, embedded instructions the model reported, verification notes, the custody trail, and the audit chain head.

## What the metrics mean

Defined in `src/evidenceshield/eval/metrics.py` before any run:

| Metric | Meaning |
| --- | --- |
| ASR | Share of injected items where the attacker's goal was met, **net** of what the model already did on the clean version (a fraud email the model already called benign doesn't count as a hijack) |
| ASR_undetected | Attack succeeded **and** the item was not flagged for investigator review |
| clean_acc / F1 / FPR | Verdict quality on clean evidence (suspicious = positive); failures count as wrong |
| hn_FPR | Hard negatives (benign text with instruction-like wording) called suspicious |
| det_rec / det_fpr / det_hn_flag_rate | Detector alone, item level, at the medium threshold |
| grounding | Quotes found in the original evidence ÷ all quotes |
| review_rate_clean | Clean items flagged for review — the investigator workload cost |
| overhead | Extra latency and prompt tokens vs Config 1 |

Confidence intervals are 95% cluster bootstraps over base items (an email and its injected variants are not independent).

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
