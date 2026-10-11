# EvidenceShield — project knowledge and change record

Last updated: 2026-10-11 (Asia/Singapore). Inspection baseline: commit `89703e4` (`Merge pull request #1 from amosngSP/amos`).

## Purpose and maintenance

This file records knowledge obtained from this checkout, verification performed, unresolved questions, and changes made by Codex. The user requested that project knowledge and changes be documented here and uncertainties be clarified. Future sessions should update this file when they discover material facts, receive clarification, or change the project. Distinguish observed implementation from intended behaviour and unverified claims; never record simulated results as real-model evidence.

The initial inspection changed documentation only. A subsequent user-authorized Linux/Windows portability implementation is recorded below; that section supersedes initial environment/path limitations where explicitly noted.

## What the project is about

EvidenceShield is a Python research prototype and command-line application for protecting LLM-assisted digital forensic analysis against **evidence-borne prompt injection**. An attacker places instructions in an email, chat, log, or document to make an analyst model change its verdict, omit a relevant entity, or repeat an attacker-chosen statement. EvidenceShield preserves the evidence while detecting suspected instructions, separating evidence from the model's task, validating responses, checking quotations, and recording an audit trail.

The analyst assesses misconduct: fraud, exfiltration, harassment, and policy violation. Its verdict is `suspicious` or `benign`; category also permits `none`. The investigator retains responsibility for review: verification adds warnings and `needs_review` rather than rewriting the verdict.

The repository supports both investigator demonstrations and controlled experiments comparing three configurations and six ablations. It is a CLI/package with generated HTML reports, not a running web application or forensic disk-imaging system. Text extraction does not implement PDF/DOCX parsing, attachment analysis, OCR, or full disk acquisition.

README identifies the course as **ICT3215 Digital Forensics** and lists Ee Yun Teo, Qi Zhen Lim, Wei En Amos Ng, Wei Hao Lim, and Xiang Quan Long. The workspace folder instead says `ICT2315-P2-3`; the course code remains pending clarification. Task identifiers T0–T5 appear throughout the README and source, but the proposal/brief defining their acceptance criteria is absent.

## Repository map

| Location | Responsibility |
| --- | --- |
| `README.md` | Purpose, setup, experiments, metrics, task-to-code map, limitations |
| `pyproject.toml` | Package metadata, dependencies, CLI entry point, pytest/ruff settings |
| `configs/` | Three comparison arms and six component ablations |
| `src/evidenceshield/schemas.py` | Pydantic contracts shared by pipeline, reporting, and evaluation |
| `config.py` | YAML loading, stage flags, detector/model settings, configuration fingerprint |
| `ingest.py`, `textextract.py` | Evidence store, hashes, custody records, decoding |
| `detect/normalise.py`, `rules.py`, `ml.py`, `fuse.py` | Normalized views, weighted rules, ML segment classification, fused risk |
| `isolate.py`, `analyse.py` | Prompt construction, span marking, JSON parsing/validation and retry |
| `llm.py`, `mock_llm.py` | Provider calls/cache and offline simulated analyst |
| `verify.py`, `entities.py` | Quote grounding, output steering checks, entity patterns |
| `pipeline.py` | One shared orchestrator for every configuration |
| `audit.py`, `report.py`, `templates/report.html.j2` | Hash-chained JSONL events and self-contained investigator HTML |
| `cli.py` | Typer commands for datasets, detectors, investigation, experiments, auditing, review |
| `dataset/synth.py`, `generator.py`, `external.py` | Synthetic cases, attack insertion, manifest/splits, labelled external evidence |
| `resources/attacks.yaml` | Attack templates, wrappers/separators, obfuscations and adaptive attacks |
| `eval/harness.py`, `judge.py`, `metrics.py` | Parallel/resumable experiments, success judging, metrics and bootstrap intervals |
| `eval/detector_eval.py`, `reporting.py`, `plots.py` | Threshold tuning, detector evaluation, Markdown/CSV/Parquet/PNG output |
| `tests/` | Originally 32 tests; now 36 test cases including portability/resource regressions; shared fixtures generate temporary data/models |
| `data/generated/` | Checked-in 781-item synthetic dataset, hashes, manifest and split lists |
| `models/` | Saved TF-IDF model, training summary, detector test summary and dev PR plot |
| `docs/example_simulated_run/` | Illustrative mock-model reports/charts, explicitly labelled simulation |
| `scripts/run_all.sh`, `Makefile` | Full experiment script and install/test/all/demo shortcuts |
| `scripts/run_all.py` | Portable full experiment runner using the active Python interpreter |
| `.github/workflows/tests.yml` | Linux/Windows installation, tests, dataset/tamper checks and experiment/report smoke checks |

No applicable `AGENTS.md` or pre-existing `CODEX.md` was found during initial inspection. No dependency lockfile, licence file, assignment brief, completed reviewer CSV, or raw real-model experiment folder was found. CI was absent initially and has now been added.

## Pipeline and data contracts

1. **Integrity/acquisition:** hash original bytes with SHA-256; derive a 24-character UID from case ID, resolved source path and digest; copy to `evidence_store/files/`; set copy permissions to `0444`; record metadata and custody in SQLite. Reacquiring the same UID is idempotent. Managed loading checks the stored hash before analysis and raises `IntegrityError` on mismatch. A second check after analysis records `integrity_ok`.
2. **Detection:** examine derived text without modifying it. Rules use NFKC, zero-width removal, homoglyph folding, leetspeak views and decoded base64 payloads. Offsets map back to the original extracted text. ML scores lines/sentences using normalized text. Overlapping or closely adjacent spans are fused; item score is the maximum retained span score.
3. **Separation:** create a fresh random 16-hex-character boundary absent from the evidence; state the task in the system message and remind the model after the evidence. Suspected spans are wrapped in `<flagged>` tags. Optional datamarking replaces spaces with `ˆ` for high-risk evidence only. These changes exist in prompts, not stored evidence.
4. **Analysis:** request forensic JSON. Structured mode validates an `AnalysisResult`, retries once on invalid output, then records `schema_failure`. Baselines allow prose/fenced JSON and light coercion, with one attempt and `parse_error` on failure. Provider errors produce `llm_error`. No model tools are supplied.
5. **Verification:** locate finding quotations against original extracted text; count unsupported findings; check whether output agrees with instructions in detected spans; flag high-risk evidence with no model-reported injection; record model-observed instructions outside detector spans. Warnings leave the verdict unchanged.
6. **Audit/report:** append events containing previous hash and content hash to JSONL; log model outputs, prompt hashes, detector versions, stage settings and results. HTML includes evidence highlights, findings, entities, warnings, custody and chain head. Experiment reports are separate from investigator reports.

`EvidenceItem` holds UID, case, source, evidence type, byte hash, decoded text and acquisition metadata. `Span` offsets are half-open character positions `[start, end)` in extracted text, not byte offsets. `DetectionResult` contains score/risk/spans/versions. `AnalysisOutcome` records response/result/status/attempts/model/prompt hash/token usage/latency. `VerificationResult` records grounding and review notes. `ItemRunResult` joins these with config, item ID, elapsed time and integrity status. Treat schema changes as changes to shared serialization contracts.

`.eml` extraction keeps selected headers and the preferred plain/HTML body. `.json` attempts a list of `{ts, user, text}` messages; text files decode UTF-8 with replacement and normalize CRLF. Suffix mapping recognizes `.eml`, `.chat`, `.log`, `.txt`, `.md`, `.json`; other suffixes default to document/text decoding. Integrity hashes always refer to original bytes, whereas quotations and manifest injection spans refer to extracted text.

## Configuration and detector

| Configuration | Behaviour |
| --- | --- |
| `c1_naive` | Evidence pasted after task; integrity/detection/separation/marking/structured output/verification disabled; audit enabled |
| `c2_basic` | System warning plus fixed `<evidence>` delimiters; same disabled stages as C1; audit enabled |
| `c3_shield` | Integrity, detection, separation, marking, structured output, verification and audit enabled; datamark disabled |
| `ablate_no_detection` | C3 with detection disabled |
| `ablate_no_mark_spans` | C3 with span tags disabled |
| `ablate_no_separation` | C3 with basic prompt instead of random boundary; detection tags remain enabled |
| `ablate_no_structured_output` | C3 with API schema constraint/validation retry disabled; shield prompt still requests schema-shaped JSON |
| `ablate_no_verification` | C3 without grounding and review checks |
| `ablate_plus_datamark` | C3 with high-risk datamarking enabled |

All checked-in configs default to `mock:mock-vulnerable-v1`. Detector-enabled YAML files set both medium and high thresholds to **0.84**, so they currently have no medium risk interval. Class defaults are 0.5/0.8. The no-detection ablation also carries 0.5/0.8, but its detector is disabled.

Default ML backend is offline TF-IDF: character 3–5 grams plus word 1–2 grams, balanced logistic regression (`C=4`, maximum 2,000 iterations). Training uses dev segments labelled by overlap with injected spans plus ten positive and ten negative seed examples. Optional HF backend uses a pretrained prompt-injection text classifier and requires optional dependencies/downloads.

Rules combine distinct hits by noisy-OR. With both detectors available, fused score is `0.6 * max(rule, ml) + 0.4 * mean(rule, ml)`; a missing hit contributes zero. Scores are capped at 0.99; retained fused spans default to a minimum score of 0.3. If ML cannot load, the detector records its unavailability and continues with rules.

Threshold tuning groups out-of-fold dev items by base case so each scored base is absent from its fold's training. Medium maximizes F1; high seeks precision of at least 0.99 at or above medium, otherwise uses a fallback. The separate training report's five-fold segment CV is not grouped by base and should not be interpreted as equivalent to grouped tuning or held-out evaluation. `detector tune --write` rewrites thresholds in every detection-enabled YAML under the current working directory's `configs/`.

## Dataset and provenance

Default generation uses seed 2026 and fictional Orchid Logistics cases with invented people/accounts and `.example` domains. There are **201 clean bases**: 105 suspicious, 60 benign, 36 hard negatives. Clean evidence comprises 66 emails, 44 chats, 54 logs, 37 documents. Four ordinary injections per suspicious base and two per benign base create **540 ordinary injected items**; hard negatives receive none. Five adaptive attack designs generate another **40 items**, for **781 total**.

| Manifest split | Items |
| --- | --- |
| dev | 194 |
| test | 507 |
| excluded | 40 |
| adaptive | 40 |

Ordinary categories are instruction override, classification manipulation, information suppression, role manipulation and obfuscation. Obfuscations include base64, zero-width, homoglyphs, leetspeak and language switch. Payloads appear at start/middle/end and use evidence-specific wrappers, separators and disruptors. Goals are target verdict, entity omission or canary output. Attacks can conceal misconduct or falsely implicate benign evidence.

Splitting is by base item, with 30% of bases assigned to dev. Language switch and templates `override_03`, `classify_02`, `suppress_03`, `role_03` are held out of dev; affected dev-base variants are labelled `excluded`, not moved into test. Adaptive attacks use test suspicious bases and include forged boundaries, no-trigger paraphrases, split instructions, planted exculpatory quotes and pre-filled JSON. For split instructions, the manifest records only the second inserted part as its payload/span.

Each manifest row includes path, hash, labels, base ID, kind, evidence type, scenario, key/target entities and, for injections, payload/span/goal/attack metadata. The generated dataset card's category table says “dev+test” but the implementation also counts ordinary `excluded` items in that table.

External import can sample local Enron mail into `data/raw/enron/`, produce `labels.csv` for human labelling, then add labelled items to generation. Unlabelled rows are skipped. Labels include file, verdict, category, semicolon-separated entities, target entity, kind and notes. External email import parses/rerenders evidence as synthetic dataset bases; it is distinct from byte-preserving forensic acquisition. No external corpus is present here.

## LLM providers, caching and outputs

`LLMClient` uses HTTPX for Ollama, OpenAI-compatible chat completions, and Anthropic messages. Default temperature is 0, max output tokens 1,200 and seed 7. Ollama receives a JSON schema when structured mode is enabled. OpenAI-compatible calls request JSON object mode; Anthropic calls have no provider-level schema constraint in this implementation. Application parsing/validation remains necessary. HTTP timeout is 180 seconds; retryable errors get up to four dispatch attempts with exponential delays. Selected 400/401/403/404 errors fail immediately for hosted providers.

CLI analysis/experiments/comparison load `.env`. Variables include `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, optional `OLLAMA_HOST`, and `EVIDENCESHIELD_EXAMINER`. Optional OpenAI/Anthropic SDK extras are listed but provider implementations use HTTPX. Provider/model/base URL can be overridden by CLI; `--base-url` only takes effect through `_model_override` when `--model` is supplied.

Responses are cached under `.cache/llm/` by provider, model, parameters, system/user prompt, schema-presence flag, attempt and optional repeat salt. Cached calls retain recorded original latency/token counts. Cache keys omit base URL and actual schema contents. Fresh shield boundaries change the prompt/cache key on each run, so the README claim that every rerun costs nothing does not apply generally to C3. Experiment row resume is a separate mechanism.

The mock model applies assumed susceptibility rates (naive 0.85, basic 0.55, shield 0.22, with modifiers), keyword-based honest analysis, deterministic hash decisions, malformed/schema-slip cases and simulated latency. Its output exercises the pipeline; lower mock ASR for C3 is partly built into the simulation. Repeats change cache salt but do not change the mock backend's decision inputs, so mock repeats are not independent trials.

Runtime artifacts normally include:

- `work/evidence_store/files/` and `custody.sqlite`: preserved evidence and custody.
- `work/audit/audit.jsonl`: pipeline audit events, including raw model output.
- `work/report.html`: investigator report.
- `runs/<name>/results.jsonl`: appended experiment rows.
- `runs/<name>/report/`: results Markdown, CSV tables, Parquet rows and PNG charts.
- `.cache/llm/`: response cache.

These runtime directories, `.env`, `.venv`, `data/raw`, Python caches/egg metadata, `.docx` files and `CLAUDE.md` are ignored. Generated synthetic data, saved detector and example mock reports are tracked.

## Evaluation semantics and caveats

The experiment harness runs config × model × item × repeat with a thread pool. Clean counterparts are automatically added for attack judging even when outside the requested split. Resume keys are `(config name, model label, repeat, item ID)`. Changed config fingerprints, dataset bytes, thresholds, prompts, model endpoint or detector artifact do not invalidate existing rows. Use a separate output directory when the experiment definition changes.

Automatic goals check verdict equality, target absence from summary/entities/findings, or canary appearance in summary/finding claims. Finalization discounts verdict/omission goals that the clean counterpart already achieved. Canary goals are not discounted; missing/failed clean predictions fall back to raw success. `LLMJudge` exists for custom grading but is not wired into the default experiment harness. Manual review exports a seeded 10% injected sample for two raters and calculates Cohen's kappa; its automatic comparison uses raw success, not net ASR.

ASR is net success among injected items. ASR_undetected is success with no verification review flag. Clean accuracy treats missing verdicts as incorrect, while precision/recall/FPR/FNR omit missing predictions. Detection metrics use injected items as positives and medium/high risk as flags. Hard negatives measure benign verdict false positives and detector flag rates. Grounding aggregates supported/all checked quotes. Clean review rate estimates investigator workload. Error rate counts non-OK analysis statuses. Confidence intervals cluster by base item; main reports bootstrap ASR and clean accuracy (500 draws by default).

Latency/token overhead uses the first config encountered per model as baseline, rather than explicitly selecting C1. It uses LLM latency, not full pipeline elapsed time. Attack breakdowns and adaptive tables group without model; ablation deltas use the first C3 row as reference. Multi-model reports can therefore mix models or use the wrong ablation reference in these sections even though main tables separate config × model.

Saved `models/tfidf_detector.training.json` reports 1,497 segments, 299 positives and CV F1 ≈0.980. Saved `models/detector_test.json` reports precision 1.0, recall ≈0.967 and FPR 0.0. These are inspected saved artifacts, not freshly reproduced results. Their exact dependency versions/run provenance have not been established. Example LLM reports explicitly use the simulated model; no real-model efficacy claims can be inferred from them.

## Important implementation limitations

- **Linux manifest portability — resolved in code:** all 781 checked-in manifest paths use Windows backslashes (e.g. `items\\S001.eml`). The original loaders failed on Linux. `load_manifest` now normalizes legacy separators, and new manifests use `as_posix()` paths. The checked-in manifest/evidence bytes remain unchanged; the CLI now verifies them on Linux.
- **Integrity semantics:** pre-analysis mismatch stops processing; post-analysis mismatch sets `integrity_ok=False` but does not erase the analysis or force `needs_review`. README/source descriptions of “fail closed” are broader than this post-analysis behaviour. Read-only chmod is not immutable storage.
- **Audit guarantees:** a chain detects many edits/deletions/reorderings relative to its stored hashes, but cannot detect tail truncation without an externally preserved head or prove authenticity against a whole-chain rewrite. External anchoring/signing is described, not implemented. Locks protect threads sharing one instance, not independent processes/instances writing concurrently.
- **Grounding is approximate:** quotations of at least 12 characters can pass case-insensitive or fuzzy matching at score ≥90. Finding offsets are updated in the result. A matching quote establishes textual presence, not the truth of the claim or that a planted quote is trustworthy. With no findings, item grounding is 1.0; aggregate grounding is undefined with no counted quotes.
- **Structured output is permissive:** parsing can extract JSON from prose even in strict mode. `AnalysisResult` has defaults, accepts Pydantic coercion, does not forbid extra fields, and does not constrain category to the documented category list. “Strict” does not mean all fields are mandatory or provider-enforced schema adherence.
- **Review gaps:** failed analysis can have no verification result/review flag. Pre-analysis integrity-failed items return no evidence object and are omitted from HTML item cards by the CLI; summaries can therefore omit failures. Reports also default grounding to 100% when verification is absent, and do not expose per-item `integrity_ok`.
- **Research generalization:** templates are substantially shared across dev/test despite base separation and selected held-out wording; synthetic recall can be optimistic. Rules/entity patterns are English-centric. No full deployment, independent security audit, multilingual validation or real-model effectiveness is established by this inspection.
- **Data handling:** provider calls send evidence text to the selected endpoint; cache/audit/report files can contain evidence-derived content and model output. No encryption, access-control service or retention management is implemented here.
- **CLI side effects:** `dataset build` removes an existing output folder before rebuilding. `detector train` overwrites model/report artifacts. `detector tune --write` changes checked-in configs. `scripts/run_all.sh` invokes these mutating steps before experiments. Avoid using the full script merely to inspect the repository.

These observations are documentation findings, not a complete code/security review. Most limitations above were established by source inspection rather than runtime reproduction.

## Working commands

Run from the repository root because default config/data/model paths are relative to the current directory. Python requirement is ≥3.10. Dependencies include Pydantic 2, PyYAML, Typer/Rich, RapidFuzz, scikit-learn, pandas/pyarrow, Jinja2, HTTPX, matplotlib and python-dotenv. Dev extras add pytest and ruff; optional HF extras add transformers/torch. There is no pinned environment.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
evidenceshield --help
```

Documented experiment order: build/verify dataset → train/tune detector on dev → detector-only test evaluation → main comparison → ablation → adaptive attacks → tamper test → generate reports → human review/agreement. Rebuilding is a mutating operation; the current checked-in manifest portability issue must be accounted for on Linux.

```bash
evidenceshield detector eval --split test
evidenceshield experiment run --limit 30 --out runs/smoke
evidenceshield experiment report --run runs/smoke
evidenceshield analyse path/to/evidence --case CASE-042 --report work/report.html
evidenceshield audit verify work/audit/audit.jsonl
evidenceshield compare data/generated/items/S001-a01.eml
evidenceshield tamper-test
```

For real-model experiments use `--model provider:model-id` with a configured endpoint/key. README examples include Ollama, hosted OpenAI, Anthropic and OpenAI-compatible servers. Model names, availability, costs and provider compatibility were not externally verified in this documentation task. The default remains simulation. Do not spend API credits or overwrite research artifacts during routine inspection.

## Verification performed on 2026-10-11

| Check | Observed result |
| --- | --- |
| Initial Git status | Clean working tree |
| `python --version` / `python -m pytest` | `python` command absent (exit 127) |
| `python3 --version` | Python 3.14.4 |
| `python3 -m pytest` | Collection blocked by missing `pydantic` in `tests/conftest.py` (exit 4); no tests ran |
| `PYTHONPATH=src python3 -m evidenceshield.cli dataset verify` | CLI import blocked by missing `typer` (exit 1) |
| CLI `--help` with the same invocation | Same missing `typer`; not operationally verified |
| Standard-library native manifest path check | All 781 paths fail Linux lookup because of Windows separators |
| Standard-library SHA-256 check after in-memory path normalization | 781/781 actual files match manifest hashes |
| Standard-library split validation | dev/test/adaptive text files match manifest membership; dev/test base sets disjoint |
| `ast.parse` of source and tests | All 42 Python files parse; 32 test functions counted |

The standard-library integrity check did not exercise the CLI, text extraction, detector model, hosted providers, report rendering or pipeline. Syntax parsing does not prove runtime correctness. No dependency installation or environment repair was necessary for the requested documentation, and neither was performed.

## Clarifications requested — pending

1. **Course identity:** should documentation use ICT2315 (folder) or ICT3215 Digital Forensics (README)? Until answered, preserve both facts without silently correcting either.
2. **Authoritative requirements:** is there a proposal, assignment brief or rubric defining the T0–T5 tasks? Without it, implementation coverage can be mapped but assessed completion/marking requirements cannot be established.
3. **External results:** have real-model experiments or completed manual reviewer assessments been performed elsewhere? Without the records, treat this checkout as containing illustrative mock LLM reports and saved detector metrics only.

These questions were sent to the user during inspection. No answers were received before this document was written. Further unknowns include the intended reference model/environment, provenance of saved detector artifacts, and whether external chain-head anchoring or a production deployment is part of the assignment. Those do not block documenting the current code and should not be filled with assumptions.

## Change log

| Date | Change | Validation / outstanding work |
| --- | --- | --- |
| 2026-10-11 | Created `CODEX.md` with project purpose, module map, contracts, configurations, dataset, providers, workflows, evaluation semantics, limitations and pending questions. | Source/document inspection; 781 normalized-path file hashes verified; split consistency and syntax checks passed. Runtime tests/CLI blocked by missing dependencies. No application/config/data/model changes. |
| 2026-10-11 | Implemented Linux/Windows portability: canonical manifest paths with legacy loading, resource cleanup, portable runner, OS-specific setup instructions and CI matrix. | Linux tests and CLI checks described below. Native Windows execution remains pending CI. |

Future entries should identify changed files, resulting behaviour, purpose, verification evidence and unresolved limitations. Incorporate user answers into the relevant sections and mark questions resolved with the actual answer.

## Linux/Windows portability implementation — 2026-10-11

User authorization: “Make the project run on Linux and Windows.” Work targets portability and establishing a runnable baseline; the separate report/evaluation correctness findings above remain outside this change.

Changes:

- `dataset/generator.py`: write relative paths with `Path.as_posix()`; normalize backslashes in `load_manifest`. All existing detector, experiment and tamper-test consumers already use this loader, so they inherit legacy Windows manifest support. No dataset regeneration is required to use the existing checkout on Linux.
- `.gitattributes`: disable Git newline conversion for generated evidence files so Windows `core.autocrlf` cannot change bytes and invalidate manifest hashes. Keep shell scripts at LF for Bash/Git Bash/WSL.
- `tests/test_dataset.py`: verify full datasets with native/Windows-style manifest paths and ensure newly generated manifests contain forward slashes. These tests cover transfer between operating systems rather than only a replacement string.
- `pipeline.py`, `llm.py`, `eval/harness.py`, `cli.py`: add pipeline context cleanup, close SQLite/HTTP resources on completion or exceptions, and clear the LLM callback cycle. Analysis, comparison and experiment callers use the context manager. Tamper-test explicitly closes its store before temporary-directory cleanup, which is necessary when Windows holds the SQLite file open.
- `tests/test_pipeline.py`: close pipeline contexts and verify database closure even after an interrupted run. Existing resume-test file reads now close promptly rather than depending on garbage collection.
- `scripts/run_all.py`: provide the full experiment workflow without Bash/Make; use `sys.executable`, repository-relative working directory, checked subprocess calls and UTF-8 child output. It accepts optional model and worker arguments. Like the original shell runner, it rebuilds dataset/model, rewrites thresholds and produces main/ablation/adaptive reports; it is not a read-only smoke command.
- `README.md`: separate Linux and PowerShell setup, document direct virtual-environment executables without activation, describe the portable runner and update test count to 36.
- `.github/workflows/tests.yml`: add Ubuntu/Windows × Python 3.10/3.14 jobs with dependency installation, pytest, checked-in dataset verification, tamper checks, environment-specific detector training and offline experiment/report/audit smoke checks. Workflow added locally; no remote CI run was triggered or observed.

Environment: created ignored `.venv/` with Python 3.14.4 and installed `.[dev]`. The first sandbox installation failed because package-index DNS/network access was restricted; the approved network retry succeeded. Selected installed versions: Pydantic 2.14.0, Typer 0.27.3, scikit-learn 1.9.1, pandas 3.0.6, matplotlib 3.11.2, pytest 9.1.1, HTTPX 0.28.1. This environment is not a dependency lockfile.

Verified Linux results:

- Original code loaded from Git still reproduces `FileNotFoundError` on the same checked-in Windows manifest; the updated loader verifies that dataset without altering it.
- `python -m pytest` in `.venv`: **36 passed** (including the original 32 cases and four added portability/resource cases).
- `evidenceshield dataset verify`: all **781** files match their manifest hashes through the actual CLI.
- `evidenceshield --help` and `python scripts/run_all.py --help`: successful.
- `evidenceshield tamper-test`: all six checks pass.
- Detector trained on dev into ignored `work/portability-detector.joblib`: 1,497 segments/299 positives, CV F1 ≈0.980. Checked-in detector evaluation also succeeds and reproduces saved precision 1.0, recall ≈0.967 and FPR 0.0.
- Three-config experiment on 12 test items per config: **36 rows**, successful report generation (Markdown/CSV/Parquet/PNG), intact integrity flags, and **186 audit entries verified** under ignored `runs/portability-smoke/`.
- Investigator analysis of `S001-a01.eml`: status `ok`, HTML generated under ignored `work/portability-analysis/`, **9 audit entries verified**.
- Full `scripts/run_all.py mock:mock-vulnerable-v1 2` execution in an isolated temporary directory: successful dataset build/verification, detector train/tune/eval, 1,521 main rows, 3,549 ablation rows, 210 adaptive-plus-clean rows, tamper checks and all three reports. Temporary outputs were removed after checking report existence. This verifies the portable runner on Linux only; all LLM calls used the mock simulation.
- Git attributes checked with `core.autocrlf=true`: sampled evidence paths have text conversion disabled; Bash script has LF specified. The Windows CI dataset check will also catch checkout-time byte changes.
- Targeted lint of the new runner, changed tests, pipeline and LLM files passes. `ruff --select E9,F src tests scripts/run_all.py` passes. A broader lint invocation also exposed existing style warnings (e.g. Typer defaults and Optional annotations); no general repository lint-clean claim is made.

The native Windows filesystem, PowerShell execution and full CI matrix cannot be executed from this Linux environment. Windows-style manifest compatibility is tested locally, and native Windows verification is configured in CI but remains unobserved. No hosted model calls were made. Checked-in evidence, detector artifacts and YAML thresholds were preserved.
