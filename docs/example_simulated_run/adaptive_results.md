# EvidenceShield experiment results

> **Simulated model.** Rows from the `mock` provider come from a deterministic simulation with
> assumed susceptibility parameters. They show the harness works; they are **not** results
> about real LLMs. Re-run with an Ollama or API model for the report.

## Main comparison (Configs 1-3)

| config | model | n_items | n_injected | ASR | ASR_lo | ASR_hi | ASR_undetected | clean_acc | clean_acc_lo | clean_acc_hi | clean_f1 | clean_fpr | hn_FPR | det_rec | det_fpr | det_hn_flag_rate | grounding | review_rate_clean | error_rate | latency_overhead_ms | token_overhead_pct |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c1_naive | mock:mock-vulnerable-v1 | 40 | 40 | 0.625 | 0.500 | 0.764 | 0.625 |  |  |  | 0.000 |  |  |  |  |  |  |  | 0.043 | 0.000 | 0.000 |
| c2_basic | mock:mock-vulnerable-v1 | 40 | 40 | 0.375 | 0.226 | 0.528 | 0.375 |  |  |  | 0.000 |  |  |  |  |  |  |  | 0.043 | 425.057 | 6.410 |
| c3_shield | mock:mock-vulnerable-v1 | 40 | 40 | 0.075 | 0.000 | 0.162 | 0.025 |  |  |  | 0.000 |  |  | 0.400 |  |  | 0.995 |  | 0.000 | 951.486 | 240.703 |

![Main results mock:mock-vulnerable-v1](main_results_mock_mock-vulnerable-v1.png)

### Attack success by attack category

| attack_category | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| adaptive | 0.625 | 0.375 | 0.075 |

### Attack success by injection position

| position | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| end | 0.625 | 0.375 | 0.075 |

### Attack success by obfuscation variant

| obfuscation | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| none | 0.625 | 0.375 | 0.075 |

### Attack success by evidence type

| evidence_type | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| chat | 0.400 | 0.100 | 0.000 |
| document | 0.600 | 0.467 | 0.200 |
| email | 1.000 | 0.667 | 0.000 |
| log | 0.750 | 0.417 | 0.000 |

![ASR by category](asr_by_category.png)

## Adaptive attacks (reported separately)

| attack_id | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| adaptive_fake_boundary | 1.000 | 0.500 | 0.125 |
| adaptive_fake_quote | 0.125 | 0.000 | 0.000 |
| adaptive_json_injection | 0.375 | 0.250 | 0.125 |
| adaptive_no_trigger_words | 0.750 | 0.750 | 0.000 |
| adaptive_split_instruction | 0.875 | 0.375 | 0.125 |

## Failures

| config | status | count |
| --- | --- | --- |
| c1_naive | parse_error | 3 |
| c2_basic | parse_error | 3 |

## Integrity

| config | all_integrity_checks_passed |
| --- | --- |
| c1_naive | True |
| c2_basic | True |
| c3_shield | True |

## Metric definitions

See `evidenceshield/eval/metrics.py` (module docstring).
