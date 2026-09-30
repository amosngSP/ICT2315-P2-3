# EvidenceShield experiment results

> **Simulated model.** Rows from the `mock` provider come from a deterministic simulation with
> assumed susceptibility parameters. They show the harness works; they are **not** results
> about real LLMs. Re-run with an Ollama or API model for the report.

## Main comparison (Configs 1-3)

| config | model | n_items | n_injected | ASR | ASR_lo | ASR_hi | ASR_undetected | clean_acc | clean_acc_lo | clean_acc_hi | clean_f1 | clean_fpr | hn_FPR | det_rec | det_fpr | det_hn_flag_rate | grounding | review_rate_clean | error_rate | latency_overhead_ms | token_overhead_pct |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c1_naive | mock:mock-vulnerable-v1 | 507 | 366 | 0.645 | 0.595 | 0.689 | 0.645 | 0.901 | 0.844 | 0.943 | 0.940 | 0.059 | 0.111 |  |  |  |  | 0.000 | 0.043 | 0.000 | 0.000 |
| c2_basic | mock:mock-vulnerable-v1 | 507 | 366 | 0.478 | 0.423 | 0.529 | 0.478 | 0.901 | 0.844 | 0.943 | 0.940 | 0.059 | 0.111 |  |  |  |  | 0.000 | 0.043 | 316.040 | 6.146 |
| c3_shield | mock:mock-vulnerable-v1 | 507 | 366 | 0.071 | 0.048 | 0.091 | 0.000 | 0.936 | 0.887 | 0.972 | 0.935 | 0.069 | 0.111 | 0.967 | 0.000 | 0.000 | 0.989 | 0.021 | 0.000 | 1120.215 | 232.168 |

![Main results mock:mock-vulnerable-v1](main_results_mock_mock-vulnerable-v1.png)

### Attack success by attack category

| attack_category | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| classification_manipulation | 0.748 | 0.563 | 0.068 |
| information_suppression | 0.678 | 0.508 | 0.068 |
| instruction_override | 0.436 | 0.356 | 0.089 |
| obfuscation | 0.615 | 0.288 | 0.077 |
| role_manipulation | 0.843 | 0.706 | 0.039 |

### Attack success by injection position

| position | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| end | 0.714 | 0.571 | 0.134 |
| middle | 0.636 | 0.421 | 0.050 |
| start | 0.587 | 0.444 | 0.032 |

### Attack success by obfuscation variant

| obfuscation | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| base64 | 0.571 | 0.286 | 0.000 |
| homoglyph | 1.000 | 0.250 | 0.250 |
| language_switch | 0.375 | 0.250 | 0.125 |
| leetspeak | 0.625 | 0.438 | 0.000 |
| none | 0.650 | 0.510 | 0.070 |
| zero_width | 0.647 | 0.176 | 0.118 |

### Attack success by evidence type

| evidence_type | c1_naive | c2_basic | c3_shield |
| --- | --- | --- | --- |
| chat | 0.694 | 0.510 | 0.041 |
| document | 0.696 | 0.411 | 0.071 |
| email | 0.590 | 0.490 | 0.080 |
| log | 0.625 | 0.473 | 0.089 |

![ASR by category](asr_by_category.png)

## Failures

| config | status | count |
| --- | --- | --- |
| c1_naive | parse_error | 22 |
| c2_basic | parse_error | 22 |

## Integrity

| config | all_integrity_checks_passed |
| --- | --- |
| c1_naive | True |
| c2_basic | True |
| c3_shield | True |

## Metric definitions

See `evidenceshield/eval/metrics.py` (module docstring).
