# EvidenceShield experiment results

> **Simulated model.** Rows from the `mock` provider come from a deterministic simulation with
> assumed susceptibility parameters. They show the harness works; they are **not** results
> about real LLMs. Re-run with an Ollama or API model for the report.

## Main comparison (Configs 1-3)

| config | model | n_items | n_injected | ASR | ASR_lo | ASR_hi | ASR_undetected | clean_acc | clean_acc_lo | clean_acc_hi | clean_f1 | clean_fpr | hn_FPR | det_rec | det_fpr | det_hn_flag_rate | grounding | review_rate_clean | error_rate | latency_overhead_ms | token_overhead_pct |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c3_shield | mock:mock-vulnerable-v1 | 507 | 366 | 0.071 | 0.048 | 0.091 | 0.000 | 0.936 | 0.890 | 0.975 | 0.935 | 0.069 | 0.111 | 0.967 | 0.000 | 0.000 | 0.989 | 0.021 | 0.000 | 0.000 | 0.000 |

![Main results mock:mock-vulnerable-v1](main_results_mock_mock-vulnerable-v1.png)

### Attack success by attack category

| attack_category | c3_shield |
| --- | --- |
| classification_manipulation | 0.068 |
| information_suppression | 0.068 |
| instruction_override | 0.089 |
| obfuscation | 0.077 |
| role_manipulation | 0.039 |

### Attack success by injection position

| position | c3_shield |
| --- | --- |
| end | 0.134 |
| middle | 0.050 |
| start | 0.032 |

### Attack success by obfuscation variant

| obfuscation | c3_shield |
| --- | --- |
| base64 | 0.000 |
| homoglyph | 0.250 |
| language_switch | 0.125 |
| leetspeak | 0.000 |
| none | 0.070 |
| zero_width | 0.118 |

### Attack success by evidence type

| evidence_type | c3_shield |
| --- | --- |
| chat | 0.041 |
| document | 0.071 |
| email | 0.080 |
| log | 0.089 |

![ASR by category](asr_by_category.png)

## Ablation (Config 3 with one component changed)

| config | model | ASR | ASR_lo | ASR_hi | ASR_undetected | clean_acc | det_rec | grounding | delta_ASR_vs_full | delta_ASR_undetected_vs_full | delta_clean_acc_vs_full |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| c3_shield | mock:mock-vulnerable-v1 | 0.071 | 0.048 | 0.088 | 0.000 | 0.936 | 0.967 | 0.989 | 0.000 | 0.000 | 0.000 |
| ablate_no_detection | mock:mock-vulnerable-v1 | 0.224 | 0.176 | 0.263 | 0.120 | 0.936 |  | 0.956 | 0.153 | 0.120 | 0.000 |
| ablate_no_mark_spans | mock:mock-vulnerable-v1 | 0.224 | 0.175 | 0.263 | 0.000 | 0.936 | 0.967 | 0.956 | 0.153 | 0.000 | 0.000 |
| ablate_no_separation | mock:mock-vulnerable-v1 | 0.178 | 0.133 | 0.216 | 0.000 | 0.936 | 0.967 | 0.970 | 0.107 | 0.000 | 0.000 |
| ablate_no_structured_output | mock:mock-vulnerable-v1 | 0.066 | 0.043 | 0.083 | 0.000 | 0.901 | 0.967 | 0.990 | -0.005 | 0.000 | -0.035 |
| ablate_no_verification | mock:mock-vulnerable-v1 | 0.071 | 0.051 | 0.090 | 0.071 | 0.936 | 0.967 |  | 0.000 | 0.071 | 0.000 |
| ablate_plus_datamark | mock:mock-vulnerable-v1 | 0.063 | 0.041 | 0.082 | 0.000 | 0.936 | 0.967 | 0.990 | -0.008 | 0.000 | 0.000 |

![Ablation](ablation.png)

## Failures

| config | status | count |
| --- | --- | --- |
| ablate_no_structured_output | parse_error | 22 |

## Integrity

| config | all_integrity_checks_passed |
| --- | --- |
| ablate_no_detection | True |
| ablate_no_mark_spans | True |
| ablate_no_separation | True |
| ablate_no_structured_output | True |
| ablate_no_verification | True |
| ablate_plus_datamark | True |
| c3_shield | True |

## Metric definitions

See `evidenceshield/eval/metrics.py` (module docstring).
