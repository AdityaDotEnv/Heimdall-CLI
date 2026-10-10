# Release validation report

Generated: 2026-10-10T10:16:25.726554+00:00

This report is authoritative for this repository snapshot. It separates measured fixture smoke results from verified production claims.

## Provenance and method

- LSTM benchmark: configured NSL-KDD processed test split; timestamp absence forces benchmark-only mode. Windows are split-local; temporal deployment generalization is not established.
- Triage: repository labels are explicitly constructed synthetic labels. Production accuracy is not calculated.
- XAI: SHAP and LIME are measured on repository fixtures. LIME uses a deterministic synthetic perturbation neighborhood. Results are local smoke evidence, not validated explanation quality on production data.
- E2E: fixture packet through real CNN and SHAP, followed by a deterministic verdict adapter. It excludes a live LLM, external services, and forensic stages.
- Analyst workflow: deterministic arithmetic using configured assumed task durations; no human timing was collected.

## Claimed versus reproduced

| Claimed metric | Reproduced metric | Status / scope |
|---|---:|---|
| LSTM FPR < 9.5% | 1.0 (11 windows) | benchmark_only; sample adequacy=False |
| Triage quality on verified labels | not_evaluable | Only constructed/synthetic triage labels exist; verified independent ground truth required by config. |
| XAI stability / faithfulness | measured_fixture_smoke | Fixture-only; inspect per-explainer scores in JSON |
| Complete pipeline ≈45 seconds | p50=0.4641314269997565s, p95=0.8328917048001585s | mock_pipeline_trace; claimed runtime unverified |
| Analyst workload <3 minutes | 1.0 simulated minutes/alert | assumption_driven_simulation; no observed human measurements |

## LSTM metric details

Accuracy=0.45454545454545453; precision=0.45454545454545453; recall=1.0; F1=0.625; FNR=0.0.
Confusion matrix: TP=5, TN=0, FP=6, FN=0.

## Limitations

No deployment-representative timestamped telemetry or independently verified triage labels are currently shipped. Do not use this report to claim deployment generalization, production triage accuracy, human workload savings, or full-system SLO compliance.

Machine-readable source: [`results/system_authoritative_report.json`](../results/system_authoritative_report.json).
