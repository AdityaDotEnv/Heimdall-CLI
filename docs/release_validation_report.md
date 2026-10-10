# Release validation report

Generated: 2026-10-10T14:33:10.234813+00:00

This report is authoritative for this repository snapshot. It separates measured fixture smoke results from verified production claims.

## Provenance and method

- LSTM benchmark: KDDTest+ (full canonical held-out test corpus, 22544 records) (22525 windows), evaluated through the deployed preprocessing artifacts. NSL-KDD has no timestamps, so the run is benchmark-only. Windows are split-local; temporal deployment generalization is not established. Authoritative source: [`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json).
- Triage: repository labels are explicitly constructed synthetic labels. Production accuracy is not calculated.
- XAI: SHAP and LIME are measured on repository fixtures. LIME uses a deterministic synthetic perturbation neighborhood. Results are local smoke evidence, not validated explanation quality on production data.
- E2E: fixture packet through real CNN and SHAP, followed by a deterministic verdict adapter. It excludes a live LLM, external services, and forensic stages.
- Analyst workflow: deterministic arithmetic using configured assumed task durations; no human timing was collected.

## Claimed versus reproduced

| Claimed metric | Reproduced metric | Status / scope |
|---|---:|---|
| LSTM FPR < 9.5% | 1.0 (22525 windows) | benchmark_only; sample adequacy=True |
| Triage quality on verified labels | not_evaluable | Only constructed/synthetic triage labels exist; verified independent ground truth required by config. |
| XAI stability / faithfulness | measured_fixture_smoke | Fixture-only; inspect per-explainer scores in JSON |
| Complete pipeline ≈45 seconds | p50=0.5064182959999926s, p95=0.9737262896000174s | mock_pipeline_trace; claimed runtime unverified |
| Analyst workload <3 minutes | 1.0 simulated minutes/alert | assumption_driven_simulation; no observed human measurements |

## LSTM metric details

Accuracy=0.569322974472808; precision=0.569322974472808; recall=1.0; F1=0.7255650796345017; FNR=0.0.
Confusion matrix: TP=12824, TN=0, FP=9701, FN=0.

## Limitations

No deployment-representative timestamped telemetry or independently verified triage labels are currently shipped. Do not use this report to claim deployment generalization, production triage accuracy, human workload savings, or full-system SLO compliance.

Machine-readable source: [`results/system_authoritative_report.json`](../results/system_authoritative_report.json).
