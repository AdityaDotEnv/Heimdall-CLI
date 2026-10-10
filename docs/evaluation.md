# Evaluation and release-claim index

Every quantitative claim Heimdall makes should be traceable to an artifact you
can regenerate. This page is that index: claim → artifact → command →
prerequisites → scope.

If a number appears anywhere in this repository and is not listed here, treat
it as unverified.

---

## 1. Prerequisites

Evaluation inputs are deliberately not all committed. A clean checkout needs
the following before the commands in section 3 will run.

| Prerequisite | Needed by | How to get it |
|---|---|---|
| Python deps | everything | `pip install -r requirements.txt` |
| Git LFS content | LSTM, CNN, XAI | `git lfs install && git lfs pull` |
| Raw datasets (`data/raw/`, gitignored) | LSTM benchmark | `scripts/download_datasets.sh --dataset nslkdd` |
| Trained checkpoints (`models/`) | LSTM, CNN, XAI | Shipped in-repo; see the LFS note below |
| A running Ollama + `phi4-mini` | triage baseline only | `ollama serve` and `ollama pull phi4-mini` |

Each script fails with an actionable message when a prerequisite is missing,
rather than silently falling back to a smaller input. The test suite skips the
affected checks instead of failing, so `pytest` is green on a checkout that has
neither datasets nor LFS content.

> **Git LFS caveat.** `models/lstm/lstm_threat_model.keras` is declared
> LFS-tracked in `.gitattributes` but has been committed directly at least
> once, so `git lfs` reports *"Encountered 1 file that should have been a
> pointer, but wasn't"*. A checkout whose LFS state differs therefore yields a
> different model under the same path. Artifacts record `checkpoint_sha256` so
> this is detectable rather than silent. See
> [`docs/lstm_evaluation.md`](lstm_evaluation.md).

---

## 2. Claim index

| Claim | Status | Artifact | Scope |
|---|---|---|---|
| LSTM detection performance | **Measured (benchmark only)** | [`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json) | Full held-out NSL-KDD `KDDTest+`, 22,525 windows. No temporal or deployment generalization. |
| LSTM temporal generalization | **Not demonstrated** | — | NSL-KDD has no timestamps; no timestamped corpus exists in the LSTM's feature schema. |
| SHAP stability / faithfulness | **Measured (synthetic inputs)** | [`results/xai_eval.json`](../results/xai_eval.json) | Deterministic synthetic flows centred on the training mean. Smoke evidence. |
| SHAP / LIME on fixtures | **Measured (fixture smoke)** | `modules.xai` in [`results/system_authoritative_report.json`](../results/system_authoritative_report.json) | Repository fixtures, not deployment telemetry. |
| Triage precision / recall / F1 | **Baseline against synthetic labels** | [`results/triage_eval_baseline.json`](../results/triage_eval_baseline.json) | Labels are synthetic. **Not production accuracy.** The release roll-up reports triage as `not_evaluable` for this reason. |
| End-to-end pipeline latency | **Mock-path only** | `modules.end_to_end` | Fixture packet, real CNN + SHAP, deterministic verdict adapter. Excludes LLM triage, network I/O and forensics. |
| "~45 second full pipeline" | **Unverified** | — | The mock trace cannot substantiate a wall-clock figure for the real pipeline. |
| "FPR below 9.5%" | **Not reproduced** | `results/lstm/authoritative_result.json` | Measured FPR is 1.0 at the shipped threshold. |
| Analyst workload | **Assumption-driven simulation** | `modules.analyst_workflow` | Arithmetic over declared per-verdict durations. **No human timings were collected.** |
| CNN detection performance | **Partially recorded** | `models/cnn/test_metrics.csv` | Training-time metrics from the notebook, not an independent evaluation run. |

---

## 3. Reproduction commands

```bash
# 0. Prerequisites (once per checkout)
pip install -r requirements.txt
git lfs install && git lfs pull
scripts/download_datasets.sh --dataset nslkdd

# 1. Authoritative LSTM benchmark -> results/lstm/authoritative_result.json
python scripts/eval_lstm.py --config configs/lstm_eval.yaml

# 2. SHAP stability / faithfulness -> results/xai_eval.json
PYTHONPATH=. python scripts/eval_xai.py

# 3. Triage baseline (needs Ollama) -> results/triage_eval_baseline.json
OLLAMA_HOST=http://localhost:11434 LLM_PRIMARY_MODEL=phi4-mini \
    python scripts/eval_triage.py

# 4. Unified release validation -> results/system_authoritative_report.json
#    (re-runs the LSTM evaluation internally and rolls everything up)
python scripts/run_release_validation.py --config configs/release_validation.yaml
```

---

## 4. Regression checks

```bash
python -m pytest tests/evaluation tests/xai/test_eval_metrics.py scripts/test_validation_suite.py -q
```

These verify **evaluation correctness and reproducibility**: config/schema
agreement, label mapping, boundary-safe windowing, chronological split
ordering, artifact schema, NaN rejection, provenance completeness, and the
metric definitions themselves.

They deliberately assert **no performance thresholds**. A passing suite means
the evaluation is correct and reproducible — not that the models are good. The
artifacts above record what the models actually do, including where that is
poor.

---

## 5. Honest summary of current model quality

The evaluation framework works; the models underneath it are weak, and the
artifacts say so rather than hiding it.

- The **LSTM** barely discriminates on its benchmark (ROC-AUC 0.5418) and its
  shipped threshold of 0.01 sits below its minimum output score, so it labels
  every window an attack.
- **SHAP explanations** are unstable (mean Jaccard 0.2358 against a 0.70
  threshold) and show no faithful probability drop under ablation.
- **Triage** runs against synthetic labels only, so no production accuracy
  claim is available at any confidence.

These are measurements, not targets. Improving them is model work; this page
exists so that the next person can tell the difference between "not measured"
and "measured and poor".
