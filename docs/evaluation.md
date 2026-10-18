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
| A running Ollama + `phi4-mini` | triage baseline, e2e demo | `ollama serve` and `ollama pull phi4-mini` |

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

> **LLM latency varies by more than an order of magnitude on the same host.**
> The 100-alert triage run averaged 8.7 s/alert, while individual calls measured
> later the same session took 107–135 s for the same model and prompt shape.
> Timeouts in `scripts/run_e2e_demo.py` (180 s) and `scripts/eval_triage.py`
> (120 s) are set for the slow end; override the demo with
> `LLM_TIMEOUT_SECONDS`. A triage timeout degrades the `reason` node to a skip
> rather than failing the investigation.

---

## 2. Claim index

| Claim | Status | Artifact | Scope |
|---|---|---|---|
| LSTM detection performance | **Measured (benchmark only)** | [`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json) | Full held-out NSL-KDD `KDDTest+`, 22,525 windows. No temporal or deployment generalization. |
| LSTM temporal generalization | **Not demonstrated** | — | NSL-KDD has no timestamps; no timestamped corpus exists in the LSTM's feature schema. |
| SHAP stability / faithfulness (CNN) | **Measured (held-out CICIDS2017)** | [`results/xai/20261017-issue136/`](../results/xai/20261017-issue136/) | Stratified held-out test flows; faithful (deletion/insertion gaps > 0 with realistic baselines) but **unstable** (Jaccard 0.35 vs 0.70 target). See [`docs/xai_evaluation.md`](xai_evaluation.md). |
| LIME stability / faithfulness (LSTM) | **Measured (held-out NSL-KDD windows)** | same run | Neither stable (0.13) nor faithful under real-background masking. Not evidence of temporal detection. |
| SHAP on synthetic training-mean flows | **Smoke fixture only** | [`results/xai_eval.json`](../results/xai_eval.json) (superseded) | Retained as a smoke test (`smoke_synthetic.json`); not evaluation evidence. |
| SHAP / LIME on fixtures | **Measured (fixture smoke)** | `modules.xai` in [`results/system_authoritative_report.json`](../results/system_authoritative_report.json) | Repository fixtures, not deployment telemetry. |
| Triage precision / recall / F1 | **Baseline against synthetic labels** | [`results/triage_eval_baseline.json`](../results/triage_eval_baseline.json) | Labels are synthetic. **Not production accuracy.** The release roll-up reports triage as `not_evaluable` for this reason. The v1 fixture's four rule IDs map one-to-one onto the labels, so it cannot show triage quality at all — superseded by benchmark v2 ([`triage_evaluation.md`](triage_evaluation.md)). |
| Triage benchmark v2 (LLM) | **Not yet run** | `results/triage_v2/<run_id>/metrics.json` (none committed) | Framework, frozen held-out split and Colab runner exist; only offline baselines have been measured ([`results/triage_v2/baselines/`](../results/triage_v2/baselines)). No LLM v2 performance is claimed. |
| Triage FPR / FNR | **Derived, not yet recorded in the artifact** | derived from the committed confusion matrix | FPR 0.714 (50/70), FNR 0.000 (0/30). `scripts/eval_triage.py` now records these directly; the committed artifact predates that change. See the note below. |
| End-to-end pipeline latency | **Mock-path only** | `modules.end_to_end` | Fixture packet, real CNN + SHAP, deterministic verdict adapter. Excludes LLM triage, network I/O and forensics. |
| "~45 second full pipeline" | **Unverified** | — | The mock trace cannot substantiate a wall-clock figure for the real pipeline. |
| "FPR below 9.5%" | **Not reproduced** | `results/lstm/authoritative_result.json` | Measured FPR is 1.0 at the shipped threshold. |
| Analyst workload | **Assumption-driven simulation** | `modules.analyst_workflow` | Arithmetic over declared per-verdict durations. **No human timings were collected.** |
| CNN detection performance | **Partially recorded** | `models/cnn/test_metrics.csv` | Training-time metrics from the notebook, not an independent evaluation run. |

---

### Triage baseline: current artifact state

[`results/triage_eval_baseline.json`](../results/triage_eval_baseline.json) is a
real measurement — 100 alerts, 100 live `phi4-mini` calls, no errors — but it
was produced **before** `scripts/eval_triage.py` was extended to record
FPR/FNR, latency percentiles and provenance. The committed artifact therefore
carries precision, recall, F1, AUC-ROC, mean latency and the full confusion
matrix, but not the newer fields.

Measured on that run:

| Metric | Value |
|---|---|
| Precision | 0.375 |
| Recall | 1.000 |
| F1 | 0.545 |
| AUC-ROC | 0.788 |
| Confusion matrix | TP 30 · FP 50 · TN 20 · FN 0 |
| Mean latency | 8.69 s/alert |

FPR (0.714) and FNR (0.000) above are arithmetic on that confusion matrix, not
separate measurements. Regenerating the artifact with the full schema is one
command (section 3) and takes roughly 15 minutes when the host answers at the
~8.7 s/alert rate of the original run; the same run costs hours when the model
is responding slowly, which is why the artifact was not regenerated in place.

**What the numbers say:** the triager escalates 80 of 100 alerts. Recall is
perfect because almost nothing is held back, and precision is 0.375 for the
same reason. AUC-ROC of 0.788 says the confidence scores do carry signal, so
the behaviour looks like a miscalibrated escalation threshold rather than an
inability to rank. Against synthetic labels this is a pipeline demonstration,
not a quality claim.

## 3. Reproduction commands

```bash
# 0. Prerequisites (once per checkout)
pip install -r requirements.txt
git lfs install && git lfs pull
scripts/download_datasets.sh --dataset nslkdd

# 1. Authoritative LSTM benchmark -> results/lstm/authoritative_result.json
python scripts/eval_lstm.py --config configs/lstm_eval.yaml

# 2. SHAP / LIME explanation quality on held-out data -> results/xai/<run_id>/
#    (see docs/xai_evaluation.md; notebooks/colab/05_xai_evaluation.ipynb on Colab)
python scripts/eval_xai_v2.py --mode all --data-root data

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
