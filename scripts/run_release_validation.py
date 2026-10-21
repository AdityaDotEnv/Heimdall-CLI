#!/usr/bin/env python3
"""Run one reproducible validation pass and write the system report artifact."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import logging
import math
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOGGER = logging.getLogger("release_validation")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def load_config(path: Path) -> dict[str, Any]:
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or not {"dataset", "modules", "budgets", "paths"}.issubset(config):
        raise ValueError(f"Invalid release validation config: {path}")
    return config


def temporal_split_bounds(n_rows: int, train: float, validation: float, test: float) -> dict[str, tuple[int, int]]:
    """Return disjoint half-open chronological ranges; rounding remainder goes to test."""
    if n_rows < 0 or not math.isclose(train + validation + test, 1.0, abs_tol=1e-9):
        raise ValueError("Invalid row count or split fractions")
    train_end = int(n_rows * train)
    validation_end = train_end + int(n_rows * validation)
    return {"train": (0, train_end), "validation": (train_end, validation_end), "test": (validation_end, n_rows)}


def split_local_windows(rows: list[Any], window_size: int, stride: int, bounds: dict[str, tuple[int, int]]) -> dict[str, list[tuple[Any, ...]]]:
    """Construct windows independently inside each split, never across boundaries."""
    if window_size < 1 or stride < 1:
        raise ValueError("window_size and stride must be positive")
    result: dict[str, list[tuple[Any, ...]]] = {}
    for name, (begin, end) in bounds.items():
        result[name] = [tuple(rows[start : start + window_size]) for start in range(begin, end - window_size + 1, stride)]
    return result


def run_lstm(config: dict[str, Any]) -> dict[str, Any]:
    """Reuse the detector's maintained evaluator and preserve its scope metadata."""
    eval_config = resolve(config["modules"]["lstm"]["config"])
    command = [sys.executable, str(ROOT / "scripts/eval_lstm.py"), "--config", str(eval_config)]
    started = time.perf_counter()
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=900, check=False)
    elapsed = time.perf_counter() - started
    artifact_path = ROOT / "results/lstm/authoritative_result.json"
    if completed.returncode != 0 or not artifact_path.is_file():
        message = completed.stderr[-2000:] or completed.stdout[-2000:] or f"exit={completed.returncode}"
        return {"status": "unavailable", "reason": message, "runner_wall_seconds": elapsed}
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    metadata = artifact.get("metadata", {})
    metrics = artifact.get("metrics", {})
    minimum = int(config["modules"]["lstm"]["minimum_sequences_for_claim"])
    adequate = int(metrics.get("evaluation_sequence_count", 0)) >= minimum
    if int(metadata.get("window_size", 0)) != int(config["modules"]["lstm"]["expected_window_size"]):
        return {"status": "config_mismatch", "reason": "LSTM window size differs from release validation config", "sample_count": int(metrics.get("evaluation_sequence_count", 0))}
    fpr = float(metrics.get("false_positive_rate", 0.0))
    temporal = artifact.get("evaluation_mode") == "chronological_temporal_holdout"
    p95_ms = float((artifact.get("latency") or {}).get("p95_latency_ms", math.inf))
    return {
        "status": "measured_benchmark" if not temporal else "measured_temporal_holdout",
        "evaluation_mode": artifact.get("evaluation_mode"),
        "claim_scope": artifact.get("claim_scope"),
        "metrics": metrics,
        "latency": artifact.get("latency"),
        "adequate_sample_for_claim": adequate,
        "fpr_budget_pass": bool(adequate and fpr <= float(config["modules"]["lstm"]["max_fpr"])),
        "p95_latency_budget_pass": bool(math.isfinite(p95_ms) and p95_ms <= float(config["budgets"]["lstm_p95_inference_ms"])),
        "claim_verified": bool(adequate and temporal and fpr <= float(config["modules"]["lstm"]["max_fpr"])),
        "sample_count": int(metrics.get("evaluation_sequence_count", 0)),
        "dataset_version": metadata.get("dataset_version"),
        "dataset_path": metadata.get("dataset_path"),
        "repository_commit": (metadata.get("repository") or {}).get("commit"),
        "source_sha256": metadata.get("dataset_sha256"),
        "source_config_sha256": metadata.get("config_sha256"),
        "checkpoint_sha256": metadata.get("checkpoint_sha256"),
        "warning": "Temporal generalization is unproven without deployment-representative telemetry and checkpoint time-split provenance.",
        "runner_wall_seconds": elapsed,
    }


def run_triage(config: dict[str, Any]) -> dict[str, Any]:
    path = resolve(config["modules"]["triage"]["fixture"])
    payload = json.loads(path.read_text(encoding="utf-8"))
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        return {"status": "invalid_fixture", "reason": "No alert records found", "source_sha256": sha256(path)}
    declaration = str(payload.get("_meta", {}).get("label_type", "")).upper()
    synthetic = "SYNTHETIC" in declaration or "CONSTRUCTED" in declaration
    verified_required = bool(config["modules"]["triage"]["require_verified_ground_truth"])
    distribution: dict[str, int] = {}
    for record in alerts:
        verdict = str(record.get("ground_truth_verdict", "unlabeled"))
        distribution[verdict] = distribution.get(verdict, 0) + 1
    triage_cfg = config["modules"]["triage"]
    missing_classes = sorted(set(triage_cfg["required_verdicts"]) - set(distribution))
    underrepresented_classes = sorted(
        verdict for verdict in triage_cfg["required_verdicts"]
        if distribution.get(verdict, 0) < int(triage_cfg["minimum_examples_per_verdict"])
    )
    if verified_required and synthetic:
        return {
            "status": "not_evaluable",
            "reason": "Only constructed/synthetic triage labels exist; verified independent ground truth required by config.",
            "example_count": len(alerts),
            "class_distribution": distribution,
            "missing_classes": missing_classes or None,
            "underrepresented_classes": underrepresented_classes or None,
            "label_provenance": payload.get("_meta", {}).get("label_type", "not declared"),
            "production_metrics": None,
            "source_sha256": sha256(path),
        }
    return {
        "status": "eligible_for_evaluation",
        "example_count": len(alerts),
        "class_distribution": distribution,
        "missing_classes": missing_classes or None,
        "underrepresented_classes": underrepresented_classes or None,
        "label_provenance": payload.get("_meta", {}).get("label_type", "not declared"),
        "production_metrics": None,
        "reason": "A verified evaluator is required before accuracy metrics can be asserted.",
        "source_sha256": sha256(path),
    }


def _jaccard(left: set[str], right: set[str]) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def _stability(feature_sets: list[set[str]]) -> dict[str, Any]:
    if len(feature_sets) < 2:
        raise ValueError("At least two attribution runs required for stability")
    scores = [_jaccard(feature_sets[i], feature_sets[j]) for i in range(len(feature_sets)) for j in range(i + 1, len(feature_sets))]
    return {"pairwise_jaccard": scores, "mean_jaccard": float(statistics.mean(scores)), "runs": len(feature_sets)}


def run_xai(config: dict[str, Any]) -> dict[str, Any]:
    """Measure local explainer repeatability and masking effect on shipped fixtures."""
    try:
        import pandas as pd
        from src.detection.cnn_detector import CNNDetector
        from src.detection.feature_extraction import NSL_KDD_COLUMNS, nslkdd_to_features
        from src.detection.lstm_detector import LSTMDetector
        from src.detection.preprocessing import preprocess_event
        from src.detection.sequence import WINDOW_SIZE
        from src.xai.lime_explainer import LSTMExplainer
        from src.xai.shap_explainer import CNNExplainer

        settings = config["modules"]["xai"]
        rng = np.random.default_rng(int(config["dataset"]["random_seed"]))
        nsl_path = resolve(config["dataset"]["provenance"]["nslkdd"])
        raw_nsl = pd.read_csv(nsl_path, header=None, names=NSL_KDD_COLUMNS)
        lstm = LSTMDetector()
        lstm._ensure_loaded()
        scaled = np.asarray([
            preprocess_event(nslkdd_to_features(row), lstm._encoders, lstm._scaler)
            for row in raw_nsl.head(WINDOW_SIZE).to_dict(orient="records")
        ], dtype=np.float32)
        if scaled.shape != (WINDOW_SIZE, lstm._feature_config.get("n_features", 41)):
            raise ValueError(f"Need one full LSTM window from fixture, got {scaled.shape}")
        top_n = int(settings["top_features"])
        perturb_std = float(settings["input_perturbation_std_scaled"])
        lime_sets: list[set[str]] = []
        lime_deltas: list[float] = []
        lime_samples = int(settings["lime_perturbation_samples"])
        lime_repeats = int(settings["lime_stability_runs"])
        for run_id in range(lime_repeats):
            explainer = LSTMExplainer(lstm, random_state=int(config["dataset"]["random_seed"]) + run_id,
                                      n_training_samples=max(100, lime_samples), n_lime_samples=lime_samples)
            candidate = scaled + rng.normal(0.0, perturb_std, scaled.shape).astype(np.float32)
            attributions, _ = explainer.explain_sequence(candidate, alert_id=f"release-validation-{run_id}", top_n=top_n)
            names = {item.feature_name for item in attributions}
            if not names:
                raise ValueError("LIME returned no attributions")
            lime_sets.append(names)
            base_score = float(lstm._model.predict(candidate[None, ...], verbose=0).reshape(-1)[0])
            masked = candidate.copy()
            feature_names = list(lstm._feature_config["feature_names"])
            selected = [feature_names.index(name) for name in names if name in feature_names]
            masked[:, selected] = 0.0
            masked_score = float(lstm._model.predict(masked[None, ...], verbose=0).reshape(-1)[0])
            lime_deltas.append(base_score - masked_score)

        cnn_path = resolve(config["dataset"]["provenance"]["cicids2017"])
        flow_frame = pd.read_csv(cnn_path, nrows=2)
        if flow_frame.empty:
            raise ValueError("CICIDS fixture has no flow rows")
        cnn = CNNDetector()
        cnn._ensure_loaded()
        row = flow_frame.iloc[0].to_dict()
        normalize = lambda value: "".join(character.lower() for character in str(value) if character.isalnum())
        row_lookup = {normalize(k): v for k, v in row.items()}
        flow = {name: float(cnn._scaler_mean[i]) for i, name in enumerate(cnn._feature_columns)}
        for i, name in enumerate(cnn._feature_columns):
            raw_value = row_lookup.get(normalize(name))
            if raw_value is not None:
                try:
                    value = float(raw_value)
                    if math.isfinite(value):
                        flow[name] = value
                except (TypeError, ValueError):
                    continue
        with tempfile.TemporaryDirectory(prefix="heimdall-release-shap-") as cache_dir:
            shap = CNNExplainer(cnn, n_background=int(settings["shap_background_samples"]),
                                random_state=int(config["dataset"]["random_seed"]), cache_dir=cache_dir)
            # Force a fresh, seeded fixture-independent background. This avoids
            # silently inheriting a cache produced under a different sample count.
            background_rng = np.random.default_rng(int(config["dataset"]["random_seed"]))
            background = background_rng.standard_normal(
                size=(int(settings["shap_background_samples"]), len(cnn._feature_columns))
            ).astype(np.float32)
            shap.warm_up(background=background)
            shap_sets: list[set[str]] = []
            shap_deltas: list[float] = []
            original_scaled = shap._scale_batch([flow])[0]
            cnn_rng = np.random.default_rng(int(config["dataset"]["random_seed"]) + 100)
            for _ in range(int(settings["shap_stability_runs"])):
                perturbed_scaled = original_scaled + cnn_rng.normal(0.0, perturb_std, original_scaled.shape).astype(np.float32)
                perturbed_raw = {name: float(perturbed_scaled[i] * cnn._scaler_scale[i] + cnn._scaler_mean[i]) for i, name in enumerate(cnn._feature_columns)}
                values = shap.shap_values(perturbed_raw)
                selected_indices = np.argsort(-np.abs(values))[:top_n]
                names = {cnn._feature_columns[int(index)] for index in selected_indices}
                shap_sets.append(names)
                # Perturbed vectors are research inputs, not telemetry: score them
                # with the evaluation-only path (the live path rejects them).
                base_score = float(cnn.predict_proba_raw([perturbed_raw[c] for c in cnn._feature_columns])[0])
                masked = dict(perturbed_raw)
                for index in selected_indices:
                    masked[cnn._feature_columns[int(index)]] = float(cnn._scaler_mean[int(index)])
                masked_score = float(cnn.predict_proba_raw([masked[c] for c in cnn._feature_columns])[0])
                shap_deltas.append(base_score - masked_score)

        return {
            "status": "measured_fixture_smoke",
            "dataset_scope": "repository fixtures; not representative deployment telemetry",
            "background_provenance": f"SHAP uses {len(background)} seeded standard-normal scaled-space background rows; LIME training neighborhood is deterministic synthetic standard-normal data",
            "lime": {"stability": _stability(lime_sets), "faithfulness": {"probability_drop": lime_deltas, "mean_probability_drop": float(statistics.mean(lime_deltas))}, "samples_per_explanation": lime_samples},
            "shap": {"stability": _stability(shap_sets), "faithfulness": {"probability_drop": shap_deltas, "mean_probability_drop": float(statistics.mean(shap_deltas))}, "background_samples": int(len(background))},
            "thresholds": {"minimum_jaccard_stability": float(settings["minimum_jaccard_stability"]), "minimum_probability_drop": float(settings["minimum_probability_drop"])},
            "threshold_pass": {
                "lime_stability": _stability(lime_sets)["mean_jaccard"] >= float(settings["minimum_jaccard_stability"]),
                "shap_stability": _stability(shap_sets)["mean_jaccard"] >= float(settings["minimum_jaccard_stability"]),
                "lime_faithfulness": statistics.mean(lime_deltas) >= float(settings["minimum_probability_drop"]),
                "shap_faithfulness": statistics.mean(shap_deltas) >= float(settings["minimum_probability_drop"]),
            },
            "source_sha256": {"nslkdd_fixture": sha256(nsl_path), "cicids_fixture": sha256(cnn_path)},
        }
    except Exception as exc:
        LOGGER.exception("XAI evaluation unavailable")
        return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}", "limitations": ["No XAI quality metric is asserted when computation fails."]}


def _fixture_flow(config: dict[str, Any]) -> dict[str, float]:
    import pandas as pd
    from src.detection.cnn_detector import CNNDetector

    detector = CNNDetector()
    detector._ensure_loaded()
    path = resolve(config["dataset"]["provenance"]["cicids2017"])
    frame = pd.read_csv(path, nrows=1)
    if frame.empty:
        raise ValueError("CICIDS mock packet fixture is empty")
    source = frame.iloc[0].to_dict()
    normalize = lambda value: "".join(character.lower() for character in str(value) if character.isalnum())
    lookup = {normalize(key): value for key, value in source.items()}
    features = {name: float(detector._scaler_mean[i]) for i, name in enumerate(detector._feature_columns)}
    for i, name in enumerate(detector._feature_columns):
        candidate = lookup.get(normalize(name))
        try:
            parsed = float(candidate)
            if math.isfinite(parsed):
                features[name] = parsed
        except (TypeError, ValueError):
            continue
    return features


def run_e2e(config: dict[str, Any]) -> dict[str, Any]:
    """Trace fixture packet through real CNN+SHAP, with explicit deterministic triage adapter."""
    try:
        from src.detection.cnn_detector import CNNDetector
        from src.xai.shap_explainer import CNNExplainer

        count = int(config["modules"]["end_to_end"]["mock_packet_count"])
        detector = CNNDetector()
        detector._ensure_loaded()
        explainer = CNNExplainer(detector, n_background=int(config["modules"]["xai"]["shap_background_samples"]))
        packet = _fixture_flow(config)
        traces: list[dict[str, Any]] = []
        for index in range(count):
            timings: dict[str, float] = {}
            start_all = time.perf_counter()
            tick = time.perf_counter()
            event = dict(packet)
            timings["ingestion"] = (time.perf_counter() - tick) * 1000
            tick = time.perf_counter()
            from src.detection.mapping import InsufficientFeatureMapping

            try:
                prediction = detector.predict_features(event, flow_id=f"mock-{index}")
            except InsufficientFeatureMapping as exc:
                # The fixture row is incomplete/invalid for the CICIDS schema:
                # record that instead of scoring a fabricated vector.
                prediction = None
                LOGGER.warning("fixture flow not mappable: %s", exc)
            timings["detection"] = (time.perf_counter() - tick) * 1000
            tick = time.perf_counter()
            explanation = explainer.explain_features(event, top_n=int(config["modules"]["xai"]["top_features"]))
            timings["xai"] = (time.perf_counter() - tick) * 1000
            tick = time.perf_counter()
            if prediction is None:
                verdict = "insufficient_data"
            else:
                verdict = "escalate" if prediction.predicted_class == "attack" else "monitor"
            timings["triage"] = (time.perf_counter() - tick) * 1000
            traces.append({"stage_latency_ms": timings, "total_seconds": time.perf_counter() - start_all,
                           "mock_verdict": verdict, "attribution_count": len(explanation)})
        totals = [trace["total_seconds"] for trace in traces]
        limit = float(config["modules"]["end_to_end"]["claimed_runtime_seconds"])
        return {
            "status": "mock_pipeline_trace",
            "trace_scope": "fixture packet + real CNN inference and SHAP; deterministic local verdict adapter; excludes LLM triage, network I/O, analyst time, and forensic work",
            "packet_count": count,
            "stage_median_ms": {stage: float(statistics.median(trace["stage_latency_ms"][stage] for trace in traces)) for stage in config["modules"]["end_to_end"]["stages"]},
            "total_latency_seconds": {"p50": float(np.percentile(totals, 50)), "p95": float(np.percentile(totals, 95)), "samples": totals},
            "claimed_runtime_seconds": limit,
            "observed_mock_p95_budget_pass": bool(float(np.percentile(totals, 95)) <= float(config["budgets"]["e2e_p95_seconds"])),
            "claim_verified": False,
            "traces": traces,
        }
    except Exception as exc:
        LOGGER.exception("E2E smoke trace unavailable")
        return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}", "limitations": ["No complete-pipeline runtime claim is asserted."]}


def run_analyst_simulation(config: dict[str, Any]) -> dict[str, Any]:
    path = resolve(config["modules"]["triage"]["fixture"])
    payload = json.loads(path.read_text(encoding="utf-8"))
    entries = payload["alerts"]
    setting = config["modules"]["analyst_workflow"]
    limit = int(setting["alerts_per_simulation"])
    if len(entries) < limit:
        return {"status": "insufficient_scenarios", "reason": f"Need {limit} alerts; fixture contains {len(entries)}"}
    human = setting["assumed_human_seconds"]
    assisted = setting["assumed_assisted_seconds"]
    baseline_seconds = 0.0
    assisted_seconds = 0.0
    per_alert: list[dict[str, Any]] = []
    for entry in entries[:limit]:
        verdict = entry.get("ground_truth_verdict", "insufficient_data")
        key = verdict if verdict in human else "insufficient_data"
        before = float(human[key])
        after = float(assisted[key])
        baseline_seconds += before
        assisted_seconds += after
        per_alert.append({"scenario": key, "assumed_manual_seconds": before, "assumed_assisted_seconds": after})
    median_assisted = statistics.median(item["assumed_assisted_seconds"] for item in per_alert)
    return {
        "status": "assumption_driven_simulation",
        "scenario_count": len(per_alert),
        "label_provenance": payload.get("_meta", {}).get("label_type", "not declared"),
        "manual_total_assumed_seconds": baseline_seconds,
        "assisted_total_assumed_seconds": assisted_seconds,
        "simulated_median_assisted_minutes_per_alert": median_assisted / 60.0,
        "claimed_maximum_minutes": float(setting["claimed_maximum_minutes"]),
        "simulation_below_claimed_limit": bool(median_assisted / 60.0 < float(setting["claimed_maximum_minutes"])),
        "claim_verified": False,
        "observed_human_measurements": False,
        "assumptions_seconds": {"manual": human, "assisted": assisted},
        "limitations": ["Durations are configured assumptions, not instrumented analyst observations.", "Input verdict labels are synthetic and unsuitable for production workload claims."],
    }


def _ensure_nonempty_arrays(value: Any, path: str = "report") -> None:
    if isinstance(value, list):
        if not value:
            raise ValueError(f"Empty array is not permitted in report: {path}")
        for index, item in enumerate(value):
            _ensure_nonempty_arrays(item, f"{path}[{index}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            _ensure_nonempty_arrays(item, f"{path}.{key}")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite number in report: {path}")


def write_markdown(report: dict[str, Any], path: Path) -> None:
    lstm = report["modules"]["lstm"]
    xai = report["modules"]["xai"]
    e2e = report["modules"]["end_to_end"]
    workflow = report["modules"]["analyst_workflow"]
    triage = report["modules"]["triage"]
    metrics = lstm.get("metrics", {})
    confusion = metrics.get("confusion_matrix", {})
    lines = [
        "# Release validation report", "", f"Generated: {report['generated_at_utc']}", "",
        "This report is authoritative for this repository snapshot. It separates measured fixture smoke results from verified production claims.", "",
        "## Provenance and method", "",
        f"- LSTM benchmark: {lstm.get('dataset_version') or 'configured NSL-KDD corpus'} ({lstm.get('sample_count', 0)} windows), evaluated through the deployed preprocessing artifacts. NSL-KDD has no timestamps, so the run is benchmark-only. Windows are split-local; temporal deployment generalization is not established. Authoritative source: [`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json).",
        "- Triage: repository labels are explicitly constructed synthetic labels. Production accuracy is not calculated.",
        "- XAI: SHAP and LIME are measured on repository fixtures. LIME uses a deterministic synthetic perturbation neighborhood. Results are local smoke evidence, not validated explanation quality on production data.",
        "- E2E: fixture packet through real CNN and SHAP, followed by a deterministic verdict adapter. It excludes a live LLM, external services, and forensic stages.",
        "- Analyst workflow: deterministic arithmetic using configured assumed task durations; no human timing was collected.", "",
        "## Claimed versus reproduced", "",
        "| Claimed metric | Reproduced metric | Status / scope |", "|---|---:|---|",
        f"| LSTM FPR < 9.5% | {metrics.get('false_positive_rate', 'unavailable')} ({metrics.get('evaluation_sequence_count', 0)} windows) | {lstm.get('claim_scope', lstm.get('status'))}; sample adequacy={lstm.get('adequate_sample_for_claim', False)} |",
        f"| Triage quality on verified labels | {triage.get('status')} | {triage.get('reason', 'No verified independent labels') } |",
        f"| XAI stability / faithfulness | {xai.get('status')} | Fixture-only; inspect per-explainer scores in JSON |",
        f"| Complete pipeline ≈45 seconds | p50={e2e.get('total_latency_seconds', {}).get('p50', 'unavailable')}s, p95={e2e.get('total_latency_seconds', {}).get('p95', 'unavailable')}s | {e2e.get('status')}; claimed runtime unverified |",
        f"| Analyst workload <3 minutes | {workflow.get('simulated_median_assisted_minutes_per_alert', 'unavailable')} simulated minutes/alert | {workflow.get('status')}; no observed human measurements |", "",
        "## LSTM metric details", "",
        f"Accuracy={metrics.get('accuracy', 'unavailable')}; precision={metrics.get('precision', 'unavailable')}; recall={metrics.get('recall', 'unavailable')}; F1={metrics.get('f1', 'unavailable')}; FNR={metrics.get('false_negative_rate', 'unavailable')}.",
        f"Confusion matrix: TP={confusion.get('TP', 'n/a')}, TN={confusion.get('TN', 'n/a')}, FP={confusion.get('FP', 'n/a')}, FN={confusion.get('FN', 'n/a')}.",
        "", "## Limitations", "",
        "No deployment-representative timestamped telemetry or independently verified triage labels are currently shipped. Do not use this report to claim deployment generalization, production triage accuracy, human workload savings, or full-system SLO compliance.",
        "", f"Machine-readable source: [`results/system_authoritative_report.json`](../results/system_authoritative_report.json).", "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "configs/release_validation.yaml")
    args = parser.parse_args()
    config_path = args.config.resolve()
    config = load_config(config_path)
    seed = int(config["dataset"]["random_seed"])
    random.seed(seed)
    np.random.seed(seed)
    os.environ.setdefault("PYTHONHASHSEED", str(seed))
    LOGGER.info("Running LSTM, triage, XAI, E2E, and workflow validation")
    input_paths = [resolve(path) for path in config["dataset"]["provenance"].values()]
    model_paths = [ROOT / "models/lstm/lstm_threat_model.keras", ROOT / "models/cnn/cnn_cicids.pt"]
    library_versions: dict[str, str] = {"python": sys.version.split()[0], "numpy": np.__version__}
    import_names = {"pandas": "pandas", "tensorflow": "tensorflow", "torch": "torch",
                    "shap": "shap", "lime": "lime", "scikit_learn": "sklearn", "PyYAML": "yaml"}
    for module_name, import_name in import_names.items():
        try:
            package = __import__(import_name)
            try:
                version = importlib.metadata.version(module_name)
            except importlib.metadata.PackageNotFoundError:
                version = getattr(package, "__version__", "available")
            library_versions[module_name] = str(version)
        except ImportError:
            library_versions[module_name] = "unavailable"
    report = {
        "report_schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "overall_claim_status": "limited_evidence_no_deployment_claims",
        "metadata": {"config_path": str(config_path.relative_to(ROOT) if config_path.is_relative_to(ROOT) else config_path),
                     "config_sha256": sha256(config_path), "random_seed": seed,
                     "library_versions": library_versions,
                     "dataset_sha256": {str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path): sha256(path) for path in input_paths if path.is_file()},
                     "checkpoint_sha256": {str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path): sha256(path) for path in model_paths if path.is_file()}},
        "modules": {},
        "claim_policy": {"verified_deployment_generalization": False, "verified_triage_accuracy": False,
                         "verified_human_workload": False, "verified_full_pipeline_runtime": False},
        "evidence_tiers_present": ["benchmark", "synthetic", "mocked", "assumed"],
        "aggregation_note": "Measurements from different evidence tiers (benchmark, synthetic, mocked, assumed) are reported separately and cannot be collapsed into a single scalar score.",
        "limitations": [
            "NSL-KDD benchmark rows do not carry timestamps; LSTM score is benchmark-only.",
            "Triage fixture labels explicitly identify themselves as synthetic.",
            "Analyst workload durations are assumptions, not human observations.",
        ],
    }
    report["modules"]["lstm"] = dict(run_lstm(config), evidence_tier="benchmark")
    report["modules"]["triage"] = dict(run_triage(config), evidence_tier="synthetic")
    report["modules"]["xai"] = dict(run_xai(config), evidence_tier="synthetic")
    report["modules"]["end_to_end"] = dict(run_e2e(config), evidence_tier="mocked")
    report["modules"]["analyst_workflow"] = dict(run_analyst_simulation(config), evidence_tier="assumed")
    paths = config["paths"]
    output_path = resolve(paths["report_json"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _ensure_nonempty_arrays(report)
    temporary = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(output_path)
    write_markdown(report, resolve(paths["report_markdown"]))
    LOGGER.info("Wrote unified report: %s", output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
