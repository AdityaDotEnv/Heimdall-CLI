"""SHAP (CNN) and LIME (LSTM) explanation-quality evaluation (issue #136).

Primary evaluation data are *held-out benchmark samples*:

* CNN -- ``data/processed/cicids2017/test.parquet`` (the split behind
  ``results/cnn/authoritative_result.json``). That parquet was standardised
  with ``data/processed/cicids2017/scaler.pkl``, which is **not** the
  checkpoint's scaler; rows are inverse-transformed with the parquet's own
  scaler and then scaled with the checkpoint statistics through
  ``CNNDetector.scale_batch`` -- the same path inference uses.
* LSTM -- ``KDDTest+`` rows, preprocessed with the detector's own
  ``nslkdd_to_features`` + ``preprocess_event`` and windowed like the
  training pipeline. This evaluates explanations of NSL-KDD windows; it does
  **not** establish temporal detection performance on live telemetry.

Backgrounds (SHAP background, LIME sampling statistics, masking baselines)
come from non-test data (CICIDS validation split / KDDTrain+). Thresholds
are read from ``threshold.json`` and are never re-selected here; the runner
checks they were chosen on the validation split.

The synthetic training-mean flows of ``src/xai/eval_metrics.py`` are kept
as a smoke fixture only (``smoke`` mode).
"""

from __future__ import annotations

import json
import platform
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np

from . import quality
from .consistency import assert_consistent, cnn_checks, file_sha256, lstm_checks, schema_hash

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "results" / "xai"


@dataclass
class EvalConfig:
    seed: int = 42
    per_stratum: int = 8
    stability_runs: int = 5
    top_k: int = 10
    n_random_orders: int = 10
    n_background: int = 200
    n_background_draws: int = 5
    shap_nsamples: int = 200
    lime_samples: int = 1000
    lime_top_k: int = 5
    lstm_rows: int = 4000
    fractions: tuple[float, ...] = quality.DEFAULT_FRACTIONS
    borderline_quantile: float = 0.02

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["fractions"] = list(self.fractions)
        return d


@dataclass
class Artifact:
    """Everything one evaluation run produced."""

    name: str
    payload: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Provenance                                                                   #
# --------------------------------------------------------------------------- #


def environment() -> dict[str, Any]:
    import importlib.metadata as md

    versions = {}
    # Distribution aliases: TensorFlow ships as tensorflow, tensorflow-cpu, ...
    aliases = {"tensorflow": ("tensorflow", "tensorflow-cpu", "tensorflow-gpu", "tensorflow-intel", "tensorflow-macos")}
    for lib in ("numpy", "pandas", "scikit-learn", "torch", "tensorflow", "keras", "shap", "lime", "matplotlib", "pyarrow"):
        versions[lib] = "not installed"
        for dist in aliases.get(lib, (lib,)):
            try:
                versions[lib] = md.version(dist) if dist == lib else f"{md.version(dist)} ({dist})"
                break
            except Exception:  # noqa: BLE001
                continue
    try:
        from src.evaluation.reporting import get_git_info

        git = get_git_info()
    except Exception:  # noqa: BLE001
        git = {}
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "libraries": versions,
        "git": git,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "metric_definitions_version": quality.METRIC_DEFINITIONS_VERSION,
    }


def check_threshold_provenance(model_dir: Path, checkpoint_sha256: str | None) -> dict[str, Any]:
    """Thresholds must come from validation data, for this checkpoint."""
    path = Path(model_dir) / "threshold.json"
    if not path.exists():
        return {"present": False}
    data = json.loads(path.read_text())
    source = data.get("source_split")
    out = {
        "present": True,
        "threshold": data.get("threshold"),
        "source_split": source,
        "selected_on_validation": source in ("validation", "val"),
        "checkpoint_matches": data.get("checkpoint_sha256") in (None, checkpoint_sha256),
    }
    if source not in (None, "validation", "val"):
        raise ValueError(f"threshold in {path} was selected on {source!r}; evaluation must not use test-tuned thresholds")
    return out


def build_cnn_detector(models_dir: Path, configuration: str, processed_scaler: Path | None = None) -> Any:
    """``runtime``: what CNNDetector loads in production (cnn_cicids.pt + bundled scaler).
    ``authoritative``: the checkpoint behind results/cnn/authoritative_result.json and
    threshold.json (cnn_cicids_best.pt) with the processed-data scaler it was evaluated with."""
    from src.detection.cnn_detector import CNNDetector

    if configuration == "runtime":
        detector = CNNDetector(model_dir=models_dir / "cnn")
    elif configuration == "authoritative":
        import joblib

        if processed_scaler is None:
            raise ValueError("authoritative configuration needs the processed-data scaler")
        scaler = joblib.load(processed_scaler)
        detector = CNNDetector(
            model_dir=models_dir / "cnn",
            checkpoint_filename="cnn_cicids_best.pt",
            preprocessor={
                "feature_columns": [str(c) for c in scaler.feature_names_in_],
                "scaler_mean": np.asarray(scaler.mean_),
                "scaler_scale": np.asarray(scaler.scale_),
                "source": f"{processed_scaler.name} (sha256 {file_sha256(processed_scaler)[:12]})",
            },
        )
    else:
        raise ValueError(configuration)
    detector._ensure_loaded()
    return detector


# --------------------------------------------------------------------------- #
# CICIDS2017 / CNN data                                                        #
# --------------------------------------------------------------------------- #


def load_cicids(parquet: Path, scaler_pkl: Path, detector: Any, *, max_rows: int | None = None) -> dict[str, Any]:
    """Raw-unit rows in checkpoint column order, labels, and provenance."""
    import joblib
    import pandas as pd

    detector._ensure_loaded()
    frame = pd.read_parquet(parquet)
    if max_rows:
        frame = frame.sample(n=min(max_rows, len(frame)), random_state=0) if len(frame) > max_rows else frame
    scaler = joblib.load(scaler_pkl)
    names = [str(n).strip() for n in getattr(scaler, "feature_names_in_", [])]
    columns = [c.strip() for c in detector._feature_columns]
    if names and names != columns:
        raise ValueError("processed parquet feature order differs from the checkpoint columns")
    raw = scaler.inverse_transform(frame[[c for c in frame.columns if c != "label"]].to_numpy(dtype=np.float64))
    # inverse_transform leaves float noise (137.0000000000009, -5.7e-14) that
    # the telemetry mapping layer rightly rejects as non-integral / negative.
    # Snap it back to the original raw values: integers within 1e-6, and
    # |x| < 1e-9 to 0. Changes are far below the scaler resolution.
    snapped = np.where(np.abs(raw - np.round(raw)) < 1e-6, np.round(raw), raw)
    snapped[np.abs(snapped) < 1e-9] = 0.0
    snap_max = float(np.max(np.abs(snapped - raw))) if raw.size else 0.0
    raw = snapped
    return {
        "raw": raw,
        "labels": frame["label"].to_numpy(dtype=int),
        "provenance": {
            "file": str(parquet),
            "sha256": file_sha256(parquet),
            "scaler_sha256": file_sha256(scaler_pkl),
            "rows": int(len(frame)),
            "inverse_transform_snap_max_abs_change": snap_max,
            "parquet_scaler_vs_checkpoint_max_relative_mean_diff": float(
                np.max(np.abs(scaler.mean_ - detector._scaler_mean) / (np.abs(detector._scaler_mean) + 1e-9))
            ),
        },
    }


def select_strata(
    scores: np.ndarray,
    labels: np.ndarray,
    threshold_score: float,
    *,
    per_stratum: int,
    borderline_quantile: float,
    seed: int,
) -> dict[str, list[int]]:
    """Stratified sample: benign/attack x correct/incorrect, plus borderline."""
    rng = np.random.default_rng(seed)
    pred = (scores >= threshold_score).astype(int)
    strata = {
        "benign_correct": np.flatnonzero((labels == 0) & (pred == 0)),
        "benign_misclassified": np.flatnonzero((labels == 0) & (pred == 1)),
        "attack_correct": np.flatnonzero((labels == 1) & (pred == 1)),
        "attack_missed": np.flatnonzero((labels == 1) & (pred == 0)),
    }
    distance = np.abs(scores - threshold_score)
    cutoff = np.quantile(distance, borderline_quantile)
    strata["borderline"] = np.flatnonzero(distance <= cutoff)
    chosen: dict[str, list[int]] = {}
    used: set[int] = set()
    for name, pool in strata.items():
        pool = np.array([i for i in pool if i not in used])
        take = rng.choice(pool, size=min(per_stratum, pool.size), replace=False) if pool.size else np.array([], dtype=int)
        chosen[name] = [int(i) for i in take]
        used.update(chosen[name])
    return chosen


def cached_logits(detector: Any, data: dict[str, Any]) -> tuple[np.ndarray, np.ndarray]:
    """``(scaled_rows, logits)`` for every row, computed once per checkpoint+preprocessor."""
    key = f"_cache_{detector.checkpoint_sha256}_{getattr(detector, 'preprocessor_source', '')}"
    if key not in data:
        scaled = detector.scale_batch(data["raw"])
        data[key] = (scaled, detector.logits_scaled(scaled))
    return data[key]


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-12, 1 - 1e-12)
    return np.log(p / (1 - p))


# --------------------------------------------------------------------------- #
# SHAP evaluation                                                              #
# --------------------------------------------------------------------------- #


def evaluate_shap(
    detector: Any,
    data: dict[str, Any],
    background_raw: np.ndarray,
    config: EvalConfig,
    *,
    algorithm: str = "gradient",
    nsamples: int | None = None,
    background_mode: str = "real",
    sample_indices: dict[str, list[int]] | None = None,
    log: Callable[[str], None] = lambda m: None,
) -> dict[str, Any]:
    """Stability and faithfulness of SHAP on stratified held-out CICIDS samples."""
    import tempfile

    from .shap_explainer import CNNExplainer

    rng = np.random.default_rng(config.seed)
    bg_idx = rng.choice(background_raw.shape[0], size=min(config.n_background, background_raw.shape[0]), replace=False)
    background_scaled = detector.scale_batch(background_raw[bg_idx])
    if background_mode == "synthetic":
        explainer_bg = np.random.default_rng(config.seed).standard_normal(background_scaled.shape).astype(np.float32)
    else:
        explainer_bg = background_scaled

    raw = data["raw"]
    scaled_all, logits = cached_logits(detector, data)
    thr = float(detector._threshold)
    thr_logit = float(_logit(np.array([thr]))[0])
    if sample_indices is None:
        sample_indices = select_strata(
            logits, data["labels"], thr_logit, per_stratum=config.per_stratum,
            borderline_quantile=config.borderline_quantile, seed=config.seed,
        )

    def make_explainer(rseed: int | None) -> CNNExplainer:
        exp = CNNExplainer(
            detector, algorithm=algorithm, n_background=explainer_bg.shape[0], random_state=config.seed,
            cache_dir=tempfile.mkdtemp(prefix="heimdall-xai-"), nsamples=nsamples or config.shap_nsamples, rseed=rseed,
        )
        exp.warm_up(background=explainer_bg)
        return exp

    explainer = make_explainer(None)
    checks = cnn_checks(detector, explainer, raw[[i for ids in sample_indices.values() for i in ids][:8]],
                        expected_columns=detector._feature_columns)
    assert_consistent(checks)

    baselines = quality.masking_baselines(background_scaled, n_background_draws=config.n_background_draws, seed=config.seed)
    validity = {
        name: quality.baseline_validity(vecs, background_scaled, detector.unscale_batch)
        for name, vecs in baselines.items()
    }

    per_sample = []
    curves: dict[str, list[quality.CurveResult]] = {f"{b}/{s}": [] for b in baselines for s in ("logit", "probability")}
    failures = 0
    runtimes = []
    columns = detector._feature_columns
    for stratum, ids in sample_indices.items():
        for idx in ids:
            x = scaled_all[idx]
            pred_attack = logits[idx] >= thr_logit
            sign = 1.0 if pred_attack else -1.0
            runs = []
            try:
                for r in range(config.stability_runs):
                    explainer.rseed = config.seed * 1000 + r
                    start = time.perf_counter()
                    runs.append(explainer._raw_shap_values(x.reshape(1, -1))[0])
                    runtimes.append(time.perf_counter() - start)
            except Exception as exc:  # noqa: BLE001 - failure rate is a metric
                failures += 1
                per_sample.append({"index": idx, "stratum": stratum, "status": "failed", "failure_reason": f"{type(exc).__name__}: {exc}"})
                continue
            stab = quality.stability(runs, config.top_k)
            attr = np.asarray(runs[0]) * sign
            sample_curves = {}
            for b_name, vecs in baselines.items():
                for score_name in ("logit", "probability"):
                    def score_fn(batch: np.ndarray, _s=score_name) -> np.ndarray:
                        z = detector.logits_scaled(batch.astype(np.float32))
                        out = z if _s == "logit" else 1.0 / (1.0 + np.exp(-z))
                        return sign * out if _s == "logit" else (out if pred_attack else 1.0 - out)

                    res = quality.faithfulness_curves(
                        score_fn, x, attr, vecs, fractions=config.fractions,
                        n_random=config.n_random_orders, seed=config.seed + idx,
                    )
                    curves[f"{b_name}/{score_name}"].append(res)
                    sample_curves[f"{b_name}/{score_name}"] = {
                        "deletion_gap": res.deletion_gap, "insertion_gap": res.insertion_gap,
                    }
            prob = float(1 / (1 + np.exp(-logits[idx])))
            per_sample.append({
                "index": int(idx), "stratum": stratum, "label": int(data["labels"][idx]),
                "predicted": "attack" if pred_attack else "benign", "probability": prob, "logit": float(logits[idx]),
                "probability_saturated": bool(prob >= 1 - 1e-6 or prob <= 1e-6),
                "stability": stab, "top_features": [columns[i] for i in quality.rank_features(runs[0])[: config.top_k]],
                "curves": sample_curves, "status": "ok",
            })
        log(f"SHAP stratum {stratum}: {len(ids)} samples")

    ok = [s for s in per_sample if s["status"] == "ok"]
    explained = len(per_sample)
    return {
        "explainer": f"shap.{'GradientExplainer' if algorithm == 'gradient' else 'DeepExplainer'}",
        "explainer_config": {**explainer.config(), "nsamples": nsamples or config.shap_nsamples, "rseed_scheme": "seed*1000+run"},
        "checkpoint": {"file": getattr(detector, "checkpoint_filename", None), "sha256": detector.checkpoint_sha256,
                       "preprocessor": getattr(detector, "preprocessor_source", "checkpoint"),
                       "threshold": float(detector._threshold)},
        "background_mode": background_mode,
        "consistency_checks": [c.to_dict() for c in checks],
        "samples_by_stratum": {k: len(v) for k, v in sample_indices.items()},
        "stability": {
            "k": config.top_k, "runs": config.stability_runs,
            "tie_handling": "rank by |attribution| desc, ties -> lower feature index",
            "mean_jaccard": float(np.mean([s["stability"]["mean_jaccard"] for s in ok])) if ok else None,
            "min_jaccard": float(np.min([s["stability"]["min_jaccard"] for s in ok])) if ok else None,
        },
        "faithfulness": {key: quality.summarize_curves(vals) for key, vals in curves.items()},
        "mean_curves": {key: _mean_curve(vals) for key, vals in curves.items()},
        "baseline_validity": validity,
        "runtime_seconds_per_explanation": {"mean": float(np.mean(runtimes)) if runtimes else None,
                                            "p95": float(np.percentile(runtimes, 95)) if runtimes else None},
        "failure_rate": failures / explained if explained else None,
        "saturated_probability_share": float(np.mean([s["probability_saturated"] for s in ok])) if ok else None,
        "per_sample": per_sample,
    }


def _mean_curve(results: Sequence[quality.CurveResult]) -> dict[str, list[float]]:
    if not results:
        return {}
    keys = ("deletion", "insertion", "random_deletion", "random_insertion")
    return {"fractions": list(results[0].fractions),
            **{k: np.mean([getattr(r, k) for r in results], axis=0).tolist() for k in keys}}


# --------------------------------------------------------------------------- #
# NSL-KDD / LSTM data                                                          #
# --------------------------------------------------------------------------- #


def load_nslkdd_windows(txt: Path, detector: Any, *, max_rows: int, start_row: int = 0) -> dict[str, Any]:
    """Preprocess KDD rows with the detector's own pipeline and build windows."""
    import pandas as pd

    from src.detection.feature_extraction import NSL_KDD_COLUMNS, nslkdd_to_features
    from src.detection.preprocessing import preprocess_event
    from src.detection.sequence import WINDOW_SIZE, build_sequences

    detector._ensure_loaded()
    frame = pd.read_csv(txt, header=None, names=NSL_KDD_COLUMNS).iloc[start_row:start_row + max_rows]
    vectors, labels, skipped = [], [], 0
    for row in frame.to_dict(orient="records"):
        try:
            vectors.append(preprocess_event(nslkdd_to_features(row), detector._encoders, detector._scaler))
            labels.append(0 if str(row["label"]).strip() == "normal" else 1)
        except Exception:  # noqa: BLE001 - malformed rows are counted, not imputed
            skipped += 1
    X = np.asarray(vectors, dtype=np.float32)
    y = np.asarray(labels, dtype=int)
    windows, window_labels = _windows(X, y, WINDOW_SIZE)
    return {
        "windows": windows,
        "labels": window_labels,
        "provenance": {"file": str(txt), "sha256": file_sha256(txt), "rows_read": int(len(frame)),
                       "rows_skipped": skipped, "windows": int(len(windows)), "label_strategy": "last_event"},
    }


def _windows(X: np.ndarray, y: np.ndarray, size: int, stride: int = 1) -> tuple[np.ndarray, np.ndarray]:
    if len(X) < size:
        return np.zeros((0, size, X.shape[1] if X.ndim == 2 else 0), dtype=np.float32), np.zeros(0, dtype=int)
    idx = np.arange(0, len(X) - size + 1, stride)
    return np.stack([X[i:i + size] for i in idx]).astype(np.float32), y[idx + size - 1]


def evaluate_lime(
    detector: Any,
    data: dict[str, Any],
    background_windows: np.ndarray,
    config: EvalConfig,
    *,
    log: Callable[[str], None] = lambda m: None,
) -> dict[str, Any]:
    """Stability and faithfulness of LIME on stratified held-out NSL-KDD windows."""
    from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES

    from .lime_explainer import LSTMExplainer

    windows = data["windows"]
    probs = detector.predict_proba_windows(windows)
    scores = _logit(probs)
    thr_logit = float(_logit(np.array([detector._threshold]))[0])
    indices = select_strata(scores, data["labels"], thr_logit, per_stratum=config.per_stratum,
                            borderline_quantile=config.borderline_quantile, seed=config.seed)

    rng = np.random.default_rng(config.seed)
    bg = background_windows[rng.choice(len(background_windows), size=min(config.n_background, len(background_windows)), replace=False)]

    def make(seed: int) -> LSTMExplainer:
        return LSTMExplainer(detector, random_state=seed, n_lime_samples=config.lime_samples, training_windows=bg)

    probe = make(config.seed)
    probe.warm_up()
    checks = lstm_checks(detector, probe, windows[[i for ids in indices.values() for i in ids][:6]])
    assert_consistent(checks)

    flat_bg = bg.reshape(bg.shape[0], -1)
    baselines = quality.masking_baselines(flat_bg, n_background_draws=config.n_background_draws, seed=config.seed)
    def unscale_flat(v: np.ndarray) -> np.ndarray:
        arr = np.asarray(v, dtype=np.float64)
        arr = arr.reshape(1, -1) if arr.ndim == 1 else arr
        return detector.unscale_rows(arr.reshape(-1, w_features)).reshape(arr.shape[0], -1)

    w_features = windows.shape[2]
    validity = {name: quality.baseline_validity(vecs, flat_bg, unscale_flat) for name, vecs in baselines.items()}

    explainers = [make(config.seed * 1000 + r) for r in range(config.stability_runs)]
    for e in explainers:
        e.warm_up()

    per_sample, failures, runtimes = [], 0, []
    curves: dict[str, list[quality.CurveResult]] = {b: [] for b in baselines}
    for stratum, ids in indices.items():
        for idx in ids:
            w = windows[idx]
            pred_anomaly = probs[idx] >= detector._threshold
            sign = 1.0 if pred_anomaly else -1.0
            cell_runs, base_runs = [], []
            try:
                for e in explainers:
                    start = time.perf_counter()
                    attrs, _ = e.explain_sequence(w, top_n=len(NSL_KDD_FEATURE_NAMES))
                    runtimes.append(time.perf_counter() - start)
                    cell_runs.append(e.last_cell_weights.copy())
                    agg = {a.feature_name: a.attribution for a in attrs}
                    base_runs.append([agg.get(n, 0.0) for n in NSL_KDD_FEATURE_NAMES])
            except Exception as exc:  # noqa: BLE001
                failures += 1
                per_sample.append({"index": int(idx), "stratum": stratum, "status": "failed", "failure_reason": f"{type(exc).__name__}: {exc}"})
                continue

            def score_fn(batch: np.ndarray) -> np.ndarray:
                p = detector.predict_proba_windows(batch.reshape(-1, w.shape[0], w.shape[1]))
                return sign * _logit(p)

            sample_curves = {}
            for b_name, vecs in baselines.items():
                res = quality.faithfulness_curves(score_fn, w.ravel(), np.asarray(cell_runs[0]) * sign, vecs,
                                                  fractions=config.fractions, n_random=config.n_random_orders,
                                                  seed=config.seed + int(idx))
                curves[b_name].append(res)
                sample_curves[b_name] = {"deletion_gap": res.deletion_gap, "insertion_gap": res.insertion_gap}
            per_sample.append({
                "index": int(idx), "stratum": stratum, "label": int(data["labels"][idx]),
                "predicted": "anomaly" if pred_anomaly else "benign", "probability": float(probs[idx]),
                "stability_base_features": quality.stability(base_runs, config.lime_top_k),
                "stability_cells": quality.stability(cell_runs, config.top_k),
                "top_features": [NSL_KDD_FEATURE_NAMES[i] for i in quality.rank_features(base_runs[0])[: config.lime_top_k]],
                "curves": sample_curves, "status": "ok",
            })
        log(f"LIME stratum {stratum}: {len(ids)} samples")

    ok = [s for s in per_sample if s["status"] == "ok"]
    explained = len(per_sample)
    return {
        "explainer": "lime.LimeTabularExplainer",
        "explainer_config": {**probe.config(), "seed_scheme": "seed*1000+run"},
        "consistency_checks": [c.to_dict() for c in checks],
        "samples_by_stratum": {k: len(v) for k, v in indices.items()},
        "stability": {
            "base_features": {"k": config.lime_top_k, "runs": config.stability_runs,
                              "mean_jaccard": float(np.mean([s["stability_base_features"]["mean_jaccard"] for s in ok])) if ok else None},
            "cells": {"k": config.top_k, "runs": config.stability_runs,
                      "mean_jaccard": float(np.mean([s["stability_cells"]["mean_jaccard"] for s in ok])) if ok else None},
            "tie_handling": "rank by |attribution| desc, ties -> lower index",
        },
        "faithfulness": {key: quality.summarize_curves(vals) for key, vals in curves.items()},
        "mean_curves": {key: _mean_curve(vals) for key, vals in curves.items()},
        "baseline_validity": validity,
        "runtime_seconds_per_explanation": {"mean": float(np.mean(runtimes)) if runtimes else None,
                                            "p95": float(np.percentile(runtimes, 95)) if runtimes else None},
        "failure_rate": failures / explained if explained else None,
        "scope_note": "NSL-KDD windows of consecutive KDDTest+ records; not evidence of temporal detection on live telemetry.",
        "per_sample": per_sample,
    }


# --------------------------------------------------------------------------- #
# Diagnosis of the existing SHAP results (Phase 4)                             #
# --------------------------------------------------------------------------- #


def diagnose_shap(
    detector: Any,
    data: dict[str, Any],
    background_raw: np.ndarray,
    config: EvalConfig,
    *,
    log: Callable[[str], None] = lambda m: None,
) -> dict[str, Any]:
    """Test the candidate causes of the low stability / negative faithfulness
    recorded in results/xai_eval.json, each in isolation, on one fixed set of
    held-out samples. Metric definitions are those of :mod:`.quality`."""
    from .eval_metrics import synthetic_flows

    small = EvalConfig(**{**config.__dict__, "per_stratum": max(2, config.per_stratum // 3)})
    scaled_all, logits = cached_logits(detector, data)
    thr_logit = float(_logit(np.array([detector._threshold]))[0])
    fixed = select_strata(logits, data["labels"], thr_logit, per_stratum=small.per_stratum,
                          borderline_quantile=small.borderline_quantile, seed=small.seed)
    out: dict[str, Any] = {"samples_by_stratum": {k: len(v) for k, v in fixed.items()}}

    # 1. Preprocessing: what if the parquet's own scaling were fed to the model?
    import joblib

    probs = 1 / (1 + np.exp(-logits))
    out["model_output_saturation"] = {
        "threshold": float(detector._threshold),
        "share_probability_ge_1_minus_1e-6": float(np.mean(probs >= 1 - 1e-6)),
        "share_probability_le_1e-6": float(np.mean(probs <= 1e-6)),
        "logit_percentiles": {q: float(np.percentile(logits, q)) for q in (1, 25, 50, 75, 99)},
    }
    log("diagnosis: saturation measured")

    # 2. Realism of the old synthetic inputs and of a N(0,1) scaled background.
    raw_bg = background_raw[: min(5000, len(background_raw))]
    nonneg = np.all(raw_bg >= 0, axis=0)
    integral = np.all(np.isclose(raw_bg, np.round(raw_bg)), axis=0)
    smoke = np.array([[f[c] for c in detector._feature_columns] for f in synthetic_flows(detector._feature_columns, n=200, detector=detector, seed=42)])
    synth_bg = detector.unscale_batch(np.random.default_rng(0).standard_normal((200, len(detector._feature_columns))))
    out["perturbation_realism"] = {
        "nonnegative_features_in_real_data": int(nonneg.sum()),
        "integral_features_in_real_data": int(integral.sum()),
        "old_smoke_flows_share_with_negative_value_in_nonnegative_feature": float(np.mean(np.any(smoke[:, nonneg] < 0, axis=1))),
        "synthetic_background_share_rows_with_negative_value_in_nonnegative_feature": float(np.mean(np.any(synth_bg[:, nonneg] < 0, axis=1))),
        "synthetic_background_share_values_negative_in_nonnegative_features": float(np.mean(synth_bg[:, nonneg] < 0)),
    }
    log("diagnosis: perturbation realism measured")

    # 3-6. Background, sample count, sampling variability, explainer choice.
    variants: dict[str, dict[str, Any]] = {}
    for name, kwargs in (
        ("synthetic_background_n200", dict(background_mode="synthetic", nsamples=200)),
        ("real_background_n50", dict(background_mode="real", nsamples=50)),
        ("real_background_n200", dict(background_mode="real", nsamples=200)),
        ("real_background_n1000", dict(background_mode="real", nsamples=1000)),
    ):
        start = time.perf_counter()
        res = evaluate_shap(detector, data, background_raw, small, sample_indices=fixed, **kwargs)
        variants[name] = {
            "stability_mean_jaccard": res["stability"]["mean_jaccard"],
            "deletion_gap_logit_mean_baseline": res["faithfulness"]["mean/logit"]["mean_deletion_gap"],
            "insertion_gap_logit_mean_baseline": res["faithfulness"]["mean/logit"]["mean_insertion_gap"],
            "deletion_gap_probability_mean_baseline": res["faithfulness"]["mean/probability"]["mean_deletion_gap"],
            "deletion_gap_logit_background_baseline": res["faithfulness"]["background/logit"]["mean_deletion_gap"],
            "runtime_seconds_per_explanation": res["runtime_seconds_per_explanation"]["mean"],
            "wall_seconds": time.perf_counter() - start,
        }
        log(f"diagnosis: variant {name} done")
    out["variants"] = variants

    # Determinism: identical rseed should reproduce identical attributions.
    from .shap_explainer import CNNExplainer
    import tempfile

    bg_scaled = detector.scale_batch(background_raw[: config.n_background])
    exp = CNNExplainer(detector, n_background=bg_scaled.shape[0], cache_dir=tempfile.mkdtemp(), rseed=7)
    exp.warm_up(background=bg_scaled)
    first = next(i for ids in fixed.values() for i in ids)
    a = exp._raw_shap_values(scaled_all[first:first + 1])[0]
    b = exp._raw_shap_values(scaled_all[first:first + 1])[0]
    out["fixed_seed_reproducibility_max_abs_diff"] = float(np.max(np.abs(a - b)))

    # Additivity of GradientExplainer on real backgrounds (efficiency gap).
    exp_value = exp.expected_value()
    gaps = []
    for idx in [i for ids in fixed.values() for i in ids][:10]:
        vals = exp._raw_shap_values(scaled_all[idx:idx + 1])[0]
        p = float(1 / (1 + np.exp(-logits[idx])))
        gaps.append(abs(float(vals.sum()) - (p - exp_value)))
    out["gradient_shap_additivity_abs_error"] = {"mean": float(np.mean(gaps)), "max": float(np.max(gaps)),
                                                 "note": "GradientExplainer is an expected-gradients approximation; exact additivity is not guaranteed"}
    # Alternative explainer.
    # DeepExplainer registers autograd hooks on the module it explains and does
    # not remove them, so it runs on a private copy of the model, last.
    import copy

    deep_detector = copy.copy(detector)
    deep_detector._model = copy.deepcopy(detector._model)
    try:
        res = evaluate_shap(deep_detector, data, background_raw, EvalConfig(**{**small.__dict__, "per_stratum": 1, "stability_runs": 2}),
                            algorithm="deep", sample_indices={k: v[:1] for k, v in fixed.items()})
        out["deep_explainer"] = {"status": "ok", "deletion_gap_logit": res["faithfulness"]["mean/logit"]["mean_deletion_gap"],
                                 "runtime_seconds_per_explanation": res["runtime_seconds_per_explanation"]["mean"]}
    except Exception as exc:  # noqa: BLE001 - recorded as a finding
        out["deep_explainer"] = {"status": "failed", "failure_reason": f"{type(exc).__name__}: {str(exc)[:300]}"}
    log("diagnosis: alternative explainer tried")

    return out


# --------------------------------------------------------------------------- #
# Plots and artefacts                                                          #
# --------------------------------------------------------------------------- #


def plot_curves(mean_curves: dict[str, dict[str, list[float]]], title: str, path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    keys = [k for k, v in mean_curves.items() if v]
    fig, axes = plt.subplots(1, len(keys), figsize=(4 * len(keys), 3.2), squeeze=False)
    for ax, key in zip(axes[0], keys):
        c = mean_curves[key]
        ax.plot(c["fractions"], c["deletion"], label="deletion (attribution)", color="#c0392b")
        ax.plot(c["fractions"], c["random_deletion"], label="deletion (random)", color="#c0392b", linestyle="--")
        ax.plot(c["fractions"], c["insertion"], label="insertion (attribution)", color="#2471a3")
        ax.plot(c["fractions"], c["random_insertion"], label="insertion (random)", color="#2471a3", linestyle="--")
        ax.set_title(key, fontsize=9)
        ax.set_xlabel("fraction of features perturbed")
        ax.set_ylabel("predicted-class score")
    axes[0][0].legend(fontsize=7)
    fig.suptitle(title, fontsize=10)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=120)
    plt.close(fig)


def plot_bars(series: dict[str, float], title: str, ylabel: str, path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(max(4, len(series) * 1.1), 3.2))
    ax.bar(list(series), [v if v is not None else 0 for v in series.values()], color="#5d6d7e")
    ax.set_title(title, fontsize=10)
    ax.set_ylabel(ylabel)
    ax.tick_params(axis="x", labelrotation=30, labelsize=8)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=120)
    plt.close(fig)


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=_json_default) + "\n", encoding="utf-8")


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return str(obj)


def strip_bulky(result: dict[str, Any]) -> dict[str, Any]:
    """Copy without per-sample curves (kept separately) for the summary file."""
    out = dict(result)
    out.pop("per_sample", None)
    return out


def schema_info(detector: Any) -> dict[str, Any]:
    names = getattr(detector, "_feature_columns", None) or detector._feature_config.get("feature_names", [])
    return {"feature_count": len(names), "schema_sha256": schema_hash([str(n) for n in names])}
