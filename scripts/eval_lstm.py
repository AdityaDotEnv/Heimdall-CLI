#!/usr/bin/env python3
"""Evaluate saved LSTM checkpoint on isolated benchmark or chronological telemetry."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOGGER = logging.getLogger("eval_lstm")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_path(value: str, base: Path = REPO_ROOT) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path


def load_config(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        config = yaml.safe_load(stream)
    if not isinstance(config, dict):
        raise ValueError(f"Config must contain a YAML mapping: {path}")
    required = {"dataset", "model", "evaluation"}
    if not required.issubset(config):
        raise ValueError(f"Config missing top-level keys: {sorted(required - set(config))}")
    dataset = config["dataset"]
    schema = dataset.get("feature_schema", {}).get("columns", [])
    if not schema or len(schema) != len(set(schema)):
        raise ValueError("feature_schema.columns must be a non-empty unique list")
    if int(dataset.get("window_size", 0)) < 1 or int(dataset.get("window_stride", 0)) < 1:
        raise ValueError("window_size and window_stride must be positive")
    return config


def load_frame(path: Path) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(f"Evaluation dataset not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        return pd.read_parquet(path)
    if suffix in {".csv", ".tsv"}:
        return pd.read_csv(path, sep="\t" if suffix == ".tsv" else ",")
    raise ValueError(f"Unsupported evaluation data format {suffix}; use parquet, CSV, or TSV")


def make_windows(
    frame: pd.DataFrame,
    features: list[str],
    label_column: str,
    window_size: int,
    stride: int,
) -> tuple[np.ndarray, np.ndarray]:
    if len(frame) < window_size:
        return (np.empty((0, window_size, len(features)), dtype=np.float32),
                np.empty((0,), dtype=np.int32))
    values = frame[features].to_numpy(dtype=np.float32, copy=True)
    labels = frame[label_column].to_numpy()
    starts = range(0, len(frame) - window_size + 1, stride)
    windows = [values[start : start + window_size] for start in starts]
    targets = [labels[start + window_size - 1] for start in range(0, len(frame) - window_size + 1, stride)]
    return np.asarray(windows, dtype=np.float32), np.asarray(targets)


def data_splits(frame: pd.DataFrame, config: dict[str, Any]) -> tuple[dict[str, pd.DataFrame], str]:
    dataset = config["dataset"]
    timestamp = dataset.get("timestamp_column")
    if not timestamp:
        timestamp = next((name for name in ("timestamp", "ts", "event_time") if name in frame.columns), None)
    if timestamp and timestamp in frame.columns:
        ordered = frame.copy()
        parsed = pd.to_datetime(ordered[timestamp], utc=True, errors="coerce")
        if parsed.isna().any():
            raise ValueError(f"Timestamp column {timestamp!r} contains missing or invalid values")
        ordered["__evaluation_timestamp"] = parsed
        ordered = ordered.sort_values("__evaluation_timestamp", kind="stable").reset_index(drop=True)
        split_cfg = dataset.get("chronological_split", {})
        train_fraction = float(split_cfg.get("train_fraction", 0.70))
        validation_fraction = float(split_cfg.get("validation_fraction", 0.15))
        test_fraction = float(split_cfg.get("test_fraction", 0.15))
        if not math.isclose(train_fraction + validation_fraction + test_fraction, 1.0, abs_tol=1e-8):
            raise ValueError("Chronological split fractions must sum to 1")
        n = len(ordered)
        train_end = int(n * train_fraction)
        validation_end = train_end + int(n * validation_fraction)
        partitions = {
            "train": ordered.iloc[:train_end].copy(),
            "validation": ordered.iloc[train_end:validation_end].copy(),
            "test": ordered.iloc[validation_end:].copy(),
        }
        LOGGER.info("Timestamped data: sorted chronologically; windows built independently within each split")
        return partitions, "chronological_temporal_holdout"

    if dataset.get("name", "").strip().lower() != "nsl-kdd":
        raise ValueError("Timestamp-free fallback allowed only for explicitly configured NSL-KDD benchmark")
    LOGGER.warning(
        "No timestamp column available. Running isolated NSL-KDD sequence benchmark only; "
        "this is not temporal deployment evaluation."
    )
    return {"test": frame.copy()}, "nsl_kdd_benchmark_only"


def compute_metrics(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

    truth = np.asarray(y_true).astype(int)
    predictions = (np.asarray(probabilities).reshape(-1) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(truth, predictions, labels=[0, 1]).ravel()
    accuracy = float(accuracy_score(truth, predictions))
    precision = float(precision_score(truth, predictions, zero_division=0))
    recall = float(recall_score(truth, predictions, zero_division=0))
    f1 = float(f1_score(truth, predictions, zero_division=0))
    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if fn + tp else 0.0,
        "confusion_matrix": {"TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn)},
        "evaluation_sequence_count": int(len(truth)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=REPO_ROOT / "configs/lstm_eval.yaml")
    args = parser.parse_args()
    config_path = args.config.resolve()
    config = load_config(config_path)
    evaluation = config["evaluation"]
    dataset = config["dataset"]
    model_cfg = config["model"]
    seed = int(evaluation.get("random_seed", 42))
    os.environ.setdefault("PYTHONHASHSEED", str(seed))
    random.seed(seed)
    np.random.seed(seed)

    data_path = resolve_path(dataset["input_path"])
    manifest_path = data_path.parent / "manifest.json"
    checkpoint_path = resolve_path(model_cfg["checkpoint"])
    if not checkpoint_path.is_file():
        raise FileNotFoundError(f"Model checkpoint not found: {checkpoint_path}")
    frame = load_frame(data_path)
    feature_names = list(dataset["feature_schema"]["columns"])
    label_column = dataset["label_column"]
    required = set(feature_names + [label_column])
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Dataset missing schema columns: {missing}")
    if frame[feature_names].isna().any().any():
        raise ValueError("Feature matrix contains missing values; evaluation will not silently impute")
    if not np.isfinite(frame[feature_names].to_numpy(dtype=np.float64)).all():
        raise ValueError("Feature matrix contains non-finite values")
    labels = set(pd.unique(frame[label_column]))
    if not labels.issubset({0, 1, False, True}):
        raise ValueError(f"Expected binary labels 0/1; found {sorted(map(str, labels))}")

    window_size = int(dataset["window_size"])
    stride = int(dataset["window_stride"])
    partitions, evaluation_mode = data_splits(frame, config)
    x_parts: dict[str, np.ndarray] = {}
    y_parts: dict[str, np.ndarray] = {}
    for name, partition in partitions.items():
        x_parts[name], y_parts[name] = make_windows(partition, feature_names, label_column, window_size, stride)
        LOGGER.info("%s rows=%d windows=%d", name, len(partition), len(y_parts[name]))
    if evaluation_mode == "chronological_temporal_holdout":
        if len(y_parts.get("train", [])) == 0 or len(y_parts.get("validation", [])) == 0:
            raise ValueError("Chronological train and validation partitions must each produce at least one window")
        x_eval, y_eval = x_parts["test"], y_parts["test"]
        if len(y_eval) == 0:
            raise ValueError("Chronological test partition too short to produce a window")
    else:
        x_eval, y_eval = x_parts["test"], y_parts["test"]
        if len(y_eval) == 0:
            raise ValueError("NSL-KDD test split too short to produce a window")

    threshold = float(model_cfg.get("threshold", 0.5))
    threshold_path = resolve_path(model_cfg["threshold_file"]) if model_cfg.get("threshold_file") else None
    if threshold_path and threshold_path.is_file():
        threshold = float(json.loads(threshold_path.read_text(encoding="utf-8")).get("threshold", threshold))
    if not 0 <= threshold <= 1:
        raise ValueError("Decision threshold must be in [0, 1]")

    import tensorflow as tf

    tf.random.set_seed(seed)
    model = tf.keras.models.load_model(str(checkpoint_path), compile=False)
    expected = (window_size, len(feature_names))
    model_shape = tuple(model.input_shape[1:])
    if model_shape != expected:
        raise ValueError(f"Checkpoint expects window shape {model_shape}; config provides {expected}")

    batch_size = int(evaluation.get("prediction_batch_size", 256))
    durations_ms: list[float] = []
    predictions: list[np.ndarray] = []
    started = time.perf_counter()
    for start in range(0, len(x_eval), batch_size):
        batch = x_eval[start : start + batch_size]
        batch_started = time.perf_counter()
        scores = np.asarray(model.predict(batch, verbose=0)).reshape(-1)
        elapsed_ms = (time.perf_counter() - batch_started) * 1000.0
        durations_ms.extend([elapsed_ms / len(batch)] * len(batch))
        predictions.append(scores)
    total_seconds = time.perf_counter() - started
    probabilities = np.concatenate(predictions)
    metrics = compute_metrics(y_eval, probabilities, threshold)
    latency = {
        "total_inference_seconds": float(total_seconds),
        "total_throughput_sequences_per_second": float(len(y_eval) / total_seconds) if total_seconds else 0.0,
        "average_latency_ms": float(np.mean(durations_ms)),
        "p50_latency_ms": float(np.percentile(durations_ms, 50)),
        "p95_latency_ms": float(np.percentile(durations_ms, 95)),
        "measurement_note": "Per-window batch elapsed time divided evenly across batch; throughput includes model.predict batch overhead.",
    }

    output_path = resolve_path(evaluation["output_path"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    versions = {"python": sys.version.split()[0], "numpy": np.__version__, "pandas": pd.__version__, "tensorflow": tf.__version__}
    try:
        import sklearn
        versions["scikit_learn"] = sklearn.__version__
    except ImportError:
        pass
    artifact = {
        "artifact_schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evaluation_mode": evaluation_mode,
        "claim_scope": "benchmark_only" if evaluation_mode == "nsl_kdd_benchmark_only" else "temporal_holdout_on_supplied_timestamped_data",
        "metadata": {
            "dataset_name": dataset["name"],
            "dataset_version": dataset.get("version"),
            "dataset_path": str(data_path.relative_to(REPO_ROOT) if data_path.is_relative_to(REPO_ROOT) else data_path),
            "dataset_sha256": sha256_file(data_path),
            "dataset_manifest_path": str(manifest_path.relative_to(REPO_ROOT) if manifest_path.is_relative_to(REPO_ROOT) else manifest_path) if manifest_path.is_file() else None,
            "dataset_manifest_sha256": sha256_file(manifest_path) if manifest_path.is_file() else None,
            "checkpoint_path": str(checkpoint_path.relative_to(REPO_ROOT) if checkpoint_path.is_relative_to(REPO_ROOT) else checkpoint_path),
            "checkpoint_sha256": sha256_file(checkpoint_path),
            "config_path": str(config_path.relative_to(REPO_ROOT) if config_path.is_relative_to(REPO_ROOT) else config_path),
            "config_sha256": sha256_file(config_path),
            "random_seed": seed,
            "window_size": window_size,
            "window_stride": stride,
            "threshold": threshold,
            "feature_columns": feature_names,
            "library_versions": versions,
            "partition_rows": {name: int(len(part)) for name, part in partitions.items()},
            "partition_sequences": {name: int(len(labels_)) for name, labels_ in y_parts.items()},
        },
        "metrics": metrics,
        "latency": latency,
    }
    temporary_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(artifact, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary_path.replace(output_path)
    LOGGER.info("Wrote authoritative evaluation artifact: %s", output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
