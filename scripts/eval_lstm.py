#!/usr/bin/env python3
"""Authoritative LSTM evaluation (issue #112).

Produces the single result artifact that every LSTM performance claim in this
repository must cite. The evaluation is driven entirely by a YAML config so
that each reported number is traceable to a dataset, a checkpoint, a transform,
a config, this script, and a repository commit.

Two evaluation modes exist, and the script picks the mode the *data* supports
rather than the mode that reads best:

``chronological_temporal_holdout``
    Only when the configured dataset carries a real timestamp column. Rows are
    sorted by time and partitioned earlier -> train, middle -> validation,
    later -> test. Windows are built independently inside each partition, so
    no window spans a split boundary and no future event informs a past one.

``nsl_kdd_benchmark_only``
    NSL-KDD has no timestamps. Windowing it yields a sequence-classification
    *benchmark*, not deployment-representative temporal telemetry, and the
    artifact says so in ``claim_scope``.

Usage::

    python scripts/eval_lstm.py --config configs/lstm_eval.yaml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import random
import subprocess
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

ARTIFACT_SCHEMA_VERSION = 2

# Metrics that must be present and finite in every artifact.
REQUIRED_METRIC_KEYS = (
    "accuracy",
    "precision",
    "recall",
    "f1",
    "false_positive_rate",
    "false_negative_rate",
)
REQUIRED_LATENCY_KEYS = (
    "average_latency_ms",
    "p50_latency_ms",
    "p95_latency_ms",
    "throughput_sequences_per_second",
)


class EvaluationError(RuntimeError):
    """Raised when the evaluation cannot be performed as configured."""


# --------------------------------------------------------------------------- #
# Provenance helpers                                                           #
# --------------------------------------------------------------------------- #


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Large artifacts (the checkpoint, processed parquet) are stored in Git LFS.
# A checkout made without LFS leaves a small text pointer in place of the real
# file, which would otherwise surface as a confusing deserialisation error.
LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/v1"


def is_lfs_pointer(path: Path) -> bool:
    """True when `path` is an unfetched Git LFS pointer rather than content."""
    try:
        with path.open("rb") as stream:
            return stream.read(len(LFS_POINTER_PREFIX)) == LFS_POINTER_PREFIX
    except OSError:
        return False


def resolve_path(value: str, base: Path = REPO_ROOT) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path


def relative_to_repo(path: Path) -> str:
    return str(path.relative_to(REPO_ROOT)) if path.is_relative_to(REPO_ROOT) else str(path)


def git_provenance() -> dict[str, Any]:
    """Repository commit the artifact was generated from.

    A dirty worktree is reported rather than hidden: a result produced from
    uncommitted changes is not reproducible from the named commit alone.
    """

    def run(*args: str) -> str | None:
        try:
            output = subprocess.run(
                ["git", *args],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return output.stdout.strip() if output.returncode == 0 else None

    commit = run("rev-parse", "HEAD")
    status = run("status", "--porcelain")
    return {
        "commit": commit,
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "describe": run("describe", "--tags", "--always", "--dirty"),
        "worktree_dirty": None if status is None else bool(status),
    }


# --------------------------------------------------------------------------- #
# Config                                                                       #
# --------------------------------------------------------------------------- #


def load_config(path: Path) -> dict[str, Any]:
    """Load and structurally validate the evaluation config."""
    with path.open(encoding="utf-8") as stream:
        config = yaml.safe_load(stream)
    if not isinstance(config, dict):
        raise EvaluationError(f"Config must contain a YAML mapping: {path}")

    required = {"dataset", "model", "evaluation", "preprocessing"}
    missing = sorted(required - set(config))
    if missing:
        raise EvaluationError(f"Config missing top-level keys: {missing}")

    dataset = config["dataset"]
    columns = dataset.get("feature_schema", {}).get("columns", [])
    if not columns or len(columns) != len(set(columns)):
        raise EvaluationError("feature_schema.columns must be a non-empty list of unique names")

    expected_count = dataset["feature_schema"].get("expected_feature_count")
    if expected_count is not None and int(expected_count) != len(columns):
        raise EvaluationError(
            f"feature_schema declares {expected_count} features but lists {len(columns)} columns"
        )

    sequence = dataset.get("sequence", {})
    window_size = int(sequence.get("window_size", 0))
    stride = int(sequence.get("window_stride", 0))
    if window_size < 1 or stride < 1:
        raise EvaluationError("sequence.window_size and sequence.window_stride must be positive")
    if int(sequence.get("min_events_for_inference", window_size)) < window_size:
        raise EvaluationError("sequence.min_events_for_inference cannot be below window_size")
    if sequence.get("allow_windows_across_split_boundaries", False):
        raise EvaluationError(
            "allow_windows_across_split_boundaries must be false; boundary-crossing windows leak "
            "information across the split"
        )

    transform = config["preprocessing"].get("transform")
    if transform not in {"production_artifacts", "pre_scaled"}:
        raise EvaluationError(
            f"preprocessing.transform must be 'production_artifacts' or 'pre_scaled'; got {transform!r}"
        )
    return config


# --------------------------------------------------------------------------- #
# Data loading                                                                 #
# --------------------------------------------------------------------------- #


def load_frame(path: Path, config: dict[str, Any]) -> pd.DataFrame:
    """Load the evaluation corpus and apply the configured label mapping."""
    if not path.is_file():
        # Raw corpora are gitignored (see .gitignore), so a clean checkout has
        # to fetch them before the evaluation can run.
        raise EvaluationError(
            f"Evaluation dataset not found: {path}\n"
            "Raw datasets are not committed. Fetch NSL-KDD first:\n"
            "    scripts/download_datasets.sh --dataset nslkdd"
        )

    dataset = config["dataset"]
    fmt = str(dataset.get("format", "")).lower()
    feature_names = list(dataset["feature_schema"]["columns"])
    label_column = dataset["label_column"]

    if fmt == "nsl_kdd_raw":
        # KDDTrain+/KDDTest+ ship without a header. Column names come from the
        # same constant the runtime feature pipeline uses, so evaluation-time
        # and inference-time feature order cannot drift apart.
        frame = pd.read_csv(path, header=None)
        columns = feature_names + [label_column, "difficulty"]
        if frame.shape[1] == len(columns):
            frame.columns = columns
        elif frame.shape[1] == len(columns) - 1:
            frame.columns = columns[:-1]  # some mirrors omit `difficulty`
        else:
            raise EvaluationError(
                f"{path} has {frame.shape[1]} columns; expected "
                f"{len(columns)} ({len(feature_names)} features + label [+ difficulty])"
            )
    elif fmt == "parquet" or path.suffix.lower() == ".parquet":
        frame = pd.read_parquet(path)
    elif fmt in {"csv", "tsv"} or path.suffix.lower() in {".csv", ".tsv"}:
        frame = pd.read_csv(path, sep="\t" if path.suffix.lower() == ".tsv" else ",")
    else:
        raise EvaluationError(f"Unsupported dataset format {fmt!r} for {path}")

    return apply_label_mapping(frame, config)


def apply_label_mapping(frame: pd.DataFrame, config: dict[str, Any]) -> pd.DataFrame:
    """Normalise the label column to binary 0/1 using the configured mapping."""
    dataset = config["dataset"]
    label_column = dataset["label_column"]
    if label_column not in frame.columns:
        raise EvaluationError(f"Dataset missing configured label column {label_column!r}")

    mapping = dataset.get("label_mapping", {}) or {}
    strategy = mapping.get("strategy", "already_binary")
    positive = int(mapping.get("positive_label", 1))
    negative = int(mapping.get("negative_label", 0))

    if strategy == "binary_from_attack_name":
        benign = str(mapping.get("negative_value", "normal"))
        normalised = frame[label_column].astype(str).str.strip().str.lower()
        frame = frame.copy()
        frame[label_column] = np.where(normalised == benign.lower(), negative, positive).astype(int)
    elif strategy == "already_binary":
        values = set(pd.unique(frame[label_column]))
        if not values.issubset({0, 1, True, False}):
            raise EvaluationError(
                f"label_mapping.strategy is 'already_binary' but column holds {sorted(map(str, values))}"
            )
        frame = frame.copy()
        frame[label_column] = frame[label_column].astype(int)
    else:
        raise EvaluationError(f"Unsupported label_mapping.strategy {strategy!r}")

    present = set(pd.unique(frame[label_column]))
    if not present.issubset({negative, positive}):
        raise EvaluationError(f"Label mapping produced unexpected values: {sorted(present)}")
    return frame


# --------------------------------------------------------------------------- #
# Preprocessing                                                                #
# --------------------------------------------------------------------------- #


def build_feature_matrix(
    frame: pd.DataFrame, config: dict[str, Any]
) -> tuple[np.ndarray, dict[str, Any]]:
    """Return the scaled float32 feature matrix plus a preprocessing report.

    ``production_artifacts`` reproduces ``src/detection/preprocessing.py::
    preprocess_event`` exactly -- fitted LabelEncoders, then the fitted
    StandardScaler -- but vectorised over the whole corpus. Evaluating through
    the deployed transform is what makes the result comparable to deployment
    inference; scaling evaluation data with any other fitted scaler puts the
    inputs in a different space from the one the checkpoint was trained in.
    """
    dataset = config["dataset"]
    preprocessing = config["preprocessing"]
    feature_names = list(dataset["feature_schema"]["columns"])

    missing = sorted(set(feature_names) - set(frame.columns))
    if missing:
        raise EvaluationError(f"Dataset missing schema columns: {missing}")

    report: dict[str, Any] = {
        "transform": preprocessing["transform"],
        "missing_value_policy": preprocessing.get("missing_value_policy", "fail"),
    }

    if preprocessing.get("missing_value_policy", "fail") == "fail":
        null_counts = frame[feature_names].isna().sum()
        if int(null_counts.sum()):
            offenders = {k: int(v) for k, v in null_counts.items() if v}
            raise EvaluationError(
                f"Feature matrix contains missing values and missing_value_policy is 'fail': {offenders}"
            )

    if preprocessing["transform"] == "pre_scaled":
        matrix = frame[feature_names].to_numpy(dtype=np.float32, copy=True)
        report["unseen_categorical_values"] = {}
        report["unseen_categorical_total"] = 0
    else:
        from src.detection.preprocessing import (
            CATEGORICAL_DEFAULTS,
            CATEGORICAL_FEATURES,
            load_artifacts,
        )

        model_dir = resolve_path(config["model"]["checkpoint"]).parent
        scaler, encoders, _feature_config, _threshold = load_artifacts(model_dir)

        features = frame[feature_names].copy()
        unseen: dict[str, int] = {}
        for column in CATEGORICAL_FEATURES:
            if column not in features.columns:
                raise EvaluationError(f"Categorical column {column!r} missing from dataset")
            encoder = encoders[column]
            known = set(encoder.classes_)
            raw_values = features[column].astype(str)
            unseen_count = int((~raw_values.isin(known)).sum())
            if unseen_count:
                unseen[column] = unseen_count
            # Unseen categories resolve to the same default the runtime uses,
            # so evaluation degrades exactly the way deployment does.
            default_code = int(encoder.transform([CATEGORICAL_DEFAULTS[column]])[0])
            lookup = {value: int(code) for code, value in enumerate(encoder.classes_)}
            features[column] = [float(lookup.get(value, default_code)) for value in raw_values]

        numeric = features.apply(pd.to_numeric, errors="coerce")
        if numeric.isna().any().any():
            offenders = {k: int(v) for k, v in numeric.isna().sum().items() if v}
            raise EvaluationError(f"Non-numeric feature values found: {offenders}")

        expected_in = getattr(scaler, "n_features_in_", len(feature_names))
        if int(expected_in) != len(feature_names):
            raise EvaluationError(
                f"Scaler expects {expected_in} features; config lists {len(feature_names)}"
            )
        matrix = scaler.transform(numeric.to_numpy(dtype=np.float32)).astype(np.float32)
        report["unseen_categorical_values"] = unseen
        report["unseen_categorical_total"] = int(sum(unseen.values()))
        report["scaler_path"] = relative_to_repo(model_dir / "scaler.pkl")
        report["label_encoders_path"] = relative_to_repo(model_dir / "label_encoders.pkl")

    if preprocessing.get("require_finite_features", True) and not np.isfinite(matrix).all():
        raise EvaluationError("Scaled feature matrix contains non-finite values")

    report["feature_count"] = int(matrix.shape[1])
    report["row_count"] = int(matrix.shape[0])
    return matrix, report


# --------------------------------------------------------------------------- #
# Splitting and windowing                                                      #
# --------------------------------------------------------------------------- #


def partition_indices(
    frame: pd.DataFrame, config: dict[str, Any]
) -> tuple[dict[str, np.ndarray], str, dict[str, Any]]:
    """Split row positions into partitions and report the mode actually used."""
    dataset = config["dataset"]
    timestamp_column = dataset.get("timestamp_column")
    total = len(frame)

    if timestamp_column:
        if timestamp_column not in frame.columns:
            raise EvaluationError(f"Configured timestamp column {timestamp_column!r} not in dataset")
        parsed = pd.to_datetime(frame[timestamp_column], utc=True, errors="coerce")
        if parsed.isna().any():
            raise EvaluationError(
                f"Timestamp column {timestamp_column!r} contains missing or unparseable values"
            )
        order = np.argsort(parsed.to_numpy(), kind="stable")

        temporal = config["evaluation"].get("temporal", {})
        train_fraction = float(temporal.get("train_fraction", 0.70))
        validation_fraction = float(temporal.get("validation_fraction", 0.15))
        test_fraction = float(temporal.get("test_fraction", 0.15))
        if not math.isclose(train_fraction + validation_fraction + test_fraction, 1.0, abs_tol=1e-8):
            raise EvaluationError("Temporal split fractions must sum to 1")

        train_end = int(total * train_fraction)
        validation_end = train_end + int(total * validation_fraction)
        partitions = {
            "train": order[:train_end],
            "validation": order[train_end:validation_end],
            "test": order[validation_end:],
        }
        ordered_times = parsed.to_numpy()[order]
        boundaries = {
            "train_start": str(ordered_times[0]) if train_end else None,
            "train_end": str(ordered_times[train_end - 1]) if train_end else None,
            "validation_start": str(ordered_times[train_end]) if validation_end > train_end else None,
            "validation_end": str(ordered_times[validation_end - 1]) if validation_end > train_end else None,
            "test_start": str(ordered_times[validation_end]) if total > validation_end else None,
            "test_end": str(ordered_times[-1]) if total > validation_end else None,
        }
        LOGGER.info("Timestamped corpus: chronological split, windows built inside each partition")
        return partitions, "chronological_temporal_holdout", boundaries

    # No timestamps. Only an explicitly configured NSL-KDD benchmark may fall
    # back here; anything else would silently downgrade a temporal claim.
    if str(dataset.get("name", "")).strip().lower() != "nsl-kdd":
        raise EvaluationError(
            "No timestamp column configured. The timestamp-free fallback is permitted only for the "
            "explicitly configured NSL-KDD benchmark."
        )
    LOGGER.warning(
        "NSL-KDD has no timestamps: running sequence BENCHMARK over the held-out corpus. "
        "This is not temporal deployment evaluation."
    )
    boundaries = {
        "note": "NSL-KDD carries no timestamps; row order is file order, not chronology.",
    }
    return {"test": np.arange(total)}, "nsl_kdd_benchmark_only", boundaries


def make_windows(
    matrix: np.ndarray,
    labels: np.ndarray,
    indices: np.ndarray,
    window_size: int,
    stride: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Sliding windows built strictly inside one partition.

    ``indices`` are the row positions belonging to a single partition, so a
    window can never span a split boundary. The window label is the label of
    its final event (``label_strategy: last_event``).
    """
    count = len(indices)
    if count < window_size:
        return (
            np.empty((0, window_size, matrix.shape[1]), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
        )
    partition_matrix = matrix[indices]
    partition_labels = labels[indices]
    starts = range(0, count - window_size + 1, stride)
    windows = np.stack([partition_matrix[s : s + window_size] for s in starts]).astype(np.float32)
    targets = np.asarray([partition_labels[s + window_size - 1] for s in starts], dtype=np.int64)
    return windows, targets


# --------------------------------------------------------------------------- #
# Metrics and latency                                                          #
# --------------------------------------------------------------------------- #


def compute_metrics(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    threshold: float,
    threshold_free: bool,
) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    truth = np.asarray(y_true).astype(int)
    scores = np.asarray(probabilities).reshape(-1)
    predictions = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(truth, predictions, labels=[0, 1]).ravel()

    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(truth, predictions)),
        "precision": float(precision_score(truth, predictions, zero_division=0)),
        "recall": float(recall_score(truth, predictions, zero_division=0)),
        "f1": float(f1_score(truth, predictions, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix": {"TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn)},
        "evaluation_sequence_count": int(len(truth)),
        "positive_sequence_count": int(truth.sum()),
        "negative_sequence_count": int(len(truth) - truth.sum()),
        "decision_threshold": float(threshold),
        "degenerate_classifier": bool(int(tn) == 0 or int(tp) == 0),
    }

    # ROC-AUC / PR-AUC need both classes present; they are threshold-free and
    # therefore the fairest view of a model whose threshold may be miscalibrated.
    if threshold_free and len(np.unique(truth)) == 2:
        metrics["roc_auc"] = float(roc_auc_score(truth, scores))
        metrics["pr_auc"] = float(average_precision_score(truth, scores))
    else:
        metrics["roc_auc"] = None
        metrics["pr_auc"] = None
        if threshold_free:
            metrics["threshold_free_metrics_note"] = (
                "ROC-AUC/PR-AUC undefined: evaluation set contains a single class."
            )

    metrics["score_distribution"] = {
        "min": float(scores.min()),
        "max": float(scores.max()),
        "mean": float(scores.mean()),
        "std": float(scores.std()),
    }
    return metrics


def measure_latency(
    model: Any,
    windows: np.ndarray,
    batch_size: int,
    sample_size: int,
    warmup: int,
    seed: int,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Score every window, then measure true single-sequence latency.

    Throughput comes from the batched pass over the whole corpus. P50/P95 come
    from timing individual windows one at a time: a batch average divided
    across its members yields identical percentiles and would misrepresent the
    per-request latency an analyst actually sees.
    """
    scores: list[np.ndarray] = []
    batch_started = time.perf_counter()
    for start in range(0, len(windows), batch_size):
        batch = windows[start : start + batch_size]
        scores.append(np.asarray(model.predict(batch, verbose=0)).reshape(-1))
    batch_seconds = time.perf_counter() - batch_started
    probabilities = np.concatenate(scores) if scores else np.empty((0,), dtype=np.float32)

    rng = np.random.default_rng(seed)
    total = len(windows)
    sample_size = max(0, min(int(sample_size), total))
    sample_indices = (
        rng.choice(total, size=sample_size, replace=False) if sample_size else np.empty((0,), dtype=int)
    )

    for index in range(min(int(warmup), total)):
        model.predict(windows[index : index + 1], verbose=0)

    durations_ms: list[float] = []
    for index in sample_indices:
        single = windows[int(index) : int(index) + 1]
        started = time.perf_counter()
        model.predict(single, verbose=0)
        durations_ms.append((time.perf_counter() - started) * 1000.0)

    if durations_ms:
        samples = np.asarray(durations_ms, dtype=np.float64)
        latency = {
            "average_latency_ms": float(samples.mean()),
            "p50_latency_ms": float(np.percentile(samples, 50)),
            "p95_latency_ms": float(np.percentile(samples, 95)),
            "min_latency_ms": float(samples.min()),
            "max_latency_ms": float(samples.max()),
            "latency_sample_size": int(len(samples)),
        }
    else:
        latency = {
            "average_latency_ms": 0.0,
            "p50_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "min_latency_ms": 0.0,
            "max_latency_ms": 0.0,
            "latency_sample_size": 0,
        }

    latency.update(
        {
            "batch_inference_seconds": float(batch_seconds),
            "batch_size": int(batch_size),
            "throughput_sequences_per_second": float(total / batch_seconds) if batch_seconds else 0.0,
            "measurement_note": (
                "Throughput is measured over the full batched pass. Latency percentiles are measured "
                "one sequence at a time after warm-up, so they describe single-request inference on "
                "this host and runtime, not a service-level guarantee."
            ),
        }
    )
    return probabilities, latency


# --------------------------------------------------------------------------- #
# Result self-validation                                                       #
# --------------------------------------------------------------------------- #


def validate_artifact(artifact: dict[str, Any], config: dict[str, Any]) -> list[str]:
    """Regression gate over the generated artifact.

    Checks evaluation correctness and reproducibility only. It deliberately
    asserts nothing about how *good* the metrics are: an accuracy floor here
    would turn a measurement into a target.
    """
    problems: list[str] = []
    sequence_cfg = config["dataset"]["sequence"]

    for key in ("artifact_schema_version", "evaluation_mode", "claim_scope", "metadata", "metrics", "latency"):
        if key not in artifact:
            problems.append(f"artifact missing required key {key!r}")
    if problems:
        return problems

    metrics = artifact["metrics"]
    for key in REQUIRED_METRIC_KEYS:
        if key not in metrics:
            problems.append(f"metrics missing {key!r}")
        elif not math.isfinite(float(metrics[key])):
            problems.append(f"metric {key!r} is not finite: {metrics[key]!r}")
        elif not 0.0 <= float(metrics[key]) <= 1.0:
            problems.append(f"metric {key!r} outside [0, 1]: {metrics[key]!r}")

    matrix = metrics.get("confusion_matrix", {})
    if set(matrix) != {"TP", "TN", "FP", "FN"}:
        problems.append(f"confusion matrix keys invalid: {sorted(matrix)}")
    else:
        if any(not isinstance(v, int) or v < 0 for v in matrix.values()):
            problems.append("confusion matrix entries must be non-negative integers")
        if sum(matrix.values()) != metrics.get("evaluation_sequence_count"):
            problems.append("confusion matrix total does not equal evaluation_sequence_count")

    for key in ("roc_auc", "pr_auc"):
        value = metrics.get(key)
        if value is not None and not (math.isfinite(float(value)) and 0.0 <= float(value) <= 1.0):
            problems.append(f"metric {key!r} invalid: {value!r}")

    latency = artifact["latency"]
    for key in REQUIRED_LATENCY_KEYS:
        if key not in latency:
            problems.append(f"latency missing {key!r}")
        elif not math.isfinite(float(latency[key])) or float(latency[key]) < 0:
            problems.append(f"latency {key!r} invalid: {latency[key]!r}")
    if latency.get("latency_sample_size", 0) and (
        float(latency["p95_latency_ms"]) < float(latency["p50_latency_ms"])
    ):
        problems.append("p95 latency is below p50 latency")

    metadata = artifact["metadata"]
    for key in (
        "dataset_name",
        "dataset_path",
        "dataset_sha256",
        "checkpoint_path",
        "checkpoint_sha256",
        "config_path",
        "config_sha256",
        "evaluation_script",
        "evaluation_script_sha256",
        "repository",
        "random_seed",
    ):
        if metadata.get(key) in (None, ""):
            problems.append(f"metadata missing provenance field {key!r}")

    if metadata.get("window_size") != int(sequence_cfg["window_size"]):
        problems.append("metadata.window_size does not match config")
    if metadata.get("window_stride") != int(sequence_cfg["window_stride"]):
        problems.append("metadata.window_stride does not match config")

    expected_features = list(config["dataset"]["feature_schema"]["columns"])
    if metadata.get("feature_columns") != expected_features:
        problems.append("metadata.feature_columns does not match the configured feature schema")
    if metadata.get("sequence_shape") != [
        int(sequence_cfg["window_size"]),
        len(expected_features),
    ]:
        problems.append("metadata.sequence_shape does not match window_size x feature count")

    if artifact["evaluation_mode"] == "nsl_kdd_benchmark_only" and artifact["claim_scope"] != "benchmark_only":
        problems.append("benchmark-only evaluation must carry claim_scope 'benchmark_only'")
    if metrics.get("evaluation_sequence_count", 0) < 1:
        problems.append("evaluation produced no sequences")
    return problems


# --------------------------------------------------------------------------- #
# Entry point                                                                  #
# --------------------------------------------------------------------------- #


def main() -> int:
    parser = argparse.ArgumentParser(description="Authoritative LSTM evaluation")
    parser.add_argument("--config", type=Path, default=REPO_ROOT / "configs/lstm_eval.yaml")
    args = parser.parse_args()

    config_path = args.config.resolve()
    config = load_config(config_path)
    dataset = config["dataset"]
    model_cfg = config["model"]
    evaluation = config["evaluation"]
    sequence_cfg = dataset["sequence"]

    seed = int(evaluation.get("random_seed", 42))
    os.environ.setdefault("PYTHONHASHSEED", str(seed))
    random.seed(seed)
    np.random.seed(seed)

    data_path = resolve_path(dataset["input_path"])
    checkpoint_path = resolve_path(model_cfg["checkpoint"])
    if not checkpoint_path.is_file():
        raise EvaluationError(f"Model checkpoint not found: {checkpoint_path}")
    if is_lfs_pointer(checkpoint_path):
        raise EvaluationError(
            f"Model checkpoint is an unfetched Git LFS pointer: {checkpoint_path}\n"
            "Fetch the real checkpoint before evaluating:\n"
            "    git lfs install && git lfs pull"
        )

    window_size = int(sequence_cfg["window_size"])
    stride = int(sequence_cfg["window_stride"])
    minimum_events = int(sequence_cfg.get("min_events_for_inference", window_size))

    frame = load_frame(data_path, config)
    LOGGER.info("Loaded %d records from %s", len(frame), relative_to_repo(data_path))
    if len(frame) < minimum_events:
        raise EvaluationError(
            f"Corpus has {len(frame)} events; min_events_for_inference is {minimum_events}"
        )

    feature_names = list(dataset["feature_schema"]["columns"])
    label_column = dataset["label_column"]
    matrix, preprocessing_report = build_feature_matrix(frame, config)
    labels = frame[label_column].to_numpy(dtype=np.int64)

    # The checkpoint's own feature_config is the authority on input shape;
    # a silent mismatch here would invalidate every metric below it.
    feature_config_path = resolve_path(model_cfg["feature_config"]) if model_cfg.get("feature_config") else None
    if feature_config_path and feature_config_path.is_file():
        feature_config = json.loads(feature_config_path.read_text(encoding="utf-8"))
        if int(feature_config.get("n_features", len(feature_names))) != len(feature_names):
            raise EvaluationError(
                f"Checkpoint feature_config declares {feature_config['n_features']} features; "
                f"config lists {len(feature_names)}"
            )
        if int(feature_config.get("window_size", window_size)) != window_size:
            raise EvaluationError(
                f"Checkpoint feature_config window_size {feature_config['window_size']} "
                f"differs from configured {window_size}"
            )

    partitions, evaluation_mode, boundaries = partition_indices(frame, config)
    windows: dict[str, np.ndarray] = {}
    targets: dict[str, np.ndarray] = {}
    for name, indices in partitions.items():
        windows[name], targets[name] = make_windows(matrix, labels, indices, window_size, stride)
        LOGGER.info("partition=%s rows=%d windows=%d", name, len(indices), len(targets[name]))

    if evaluation_mode == "chronological_temporal_holdout":
        for required in ("train", "validation"):
            if len(targets.get(required, [])) == 0:
                raise EvaluationError(
                    f"Chronological {required} partition produced no windows; cannot assert a temporal split"
                )
    x_eval, y_eval = windows["test"], targets["test"]
    if len(y_eval) == 0:
        raise EvaluationError("Test partition is too short to produce a single window")

    threshold = float(model_cfg.get("threshold", 0.5))
    threshold_source = "config"
    threshold_path = resolve_path(model_cfg["threshold_file"]) if model_cfg.get("threshold_file") else None
    if threshold_path and threshold_path.is_file():
        t_data = json.loads(threshold_path.read_text(encoding="utf-8"))
        threshold = float(t_data.get("threshold", threshold))
        threshold_source = relative_to_repo(threshold_path)

        # Provenance verification: if threshold carries checkpoint_sha256, verify match
        t_ckpt_sha = t_data.get("checkpoint_sha256")
        if t_ckpt_sha:
            actual_ckpt_sha = compute_sha256(checkpoint_path)
            if t_ckpt_sha.lower() != actual_ckpt_sha.lower():
                raise EvaluationError(
                    f"Threshold provenance mismatch: {threshold_path} was calibrated for checkpoint "
                    f"{t_ckpt_sha}, but evaluating against {actual_ckpt_sha}"
                )
    if not 0.0 <= threshold <= 1.0:
        raise EvaluationError(f"Decision threshold must lie in [0, 1]; got {threshold}")

    import tensorflow as tf

    tf.keras.utils.set_random_seed(seed)
    model = tf.keras.models.load_model(str(checkpoint_path), compile=False)
    expected_shape = (window_size, len(feature_names))
    actual_shape = tuple(model.input_shape[1:])
    if actual_shape != expected_shape:
        raise EvaluationError(
            f"Checkpoint expects window shape {actual_shape}; config produces {expected_shape}"
        )

    LOGGER.info("Scoring %d sequences", len(y_eval))
    probabilities, latency = measure_latency(
        model,
        x_eval,
        batch_size=int(evaluation.get("prediction_batch_size", 256)),
        sample_size=int(evaluation.get("latency_sample_sequences", 200)),
        warmup=int(evaluation.get("latency_warmup_sequences", 10)),
        seed=seed,
    )
    metrics = compute_metrics(
        y_eval,
        probabilities,
        threshold,
        bool(evaluation.get("report_threshold_free_metrics", True)),
    )

    versions = {
        "python": sys.version.split()[0],
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "tensorflow": tf.__version__,
    }
    try:
        import sklearn

        versions["scikit_learn"] = sklearn.__version__
    except ImportError:  # pragma: no cover - scikit-learn is a hard dependency
        pass

    script_path = Path(__file__).resolve()
    manifest_path = data_path.parent / "manifest.json"
    artifact = {
        "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evaluation_mode": evaluation_mode,
        "claim_scope": "benchmark_only"
        if evaluation_mode == "nsl_kdd_benchmark_only"
        else "temporal_holdout_on_supplied_timestamped_data",
        "claim_statement": (
            "Benchmark performance on the held-out NSL-KDD KDDTest+ corpus. NSL-KDD has no timestamps, "
            "so this result does not demonstrate temporal or deployment generalization."
            if evaluation_mode == "nsl_kdd_benchmark_only"
            else "Chronological holdout on the configured timestamped corpus. Temporal generalization "
            "additionally requires that the checkpoint was trained without access to the test interval."
        ),
        "metadata": {
            "dataset_name": dataset["name"],
            "dataset_version": dataset.get("version"),
            "dataset_provenance": dataset.get("provenance"),
            "dataset_path": relative_to_repo(data_path),
            "dataset_sha256": sha256_file(data_path),
            "dataset_manifest_path": relative_to_repo(manifest_path) if manifest_path.is_file() else None,
            "dataset_manifest_sha256": sha256_file(manifest_path) if manifest_path.is_file() else None,
            "event_count": int(len(frame)),
            "label_balance": {
                "benign": int((labels == 0).sum()),
                "attack": int((labels == 1).sum()),
            },
            "checkpoint_path": relative_to_repo(checkpoint_path),
            "checkpoint_sha256": sha256_file(checkpoint_path),
            "config_path": relative_to_repo(config_path),
            "config_sha256": sha256_file(config_path),
            "evaluation_script": relative_to_repo(script_path),
            "evaluation_script_sha256": sha256_file(script_path),
            "reproduction_command": (
                f"python {relative_to_repo(script_path)} --config {relative_to_repo(config_path)}"
            ),
            "repository": git_provenance(),
            "random_seed": seed,
            "window_size": window_size,
            "window_stride": stride,
            "label_strategy": sequence_cfg.get("label_strategy", "last_event"),
            "min_events_for_inference": minimum_events,
            "windows_cross_split_boundaries": False,
            "sequence_shape": [window_size, len(feature_names)],
            "decision_threshold": threshold,
            "decision_threshold_source": threshold_source,
            "feature_columns": feature_names,
            "preprocessing": preprocessing_report,
            "split_boundaries": boundaries,
            "partition_rows": {name: int(len(idx)) for name, idx in partitions.items()},
            "partition_sequences": {name: int(len(vals)) for name, vals in targets.items()},
            "library_versions": versions,
        },
        "metrics": metrics,
        "latency": latency,
    }

    problems = validate_artifact(artifact, config)
    artifact["validation"] = {
        "passed": not problems,
        "checks": [
            "required artifact keys present",
            "classification metrics finite and within [0, 1]",
            "confusion matrix well-formed and consistent with sequence count",
            "threshold-free metrics valid when reported",
            "latency metrics finite, non-negative and ordered",
            "provenance fields populated (dataset, checkpoint, config, script, commit, seed)",
            "window size, stride, sequence shape and feature schema match the config",
            "claim scope consistent with evaluation mode",
        ],
        "problems": problems,
    }
    if problems:
        for problem in problems:
            LOGGER.error("validation: %s", problem)
        raise EvaluationError(f"Artifact failed {len(problems)} validation check(s); not written")

    output_path = resolve_path(evaluation["output_path"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(artifact, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary_path.replace(output_path)

    LOGGER.info(
        "mode=%s sequences=%d accuracy=%.4f f1=%.4f fpr=%.4f roc_auc=%s",
        evaluation_mode,
        metrics["evaluation_sequence_count"],
        metrics["accuracy"],
        metrics["f1"],
        metrics["false_positive_rate"],
        f"{metrics['roc_auc']:.4f}" if metrics.get("roc_auc") is not None else "n/a",
    )
    LOGGER.info("Wrote authoritative evaluation artifact: %s", relative_to_repo(output_path))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvaluationError as error:
        LOGGER.error("%s", error)
        raise SystemExit(2) from error
