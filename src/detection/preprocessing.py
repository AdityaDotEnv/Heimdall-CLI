"""Preprocessing: encoding, scaling, and artifact persistence.

Training-time bulk preprocessing (DataFrames) is handled by the Colab
notebook.  This module provides:

1. Single-event preprocessing for runtime inference (``preprocess_event``)
2. Artifact save/load for the trained preprocessing state
3. Safe categorical encoding that handles unknown values gracefully
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from .feature_extraction import (
    CATEGORICAL_DEFAULTS,
    CATEGORICAL_FEATURES,
    NSL_KDD_FEATURE_NAMES,
)
from .mapping import InsufficientFeatureMapping, MappingPolicy, MappingReport, raw_vector

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Artifact file names (must match Colab save step)                             #
# --------------------------------------------------------------------------- #
# The retrained checkpoint, not the original. ``threshold.json`` is calibrated
# against this one (its ``checkpoint_sha256`` names it), and the published
# benchmark -- ROC-AUC 0.9503, FPR 0.0624 on KDDTest+ -- is its result. The
# original ``lstm_threat_model.keras`` scores ROC-AUC 0.5418 on the same split
# and has no calibrated operating point, so serving it meant applying this
# threshold to a model it was never tuned for. Kept on disk for provenance.
MODEL_FILENAME = "lstm_threat_model_retrained.keras"
SCALER_FILENAME = "scaler.pkl"
ENCODERS_FILENAME = "label_encoders.pkl"
FEATURE_CONFIG_FILENAME = "feature_config.json"
THRESHOLD_FILENAME = "threshold.json"


# --------------------------------------------------------------------------- #
# Safe encoding                                                                #
# --------------------------------------------------------------------------- #


def safe_encode(value: str, encoder: Any, default: str) -> int:
    """Encode a categorical value, falling back to *default* if unknown.

    Parameters
    ----------
    value : str
        The category to encode.
    encoder : sklearn.preprocessing.LabelEncoder
        Fitted encoder for this column.
    default : str
        Fallback category (must be in the encoder's vocabulary).

    Returns
    -------
    int
        Encoded integer label.
    """
    if hasattr(encoder, "classes_"):
        if value in encoder.classes_:
            return int(encoder.transform([value])[0])
        logger.warning("Unknown category %r, falling back to %r", value, default)
        return int(encoder.transform([default])[0])
    raise ValueError(f"Encoder has no classes_ attribute — was it fitted?")


# --------------------------------------------------------------------------- #
# Single-event preprocessing (inference)                                       #
# --------------------------------------------------------------------------- #


def preprocess_event(
    features: dict[str, Any],
    encoders: dict[str, Any],
    scaler: Any,
) -> np.ndarray:
    """Convert a raw feature dict into a scaled float32 vector.

    Steps:
    1. Encode categorical values using fitted LabelEncoders
    2. Arrange all 41 values into a numpy array (correct feature order)
    3. Scale using the fitted StandardScaler

    Parameters
    ----------
    features : dict
        Feature dict produced by ``nslkdd_to_features`` or
        ``alert_to_features`` (41 keys).
    encoders : dict[str, LabelEncoder]
        Fitted encoders keyed by categorical column name.
    scaler : sklearn.preprocessing.StandardScaler
        Fitted scaler.

    Returns
    -------
    np.ndarray
        Shape ``(41,)`` float32 scaled feature vector.
    """
    absent = [name for name in NSL_KDD_FEATURE_NAMES if features.get(name) is None]
    if absent:
        raise ValueError(
            f"{len(absent)} NSL-KDD feature(s) have no value ({', '.join(absent[:5])}"
            f"{' ...' if len(absent) > 5 else ''}); refusing to zero-fill. Map telemetry with "
            "src.detection.mapping and use preprocess_mapping() instead."
        )

    processed = dict(features)  # shallow copy

    # 1. Encode categoricals
    for col in CATEGORICAL_FEATURES:
        raw_val = str(processed.get(col, CATEGORICAL_DEFAULTS[col]))
        default = CATEGORICAL_DEFAULTS[col]
        processed[col] = float(safe_encode(raw_val, encoders[col], default))

    # 2. Ordered array
    arr = np.array(
        [processed[name] for name in NSL_KDD_FEATURE_NAMES],
        dtype=np.float32,
    )

    # 3. Scale
    arr = scaler.transform(arr.reshape(1, -1)).astype(np.float32)[0]

    return arr


def preprocess_mapping(
    report: MappingReport,
    encoders: dict[str, Any],
    scaler: Any,
    policy: MappingPolicy | None = None,
) -> np.ndarray:
    """Turn a permitted NSL-KDD :class:`MappingReport` into a scaled vector.

    Unlike :func:`preprocess_event` this never substitutes a category: the
    report has already rejected unknown categories, and an encoder that does
    not know a registry category is an artefact mismatch, so it raises.

    For a ``partial`` mapping (only when ``policy.allow_partial_inference``),
    each missing feature is imputed with the scaler's training mean, i.e. it
    contributes exactly 0 after scaling.  Every imputation is recorded in
    ``report.imputed_features``.

    Raises
    ------
    InsufficientFeatureMapping
        If the policy does not permit inference on this report.
    """
    if report.schema_id != "nslkdd_41":
        raise ValueError(f"preprocess_mapping expects an nslkdd_41 report, got {report.schema_id}")
    means = {name: float(m) for name, m in zip(NSL_KDD_FEATURE_NAMES, np.asarray(scaler.mean_))}
    # A sentinel marks imputed slots so categoricals are not passed to an encoder.
    sentinel = object()
    ordered = raw_vector(report, NSL_KDD_FEATURE_NAMES, {n: sentinel for n in NSL_KDD_FEATURE_NAMES}, policy=policy)  # type: ignore[dict-item]

    encoded: list[float] = []
    for name, value in zip(NSL_KDD_FEATURE_NAMES, ordered):
        if value is sentinel:
            encoded.append(means[name])
        elif name in CATEGORICAL_FEATURES:
            encoder = encoders[name]
            if value not in getattr(encoder, "classes_", ()):
                raise InsufficientFeatureMapping(report)
            encoded.append(float(encoder.transform([value])[0]))
        else:
            encoded.append(float(value))

    arr = np.asarray(encoded, dtype=np.float64).reshape(1, -1)
    return scaler.transform(arr).astype(np.float32)[0]


# --------------------------------------------------------------------------- #
# Artifact persistence                                                         #
# --------------------------------------------------------------------------- #


def save_artifacts(
    model_dir: str | Path,
    scaler: Any,
    encoders: dict[str, Any],
    feature_config: dict[str, Any],
    threshold_config: dict[str, Any],
) -> None:
    """Persist preprocessing artifacts to disk.

    Called at the end of the Colab training pipeline.  The trained Keras
    model is saved separately via ``model.save()``.

    Parameters
    ----------
    model_dir : path
        Directory to write artifacts into (created if absent).
    scaler : fitted StandardScaler
    encoders : dict of fitted LabelEncoders
    feature_config : dict with feature metadata (names, window size, etc.)
    threshold_config : dict with ``{"threshold": float}``
    """
    d = Path(model_dir)
    d.mkdir(parents=True, exist_ok=True)

    joblib.dump(scaler, d / SCALER_FILENAME)
    joblib.dump(encoders, d / ENCODERS_FILENAME)

    (d / FEATURE_CONFIG_FILENAME).write_text(
        json.dumps(feature_config, indent=2), encoding="utf-8"
    )
    (d / THRESHOLD_FILENAME).write_text(
        json.dumps(threshold_config, indent=2), encoding="utf-8"
    )
    logger.info("Saved preprocessing artifacts to %s", d)


def load_artifacts(
    model_dir: str | Path,
) -> tuple[Any, dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Load preprocessing artifacts from disk.

    Returns
    -------
    tuple of (scaler, encoders, feature_config, threshold_config)

    Raises
    ------
    FileNotFoundError
        If any required artifact file is missing.
    """
    d = Path(model_dir)

    missing = []
    for fname in (SCALER_FILENAME, ENCODERS_FILENAME, FEATURE_CONFIG_FILENAME, THRESHOLD_FILENAME):
        if not (d / fname).exists():
            missing.append(str(d / fname))
    if missing:
        raise FileNotFoundError(
            f"Missing preprocessing artifacts: {', '.join(missing)}. "
            f"Train the model first (see the Colab notebook) and place "
            f"artifacts in {d}."
        )

    scaler = joblib.load(d / SCALER_FILENAME)
    encoders = joblib.load(d / ENCODERS_FILENAME)
    feature_config = json.loads(
        (d / FEATURE_CONFIG_FILENAME).read_text(encoding="utf-8")
    )
    threshold_config = json.loads(
        (d / THRESHOLD_FILENAME).read_text(encoding="utf-8")
    )

    logger.info("Loaded preprocessing artifacts from %s", d)
    return scaler, encoders, feature_config, threshold_config
