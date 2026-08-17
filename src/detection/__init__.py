"""Threat detection layer — LSTM sequence anomaly detection.

Provides sliding-window feature extraction, preprocessing, and an LSTM-based
binary classifier for network event sequences.  Trained on NSL-KDD as a
benchmark; see results/lstm_eval.md for limitations.

LSTMDetector requires tensorflow and is imported lazily — the rest of the
package works without it.
"""

from .feature_extraction import (
    CATEGORICAL_DEFAULTS,
    CATEGORICAL_FEATURES,
    NSL_KDD_COLUMNS,
    NSL_KDD_FEATURE_NAMES,
    NUMERIC_FEATURES,
    alert_to_features,
    nslkdd_to_features,
)
from .preprocessing import load_artifacts, preprocess_event, save_artifacts
from .sequence import WINDOW_SIZE, SlidingWindowBuffer, build_sequences

__all__ = [
    "CATEGORICAL_DEFAULTS",
    "CATEGORICAL_FEATURES",
    "NSL_KDD_COLUMNS",
    "NSL_KDD_FEATURE_NAMES",
    "NUMERIC_FEATURES",
    "WINDOW_SIZE",
    "SlidingWindowBuffer",
    "alert_to_features",
    "build_sequences",
    "load_artifacts",
    "nslkdd_to_features",
    "preprocess_event",
    "save_artifacts",
]

# LSTMDetector needs tensorflow — import it explicitly when needed:
#   from src.detection.lstm_detector import LSTMDetector
