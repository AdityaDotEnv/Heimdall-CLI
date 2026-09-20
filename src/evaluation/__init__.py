"""Evaluation harness: benchmark the pipeline against labelled test splits."""

from .benchmark import (
    BenchmarkResult,
    DatasetSplit,
    available_datasets,
    load_cicids2017,
    load_nslkdd,
    pipeline_latency,
    rebase_features,
    run_cnn,
    run_lstm,
    windows_for_lstm,
)
from .metrics import (
    ClassificationMetrics,
    ConfusionMatrix,
    LatencyProfile,
    confusion_matrix,
    evaluate,
    latency_profile,
    percentile,
)

__all__ = [
    "BenchmarkResult",
    "ClassificationMetrics",
    "ConfusionMatrix",
    "DatasetSplit",
    "LatencyProfile",
    "available_datasets",
    "confusion_matrix",
    "evaluate",
    "latency_profile",
    "load_cicids2017",
    "load_nslkdd",
    "percentile",
    "pipeline_latency",
    "rebase_features",
    "run_cnn",
    "run_lstm",
    "windows_for_lstm",
]
