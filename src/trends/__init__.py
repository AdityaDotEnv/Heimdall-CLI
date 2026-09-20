"""Predictive trend analysis: emerging threat patterns from historical alerts."""

from .aggregation import (
    DEFAULT_SIGMA,
    DEFAULT_WINDOWS,
    MIN_ANOMALY_COUNT,
    MIN_ENTITIES_FOR_SIGMA,
    MIN_RATIO_TO_MEAN,
    WindowResult,
    aggregate,
    aggregate_window,
    alerts_in_window,
    max_possible_z,
)
from .analyzer import TREND_PROMPT, TrendAnalyzer, backtest

__all__ = [
    "DEFAULT_SIGMA",
    "DEFAULT_WINDOWS",
    "MIN_ANOMALY_COUNT",
    "MIN_ENTITIES_FOR_SIGMA",
    "MIN_RATIO_TO_MEAN",
    "TREND_PROMPT",
    "TrendAnalyzer",
    "WindowResult",
    "aggregate",
    "aggregate_window",
    "alerts_in_window",
    "backtest",
    "max_possible_z",
]
