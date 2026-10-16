"""Feature extraction: event -> NSL-KDD feature dict.

The NSL-KDD feature list, its order and its types are defined once, in
:mod:`src.detection.feature_registry`; the names exported here are read from
that registry so no second, competing definition exists.

Mapping telemetry onto detector features is done by
:mod:`src.detection.mapping`, which returns a structured
:class:`~src.detection.mapping.MappingReport` (values, provenance, coverage,
status).  The two helpers below are thin, backwards-compatible wrappers:

``nslkdd_to_features(row)``
    Dataset row -> 41 feature values.  Strict: a missing, non-numeric,
    out-of-range or unknown-category value raises instead of being silently
    replaced with ``0`` or a categorical default.

``alert_to_features(alert)``
    Heimdall Alert -> 41 feature *values or None*.  An ordinary SIEM alert is
    not an NSL-KDD connection record, so almost every feature is ``None``
    (unavailable).  The previous behaviour -- zero-filling 38 features and
    mapping ``rule.level`` to ``hot`` and IP presence to ``count`` -- produced
    a tensor of the right shape with no valid meaning and has been removed.
    Use ``map_alert_to_nslkdd`` to get the full report.
"""

from __future__ import annotations

import logging
from typing import Any

from .feature_registry import NSLKDD_SCHEMA
from .mapping import (
    InsufficientFeatureMapping,
    MappingStatus,
    SourceType,
    map_alert_to_nslkdd,
    map_nslkdd_record,
)

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# NSL-KDD feature schema (41 features) -- derived from the registry            #
# --------------------------------------------------------------------------- #

NSL_KDD_FEATURE_NAMES: list[str] = NSLKDD_SCHEMA.feature_names
"""Ordered list of the 41 NSL-KDD features used by the LSTM model."""

CATEGORICAL_FEATURES: list[str] = NSLKDD_SCHEMA.categorical_features
NUMERIC_FEATURES: list[str] = NSLKDD_SCHEMA.numeric_features

CATEGORICAL_DEFAULTS: dict[str, str] = {
    "protocol_type": "tcp",
    "service": "other",
    "flag": "SF",
}
"""Legacy fallbacks used only by ``preprocessing.safe_encode`` for callers of
the low-level ``preprocess_event`` helper.  The mapping layer never uses them:
an unknown or unavailable category is reported, not substituted."""

# Full column list for raw NSL-KDD files (41 features + label + difficulty).
NSL_KDD_COLUMNS: list[str] = NSL_KDD_FEATURE_NAMES + [
    "label",
    "difficulty_level",
]

N_FEATURES: int = len(NSL_KDD_FEATURE_NAMES)  # must be 41 -- verified by tests


# --------------------------------------------------------------------------- #
# Public adapters                                                              #
# --------------------------------------------------------------------------- #


def nslkdd_to_features(row: dict[str, Any]) -> dict[str, Any]:
    """Extract the 41 NSL-KDD features from a dataset row.

    Raises
    ------
    InsufficientFeatureMapping
        If any feature is missing or invalid.  Dataset rows are expected to be
        complete; a gap means the row (or the loader) is wrong, and zero is not
        a neutral substitute for it.
    """
    report = map_nslkdd_record(row, source=SourceType.DATASET_REPLAY)
    if report.missing_features or report.invalid_features:
        report.status = MappingStatus.UNSUPPORTED if report.required_failures else MappingStatus.PARTIAL
        problems = list(report.missing_features) + [f"{k} ({v})" for k, v in report.invalid_features.items()]
        report.reason = "incomplete NSL-KDD record: " + ", ".join(problems[:10])
        raise InsufficientFeatureMapping(report)
    return {name: report.values[name] for name in NSL_KDD_FEATURE_NAMES}


def alert_to_features(alert: Any) -> dict[str, Any]:
    """NSL-KDD feature values obtainable from an Alert; ``None`` = unavailable.

    Deprecated in favour of :func:`src.detection.mapping.map_alert_to_nslkdd`,
    which also returns provenance, coverage and the mapping status.  The
    returned dict always has the 41 NSL-KDD keys, and is never zero-filled.
    """
    report = map_alert_to_nslkdd(alert)
    logger.debug(
        "alert_to_features: alert %s -> %s (coverage %.2f): %s",
        getattr(alert, "id", "unknown"),
        report.status.value,
        report.coverage,
        report.reason,
    )
    return {name: report.values[name] for name in NSL_KDD_FEATURE_NAMES}
