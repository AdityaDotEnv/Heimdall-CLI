"""Feature extraction: event → fixed-length feature vector.

Two adapters produce dicts with the same 41 NSL-KDD feature keys:

- ``nslkdd_to_features()``  NSL-KDD CSV row → feature dict  (training)
- ``alert_to_features()``   Heimdall Alert  → feature dict  (inference)

Downstream preprocessing (encoding + scaling) is identical regardless
of the event source.  See ``preprocessing.py`` for that step.

IMPORTANT LIMITATION
--------------------
NSL-KDD features are network-connection summaries derived from packet
capture.  Heimdall Alerts are SIEM-level metadata.  ``alert_to_features()``
is a best-effort placeholder — most NSL-KDD features cannot be derived
from Alert fields.  Production deployment should retrain on a
Heimdall-native dataset or integrate NetworkFlow features.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# NSL-KDD feature schema (41 features)                                        #
# --------------------------------------------------------------------------- #

NSL_KDD_FEATURE_NAMES: list[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
"""Ordered list of the 41 NSL-KDD features used by the LSTM model."""

CATEGORICAL_FEATURES: list[str] = ["protocol_type", "service", "flag"]
NUMERIC_FEATURES: list[str] = [
    f for f in NSL_KDD_FEATURE_NAMES if f not in CATEGORICAL_FEATURES
]

CATEGORICAL_DEFAULTS: dict[str, str] = {
    "protocol_type": "tcp",
    "service": "other",
    "flag": "SF",
}
"""Safe fallback values for categorical features when the real value is
unknown or not present in the encoder's vocabulary."""

# Full column list for raw NSL-KDD files (41 features + label + difficulty).
NSL_KDD_COLUMNS: list[str] = NSL_KDD_FEATURE_NAMES + [
    "label",
    "difficulty_level",
]

N_FEATURES: int = len(NSL_KDD_FEATURE_NAMES)  # must be 41 — verified by tests

# Heimdall Severity enum → numeric mapping.
_SEVERITY_MAP: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# --------------------------------------------------------------------------- #
# Public adapters                                                              #
# --------------------------------------------------------------------------- #


def nslkdd_to_features(row: dict[str, Any]) -> dict[str, Any]:
    """Extract the 41 NSL-KDD features from a dataset row.

    Parameters
    ----------
    row : dict
        Keys are NSL-KDD column names.  Missing numeric keys default to
        ``0.0``; missing categoricals default to values in
        ``CATEGORICAL_DEFAULTS``.

    Returns
    -------
    dict
        Exactly the 41 NSL-KDD feature keys with their values.
    """
    features: dict[str, Any] = {}
    for name in NSL_KDD_FEATURE_NAMES:
        if name in CATEGORICAL_FEATURES:
            features[name] = str(row.get(name, CATEGORICAL_DEFAULTS[name]))
        else:
            val = row.get(name, 0)
            try:
                features[name] = float(val)
            except (ValueError, TypeError):
                features[name] = 0.0
    return features


def alert_to_features(alert: Any) -> dict[str, Any]:
    """Best-effort extraction of NSL-KDD-shaped features from a Heimdall Alert.

    Most NSL-KDD features (byte counts, error rates, host-based statistics)
    **cannot** be derived from SIEM alert metadata.  This adapter fills what
    it can and defaults the rest to ``0``.

    Mapped fields
    ~~~~~~~~~~~~~
    * ``severity_raw`` / ``severity`` → ``hot`` (suspicious-activity indicator)
    * ``source_ip`` presence → ``count`` (binary)
    * ``dest_ip`` presence → ``dst_host_count`` (binary)
    * ``decoder`` name → ``protocol_type`` heuristic

    Everything else → ``0.0`` or categorical default.

    Parameters
    ----------
    alert : src.models.Alert (or duck-typed equivalent)

    Returns
    -------
    dict
        Exactly the 41 NSL-KDD feature keys.
    """
    # Start with all-zero numerics and categorical defaults.
    features: dict[str, Any] = {name: 0.0 for name in NUMERIC_FEATURES}
    features.update(CATEGORICAL_DEFAULTS.copy())

    # --- severity → hot -------------------------------------------------
    severity_val = getattr(alert, "severity_raw", None)
    if severity_val is not None:
        features["hot"] = float(severity_val)
    else:
        sev = getattr(alert, "severity", None)
        if sev is not None:
            sev_key = sev.value if hasattr(sev, "value") else str(sev)
            features["hot"] = float(_SEVERITY_MAP.get(sev_key, 0))

    # --- IP presence → count, dst_host_count ----------------------------
    if getattr(alert, "source_ip", None):
        features["count"] = 1.0
    if getattr(alert, "dest_ip", None):
        features["dst_host_count"] = 1.0

    # --- decoder → protocol_type heuristic ------------------------------
    decoder = getattr(alert, "decoder", None) or ""
    decoder_lower = decoder.lower()
    if "udp" in decoder_lower:
        features["protocol_type"] = "udp"
    elif "icmp" in decoder_lower:
        features["protocol_type"] = "icmp"
    # else: default "tcp" already set

    logger.debug(
        "alert_to_features: best-effort mapping for alert %s — "
        "most NSL-KDD features unavailable from SIEM metadata",
        getattr(alert, "id", "unknown"),
    )

    return features
