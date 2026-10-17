"""Explainer/detector preprocessing consistency checks (issue #136).

Each check returns a :class:`Check`; :func:`assert_consistent` raises if any
check failed. The evaluation runner refuses to report explanation-quality
numbers when these checks fail, because an explainer that sees a
differently transformed input than its detector explains a different model.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np


@dataclass
class Check:
    name: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ConsistencyError(AssertionError):
    """An explainer does not see what its detector sees."""


def assert_consistent(checks: Sequence[Check]) -> None:
    failed = [c for c in checks if not c.passed]
    if failed:
        raise ConsistencyError("; ".join(f"{c.name}: {c.detail}" for c in failed))


def file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def schema_hash(feature_names: Sequence[str]) -> str:
    """SHA-256 of the ordered feature-name list (input-schema identity)."""
    return hashlib.sha256(json.dumps(list(feature_names)).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# CNN / SHAP                                                                   #
# --------------------------------------------------------------------------- #


def cnn_checks(
    detector: Any,
    explainer: Any,
    raw_rows: np.ndarray,
    *,
    expected_columns: Sequence[str] | None = None,
    expected_checkpoint_sha256: str | None = None,
    atol: float = 1e-6,
) -> list[Check]:
    detector._ensure_loaded()
    columns = list(detector._feature_columns)
    raw_rows = np.asarray(raw_rows, dtype=np.float64)
    checks: list[Check] = []

    checks.append(Check(
        "feature_count",
        raw_rows.shape[1] == len(columns) == int(detector._scaler_mean.shape[0]),
        f"rows have {raw_rows.shape[1]} features, checkpoint {len(columns)}, scaler {detector._scaler_mean.shape[0]}",
    ))
    if expected_columns is not None:
        mismatch = [i for i, (a, b) in enumerate(zip(columns, expected_columns)) if a.strip() != str(b).strip()]
        checks.append(Check(
            "feature_order",
            not mismatch and len(columns) == len(expected_columns),
            "identical order" if not mismatch else f"first mismatch at position {mismatch[0]}",
        ))
    checks.append(Check(
        "explainer_uses_detector_columns",
        list(getattr(explainer.detector, "_feature_columns", [])) == columns,
        "explainer.detector is the evaluated detector",
    ))

    dicts = [dict(zip(columns, row)) for row in raw_rows]
    via_explainer = explainer._scale_batch(dicts)
    via_detector = detector.scale_batch(raw_rows)
    max_diff = float(np.max(np.abs(via_explainer - via_detector))) if raw_rows.size else 0.0
    checks.append(Check("scaling_identical", max_diff <= atol, f"max |explainer - detector| = {max_diff:.3g}"))
    checks.append(Check(
        "input_dimensionality",
        via_detector.ndim == 2 and via_detector.shape[1] == len(columns),
        f"model input shape (n, 1, {via_detector.shape[1]})",
    ))

    on_disk = file_sha256(Path(detector.model_dir) / getattr(detector, "checkpoint_filename", "cnn_cicids.pt"))
    ok = detector.checkpoint_sha256 == on_disk and (expected_checkpoint_sha256 in (None, on_disk))
    checks.append(Check(
        "checkpoint_identity",
        ok,
        f"loaded {str(detector.checkpoint_sha256)[:12]}, file {on_disk[:12]}, expected {str(expected_checkpoint_sha256)[:12]}",
    ))

    probs_api = np.array([detector.predict_features(d).class_probabilities["attack"] for d in dicts[:5]])
    probs_eval = detector.predict_proba_scaled(via_detector[:5])
    import torch

    with torch.no_grad():
        probs_model = explainer.detector._model(
            torch.tensor(via_explainer[:5], dtype=torch.float32).reshape(-1, 1, len(columns))
        ).reshape(-1).numpy()
    worst = float(max(np.max(np.abs(probs_api - probs_eval)), np.max(np.abs(probs_api - probs_model)))) if len(dicts) else 0.0
    # float32 single-row vs batched kernels differ by up to ~1e-5; a real
    # preprocessing mismatch shows up orders of magnitude larger.
    checks.append(Check("prediction_consistency", worst <= 1e-4, f"max probability difference {worst:.3g}"))

    attributions = explainer.explain_features(dicts[0], top_n=len(columns)) if dicts else []
    names_ok = sorted(a.feature_name for a in attributions) == sorted(columns)
    values_ok = all(abs(a.value - dicts[0][a.feature_name]) <= 1e-9 for a in attributions)
    checks.append(Check(
        "attribution_mapping",
        names_ok and values_ok,
        "attribution names cover the checkpoint columns and values are the raw inputs"
        if names_ok and values_ok else f"names_ok={names_ok} values_ok={values_ok}",
    ))
    return checks


# --------------------------------------------------------------------------- #
# LSTM / LIME                                                                  #
# --------------------------------------------------------------------------- #


def lstm_checks(detector: Any, explainer: Any, windows: np.ndarray, *, atol: float = 1e-4) -> list[Check]:
    from src.detection.feature_extraction import N_FEATURES, NSL_KDD_FEATURE_NAMES
    from src.detection.sequence import WINDOW_SIZE

    detector._ensure_loaded()
    windows = np.asarray(windows, dtype=np.float32)
    checks: list[Check] = []

    config_names = [str(n) for n in detector._feature_config.get("feature_names", [])]
    scaler_names = [str(n) for n in getattr(detector._scaler, "feature_names_in_", config_names)]
    checks.append(Check(
        "feature_order",
        config_names == NSL_KDD_FEATURE_NAMES == scaler_names,
        "feature_config.json, scaler and NSL_KDD_FEATURE_NAMES agree" if config_names == NSL_KDD_FEATURE_NAMES == scaler_names
        else "feature order differs between artefacts",
    ))
    checks.append(Check(
        "window_shape",
        windows.ndim == 3 and windows.shape[1:] == (WINDOW_SIZE, N_FEATURES)
        and windows.shape[1:] == (detector._feature_config.get("window_size"), detector._feature_config.get("n_features")),
        f"windows {windows.shape[1:]} vs model ({detector._feature_config.get('window_size')}, {detector._feature_config.get('n_features')})",
    ))

    predict_fn = explainer._build_predict_fn()
    via_lime = predict_fn(windows.reshape(windows.shape[0], -1))[:, 1]
    via_detector = detector.predict_proba_windows(windows)
    via_api = np.array([detector.predict_sequence(w).class_probabilities["anomaly"] for w in windows[:3]])
    worst = float(max(np.max(np.abs(via_lime - via_detector)), np.max(np.abs(via_api - via_detector[:3]))))
    checks.append(Check("prediction_consistency", worst <= atol, f"max probability difference {worst:.3g}"))

    roundtrip = all(
        explainer.unflatten_index(explainer.flat_index(t, f))[:2] == (t, NSL_KDD_FEATURE_NAMES[f])
        for t in range(WINDOW_SIZE) for f in range(N_FEATURES)
    )
    agg = explainer._aggregate_signed([(i, 1.0) for i in range(WINDOW_SIZE * N_FEATURES)])
    agg_ok = set(agg) == set(NSL_KDD_FEATURE_NAMES) and all(abs(v - WINDOW_SIZE) < 1e-9 for v in agg.values())
    checks.append(Check(
        "flattened_index_mapping",
        roundtrip and agg_ok,
        "flat index <-> (timestep, feature) round-trips; aggregation sums 20 timesteps per base feature",
    ))

    on_disk = file_sha256(Path(detector.model_dir) / getattr(detector, "checkpoint_filename", "lstm_threat_model.keras"))
    checks.append(Check(
        "checkpoint_identity",
        detector.checkpoint_sha256 == on_disk,
        f"loaded {str(detector.checkpoint_sha256)[:12]}, file {on_disk[:12]}",
    ))

    raw = detector.unscale_rows(windows[0])
    rescaled = detector._scaler.transform(raw).astype(np.float32)
    checks.append(Check(
        "attribution_value_mapping",
        float(np.max(np.abs(rescaled - windows[0]))) <= 1e-4,
        "inverse-scaled attribution values re-scale to the model input",
    ))
    return checks
