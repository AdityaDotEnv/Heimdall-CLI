"""scripts/check_consistency.py — Audit consistency across feature sets, scalers, and model checkpoints.

Exits with code 0 if all components are self-consistent (with documented gaps noted).
Exits with non-zero code if unexpected discrepancies are detected.
"""

from __future__ import annotations

import json
import logging
import pickle
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Direct import of the authoritative feature registry without triggering
# src.detection.__init__ (which loads ML libs). The registry is stdlib-only.
import importlib.util

spec = importlib.util.spec_from_file_location(
    "feature_registry", ROOT / "src" / "detection" / "feature_registry.py"
)
fe_mod = importlib.util.module_from_spec(spec)
sys.modules["feature_registry"] = fe_mod
spec.loader.exec_module(fe_mod)
NSL_KDD_FEATURE_NAMES = fe_mod.NSLKDD_SCHEMA.feature_names
CICIDS2017_FEATURE_NAMES = fe_mod.CICIDS2017_SCHEMA.feature_names

from src.evaluation.reporting import compute_file_sha256

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)


def check_lfs_tracking(path: Path) -> dict[str, Any]:
    """Check if a checkpoint file is an LFS pointer or a real binary file."""
    if not path.is_file():
        return {"exists": False, "is_lfs_pointer": False, "size_bytes": 0}

    size = path.stat().st_size
    with open(path, "rb") as fh:
        header = fh.read(200)

    is_pointer = header.startswith(b"version https://git-lfs.github.com/spec/v1")
    return {
        "exists": True,
        "is_lfs_pointer": is_pointer,
        "size_bytes": size,
    }


def audit_lstm_consistency() -> list[str]:
    """Audit LSTM features, config, encoders, scaler, and threshold consistency."""
    errors: list[str] = []
    logger.info("Auditing LSTM consistency...")

    feature_cfg_p = ROOT / "models" / "lstm" / "feature_config.json"
    if not feature_cfg_p.is_file():
        errors.append(f"Missing {feature_cfg_p}")
        return errors

    with open(feature_cfg_p, encoding="utf-8") as fh:
        feat_cfg = json.load(fh)

    cfg_features = feat_cfg.get("feature_names", [])
    if cfg_features != NSL_KDD_FEATURE_NAMES:
        errors.append(
            f"LSTM feature_config.json features ({len(cfg_features)}) do not match "
            f"NSL_KDD_FEATURE_NAMES ({len(NSL_KDD_FEATURE_NAMES)})"
        )

    # Scaler check
    scaler_p = ROOT / "models" / "lstm" / "scaler.pkl"
    if scaler_p.is_file():
        try:
            with open(scaler_p, "rb") as fh:
                scaler = pickle.load(fh)
            if hasattr(scaler, "feature_names_in_"):
                if list(scaler.feature_names_in_) != cfg_features:
                    errors.append("LSTM scaler.feature_names_in_ does not match feature_config.json")
            elif hasattr(scaler, "n_features_in_"):
                if scaler.n_features_in_ != len(cfg_features):
                    errors.append(f"LSTM scaler expects {scaler.n_features_in_} features, config has {len(cfg_features)}")
        except Exception as e:
            logger.warning("Could not unpickle LSTM scaler with current python version: %s", e)

    # Label encoders check
    le_p = ROOT / "models" / "lstm" / "label_encoders.pkl"
    if le_p.is_file():
        try:
            with open(le_p, "rb") as fh:
                encoders = pickle.load(fh)
            expected_cats = {"protocol_type", "service", "flag"}
            if not expected_cats.issubset(set(encoders.keys())):
                errors.append(f"LSTM label_encoders.pkl missing expected keys {expected_cats}")
        except Exception as e:
            logger.warning("Could not unpickle label_encoders.pkl: %s", e)

    # Threshold provenance check
    thresh_p = ROOT / "models" / "lstm" / "threshold.json"
    if thresh_p.is_file():
        with open(thresh_p, encoding="utf-8") as fh:
            thresh_data = json.load(fh)
        if "threshold" not in thresh_data:
            errors.append("threshold.json missing 'threshold' key")
        if "checkpoint_sha256" not in thresh_data:
            logger.warning(
                "[KNOWN PROVENANCE GAP] models/lstm/threshold.json lacks provenance fields (rule, checkpoint_sha256)"
            )

    # Manifest presence check
    manifest_p = ROOT / "models" / "lstm" / "training_manifest.json"
    if not manifest_p.is_file():
        logger.warning(
            "[KNOWN PROVENANCE GAP] models/lstm/training_manifest.json is missing for current shipped checkpoint."
        )

    # Checkpoint LFS check
    ckpt_p = ROOT / "models" / "lstm" / "lstm_threat_model.keras"
    lfs_info = check_lfs_tracking(ckpt_p)
    logger.info("LSTM Checkpoint LFS status: %s", lfs_info)

    return errors


def audit_cnn_consistency() -> list[str]:
    """Audit CNN feature counts, scaler, and model files."""
    errors: list[str] = []
    logger.info("Auditing CNN consistency...")

    ckpt_best = ROOT / "models" / "cnn" / "cnn_cicids_best.pt"
    ckpt_last = ROOT / "models" / "cnn" / "cnn_cicids.pt"

    lfs_best = check_lfs_tracking(ckpt_best)
    lfs_last = check_lfs_tracking(ckpt_last)
    logger.info("CNN cnn_cicids_best.pt status: %s", lfs_best)
    logger.info("CNN cnn_cicids.pt status: %s", lfs_last)

    if not lfs_best["exists"] and not lfs_last["exists"]:
        errors.append("Neither CNN checkpoint exists in models/cnn/")

    metrics_csv = ROOT / "models" / "cnn" / "test_metrics.csv"
    if not metrics_csv.is_file():
        errors.append("Missing models/cnn/test_metrics.csv")

    manifest_p = ROOT / "models" / "cnn" / "training_manifest.json"
    if not manifest_p.is_file():
        logger.warning(
            "[KNOWN PROVENANCE GAP] models/cnn/training_manifest.json is missing for current shipped checkpoints."
        )

    return errors


def main() -> int:
    lstm_errors = audit_lstm_consistency()
    cnn_errors = audit_cnn_consistency()

    all_errors = lstm_errors + cnn_errors
    if all_errors:
        logger.error("Consistency checks FAILED with %d fatal error(s):", len(all_errors))
        for err in all_errors:
            logger.error("  - %s", err)
        return 1

    logger.info("All components are self-consistent (documented provenance gaps noted).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
