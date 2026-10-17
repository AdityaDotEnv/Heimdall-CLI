#!/usr/bin/env python3
"""Regenerate fixtures/golden/xai_golden_samples.json (issue #136).

The fixture pins, for the committed checkpoints:
  * the SHA-256 of every checkpoint file and of each input schema (ordered
    feature names), which the evaluation runner and Colab notebook verify
    before reporting anything;
  * a few deterministic golden inputs per model family with the expected
    model output and model-input hash, used by
    tests/xai/test_xai_golden_samples.py to prove the detector and its
    explainer still see -- and score -- exactly the same input.

Golden inputs are synthetic (seeded) so no dataset rows are committed.
Only rerun this deliberately, after a checkpoint or preprocessing change.

    python scripts/generate_xai_golden.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

OUT = ROOT / "fixtures" / "golden" / "xai_golden_samples.json"
LSTM_FILES = ("lstm_threat_model.keras", "lstm_threat_model_retrained.keras")
CNN_FILES = ("cnn_cicids.pt", "cnn_cicids_best.pt")


def main() -> int:
    from src.detection.cnn_detector import CNNDetector
    from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES
    from src.detection.lstm_detector import LSTMDetector
    from src.detection.sequence import WINDOW_SIZE
    from src.models.threat_classification import hash_model_input
    from src.xai.consistency import file_sha256, schema_hash

    models = ROOT / "models"
    cnn = CNNDetector(model_dir=models / "cnn")
    cnn._ensure_loaded()
    rng = np.random.default_rng(136)
    # Valid precomputed records (issue #134 validates inputs): non-negative,
    # integral values so counts, ports and flags are well-formed.
    raw = np.round(np.clip(cnn.unscale_batch(rng.normal(scale=0.5, size=(3, len(cnn._feature_columns)))), 0, None))
    scaled = cnn.scale_batch(raw)
    cnn_samples = [
        {
            "features": dict(zip(cnn._feature_columns, map(float, row))),
            "expected_attack_probability": float(p),
            "expected_logit": float(z),
            "expected_input_hash": hash_model_input(s),
        }
        for row, s, p, z in zip(raw, scaled, cnn.predict_proba_scaled(scaled), cnn.logits_scaled(scaled))
    ]

    windows = np.random.default_rng(137).normal(scale=0.5, size=(2, WINDOW_SIZE, len(NSL_KDD_FEATURE_NAMES))).astype(np.float32)
    lstm_expected = {}
    for name in LSTM_FILES:
        det = LSTMDetector(model_dir=models / "lstm", checkpoint_filename=name)
        det._ensure_loaded()
        lstm_expected[name] = [float(p) for p in det.predict_proba_windows(windows)]

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "generator": "scripts/generate_xai_golden.py",
        "checkpoints": {
            **{f"cnn/{f}": file_sha256(models / "cnn" / f) for f in CNN_FILES},
            **{f"lstm/{f}": file_sha256(models / "lstm" / f) for f in LSTM_FILES},
        },
        "input_schemas": {
            "cnn_runtime": {"feature_count": len(cnn._feature_columns), "schema_sha256": schema_hash(cnn._feature_columns)},
            "lstm": {"feature_count": len(NSL_KDD_FEATURE_NAMES), "schema_sha256": schema_hash(NSL_KDD_FEATURE_NAMES),
                     "window_size": WINDOW_SIZE},
        },
        "cnn_runtime_samples": cnn_samples,
        "lstm_windows_scaled": windows.tolist(),
        "lstm_expected_anomaly_probability": lstm_expected,
        "tolerance": {"probability_abs": 1e-5, "logit_abs": 1e-3},
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=1) + "\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
