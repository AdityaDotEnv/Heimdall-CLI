"""XAI quality evaluation — stability and faithfulness (v1, SMOKE ONLY).

.. deprecated:: issue #136
   This script explains 10 synthetic flows centred on the training mean and
   is retained only as a smoke test. Its numbers are not evaluation evidence.
   Use ``scripts/eval_xai_v2.py`` (held-out samples, deletion/insertion curves,
   masking baselines, LIME evaluated separately) -- see docs/xai_evaluation.md.

Measures two key properties of SHAP explanations produced by CNNExplainer:

  Stability:   Jaccard similarity of the top-10 feature sets across 5 independent
               SHAP runs on the same input.  High stability (≥ 0.7) means the
               explainer consistently surfaces the same features.

  Faithfulness: Prediction probability delta when the top-5 SHAP features are
               ablated (zeroed out).  A meaningful delta (≥ 0.1) confirms the
               highlighted features actually drive the prediction.

Usage (requires a trained CNN checkpoint in models/cnn/):

    PYTHONPATH=. python scripts/eval_xai.py

    # Override checkpoint directory:
    MODEL_DIR=models/cnn PYTHONPATH=. python scripts/eval_xai.py

Outputs:
    results/xai_eval.json  — per-flow and aggregate stability/faithfulness scores
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
logger = logging.getLogger(__name__)


def main() -> None:
    from src.detection.cnn_detector import CNNDetector
    from src.xai.eval_metrics import run_eval, synthetic_flows
    from src.xai.shap_explainer import CNNExplainer

    model_dir = os.environ.get("MODEL_DIR", str(ROOT / "models" / "cnn"))
    logger.info("Loading CNN checkpoint from %s", model_dir)

    detector = CNNDetector(model_dir=model_dir)
    detector._ensure_loaded()

    explainer = CNNExplainer(detector)
    explainer.warm_up()

    cols = detector._feature_columns
    logger.info("Feature columns: %d", len(cols))

    # Pass the detector so synthetic inputs are centred on the model's own
    # training mean rather than an arbitrary standard normal.
    flows = synthetic_flows(cols, n=10, detector=detector)
    report = run_eval(flows, detector, explainer)

    out_path = ROOT / "results" / "xai_eval.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    logger.info("Saved XAI eval report to %s", out_path)
    logger.info(
        "SUMMARY  mean_stability=%.4f  mean_faithfulness_delta=%.4f  pass=%s",
        report["mean_stability"],
        report["mean_faithfulness_delta"],
        report["pass"],
    )


if __name__ == "__main__":
    main()
