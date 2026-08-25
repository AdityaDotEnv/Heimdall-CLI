"""Explainable AI layer (DESIGN.md § Explainable AI layer).

SHAP is used for the CNN flow classifier — see ``shap_explainer.py``. LIME
for the LSTM sequence model is a separate, not-yet-implemented issue.
"""

from __future__ import annotations

from .shap_explainer import (
    BACKGROUND_SAMPLES,
    DEFAULT_TOP_N,
    CNNExplainer,
    export_shap_summary_plot,
)

__all__ = [
    "BACKGROUND_SAMPLES",
    "DEFAULT_TOP_N",
    "CNNExplainer",
    "export_shap_summary_plot",
]
