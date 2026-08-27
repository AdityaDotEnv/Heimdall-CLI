"""Explainable AI layer (DESIGN.md § Explainable AI layer).

SHAP is used for the CNN flow classifier — see ``shap_explainer.py``.
LIME is used for the LSTM sequence detector — see ``lime_explainer.py``.
"""

from __future__ import annotations

from .lime_explainer import LSTMExplainer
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
    "LSTMExplainer",
    "export_shap_summary_plot",
]
