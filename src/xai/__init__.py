"""Explainable AI layer (DESIGN.md § Explainable AI layer).

SHAP is used for the CNN flow classifier — see ``shap_explainer.py``.
LIME is used for the LSTM sequence detector — see ``lime_explainer.py``.
``render.py`` pretty-prints either's ``FeatureAttribution`` output for the
terminal interface.
"""

from __future__ import annotations

from .lime_explainer import LSTMExplainer
from .render import (
    DEFAULT_BAR_WIDTH,
    MAX_FEATURE_NAME_LEN,
    print_explanation,
    render_attributions,
    render_explanation,
)
from .shap_explainer import (
    BACKGROUND_SAMPLES,
    DEFAULT_TOP_N,
    CNNExplainer,
    export_shap_summary_plot,
)

__all__ = [
    "BACKGROUND_SAMPLES",
    "DEFAULT_TOP_N",
    "DEFAULT_BAR_WIDTH",
    "MAX_FEATURE_NAME_LEN",
    "CNNExplainer",
    "LSTMExplainer",
    "export_shap_summary_plot",
    "print_explanation",
    "render_attributions",
    "render_explanation",
]
