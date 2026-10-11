"""Explainable AI layer (DESIGN.md § Explainable AI layer).

SHAP is used for the CNN flow classifier — see ``shap_explainer.py``.
LIME is used for the LSTM sequence detector — see ``lime_explainer.py``.
``render.py`` pretty-prints either's ``FeatureAttribution`` output for the
terminal interface.

All public names are loaded lazily because:
- ``render.py`` imports ``rich`` at the top level.
- ``lime_explainer.py`` and ``shap_explainer.py`` import ``numpy`` at the top
  level (the LIME/SHAP libraries themselves are also lazy within those modules).

Lazy loading prevents these heavy or optional dependencies from breaking
collection of tests that only use pure-Python XAI submodules (e.g.
``eval_metrics``).  The deferred import is transparent to callers.
"""

from __future__ import annotations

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

# Map each public name to the submodule it lives in.
_ATTR_MODULE = {
    "DEFAULT_BAR_WIDTH": ".render",
    "MAX_FEATURE_NAME_LEN": ".render",
    "print_explanation": ".render",
    "render_attributions": ".render",
    "render_explanation": ".render",
    "LSTMExplainer": ".lime_explainer",
    "BACKGROUND_SAMPLES": ".shap_explainer",
    "DEFAULT_TOP_N": ".shap_explainer",
    "CNNExplainer": ".shap_explainer",
    "export_shap_summary_plot": ".shap_explainer",
}


def __getattr__(name: str):  # PEP 562 — deferred submodule attribute
    module_path = _ATTR_MODULE.get(name)
    if module_path is not None:
        import importlib  # noqa: PLC0415
        mod = importlib.import_module(module_path, package=__name__)
        value = getattr(mod, name)
        # Cache to avoid re-importing on every subsequent access.
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
