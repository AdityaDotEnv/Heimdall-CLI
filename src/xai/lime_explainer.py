"""LIME-based local feature attribution for the LSTM sequence detector.

``LSTMExplainer`` wraps a loaded ``LSTMDetector`` with a
``lime.lime_tabular.LimeTabularExplainer`` and turns its output into
``FeatureAttribution`` objects that slot into
``ThreatClassification.feature_attributions``, plus a plain-English
narrative sentence — see DESIGN.md §Explainable AI layer.

Why LimeTabularExplainer and not LimeTextExplainer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
The LSTM's input is a ``(window_size=20, n_features=41)`` array of scaled
numeric values drawn from the NSL-KDD feature schema.  There is no text,
no token vocabulary, and no bag-of-words structure.  ``LimeTextExplainer``
expects a string → tokenised-sequence pipeline; using it here would require
artificially encoding numeric values as word tokens, which is both lossy
and misleading.  ``LimeTabularExplainer`` perturbs continuous features
directly in their numeric domain, which is the correct approach for this
input.

The window is flattened to ``(820,)`` before being passed to LIME so that
each timestep-feature cell is treated as an independent tabular feature.
The ``predict_fn`` callable reshapes the perturbed ``(n, 820)`` rows back
to ``(n, 20, 41)`` before forwarding to the Keras model.

Differences from CNNExplainer (src/xai/shap_explainer.py)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
1. **No background disk-cache.**  SHAP's GradientExplainer/DeepExplainer
   needs a background dataset that is built once and reused for every
   subsequent call (expensive to construct).  LIME builds a fresh local
   linear approximation for each prediction and only needs ``training_data``
   once at ``LimeTabularExplainer`` construction time — that object is
   memoised on the instance, so training data is synthesised exactly once
   per process and never written to disk.

2. **Single call returns both attributions and narrative.**
   ``CNNExplainer`` separates ``explain_features()`` (attributions) from
   any narrative step (not yet implemented there).  ``LSTMExplainer``
   combines both into ``explain_sequence()``, which returns a
   ``(list[FeatureAttribution], str)`` tuple.  This avoids callers having
   to run two round-trips through LIME for one prediction.

3. **Signed aggregation across timesteps.**  LIME produces one weight per
   flattened cell ``(timestep, feature)``.  Weights are summed *with sign*
   across the 20 timesteps for each of the 41 base features before ranking.
   This preserves the direction of the net effect (positive = increases
   anomaly risk, negative = decreases it).  Top-N features are selected by
   ``abs(signed_sum)`` so ranking is still by magnitude.

4. **``explain=True`` wiring lives in LSTMDetector.predict_sequence,**
   not here.  CNNExplainer is currently unwired from CNNDetector — that
   pairing does not yet exist in the codebase.  LSTMExplainer is wired
   into LSTMDetector.predict_sequence via an ``explain: bool`` parameter,
   which is a deliberate divergence from CNNDetector's current state.

lime is imported lazily so importing this module does not require it to
be installed if only the SHAP path is used.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

import numpy as np

from src.detection.feature_extraction import N_FEATURES, NSL_KDD_FEATURE_NAMES
from src.detection.sequence import WINDOW_SIZE

if TYPE_CHECKING:
    from src.detection.lstm_detector import LSTMDetector
    from src.models import FeatureAttribution

logger = logging.getLogger(__name__)

# Number of flattened features passed to LimeTabularExplainer:
#   window_size (20) x n_features (41) = 820
_FLAT_SIZE: int = WINDOW_SIZE * N_FEATURES

# Default number of synthetic training rows passed to LimeTabularExplainer.
# LIME only uses these to fit the internal discretiser / scaler at
# construction time; 500 is enough to characterise the scaled-normal
# distribution without excessive memory use.
_DEFAULT_N_TRAINING: int = 500

# Default number of perturbed samples LIME generates per explanation.
# Higher -> more stable weights, slower; 1000 is LIME's own default.
_DEFAULT_N_LIME_SAMPLES: int = 1000


class LSTMExplainer:
    """LIME explainer for an ``LSTMDetector``'s Keras model.

    The ``LimeTabularExplainer`` is expensive to construct relative to a
    single inference call, so it is memoised on the instance the first time
    ``explain_sequence`` or ``warm_up`` is called.  Every subsequent call
    reuses the same explainer object.

    Parameters
    ----------
    detector : LSTMDetector
        A (possibly not-yet-loaded) detector; ``_ensure_loaded()`` is
        called on it automatically the first time it is needed.
    random_state : int
        Seed for both the synthetic training data RNG and the LIME
        perturbation sampler.  Fixing this makes explanations deterministic:
        the same window input -> the same top features across >=3 runs (AC).
    n_training_samples : int
        Number of rows in the synthetic training array passed to
        ``LimeTabularExplainer`` at construction time.
    n_lime_samples : int
        Number of perturbed neighbourhood samples LIME generates per
        call to ``explain_instance``.  Increase for more stable weights
        at the cost of latency.
    """

    def __init__(
        self,
        detector: "LSTMDetector",
        random_state: int = 42,
        n_training_samples: int = _DEFAULT_N_TRAINING,
        n_lime_samples: int = _DEFAULT_N_LIME_SAMPLES,
        training_windows: np.ndarray | None = None,
    ) -> None:
        self.detector = detector
        self.random_state = random_state
        self.n_training_samples = n_training_samples
        self.n_lime_samples = n_lime_samples
        # Optional real pre-processed training windows (n, 20, 41) used to fit
        # LIME's sampling statistics instead of independent N(0, 1) cells.
        self.training_windows = None if training_windows is None else np.asarray(training_windows, dtype=np.float32)

        self._explainer: Any = None  # lime.lime_tabular.LimeTabularExplainer
        self.last_cell_weights: np.ndarray = np.zeros(_FLAT_SIZE, dtype=np.float64)

    # ------------------------------------------------------------------
    # Training data synthesis
    # ------------------------------------------------------------------

    def _synthesize_training_data(self) -> np.ndarray:
        """Return a ``(n_training_samples, 820)`` float32 array of
        synthetic training data for ``LimeTabularExplainer``.

        Standard-normal noise in *scaled* feature space is a reasonable
        stand-in: the bundled ``StandardScaler`` maps the NSL-KDD training
        distribution to mean 0 / std 1 by construction, so this
        approximates "an average event" without requiring real data on disk.

        Replace this with a real array of scaled training windows (flattened
        to 820 columns) once a representative NSL-KDD fixture ships --
        analogous to the ``background=`` parameter on
        ``CNNExplainer._ensure_background``.

        This is NOT cached to disk.  It is synthesised once per process
        and held only in memory via ``self._explainer`` (which wraps it).
        """
        if self.training_windows is not None:
            flat = self.training_windows.reshape(self.training_windows.shape[0], -1)
            if flat.shape[1] != _FLAT_SIZE:
                raise ValueError(f"training_windows must flatten to {_FLAT_SIZE} columns, got {flat.shape[1]}")
            return flat.astype(np.float32)
        rng = np.random.default_rng(self.random_state)
        return rng.standard_normal(
            size=(self.n_training_samples, _FLAT_SIZE)
        ).astype(np.float32)

    def config(self) -> dict[str, Any]:
        """Explainer configuration, for provenance records."""
        return {
            "random_state": self.random_state,
            "n_lime_samples": self.n_lime_samples,
            "training_data": "real_windows" if self.training_windows is not None else "synthetic_standard_normal",
            "n_training_samples": int(self.training_windows.shape[0]) if self.training_windows is not None else self.n_training_samples,
            "discretize_continuous": False,
            "aggregation": "signed sum over 20 timesteps per base feature",
        }

    @staticmethod
    def flat_index(timestep_idx: int, feature_idx: int) -> int:
        """Index of (timestep, feature) in the flattened 820-vector (row-major)."""
        return timestep_idx * N_FEATURES + feature_idx

    @staticmethod
    def unflatten_index(flat_idx: int) -> tuple[int, str, int]:
        """``(timestep_idx, base_feature_name, offset)`` for a flat index;
        offset is t-0 (newest) .. t-19 (oldest)."""
        timestep_idx, feature_idx = divmod(int(flat_idx), N_FEATURES)
        return timestep_idx, NSL_KDD_FEATURE_NAMES[feature_idx], (WINDOW_SIZE - 1) - timestep_idx

    # ------------------------------------------------------------------
    # Explainer initialisation
    # ------------------------------------------------------------------

    def _build_predict_fn(self):
        """Return a callable ``(n, 820) -> (n, 2)`` that reshapes flattened
        rows back into windows and runs the Keras model.

        Output column 0 = P(benign), column 1 = P(anomaly) so that LIME
        (which explains class index 1 by default) explains the anomaly
        probability -- matching the AC's "increases / decreases risk"
        direction requirement.
        """
        detector = self.detector

        def predict_fn(X: np.ndarray) -> np.ndarray:
            # X shape: (n_samples, 820)
            n = X.shape[0]
            windows = X.reshape(n, WINDOW_SIZE, N_FEATURES).astype(np.float32)
            # Keras model returns (n, 1) sigmoid probabilities
            probs_anomaly = detector._model.predict(windows, verbose=0).reshape(n)
            probs_benign = 1.0 - probs_anomaly
            return np.column_stack([probs_benign, probs_anomaly])

        return predict_fn

    def _ensure_explainer(self) -> None:
        """Build the ``LimeTabularExplainer`` on first call; no-op thereafter."""
        if self._explainer is not None:
            return

        # Lazy import -- lime not required if only the SHAP path is used.
        import lime.lime_tabular

        self.detector._ensure_loaded()

        training_data = self._synthesize_training_data()

        # Feature names for the 820-element flat vector.
        # Indexing convention (matches SlidingWindowBuffer append order):
        #   t-0  = most recent event (window[-1], rows 780-819 in flat vector)
        #   t-19 = oldest event in the window (window[0], rows 0-40)
        #
        # For flat index i:
        #   timestep_idx = i // 41        (0 = oldest, 19 = newest)
        #   feature_idx  = i % 41
        #   offset       = (WINDOW_SIZE - 1) - timestep_idx   (t-0 .. t-19)
        flat_feature_names: list[str] = []
        for timestep_idx in range(WINDOW_SIZE):
            offset = (WINDOW_SIZE - 1) - timestep_idx
            for feat_name in NSL_KDD_FEATURE_NAMES:
                flat_feature_names.append(f"{feat_name}_t-{offset}")

        self._explainer = lime.lime_tabular.LimeTabularExplainer(
            training_data=training_data,
            feature_names=flat_feature_names,
            class_names=["benign", "anomaly"],
            mode="classification",
            discretize_continuous=False,
            random_state=self.random_state,
        )

        logger.info(
            "LSTMExplainer: LimeTabularExplainer built (%d training samples, %d flat features)",
            self.n_training_samples,
            _FLAT_SIZE,
        )

    def warm_up(self) -> None:
        """Build the ``LimeTabularExplainer`` ahead of the first real
        request -- mirrors ``CNNExplainer.warm_up()`` and is intended to be
        called from ``inference_service.lifespan`` at startup.

        Unlike ``CNNExplainer.warm_up()``, this does **not** perform a
        dummy inference pass.  ``LimeTabularExplainer`` construction is
        cheap relative to a full LIME perturbation loop (which would require
        ``n_lime_samples`` model calls and is prohibitively slow at startup).
        """
        self._ensure_explainer()

    # ------------------------------------------------------------------
    # Aggregation helpers
    # ------------------------------------------------------------------

    def _aggregate_signed(
        self,
        lime_weights: list[tuple[int | str, float]],
    ) -> dict[str, float]:
        """Aggregate per-timestep LIME weights back to the 41 base features.

        Weights are summed **with sign** across all timesteps for each base
        feature.  Sign is preserved so that the caller can distinguish
        features that increase anomaly risk (positive sum) from those that
        decrease it (negative sum).

        Parameters
        ----------
        lime_weights : list[tuple[int | str, float]]
            ``(flat_feature_index_or_name, weight)`` pairs from LIME.

        Returns
        -------
        dict[str, float]
            ``{base_feature_name: signed_sum}`` for every base feature that
            appeared in at least one timestep in ``lime_weights``.
        """
        aggregated: dict[str, float] = {}
        for feat_key, weight in lime_weights:
            if isinstance(feat_key, (int, np.integer)):
                base_name = NSL_KDD_FEATURE_NAMES[int(feat_key) % N_FEATURES]
            else:
                base_name, sep, _ = str(feat_key).rpartition("_t-")
                if not sep:
                    # Malformed name or discretized format; fallback to clean name
                    base_name = str(feat_key)
            aggregated[base_name] = aggregated.get(base_name, 0.0) + float(weight)
        return aggregated

    # ------------------------------------------------------------------
    # Core explanation API
    # ------------------------------------------------------------------

    def explain_sequence(
        self,
        window: np.ndarray,
        alert_id: str = "unknown",
        top_n: int = 5,
    ) -> "tuple[list[FeatureAttribution], str]":
        """Generate local LIME explanations for one LSTM prediction.

        Parameters
        ----------
        window : np.ndarray
            Shape ``(window_size, n_features)`` -- the same pre-processed,
            scaled array that was passed to ``LSTMDetector.predict_sequence``.
        alert_id : str
            Used in the narrative string only; does not affect LIME output.
        top_n : int
            Number of top features to return.  Defaults to 5 (AC).

        Returns
        -------
        attributions : list[FeatureAttribution]
            Top-N features ranked by ``abs(signed_sum_of_LIME_weights)``.
            ``FeatureAttribution.attribution`` = signed sum across all
            timesteps for that feature (positive = increases anomaly risk,
            negative = decreases it).
            ``FeatureAttribution.value`` = the feature's value at **t-0**
            (``window[-1]``, the most recent timestep).  t-0 is chosen
            because it is the state that actually triggered the alert and
            is more actionable to an analyst than a window-wide average.
            This choice is intentional and documented here so it does not
            need re-deriving later.
        narrative : str
            Plain-English sentence of the form
            ``"Alert triggered because <feat> (up risk), ..."``.

        Notes
        -----
        LIME's ``explain_instance`` is called with ``num_features=820`` so
        that every flat cell gets a weight before aggregation.  Top-N
        selection happens *after* signed aggregation to the 41 base features.
        """
        from sklearn.utils import check_random_state
        from src.models import FeatureAttribution

        self._ensure_explainer()

        # Reset RNG state to guarantee determinism across runs with the same input
        if self.random_state is not None:
            self._explainer.random_state = check_random_state(self.random_state)
            if hasattr(self._explainer, "base"):
                self._explainer.base.random_state = check_random_state(self.random_state)
            if hasattr(self._explainer, "discretizer") and self._explainer.discretizer is not None:
                self._explainer.discretizer.random_state = check_random_state(self.random_state)

        flat_input = window.flatten().astype(np.float32)  # (820,)
        predict_fn = self._build_predict_fn()

        explanation = self._explainer.explain_instance(
            data_row=flat_input,
            predict_fn=predict_fn,
            num_features=_FLAT_SIZE,  # all 820 cells; aggregate afterwards
            num_samples=self.n_lime_samples,
            labels=(1,),  # explain class 1 = anomaly
        )

        # LIME returns weights for the explained label (1 = anomaly).
        raw_local_exp = explanation.local_exp.get(1, [])
        self.last_cell_weights = self._cell_weights(raw_local_exp)

        # Aggregate signed weights per base feature (up to 41 names).
        aggregated = self._aggregate_signed(raw_local_exp)

        # Rank by absolute signed sum, take top_n.
        ranked = sorted(aggregated.items(), key=lambda kv: abs(kv[1]), reverse=True)
        top_items = ranked[:top_n]

        # t-0 values: window[-1] is the most recent row (timestep index 19).
        # Report the *raw* feature value (inverse of the detector's scaler) --
        # FeatureAttribution.value is documented as the raw input value; the
        # scaled value was reported before issue #136.
        t0_row = window[-1]  # shape (41,)
        unscale = getattr(self.detector, "unscale_rows", None)
        if callable(unscale):
            try:
                t0_row = np.asarray(unscale(window[-1:]))[0]
            except Exception as exc:  # noqa: BLE001 - fall back to the scaled value, visibly
                logger.debug("could not inverse-scale t-0 row: %s", exc)
        feat_index: dict[str, int] = {name: i for i, name in enumerate(NSL_KDD_FEATURE_NAMES)}

        attributions: list[FeatureAttribution] = []
        for base_name, signed_sum in top_items:
            idx = feat_index.get(base_name)
            t0_value = float(t0_row[idx]) if idx is not None else 0.0
            attributions.append(
                FeatureAttribution(
                    feature_name=base_name,
                    value=t0_value,
                    attribution=float(signed_sum),
                )
            )

        narrative = _build_narrative(attributions, alert_id)
        return attributions, narrative



    @staticmethod
    def _cell_weights(local_exp: list[tuple[int | str, float]]) -> np.ndarray:
        """LIME weights as a dense 820-vector in flattened-window order."""
        weights = np.zeros(_FLAT_SIZE, dtype=np.float64)
        for key, weight in local_exp:
            if isinstance(key, (int, np.integer)) and 0 <= int(key) < _FLAT_SIZE:
                weights[int(key)] = float(weight)
        return weights

    def explain_cells(self, window: np.ndarray) -> np.ndarray:
        """Per-cell (timestep x feature) LIME weights for the anomaly output.

        Used by the faithfulness evaluation, which perturbs the exact cells the
        explanation ranks rather than the 41 aggregated features."""
        self.explain_sequence(window, top_n=N_FEATURES)
        return self.last_cell_weights.copy()


# --------------------------------------------------------------------------- #
# Narrative rendering                                                          #
# --------------------------------------------------------------------------- #


def _build_narrative(attributions: "list[FeatureAttribution]", alert_id: str) -> str:
    """Render a plain-English explanation sentence.

    Format (matching DESIGN.md §Information hierarchy per alert, item 5)::

        Alert triggered because <feat> (up risk), <feat> (down risk), ...

    The directional arrow follows the sign of ``attribution``:
    positive -> increases risk (up), negative -> decreases risk (down).

    An empty ``attributions`` list produces a fallback sentence so that
    callers always receive a usable string.
    """
    if not attributions:
        return "Alert triggered. No feature contributions available."

    parts: list[str] = []
    for fa in attributions:
        direction = "increases risk" if fa.attribution >= 0.0 else "decreases risk"
        # Replace underscores for readability: "src_bytes" -> "src bytes"
        readable = fa.feature_name.replace("_", " ")
        parts.append(f"{readable} ({direction})")

    joined = ", ".join(parts)
    return f"Alert triggered because {joined}."
