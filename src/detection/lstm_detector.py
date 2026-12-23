"""LSTM threat detector — model construction and inference.

``build_lstm_model``
    Constructs the Keras model with the architecture specified in the
    issue: LSTM(64) → Dropout(0.2) → LSTM(32) → Dense(16) → Sigmoid.

``LSTMDetector``
    Loads a trained model + preprocessing artifacts and exposes:
    - ``predict_sequence(window)``    — low-level, numpy input
    - ``predict_from_alerts(alerts)`` — high-level, Heimdall Alert input

    Both methods accept an ``explain: bool = False`` keyword argument.  When
    ``True``, a ``LSTMExplainer`` (LIME) is lazily constructed on the detector
    and its output is written into ``ThreatClassification.feature_attributions``
    and ``ThreatClassification.explanation``.

    Note: this wiring diverges from ``CNNDetector``, which currently exposes
    ``CNNExplainer`` (SHAP) as a separate, unwired class.  The ``explain``
    parameter does not yet exist on ``CNNDetector.predict_features`` or
    ``predict_flow`` — do not assume parity.

tensorflow is imported lazily so that importing ``src.detection`` does
not require it.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

import numpy as np

from .feature_extraction import (
    N_FEATURES,
    NSL_KDD_FEATURE_NAMES,
)
from .preprocessing import (
    MODEL_FILENAME,
    load_artifacts,
    preprocess_event,
)
from .sequence import WINDOW_SIZE, SlidingWindowBuffer

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Model construction                                                           #
# --------------------------------------------------------------------------- #


def build_lstm_model(
    n_features: int = N_FEATURES,
    window_size: int = WINDOW_SIZE,
) -> Any:
    """Build the LSTM binary-classification model.

    Architecture (from issue spec)::

        Input (window_size, n_features)
            ↓
        LSTM(64, return_sequences=True)   # feed full sequence to next LSTM
            ↓
        Dropout(0.2)                      # regularisation
            ↓
        LSTM(32)                          # compress to final hidden state
            ↓
        Dense(16, relu)                   # intermediate dense
            ↓
        Dense(1, sigmoid)                 # anomaly probability

    Parameters
    ----------
    n_features : int
        Number of features per timestep (default 41 for NSL-KDD).
    window_size : int
        Sequence length (default 20).

    Returns
    -------
    tf.keras.Model
        Compiled model ready for training.
    """
    import tensorflow as tf

    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(window_size, n_features)),
            tf.keras.layers.LSTM(64, return_sequences=True),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.LSTM(32),
            tf.keras.layers.Dense(16, activation="relu"),
            tf.keras.layers.Dense(1, activation="sigmoid"),
        ]
    )

    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy", tf.keras.metrics.AUC(name="auc")],
    )

    return model


# --------------------------------------------------------------------------- #
# Detector class                                                               #
# --------------------------------------------------------------------------- #


class LSTMDetector:
    """Load a trained LSTM model and preprocessing artifacts for inference.

    Parameters
    ----------
    model_dir : str or Path, optional
        Directory containing the model and artifact files.  Defaults to
        ``models/lstm`` relative to the repo root, or the value of the
        ``MODELS_DIR`` environment variable + ``/lstm``.

    Raises
    ------
    FileNotFoundError
        If the model or any preprocessing artifact is missing.
    """

    def __init__(
        self,
        model_dir: str | Path | None = None,
        mapping_policy: Any = None,
        checkpoint_filename: str = MODEL_FILENAME,
    ) -> None:
        if model_dir is None:
            import os

            base = Path(os.environ.get("MODELS_DIR", "models"))
            if not base.is_absolute():
                # Resolve relative to repository root, not process CWD.
                base = Path(__file__).resolve().parents[2] / base
            model_dir = base / "lstm"
        else:
            model_dir = Path(model_dir)
            # Settings.models_dir points at models/, while LSTM artifacts live
            # in models/lstm/. Accept either directory shape.
            if model_dir.name != "lstm":
                model_dir = model_dir / "lstm"

        self.model_dir = Path(model_dir)
        # Which .keras file to load; the shared preprocessing artefacts
        # (scaler, encoders, feature_config, threshold) are the same.
        self.checkpoint_filename = checkpoint_filename
        self._model: Any = None
        self._scaler: Any = None
        self._encoders: dict[str, Any] = {}
        self._feature_config: dict[str, Any] = {}
        self._threshold: float = 0.5
        self._loaded = False
        # Lazily constructed on first explain=True call.  None until then so
        # importing this module never requires lime to be installed.
        self._explainer: Any = None
        self.mapping_policy = mapping_policy
        self.schema_verified: bool = False
        self.checkpoint_sha256: str | None = None
        #: False when ``threshold.json`` was calibrated on a different
        #: checkpoint than the one loaded. Set in :meth:`_ensure_loaded`.
        self.threshold_matches_checkpoint: bool = True

    def _ensure_loaded(self) -> None:
        """Lazy-load model and artifacts on first use."""
        if self._loaded:
            return

        import tensorflow as tf

        model_path = self.model_dir / self.checkpoint_filename
        if not model_path.exists():
            raise FileNotFoundError(
                f"Trained LSTM model not found at {model_path}. "
                f"Train the model first (see the Colab notebook) and "
                f"place the .keras file in {self.model_dir}."
            )

        import hashlib

        self.checkpoint_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
        self._model = tf.keras.models.load_model(str(model_path))

        scaler, encoders, feature_config, threshold_config = load_artifacts(
            self.model_dir
        )
        self._scaler = scaler
        self._encoders = encoders
        self._feature_config = feature_config
        self._threshold = threshold_config.get("threshold", 0.5)
        self.schema_verified = self._verify_schema()

        # A decision threshold belongs to the checkpoint it was calibrated on.
        # ``threshold.json`` records that checkpoint's digest, and both digests
        # were already in hand here without ever being compared -- so loading a
        # different checkpoint silently applied someone else's operating point,
        # and every verdict after it was mis-calibrated with nothing to show
        # for it. Loud, because a wrong threshold does not look wrong: it looks
        # like a confident answer.
        expected_sha = threshold_config.get("checkpoint_sha256")
        self.threshold_matches_checkpoint = (
            expected_sha is None or expected_sha == self.checkpoint_sha256
        )
        if not self.threshold_matches_checkpoint:
            logger.warning(
                "LSTM threshold/checkpoint mismatch: %s was calibrated for "
                "checkpoint %s but %s has digest %s. The verdicts this detector "
                "produces are not the ones the threshold was tuned for.",
                self.model_dir / "threshold.json",
                str(expected_sha)[:12],
                self.checkpoint_filename,
                str(self.checkpoint_sha256)[:12],
            )

        self._loaded = True

        logger.info(
            "LSTMDetector loaded from %s (threshold=%.4f)",
            self.model_dir,
            self._threshold,
        )

    def _verify_schema(self) -> bool:
        """Check the artefacts' feature order against the registry.

        Returns True when ``feature_config.json`` (and the scaler's
        ``feature_names_in_``, when present) match the registered NSL-KDD
        schema.  A mismatch is logged; mapped inference then refuses to run
        because registry-ordered vectors would be mis-aligned.
        """
        from src.detection.feature_registry import NSLKDD_SCHEMA, check_feature_order

        problems: list[str] = []
        names = self._feature_config.get("feature_names")
        if names is not None:
            problems += check_feature_order(NSLKDD_SCHEMA, [str(n) for n in names])
        scaler_names = getattr(self._scaler, "feature_names_in_", None)
        if scaler_names is not None:
            problems += check_feature_order(NSLKDD_SCHEMA, [str(n) for n in scaler_names])
        if problems:
            logger.warning("LSTM artefacts do not match the registered NSL-KDD schema: %s", problems[0])
            return False
        return names is not None

    # -- low-level API -------------------------------------------------------

    def predict_sequence(
        self,
        window: np.ndarray,
        alert_id: str = "unknown",
        explain: bool = False,
        top_n: int = 5,
        mapping_reports: Any = None,
    ) -> Any:
        """Classify a pre-processed sequence window.

        Parameters
        ----------
        window : np.ndarray
            Shape ``(window_size, n_features)`` — already encoded and
            scaled.
        alert_id : str
            ID of the most recent alert in the window (for tracing).
        explain : bool
            When ``True``, run ``LSTMExplainer`` (LIME) and populate
            ``ThreatClassification.feature_attributions`` and
            ``ThreatClassification.explanation`` on the returned object.
            The explainer is lazily built on first use and reused thereafter.
            Requires ``lime`` to be installed.

            Note: this parameter does not exist on ``CNNDetector.predict_features``
            or ``predict_flow`` — ``CNNExplainer`` (SHAP) is currently an
            unwired, separate class.  This wiring is a deliberate divergence
            from CNNDetector's current state.
        top_n : int
            Number of top features to include in the explanation (default 5).
        mapping_reports : list[MappingReport], optional
            Provenance of the records in the window.  When supplied, the
            result carries the window's worst mapping status, minimum
            coverage and the union of defaulted features.

        Returns
        -------
        ThreatClassification
            Reuses the existing model from ``src.models``.  When
            ``explain=True``, ``feature_attributions`` and ``explanation``
            are populated; otherwise both are empty / None.
        """
        # Defer the import so this module can be loaded without tensorflow.
        from src.models import ModelFamily, ThreatClassification

        self._ensure_loaded()

        # Validate shape
        expected_window = self._feature_config.get("window_size", WINDOW_SIZE)
        expected_feats = self._feature_config.get("n_features", N_FEATURES)
        if window.shape != (expected_window, expected_feats):
            raise ValueError(
                f"Expected window shape ({expected_window}, {expected_feats}), "
                f"got {window.shape}"
            )

        # Predict — add batch dimension
        prob = float(self._model.predict(window[np.newaxis, ...], verbose=0)[0, 0])
        is_anomaly = prob >= self._threshold

        result = ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=alert_id,
            model_family=ModelFamily.LSTM_NSLKDD,
            model_version=self._feature_config.get("model_version", "v1.0"),
            predicted_class="anomaly" if is_anomaly else "benign",
            confidence=prob if is_anomaly else (1.0 - prob),
            class_probabilities={"anomaly": prob, "benign": 1.0 - prob},
            false_positive_likelihood=(1.0 - prob) if is_anomaly else None,
        )
        if mapping_reports:
            from src.detection.mapping import aggregate_reports

            for key, value in aggregate_reports(mapping_reports).items():
                setattr(result, key, value)

        if explain:
            result.feature_attributions, result.explanation, result.explanation_provenance = (
                self._explain_with_provenance(window, alert_id, top_n)
            )

        return result

    def predict_proba_windows(self, windows: np.ndarray, batch_size: int = 512) -> np.ndarray:
        """Anomaly probability for a batch of pre-processed windows (evaluation helper).

        Uses exactly the model call ``predict_sequence`` and the LIME
        ``predict_fn`` use."""
        self._ensure_loaded()
        arr = np.asarray(windows, dtype=np.float32)
        if arr.ndim == 2:
            arr = arr[np.newaxis, ...]
        return self._model.predict(arr, verbose=0, batch_size=batch_size).reshape(-1).astype(np.float64)

    def unscale_rows(self, rows: np.ndarray) -> np.ndarray:
        """Inverse-scale pre-processed rows back to raw feature values
        (categoricals come back as their label-encoder codes)."""
        self._ensure_loaded()
        return np.asarray(self._scaler.inverse_transform(np.asarray(rows, dtype=np.float64).reshape(-1, N_FEATURES)))

    def _explain_with_provenance(self, window: np.ndarray, alert_id: str, top_n: int) -> Any:
        """Run LIME; a failure returns ``([], None, failed provenance)`` instead of raising."""
        from src.models.threat_classification import (
            ExplanationProvenance,
            ExplanationStatus,
            ModelFamily,
            hash_model_input,
        )

        common = dict(
            model_family=ModelFamily.LSTM_NSLKDD,
            model_version=self._feature_config.get("model_version", "v1.0"),
            checkpoint_sha256=self.checkpoint_sha256,
            input_hash=hash_model_input(window),
            feature_names=list(NSL_KDD_FEATURE_NAMES),
            explainer="lime.LimeTabularExplainer",
        )
        try:
            attributions, narrative = self._explain(window, alert_id, top_n)
        except Exception as exc:  # noqa: BLE001 - explanation failure is reported, not raised
            logger.warning("LIME explanation failed for %s: %s", alert_id, exc)
            config = self._explainer.config() if self._explainer is not None and hasattr(self._explainer, "config") else {}
            return [], None, ExplanationProvenance(
                status=ExplanationStatus.FAILED, failure_reason=f"{type(exc).__name__}: {exc}",
                explainer_config=config, **common,
            )
        config = self._explainer.config() if hasattr(self._explainer, "config") else {}
        return attributions, narrative, ExplanationProvenance(
            status=ExplanationStatus.OK, explainer_config=config, **common
        )

    def _explain(
        self,
        window: np.ndarray,
        alert_id: str,
        top_n: int,
    ) -> Any:
        """Lazily build ``LSTMExplainer`` and run it on ``window``.

        Returns a ``(list[FeatureAttribution], str)`` tuple suitable for
        unpacking directly into ``ThreatClassification`` fields.
        """
        from src.xai.lime_explainer import LSTMExplainer

        if self._explainer is None:
            self._explainer = LSTMExplainer(detector=self)
            logger.info("LSTMDetector: LSTMExplainer created (lazy, first explain call)")

        return self._explainer.explain_sequence(window, alert_id=alert_id, top_n=top_n)

    # -- high-level API ------------------------------------------------------

    def predict_from_alerts(
        self,
        alerts: list[Any],
        explain: bool = False,
        top_n: int = 5,
        policy: Any = None,
    ) -> Any:
        """Classify a sequence of Heimdall Alerts.

        Each alert is mapped with :func:`src.detection.mapping.map_alert_to_nslkdd`.
        Inference runs only when *every* record in the window is permitted by
        the mapping policy -- an ordinary Wazuh alert is not an NSL-KDD
        connection record, so a window of them raises instead of being
        zero-filled into a meaningless tensor.

        Raises
        ------
        ValueError
            If fewer than ``WINDOW_SIZE`` alerts are provided, or the model
            artefacts do not match the registered NSL-KDD schema.
        InsufficientFeatureMapping
            If any alert in the window cannot be mapped under the policy
            (a ``ValueError`` subclass carrying the offending report).
        """
        from src.detection.mapping import FlowHistory, map_alert_to_nslkdd, require_inference_permitted
        from src.detection.preprocessing import preprocess_mapping

        self._ensure_loaded()
        ws = self._feature_config.get("window_size", WINDOW_SIZE)
        n_feat = self._feature_config.get("n_features", N_FEATURES)
        policy = policy or self.mapping_policy

        if len(alerts) < ws:
            raise ValueError(
                f"Need at least {ws} alerts for prediction, got {len(alerts)}."
            )
        if not self.schema_verified:
            raise ValueError(
                "LSTM artefacts do not match the registered NSL-KDD schema "
                "(src/detection/feature_registry.py); refusing mapped inference."
            )

        # Use the most recent `ws` alerts
        recent = alerts[-ws:]

        buf = SlidingWindowBuffer(window_size=ws, n_features=n_feat)
        history = FlowHistory()
        reports = []
        result = None
        for a in recent:
            report = map_alert_to_nslkdd(a, history=history, policy=policy)
            require_inference_permitted(report, policy)
            vec = preprocess_mapping(report, self._encoders, self._scaler, policy=policy)
            reports.append(report)
            result = buf.add_event(vec)
            flow = getattr(a, "network_flow", None)
            if flow is not None:
                history.add(flow)

        if result is None:
            raise RuntimeError("Buffer did not fill — unexpected state")

        last_alert_id = getattr(recent[-1], "id", "unknown")
        return self.predict_sequence(
            result, alert_id=str(last_alert_id), explain=explain, top_n=top_n, mapping_reports=reports
        )
