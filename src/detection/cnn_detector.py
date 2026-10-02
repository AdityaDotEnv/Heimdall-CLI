"""CNN threat detector — model construction and inference.

``build_cnn_model``
    Constructs the PyTorch model with the architecture specified in the
    issue: Conv1D(32) -> Conv1D(64) -> Conv1D(128) -> Dense(128) -> Sigmoid,
    each conv block followed by BatchNorm + ReLU + MaxPool(2). Identical to
    the ``CICIDS_CNN`` class trained in
    ``docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb`` — kept in
    sync with that notebook so a checkpoint saved there loads here without
    modification.

``CNNDetector``
    Loads a trained model + bundled scaler statistics and exposes:
    - ``predict_features(features)`` — low-level, raw feature dict input
    - ``predict_flow(flow)``          — high-level, Heimdall NetworkFlow input

torch is imported lazily so that importing ``src.detection`` does not
require it.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Artifact file names (must match the Colab notebook's save step)              #
# --------------------------------------------------------------------------- #
MODEL_FILENAME = "cnn_cicids.pt"
THRESHOLD_FILENAME = "threshold.json"  # optional; defaults to 0.5 if absent

DEFAULT_THRESHOLD = 0.5


# --------------------------------------------------------------------------- #
# Model construction                                                           #
# --------------------------------------------------------------------------- #


def build_cnn_model(num_features: int) -> Any:
    """Build the CNN binary-classification model.

    Architecture (from issue spec, matching the training notebook)::

        Input (1, num_features)
            |
        Conv1d(1 -> 32, k=3) -> BatchNorm -> ReLU -> MaxPool(2)
            |
        Conv1d(32 -> 64, k=3) -> BatchNorm -> ReLU -> MaxPool(2)
            |
        Conv1d(64 -> 128, k=3) -> BatchNorm -> ReLU -> MaxPool(2)
            |
        Flatten -> Dense(128, relu) -> Dropout(0.3) -> Dense(1, sigmoid)

    Parameters
    ----------
    num_features : int
        Number of engineered CICIDS2017 features per flow.

    Returns
    -------
    torch.nn.Module
        Uninitialised (freshly-constructed) model, ready for training.
    """
    import torch
    import torch.nn as nn

    class CICIDS_CNN(nn.Module):
        def __init__(self, num_features: int) -> None:
            super().__init__()
            self.conv1 = nn.Conv1d(1, 32, kernel_size=3, padding=1)
            self.conv2 = nn.Conv1d(32, 64, kernel_size=3, padding=1)
            self.conv3 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
            self.pool = nn.MaxPool1d(2)
            self.bn1, self.bn2, self.bn3 = (
                nn.BatchNorm1d(32),
                nn.BatchNorm1d(64),
                nn.BatchNorm1d(128),
            )
            self.relu = nn.ReLU()

            # eval() during the shape probe: BatchNorm1d in train() mode
            # rejects a batch-of-1 input (it needs >1 value per channel to
            # compute a variance), which a plain torch.no_grad() forward
            # pass here would otherwise hit.
            with torch.no_grad():
                self.eval()
                dummy = torch.zeros(1, 1, num_features)
                dummy = self._conv_forward(dummy)
                flat_dim = dummy.shape[1] * dummy.shape[2]
            self.train()

            self.fc1 = nn.Linear(flat_dim, 128)
            self.dropout = nn.Dropout(0.3)
            self.fc2 = nn.Linear(128, 1)

        def _conv_forward(self, x: Any) -> Any:
            x = self.pool(self.relu(self.bn1(self.conv1(x))))
            x = self.pool(self.relu(self.bn2(self.conv2(x))))
            x = self.pool(self.relu(self.bn3(self.conv3(x))))
            return x

        def forward(self, x: Any) -> Any:
            x = self._conv_forward(x)
            x = x.flatten(1)
            x = self.relu(self.fc1(x))
            x = self.dropout(x)
            x = torch.sigmoid(self.fc2(x))
            return x

    return CICIDS_CNN(num_features)


# --------------------------------------------------------------------------- #
# Detector class                                                               #
# --------------------------------------------------------------------------- #


class CNNDetector:
    """Load a trained CNN checkpoint and expose it for inference.

    The checkpoint (``cnn_cicids.pt``) is self-contained — it bundles the
    model weights *and* the StandardScaler statistics *and* the exact
    feature-column order used at training time, matching the format the
    training notebook saves (see its final cell). This avoids the class of
    bug where a service normalises live features differently than they were
    normalised at training time.

    Parameters
    ----------
    model_dir : str or Path, optional
        Directory containing ``cnn_cicids.pt`` (and, optionally,
        ``threshold.json``). Defaults to ``models/cnn`` relative to the
        repo root, or ``$MODELS_DIR/cnn``.

    Raises
    ------
    FileNotFoundError
        If the model checkpoint is missing.
    """

    def __init__(self, model_dir: str | Path | None = None) -> None:
        if model_dir is None:
            import os

            base = os.environ.get("MODELS_DIR", "./models")
            model_dir = Path(base) / "cnn"

        self.model_dir = Path(model_dir)
        self._model: Any = None
        self._feature_columns: list[str] = []
        self._scaler_mean: np.ndarray | None = None
        self._scaler_scale: np.ndarray | None = None
        self._threshold: float = DEFAULT_THRESHOLD
        self._loaded = False
        self._explainer: Any = None  # lazily-built src.xai.shap_explainer.CNNExplainer

    def _ensure_loaded(self) -> None:
        """Lazy-load the model checkpoint on first use."""
        if self._loaded:
            return

        import json

        import torch

        model_path = self.model_dir / MODEL_FILENAME
        if not model_path.exists():
            raise FileNotFoundError(
                f"Trained CNN model not found at {model_path}. "
                f"Train the model first (see "
                f"docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb) "
                f"and place the .pt checkpoint in {self.model_dir}."
            )

        checkpoint = torch.load(str(model_path), map_location="cpu", weights_only=False)

        self._feature_columns = list(checkpoint["feature_columns"])
        self._scaler_mean = np.asarray(checkpoint["scaler_mean"], dtype=np.float64)
        self._scaler_scale = np.asarray(checkpoint["scaler_scale"], dtype=np.float64)

        self._model = build_cnn_model(checkpoint["num_features"])
        self._model.load_state_dict(checkpoint["model_state_dict"])
        self._model.eval()

        threshold_path = self.model_dir / THRESHOLD_FILENAME
        if threshold_path.exists():
            self._threshold = json.loads(threshold_path.read_text(encoding="utf-8")).get(
                "threshold", DEFAULT_THRESHOLD
            )

        self._loaded = True
        logger.info(
            "CNNDetector loaded from %s (%d features, threshold=%.4f)",
            self.model_dir,
            len(self._feature_columns),
            self._threshold,
        )

    # -- low-level API -------------------------------------------------------

    def predict_features(
        self,
        features: dict[str, float],
        flow_id: str = "unknown",
        explain: bool = False,
        top_n: int = 10,
    ) -> Any:
        """Classify a raw (unscaled) CICIDS2017-shaped feature dict.

        Parameters
        ----------
        features : dict[str, float]
            Raw feature values keyed by CICIDS2017 column name. Columns the
            model expects but that are absent from ``features`` are
            zero-filled (see ``NetworkFlow.to_cicids2017_features``).
        flow_id : str
            ID of the flow being classified (for tracing).
        explain : bool
            If ``True``, compute SHAP feature attributions for this
            prediction (see ``src.xai.shap_explainer.CNNExplainer``) and
            populate ``ThreatClassification.feature_attributions`` with the
            top ``top_n`` of them. Off by default since it's meaningfully
            slower than a bare forward pass — the explainer is built lazily
            and reused across calls once turned on.
        top_n : int
            Number of top-magnitude feature attributions to keep when
            ``explain=True``.

        Returns
        -------
        ThreatClassification
        """
        import torch

        from src.models import ModelFamily, ThreatClassification

        self._ensure_loaded()

        # Arrange values in the exact column order the scaler was fit on.
        missing = [col for col in self._feature_columns if col not in features]
        if missing:
            raise ValueError(f"Missing expected CICIDS2017 feature(s): {missing}")

        raw = np.array(
            [float(features[col]) for col in self._feature_columns],
            dtype=np.float64,
        )
        scaled = (raw - self._scaler_mean) / self._scaler_scale
        scaled = np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float32)

        x = torch.tensor(scaled, dtype=torch.float32).reshape(1, 1, -1)
        with torch.no_grad():
            prob = float(self._model(x).item())

        is_attack = prob >= self._threshold

        attributions: list[Any] = []
        if explain:
            attributions = self._explain(features, top_n=top_n)

        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=flow_id,
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="v1.0",
            predicted_class="attack" if is_attack else "benign",
            confidence=prob if is_attack else (1.0 - prob),
            class_probabilities={"attack": prob, "benign": 1.0 - prob},
            false_positive_likelihood=(1.0 - prob) if is_attack else None,
            feature_attributions=attributions,
        )

    def _explain(self, features: dict[str, float], top_n: int) -> list[Any]:
        """Lazily build (and reuse) a CNNExplainer, then return its top-N
        feature attributions for ``features``."""
        if self._explainer is None:
            from src.xai.shap_explainer import CNNExplainer

            self._explainer = CNNExplainer(self)
        return self._explainer.explain_features(features, top_n=top_n)

    # -- high-level API ------------------------------------------------------

    def predict_flow(self, flow: Any, explain: bool = False, top_n: int = 10) -> Any:
        """Classify a Heimdall ``NetworkFlow``.

        Parameters
        ----------
        flow : NetworkFlow
            Must expose ``to_cicids2017_features()`` (see
            ``src/models/network_flow.py``).
        explain : bool
            See ``predict_features``.
        top_n : int
            See ``predict_features``.

        Returns
        -------
        ThreatClassification
        """
        self._ensure_loaded()
        features = flow.to_cicids2017_features()
        return self.predict_features(
            features,
            flow_id=str(getattr(flow, "id", "unknown")),
            explain=explain,
            top_n=top_n,
        )
