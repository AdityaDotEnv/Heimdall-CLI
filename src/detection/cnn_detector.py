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
    mapping_policy : MappingPolicy, optional
        Gate between a feature mapping and the model (minimum coverage,
        whether partial mappings may run).  Defaults to the strict policy:
        only fully ``mapped`` inputs are classified.

    Raises
    ------
    FileNotFoundError
        If the model checkpoint is missing.
    """

    def __init__(
        self,
        model_dir: str | Path | None = None,
        mapping_policy: Any = None,
        checkpoint_filename: str = MODEL_FILENAME,
        preprocessor: dict[str, Any] | None = None,
    ) -> None:
        if model_dir is None:
            import os

            base = os.environ.get("MODELS_DIR", "./models")
            model_dir = Path(base) / "cnn"

        self.model_dir = Path(model_dir)
        self.checkpoint_filename = checkpoint_filename
        # For bare state_dict checkpoints (e.g. cnn_cicids_best.pt, which the
        # authoritative evaluation used together with the processed-data
        # scaler): {"feature_columns", "scaler_mean", "scaler_scale"}.
        self.preprocessor = preprocessor
        self.preprocessor_source = "checkpoint"
        self._model: Any = None
        self._feature_columns: list[str] = []
        self._scaler_mean: np.ndarray | None = None
        self._scaler_scale: np.ndarray | None = None
        self._threshold: float = DEFAULT_THRESHOLD
        self._loaded = False
        self._explainer: Any = None  # lazily-built src.xai.shap_explainer.CNNExplainer
        self._input_schema: Any = None  # DetectorSchema the checkpoint's columns correspond to
        self.schema_verified: bool = False
        self.mapping_policy = mapping_policy
        self.checkpoint_sha256: str | None = None

    def _ensure_loaded(self) -> None:
        """Lazy-load the model checkpoint on first use."""
        if self._loaded:
            return

        import json

        import torch

        model_path = self.model_dir / self.checkpoint_filename
        if not model_path.exists():
            raise FileNotFoundError(
                f"Trained CNN model not found at {model_path}. "
                f"Train the model first (see "
                f"docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb) "
                f"and place the .pt checkpoint in {self.model_dir}."
            )

        import hashlib

        self.checkpoint_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
        checkpoint = torch.load(str(model_path), map_location="cpu", weights_only=False)
        if "model_state_dict" not in checkpoint:
            if self.preprocessor is None:
                raise ValueError(
                    f"{model_path.name} is a bare state_dict without bundled scaler/feature columns; "
                    "pass preprocessor={'feature_columns', 'scaler_mean', 'scaler_scale'}"
                )
            checkpoint = {
                "model_state_dict": checkpoint,
                "feature_columns": list(self.preprocessor["feature_columns"]),
                "scaler_mean": self.preprocessor["scaler_mean"],
                "scaler_scale": self.preprocessor["scaler_scale"],
                "num_features": len(self.preprocessor["feature_columns"]),
            }
            self.preprocessor_source = self.preprocessor.get("source", "external")
        elif self.preprocessor is not None:
            raise ValueError(f"{model_path.name} bundles its own preprocessor; do not pass another one")

        self._feature_columns = list(checkpoint["feature_columns"])
        self._scaler_mean = np.asarray(checkpoint["scaler_mean"], dtype=np.float64)
        self._scaler_scale = np.asarray(checkpoint["scaler_scale"], dtype=np.float64)

        self._model = build_cnn_model(checkpoint["num_features"])
        self._model.load_state_dict(checkpoint["model_state_dict"])
        self._model.eval()

        self._input_schema, self.schema_verified = _schema_for_columns(self._feature_columns)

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
        policy: Any = None,
    ) -> Any:
        """Classify a raw (unscaled) CICIDS2017-shaped feature dict.

        The dict is treated as a precomputed flow record and validated against
        the detector's input schema.  Missing keys are **not** zero-filled:
        an incomplete or invalid record raises
        :class:`~src.detection.mapping.InsufficientFeatureMapping` unless the
        policy explicitly allows partial inference.

        Parameters
        ----------
        features : dict[str, float]
            Raw feature values keyed by CICIDS2017 column name (leading-space
            CSV spellings are accepted).
        flow_id : str
            ID of the flow being classified (for tracing).
        explain : bool
            If ``True``, compute SHAP feature attributions for this
            prediction (see ``src.xai.shap_explainer.CNNExplainer``).
        top_n : int
            Number of top-magnitude feature attributions to keep when
            ``explain=True``.
        policy : MappingPolicy, optional
            Overrides the detector's ``mapping_policy`` for this call.

        Returns
        -------
        ThreatClassification
        """
        from src.detection.mapping import ProvenanceClass, SourceType, build_report, map_cicids_record

        self._ensure_loaded()
        policy = policy or self.mapping_policy
        if self.schema_verified:
            report = map_cicids_record(features, source=SourceType.PRECOMPUTED, policy=policy, record_id=flow_id)
        else:
            # Unregistered checkpoint: validate against its own columns.
            record = {canonical(k): v for k, v in features.items()}
            names = self._input_schema.feature_names
            report = build_report(
                schema=self._input_schema,
                source=SourceType.PRECOMPUTED,
                adapter="map_cicids_record",
                raw_values={n: record.get(n) for n in names},
                provenance_hint={n: (ProvenanceClass.NATIVE, (n,), f"record[{n!r}]", None) for n in names},
                policy=policy,
                source_record_id=flow_id,
            )
        return self.predict_mapping(report, flow_id=flow_id, explain=explain, top_n=top_n, policy=policy)

    def predict_mapping(
        self,
        report: Any,
        flow_id: str = "unknown",
        explain: bool = False,
        top_n: int = 10,
        policy: Any = None,
    ) -> Any:
        """Classify a :class:`~src.detection.mapping.MappingReport`.

        The report is re-checked against this checkpoint's own column list
        (identical to the registry for the shipped model).  Raises
        :class:`~src.detection.mapping.InsufficientFeatureMapping` when the
        policy does not permit inference.
        """
        import torch

        from src.detection.mapping import raw_vector
        from src.models import ModelFamily, ThreatClassification

        self._ensure_loaded()
        policy = policy or self.mapping_policy
        report = self._project(report, policy)

        means = {canonical(col): float(m) for col, m in zip(self._feature_columns, self._scaler_mean)}
        raw_list = raw_vector(report, self._feature_columns, means, policy=policy)
        raw = np.asarray(raw_list, dtype=np.float64)
        # One scaling implementation, shared with the SHAP explainer and the
        # XAI evaluation (issue #136).
        scaled = self.scale_batch(raw.reshape(1, -1))[0]

        x = torch.tensor(scaled, dtype=torch.float32).reshape(1, 1, -1)
        with torch.no_grad():
            prob = float(self._model(x).item())

        is_attack = prob >= self._threshold

        attributions: list[Any] = []
        provenance = None
        if explain:
            complete = {col: float(v) for col, v in zip(self._feature_columns, raw_list)}
            attributions, provenance = self._explain(complete, top_n=top_n)

        defaulted = list(report.defaulted_features) + [f"imputed:{n}" for n in report.imputed_features]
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
            source=report.source.value,
            adapter_version=report.adapter_version,
            mapping_status=report.status.value,
            coverage=report.coverage,
            defaulted_features=defaulted,
            reason=report.reason,
            explanation_provenance=provenance,
        )

    def predict_proba_raw(self, raw: Any) -> np.ndarray:
        """Attack probabilities for raw rows already in checkpoint column order.

        **Evaluation-only.**  This bypasses the telemetry mapping gate and is
        meant for offline research code (XAI faithfulness curves, release
        validation) that deliberately scores perturbed or masked vectors.  It
        must never be used for live telemetry -- use :meth:`predict_mapping`.
        Non-finite inputs raise rather than being zero-filled.
        """
        import torch

        self._ensure_loaded()
        arr = np.asarray(raw, dtype=np.float64)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        if arr.shape[1] != len(self._feature_columns):
            raise ValueError(f"expected {len(self._feature_columns)} columns, got {arr.shape[1]}")
        if not np.all(np.isfinite(arr)):
            raise ValueError("raw rows contain NaN or infinite values")
        scaled = ((arr - self._scaler_mean) / self._scaler_scale).astype(np.float32)
        with torch.no_grad():
            probs = self._model(torch.tensor(scaled).reshape(arr.shape[0], 1, -1)).reshape(-1)
        return probs.numpy().astype(np.float64)

    def _project(self, report: Any, policy: Any) -> Any:
        """Re-evaluate ``report`` against this checkpoint's input schema.

        For the shipped checkpoint the schema *is* the registry schema, so
        this is the identity.  A checkpoint with other columns (a retrained
        model, a test double) is judged on its own columns instead.
        """
        from src.detection.mapping import ProvenanceClass, build_report

        if report.schema_id == self._input_schema.schema_id:
            return report
        hints = {
            name: (p.capability, tuple(p.source_fields), p.formula, p.note)
            for name, p in report.provenance.items()
        }
        raw = {canonical(c): report.values.get(canonical(c)) for c in self._feature_columns}
        for name in raw:
            hints.setdefault(name, (ProvenanceClass.NATIVE, (name,), None, None))
        projected = build_report(
            schema=self._input_schema,
            source=report.source,
            adapter=report.adapter,
            raw_values=raw,
            provenance_hint=hints,
            policy=policy,
            source_record_id=report.source_record_id,
        )
        # Keep "invalid" distinct from "missing" across the projection.
        carried = {n: why for n, why in report.invalid_features.items() if n in projected.missing_features}
        if carried:
            projected.missing_features = [n for n in projected.missing_features if n not in carried]
            projected.invalid_features.update(carried)
        return projected

    def _explain(self, features: dict[str, float], top_n: int) -> tuple[list[Any], Any]:
        """Lazily build (and reuse) a CNNExplainer, then return its top-N
        feature attributions for ``features`` with their provenance.

        An explainer failure never fails the prediction: it returns no
        attributions and a ``failed`` provenance carrying the reason, so the
        failure is explicit instead of looking like "no important features".
        """
        if self._explainer is None:
            from src.xai.shap_explainer import CNNExplainer

            self._explainer = CNNExplainer(self)
        return self._explainer.explain_with_provenance(features, top_n=top_n)

    # -- shared preprocessing (used by the detector *and* the explainers) ----

    def raw_matrix(self, feature_dicts: list[dict[str, float]]) -> np.ndarray:
        """Raw ``(n, n_features)`` matrix in checkpoint column order.

        Keys may use the checkpoint spelling or the canonical (stripped)
        name. Every column must be present: like the inference path
        (issue #134), missing features are never zero-filled here -- callers
        pass complete records (``predict_mapping`` builds them through the
        mapping layer before explaining)."""
        self._ensure_loaded()
        rows = []
        for fd in feature_dicts:
            lookup = {canonical(k): v for k, v in fd.items()}
            missing = [c for c in self._feature_columns if c not in fd and canonical(c) not in lookup]
            if missing:
                raise KeyError(f"feature record is missing {len(missing)} column(s), e.g. {missing[:3]}")
            rows.append([float(fd[c]) if c in fd else float(lookup[canonical(c)]) for c in self._feature_columns])
        return np.asarray(rows, dtype=np.float64).reshape(len(feature_dicts), len(self._feature_columns))

    def scale_batch(self, raw: np.ndarray) -> np.ndarray:
        """Scale raw rows exactly as the model input is scaled at inference."""
        self._ensure_loaded()
        raw = np.asarray(raw, dtype=np.float64)
        if raw.ndim == 1:
            raw = raw.reshape(1, -1)
        if raw.shape[1] != len(self._feature_columns):
            raise ValueError(f"expected {len(self._feature_columns)} features, got {raw.shape[1]}")
        scaled = (raw - self._scaler_mean) / self._scaler_scale
        return np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float32)

    def unscale_batch(self, scaled: np.ndarray) -> np.ndarray:
        """Inverse of :meth:`scale_batch` (for mapping attributions back to raw values)."""
        self._ensure_loaded()
        return np.asarray(scaled, dtype=np.float64) * self._scaler_scale + self._scaler_mean

    def predict_proba_scaled(self, x_scaled: np.ndarray, batch_size: int = 4096) -> np.ndarray:
        """Attack probability for already-scaled rows (evaluation helper)."""
        return _sigmoid(self.logits_scaled(x_scaled, batch_size=batch_size))

    def logits_scaled(self, x_scaled: np.ndarray, batch_size: int = 4096) -> np.ndarray:
        """Pre-sigmoid score for already-scaled rows.

        The shipped threshold is 2.1e-05, so most probabilities sit within
        float32 rounding of 0 or 1; the logit keeps faithfulness curves
        measurable where the probability is saturated."""
        import torch

        self._ensure_loaded()
        x = np.asarray(x_scaled, dtype=np.float32)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        model = self._model
        model.eval()
        outputs = []
        with torch.no_grad():
            for start in range(0, x.shape[0], batch_size):
                chunk = torch.tensor(x[start:start + batch_size]).reshape(-1, 1, x.shape[1])
                h = model._conv_forward(chunk).flatten(1)
                h = model.relu(model.fc1(h))
                outputs.append(model.fc2(h).reshape(-1).numpy())
        return np.concatenate(outputs).astype(np.float64)

    # -- high-level API ------------------------------------------------------

    def predict_flow(self, flow: Any, explain: bool = False, top_n: int = 10, policy: Any = None) -> Any:
        """Classify a Heimdall ``NetworkFlow``.

        Parameters
        ----------
        flow : NetworkFlow
            Mapped with :func:`src.detection.mapping.map_flow_to_cicids`.
            A FlowAssembler flow covers ~72% of the CICIDS2017 schema, so
            under the default (strict) policy this raises
            :class:`~src.detection.mapping.InsufficientFeatureMapping`; see
            docs/input_schemas.md.
        explain : bool
            See ``predict_features``.
        top_n : int
            See ``predict_features``.

        Returns
        -------
        ThreatClassification
        """
        from src.detection.mapping import map_flow_to_cicids

        self._ensure_loaded()
        policy = policy or self.mapping_policy
        report = map_flow_to_cicids(flow, policy=policy)
        return self.predict_mapping(
            report,
            flow_id=str(getattr(flow, "id", "unknown")),
            explain=explain,
            top_n=top_n,
            policy=policy,
        )


def canonical(name: str) -> str:
    from src.detection.feature_registry import canonical_feature_name

    return canonical_feature_name(name)


def _schema_for_columns(columns: list[str]) -> tuple[Any, bool]:
    """Return ``(schema, verified)`` for a checkpoint's feature columns.

    ``verified`` is True when the columns match the registered CICIDS2017
    schema exactly (in canonical form and order).  Otherwise an *unregistered*
    schema is synthesised from the columns -- finite-value checks only, no
    required features -- and a warning is logged, because inputs to such a
    checkpoint cannot be validated against a documented contract.
    """
    from src.detection.feature_registry import (
        CICIDS2017_SCHEMA,
        DetectorSchema,
        FeatureSpec,
        FeatureType,
        check_feature_order,
    )

    problems = check_feature_order(CICIDS2017_SCHEMA, columns)
    if not problems:
        return CICIDS2017_SCHEMA, True
    logger.warning(
        "CNN checkpoint feature columns do not match the registered CICIDS2017 schema "
        "(%s); validating inputs against the checkpoint's own columns only",
        problems[0],
    )
    specs = tuple(
        FeatureSpec(name=canonical(col), index=i, dtype=FeatureType.CONTINUOUS, provenance="unregistered checkpoint")
        for i, col in enumerate(columns)
    )
    return (
        DetectorSchema(
            schema_id="unregistered_cnn",
            version="0",
            model_family="cnn_cicids2017",
            dataset="unknown",
            features=specs,
            record_semantics="checkpoint columns not registered in src/detection/feature_registry.py",
        ),
        False,
    )


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.asarray(z, dtype=np.float64)))
