"""Run the trained detectors over labelled test splits and score them.

The one thing this module exists to get right is scaling.  ``scripts/preprocess.py``
standardises each split with a scaler it fits itself, and each model was
trained with a *different* scaler fitted during training.  On NSL-KDD the two
differ by up to 18,091 in mean and 2.3 million in scale.  Feeding a processed
parquet straight into a model therefore produces numbers that look entirely
plausible and are meaningless.

:func:`rebase_features` undoes the preprocessing scaler and re-applies the
model's own, which is exact for the ``StandardScaler`` both sides use.  Every
loader here goes through it; nothing reads a parquet's feature values directly.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.evaluation.metrics import ClassificationMetrics, LatencyProfile, evaluate, latency_profile

logger = logging.getLogger(__name__)

DATA_ROOT = Path("data/processed")
MODEL_ROOT = Path("models")

# The LSTM is a sequence model: it scores a window of consecutive events and
# the window inherits the label of its last event (feature_config.json calls
# this "last_event").
LSTM_WINDOW = 20


@dataclass
class DatasetSplit:
    """A labelled split, already rebased into a model's feature space."""

    name: str
    features: Any  # numpy array, kept untyped so numpy stays an optional import
    labels: Any
    feature_names: list[str]
    notes: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return int(len(self.labels))


@dataclass
class BenchmarkResult:
    """One model scored against one split, with how long inference took."""

    metrics: ClassificationMetrics
    inference: LatencyProfile
    scores: Any = None

    def as_dict(self) -> dict[str, Any]:
        return {"metrics": self.metrics.as_dict(), "inference": self.inference.as_dict()}


def rebase_features(values: Any, source_scaler: Any, target_scaler: Any) -> Any:
    """Move already-standardised values from one scaler's space into another's.

    ``source_scaler.inverse_transform`` returns the raw units the preprocessing
    step consumed; ``target_scaler.transform`` then puts them in the space the
    model was trained on. Skipping this is the single easiest way to produce
    confident, wrong benchmark numbers.
    """
    import numpy as np

    raw = source_scaler.inverse_transform(np.asarray(values, dtype="float64"))
    if hasattr(target_scaler, "transform"):
        return target_scaler.transform(raw)
    # A checkpoint may bundle bare statistics rather than a fitted estimator.
    mean, scale = target_scaler
    return (raw - np.asarray(mean, dtype="float64")) / np.asarray(scale, dtype="float64")


def _load_split(dataset: str, split: str, data_root: Path) -> tuple[Any, Any, list[str], dict[str, Any]]:
    import pandas as pd

    path = data_root / dataset / f"{split}.parquet"
    if not path.is_file():
        raise FileNotFoundError(f"processed split not found: {path}")
    head = path.read_bytes()[:64]
    if b"git-lfs" in head:
        raise FileNotFoundError(
            f"{path} is a Git LFS pointer, not data. Run: git lfs pull --include='{path}'"
        )

    frame = pd.read_parquet(path)
    if "label" not in frame.columns:
        raise ValueError(f"{path} has no 'label' column")
    feature_names = [c for c in frame.columns if c != "label"]
    manifest_path = data_root / dataset / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    return frame[feature_names].values, frame["label"].values.astype(int), feature_names, manifest


def load_nslkdd(
    *, split: str = "test", data_root: Path = DATA_ROOT, model_root: Path = MODEL_ROOT
) -> DatasetSplit:
    """Load the NSL-KDD split rebased into the LSTM's feature space."""
    import joblib

    values, labels, feature_names, manifest = _load_split("nslkdd", split, data_root)
    source = joblib.load(data_root / "nslkdd" / "scaler.pkl")
    target = joblib.load(model_root / "lstm" / "scaler.pkl")

    config = json.loads((model_root / "lstm" / "feature_config.json").read_text())
    expected = list(config["feature_names"])
    notes: list[str] = []
    if expected != feature_names:
        if set(expected) != set(feature_names):
            raise ValueError("NSL-KDD feature set does not match the LSTM's feature_config")
        notes.append("feature columns reordered to match the model's training order")
        import pandas as pd

        frame = pd.DataFrame(values, columns=feature_names)[expected]
        values, feature_names = frame.values, expected

    rebased = rebase_features(values, source, target)
    notes.append(
        f"rebased from the preprocessing scaler into the model's ({len(feature_names)} features)"
    )
    if manifest.get("split"):
        notes.append(
            f"split is a {manifest['split']} random partition of the full corpus "
            f"(seed {manifest.get('seed')}), not the canonical KDDTest+ file"
        )
    return DatasetSplit("nslkdd", rebased, labels, feature_names, notes)


def load_cicids2017(
    *, split: str = "test", data_root: Path = DATA_ROOT, model_root: Path = MODEL_ROOT
) -> DatasetSplit:
    """Load the CICIDS2017 split rebased into the CNN's feature space."""
    import joblib
    import torch

    values, labels, feature_names, manifest = _load_split("cicids2017", split, data_root)
    source = joblib.load(data_root / "cicids2017" / "scaler.pkl")

    checkpoint = torch.load(model_root / "cnn" / "cnn_cicids.pt", map_location="cpu", weights_only=False)
    expected = [str(c) for c in checkpoint["feature_columns"]]
    notes: list[str] = []
    if expected != feature_names:
        if set(expected) != set(feature_names):
            missing = set(expected) - set(feature_names)
            raise ValueError(f"CICIDS2017 feature set does not match the CNN checkpoint; missing {sorted(missing)[:5]}")
        notes.append("feature columns reordered to match the model's training order")
        import pandas as pd

        frame = pd.DataFrame(values, columns=feature_names)[expected]
        values, feature_names = frame.values, expected

    rebased = rebase_features(values, source, (checkpoint["scaler_mean"], checkpoint["scaler_scale"]))
    notes.append(f"rebased from the preprocessing scaler into the model's ({len(feature_names)} features)")
    if manifest.get("split"):
        notes.append(
            f"split is a {manifest['split']} random partition of all weekdays "
            f"(seed {manifest.get('seed')}); the parquet carries no day column, so a "
            f"Friday-only subset cannot be recovered from it"
        )
    return DatasetSplit("cicids2017", rebased, labels, feature_names, notes)


def windows_for_lstm(split: DatasetSplit, window: int = LSTM_WINDOW) -> tuple[Any, Any, int]:
    """Reshape a split into non-overlapping windows labelled by their last event."""
    import numpy as np

    usable = (len(split) // window) * window
    dropped = len(split) - usable
    sequences = np.asarray(split.features[:usable]).reshape(-1, window, len(split.feature_names))
    labels = np.asarray(split.labels[:usable]).reshape(-1, window)[:, -1]
    return sequences, labels, dropped


def run_lstm(split: DatasetSplit, *, model_root: Path = MODEL_ROOT, batch_size: int = 512) -> BenchmarkResult:
    """Score the LSTM over an NSL-KDD split."""
    import keras
    import numpy as np

    model = keras.models.load_model(model_root / "lstm" / "lstm_threat_model.keras", compile=False)
    threshold = json.loads((model_root / "lstm" / "threshold.json").read_text()).get("threshold", 0.5)

    sequences, labels, dropped = windows_for_lstm(split)
    durations: list[float] = []
    scores: list[float] = []
    for start in range(0, len(sequences), batch_size):
        batch = sequences[start : start + batch_size]
        began = time.perf_counter()
        output = model.predict(batch, verbose=0).ravel()
        elapsed_ms = (time.perf_counter() - began) * 1000
        scores.extend(output.tolist())
        # Attribute the batch's cost evenly across its rows: per-row timing
        # would measure Python loop overhead, not the model.
        durations.extend([elapsed_ms / len(batch)] * len(batch))

    predictions = (np.asarray(scores) >= threshold).astype(int)
    notes = list(split.notes) + [
        f"sequence model: {len(sequences):,} windows of {LSTM_WINDOW}, labelled by last event",
        f"decision threshold {threshold}",
    ]
    if dropped:
        notes.append(f"{dropped} trailing rows dropped: not enough for a full window")
    notes.append(
        "the split is a random partition, so consecutive rows are not a real event "
        "sequence; windowing it is a structural approximation"
    )
    return BenchmarkResult(
        metrics=evaluate(labels.tolist(), predictions.tolist(), dataset="NSL-KDD", model="LSTM", notes=notes),
        inference=latency_profile("lstm_inference", durations),
        scores=np.asarray(scores),
    )


def run_cnn(split: DatasetSplit, *, model_root: Path = MODEL_ROOT, batch_size: int = 4096) -> BenchmarkResult:
    """Score the CNN over a CICIDS2017 split."""
    import numpy as np
    import torch

    from src.detection.cnn_detector import CNNDetector

    detector = CNNDetector(model_dir=model_root / "cnn")
    detector._ensure_loaded()
    model = detector._model
    model.eval()
    threshold = float(detector._threshold)

    # The detector scrubs non-finite values before inference; a benchmark that
    # skipped that would score a different pipeline than the one that runs.
    features = np.nan_to_num(
        np.asarray(split.features, dtype="float64"), nan=0.0, posinf=0.0, neginf=0.0
    ).astype("float32")

    durations: list[float] = []
    scores: list[float] = []
    with torch.no_grad():
        for start in range(0, len(features), batch_size):
            # Conv1d wants (batch, channels, length); the model is single-channel.
            batch = torch.from_numpy(features[start : start + batch_size]).unsqueeze(1)
            began = time.perf_counter()
            # forward() already ends in sigmoid, so this is a probability.
            output = model(batch).squeeze(-1)
            elapsed_ms = (time.perf_counter() - began) * 1000
            scores.extend(output.numpy().tolist())
            durations.extend([elapsed_ms / len(batch)] * len(batch))

    predictions = (np.asarray(scores) >= threshold).astype(int)
    notes = list(split.notes) + [f"decision threshold {threshold}"]
    return BenchmarkResult(
        metrics=evaluate(
            np.asarray(split.labels).tolist(), predictions.tolist(),
            dataset="CICIDS2017", model="CNN", notes=notes,
        ),
        inference=latency_profile("cnn_inference", durations),
        scores=np.asarray(scores),
    )


def pipeline_latency(
    *, samples: int = 200, llm_client: Any = None, alert_store: Any = None
) -> dict[str, LatencyProfile]:
    """Measure per-stage latency from ingest to verdict through the real graph.

    Reuses the orchestration layer's own per-node timing rather than a separate
    stopwatch, so what is reported is what the running system records.
    """
    from datetime import datetime, timedelta, timezone

    from src.forensics.report import ReportGenerator
    from src.models.alert import Alert, Severity
    from src.models.triage_result import TriageResult, TriageVerdict
    from src.orchestration import InvestigationNodes, InvestigationRunner, build_graph

    class _Triager:
        def triage(self, alert: Any, context: Any = None) -> TriageResult:
            if llm_client is not None:
                llm_client.generate("triage", model="phi4-mini")
            return TriageResult(
                alert_id=alert.id, verdict=TriageVerdict.ESCALATE, confidence=0.9,
                reasoning_steps=["benchmark"], recommended_actions=["benchmark"], extracted_iocs=[],
            )

    nodes = InvestigationNodes(
        alert_store=alert_store, triager=_Triager(), report_generator=ReportGenerator()
    )
    runner = InvestigationRunner(build_graph(nodes))

    base = datetime(2024, 3, 14, 9, 0, tzinfo=timezone.utc)
    per_stage: dict[str, list[float]] = {}
    end_to_end: list[float] = []

    for index in range(samples):
        alert = Alert(
            id=f"bench-{index}", ts=base + timedelta(seconds=index), severity=Severity.HIGH,
            rule_id="5710", rule_description="benchmark alert", source_ip="203.0.113.9",
            agent_name="web-01", mitre_tactics=["TA0001"],
        )
        state = runner.run(alert)
        total = 0.0
        for timing in state.get("timings", []):
            per_stage.setdefault(timing["node"], []).append(timing["duration_ms"])
            total += timing["duration_ms"]
        end_to_end.append(total)

    profiles = {stage: latency_profile(stage, values) for stage, values in per_stage.items()}
    profiles["end_to_end"] = latency_profile("end_to_end", end_to_end)
    return profiles


def available_datasets(data_root: Path = DATA_ROOT) -> dict[str, str]:
    """Report which splits are usable, and why any are not.

    A Git LFS pointer is the common case: it is the right size on disk for a
    directory listing and unreadable as data.
    """
    status: dict[str, str] = {}
    for dataset in ("nslkdd", "cicids2017"):
        path = data_root / dataset / "test.parquet"
        if not path.is_file():
            status[dataset] = "missing"
        elif b"git-lfs" in path.read_bytes()[:64]:
            status[dataset] = "lfs-pointer (run: git lfs pull)"
        else:
            status[dataset] = "ready"
    return status
