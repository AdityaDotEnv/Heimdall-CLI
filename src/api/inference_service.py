"""FastAPI model-serving/inference API (issue 10).

Wraps both the CNN flow classifier (``src.detection.cnn_detector``) and the
LSTM sequence anomaly detector (``src.detection.lstm_detector``) behind a
single ``POST /classify`` endpoint, plus ``/healthz`` and ``/metrics`` for
operational visibility.

Design notes
------------
- Both detectors lazy-load their artifacts on first use; this service forces
  that load (and a dummy warm-up inference) at startup instead, so the
  first real request isn't the one paying model-load latency.
- A model that fails to load at startup does **not** crash the service —
  the failure is recorded and surfaced via ``/healthz``, and requests that
  need that model get a 503 with a clear message. This matters in practice
  because the CNN checkpoint (``models/cnn/cnn_cicids.pt``) is not shipped
  in this repo yet (see docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb);
  the service should still serve LSTM classifications without it.
- The LSTM operates on sliding windows of alerts (see src/detection/sequence.py),
  not single events. Since HTTP requests are one alert at a time, this
  service keeps a small in-memory buffer per `sequence_key` (defaulting to
  the alert's agent_id or source_ip) and only runs inference once that
  buffer holds a full window. This is process-local, in-memory state — it
  resets on restart and does not scale across multiple replicas. That's an
  acceptable tradeoff for now (single-instance deployment per
  docker-compose.yml) but is worth revisiting before horizontal scaling.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Any

import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from src.detection.cnn_detector import CNNDetector
from src.detection.feature_extraction import N_FEATURES
from src.detection.lstm_detector import LSTMDetector
from src.detection.sequence import WINDOW_SIZE
from src.models import Alert, NetworkFlow

from .schemas import (
    ClassifyRequest,
    ClassifyResponse,
    HealthResponse,
    MetricsResponse,
    ModelStatus,
)

logger = logging.getLogger(__name__)

METRICS_WINDOW = 1000  # rolling window of recent latencies kept for percentile stats


class ModelState:
    """Holds loaded detectors, per-sequence alert buffers, and latency stats."""

    def __init__(self) -> None:
        self.cnn: CNNDetector | None = None
        self.lstm: LSTMDetector | None = None
        self.cnn_error: str | None = None
        self.lstm_error: str | None = None

        # sequence_key -> deque of recent Alerts (bounded to WINDOW_SIZE)
        self.alert_buffers: dict[str, deque[Alert]] = defaultdict(
            lambda: deque(maxlen=WINDOW_SIZE)
        )

        self.inference_count: int = 0
        self.latencies_ms: deque[float] = deque(maxlen=METRICS_WINDOW)
        self.started_at: float = time.monotonic()


state = ModelState()


def _warm_up_cnn(detector: CNNDetector) -> None:
    """Run one dummy inference so the first real request isn't paying
    torch's lazy CUDA/kernel-init cost (or, on CPU, first-call overhead)."""
    detector._ensure_loaded()  # populate feature_columns before building the dummy input
    dummy = {col: 0.0 for col in detector._feature_columns}
    detector.predict_features(dummy, flow_id="warmup")


def _warm_up_lstm(detector: LSTMDetector) -> None:
    """Run one dummy inference through the full WINDOW_SIZE x N_FEATURES path,
    then warm up the LIME explainer so LimeTabularExplainer is built before
    the first real request.

    The explainer warm-up does *not* run a full LIME perturbation loop
    (that would be ~1 000 model calls); it only constructs the
    ``LimeTabularExplainer`` object from synthetic training data.  See
    ``LSTMExplainer.warm_up()`` for the rationale.
    """
    detector._ensure_loaded()
    n_features = detector._feature_config.get("n_features", N_FEATURES)
    window_size = detector._feature_config.get("window_size", WINDOW_SIZE)
    dummy = np.zeros((window_size, n_features), dtype=np.float32)
    detector.predict_sequence(dummy, alert_id="warmup")

    # Warm up the LIME explainer separately — predict_sequence above used
    # explain=False (the default) so the explainer isn't built yet.
    from src.xai.lime_explainer import LSTMExplainer

    if detector._explainer is None:
        detector._explainer = LSTMExplainer(detector=detector)
    detector._explainer.warm_up()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load both models at startup; warm up with dummy inference (issue 10 AC)."""
    import os

    cnn = CNNDetector()
    try:
        _warm_up_cnn(cnn)
        state.cnn = cnn
        logger.info("CNN detector loaded and warmed up from %s", cnn.model_dir)
    except FileNotFoundError as exc:
        state.cnn_error = str(exc)
        logger.warning("CNN detector unavailable at startup: %s", exc)

    lstm = LSTMDetector()
    try:
        _warm_up_lstm(lstm)
        state.lstm = lstm
        logger.info(
            "LSTM detector loaded, warmed up, and LIME explainer built from %s",
            lstm.model_dir,
        )
    except FileNotFoundError as exc:
        state.lstm_error = str(exc)
        logger.warning("LSTM detector unavailable at startup: %s", exc)

    logger.info("Inference service ready (models_dir=%s)", os.environ.get("MODELS_DIR", "./models"))
    yield


app = FastAPI(
    title="Heimdall-CLI Inference Service",
    description="Serves the CNN (network-flow) and LSTM (event-sequence) threat detectors.",
    version="1.0.0",
    lifespan=lifespan,
)


# --------------------------------------------------------------------------- #
# /classify                                                                    #
# --------------------------------------------------------------------------- #


@app.post("/classify", response_model=ClassifyResponse)
def classify(request: ClassifyRequest) -> ClassifyResponse:
    start = time.perf_counter()

    if request.kind == "network_flow":
        response = _classify_network_flow(request)
    else:
        response = _classify_alert(request)

    elapsed_ms = (time.perf_counter() - start) * 1000
    state.inference_count += 1
    state.latencies_ms.append(elapsed_ms)
    response.latency_ms = round(elapsed_ms, 3)
    return response


def _classify_network_flow(request: ClassifyRequest) -> ClassifyResponse:
    if state.cnn is None:
        raise HTTPException(
            status_code=503,
            detail=f"CNN model not loaded: {state.cnn_error or 'unknown error'}",
        )
    try:
        flow = NetworkFlow(**request.payload)
    except Exception as exc:  # pydantic ValidationError, malformed payload, etc.
        raise HTTPException(status_code=422, detail=f"Invalid NetworkFlow payload: {exc}") from None

    classification = state.cnn.predict_flow(flow)
    return ClassifyResponse(status="classified", classification=classification, latency_ms=0.0)


def _classify_alert(request: ClassifyRequest) -> ClassifyResponse:
    if state.lstm is None:
        raise HTTPException(
            status_code=503,
            detail=f"LSTM model not loaded: {state.lstm_error or 'unknown error'}",
        )
    try:
        alert = Alert(**request.payload)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid Alert payload: {exc}") from None

    key = request.sequence_key or alert.agent_id or alert.source_ip or "default"
    buf = state.alert_buffers[key]
    buf.append(alert)

    window_size = state.lstm._feature_config.get("window_size", WINDOW_SIZE) if state.lstm._loaded else WINDOW_SIZE

    if len(buf) < window_size:
        return ClassifyResponse(
            status="buffering",
            buffer_count=len(buf),
            buffer_required=window_size,
            latency_ms=0.0,
        )

    # Run with explain=True. If LIME raises, fall back to explain=False so a
    # LIME failure never 500s the endpoint — classification is always returned,
    # feature_attributions and explanation stay at their defaults ([] / None).
    try:
        classification = state.lstm.predict_from_alerts(list(buf), explain=True)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "LIME explanation failed for sequence_key=%r — returning classification "
            "without explanation: %s",
            key,
            exc,
        )
        classification = state.lstm.predict_from_alerts(list(buf), explain=False)

    return ClassifyResponse(status="classified", classification=classification, latency_ms=0.0)


# --------------------------------------------------------------------------- #
# /healthz                                                                     #
# --------------------------------------------------------------------------- #


@app.get("/healthz", response_model=HealthResponse)
def healthz() -> HealthResponse:
    models = {
        "cnn": ModelStatus(loaded=state.cnn is not None, error=state.cnn_error),
        "lstm": ModelStatus(loaded=state.lstm is not None, error=state.lstm_error),
    }
    overall = "ok" if all(m.loaded for m in models.values()) else "degraded"
    return HealthResponse(status=overall, models=models)


# --------------------------------------------------------------------------- #
# /metrics                                                                     #
# --------------------------------------------------------------------------- #


@app.get("/metrics", response_model=MetricsResponse)
def metrics() -> MetricsResponse:
    latencies = list(state.latencies_ms)
    if latencies:
        avg = sum(latencies) / len(latencies)
        p50, p95, p99 = np.percentile(latencies, [50, 95, 99])
    else:
        avg = p50 = p95 = p99 = 0.0

    return MetricsResponse(
        inference_count=state.inference_count,
        avg_latency_ms=round(float(avg), 3),
        p50_latency_ms=round(float(p50), 3),
        p95_latency_ms=round(float(p95), 3),
        p99_latency_ms=round(float(p99), 3),
        uptime_seconds=round(time.monotonic() - state.started_at, 1),
    )
