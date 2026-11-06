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
from src.api.approvals import router as approvals_router
from src.api.dashboard import router as dashboard_router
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


_DESCRIPTION = """
HTTP API that serves the two threat-detection models used by the Heimdall-CLI SOC agent.

## Models

| Model | Family | Dataset | Input |
|---|---|---|---|
| CNN flow classifier | `cnn_cicids` | CICIDS2017 | Single `NetworkFlow` feature vector |
| LSTM sequence detector | `lstm_nslkdd` | NSL-KDD | Sliding window of 20 `Alert` events |

## Classification flow

- **Network flows** (`kind="network_flow"`) are classified in a **single request** — the CNN
  operates on one fixed-length feature vector and returns a verdict immediately.
- **Alert sequences** (`kind="alert"`) are **buffered per `sequence_key`**. The LSTM requires
  a full window of 20 events before it can classify. Requests 1–19 return
  `status="buffering"`; request 20 (and every subsequent one for that key) returns
  `status="classified"` with a full `ThreatClassification` object.

## Explainability

Every classification result includes SHAP (CNN) or LIME (LSTM) feature attributions —
the top features that drove the prediction and the direction of their influence.

## Degraded operation

If a model fails to load at startup (e.g. missing checkpoint file), the service still
starts. `/healthz` reports the affected model as `loaded: false`. Requests that require
that model return **503** with a description of the load failure; the other model
continues serving normally.
"""

_TAGS = [
    {
        "name": "classification",
        "description": "Submit an alert sequence or network flow for threat classification.",
    },
    {
        "name": "observability",
        "description": "Health and metrics endpoints for operational monitoring.",
    },
    {
        "name": "approvals",
        "description": (
            "Inbound approval decisions from an external system such as a SOAR "
            "(issue #121). Authenticated by bearer token; disabled entirely when "
            "APPROVAL_API_TOKEN is unset."
        ),
    },
]

app = FastAPI(
    title="Heimdall-CLI Inference Service",
    description=_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
    openapi_tags=_TAGS,
    contact={
        "name": "Heimdall-CLI maintainers",
        "url": "https://github.com/AdityaDotEnv/Heimdall-CLI",
    },
    license_info={
        "name": "MIT",
        "url": "https://opensource.org/licenses/MIT",
    },
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# The SOAR-facing approval endpoints share this service rather than running
# their own, so a deployment configures one port and one TLS certificate
# (issue #121, TG#6). The router refuses everything until APPROVAL_API_TOKEN
# is set, so mounting it here does not open anything by default.
app.include_router(approvals_router)

# The React dashboard (issue #159) is served from a separate dev origin during
# development, so the API allows cross-origin requests from localhost only. In
# production the frontend is served by the backend itself (same origin), and a
# deployment that fronts them differently sets HEIMDALL_GUI_ORIGINS.
import os as _os  # noqa: E402

from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

_gui_origins = [
    origin.strip()
    for origin in _os.environ.get(
        "HEIMDALL_GUI_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_gui_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
app.include_router(dashboard_router)


# --------------------------------------------------------------------------- #
# /classify                                                                    #
# --------------------------------------------------------------------------- #


@app.post(
    "/classify",
    response_model=ClassifyResponse,
    tags=["classification"],
    summary="Classify a network flow or alert sequence",
    description=(
        "Classify an alert sequence (LSTM) or a network flow (CNN).\n\n"
        "**`kind='network_flow'`** — single-shot CNN classification. The payload must "
        "match the `NetworkFlow` schema. Returns `status='classified'` immediately.\n\n"
        "**`kind='alert'`** — LSTM sequence classification. The payload must match the "
        "`Alert` schema. Alerts are buffered per `sequence_key` (defaults to "
        "`alert.agent_id` or `alert.source_ip`). Returns `status='buffering'` until 20 "
        "events have been received for that key, then `status='classified'` with a full "
        "`ThreatClassification` object including LIME feature attributions."
    ),
    response_description="Classification result or buffering status with server-side latency.",
    responses={
        200: {"description": "Classification produced or buffering in progress"},
        422: {"description": "Malformed `Alert` or `NetworkFlow` payload"},
        503: {"description": "Required model not loaded — check `/healthz` for detail"},
    },
)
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

    from src.detection.mapping import InsufficientFeatureMapping

    try:
        classification = state.cnn.predict_flow(flow)
    except InsufficientFeatureMapping as exc:
        return ClassifyResponse(status="insufficient_data", mapping=exc.report.summary(), latency_ms=0.0)
    return ClassifyResponse(
        status="classified",
        classification=classification,
        mapping={
            "source": classification.source,
            "adapter_version": classification.adapter_version,
            "mapping_status": classification.mapping_status,
            "coverage": classification.coverage,
            "defaulted_features": classification.defaulted_features,
            "reason": classification.reason,
        },
        latency_ms=0.0,
    )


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

    # Map before buffering: an alert that is not an NSL-KDD connection record
    # must not enter the sequence (it would be a fabricated, zero-filled event).
    from src.detection.mapping import InsufficientFeatureMapping, map_alert_to_nslkdd

    policy = getattr(state.lstm, "mapping_policy", None)
    report = map_alert_to_nslkdd(alert, policy=policy)
    from src.detection.mapping import MappingPolicy

    if not (policy or MappingPolicy()).permits(report):
        return ClassifyResponse(status="insufficient_data", mapping=report.summary(), latency_ms=0.0)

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
    except InsufficientFeatureMapping as exc:
        return ClassifyResponse(status="insufficient_data", mapping=exc.report.summary(), latency_ms=0.0)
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


@app.get(
    "/healthz",
    response_model=HealthResponse,
    tags=["observability"],
    summary="Model load status",
    description=(
        "Returns the load status of each model (CNN and LSTM).\n\n"
        "- `status='ok'` — both models loaded and warmed up.\n"
        "- `status='degraded'` — at least one model failed to load at startup. "
        "The `error` field on the affected model contains the load failure reason. "
        "The service still serves requests for the model that did load."
    ),
    response_description="Overall status and per-model load details.",
)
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


@app.get(
    "/metrics",
    response_model=MetricsResponse,
    tags=["observability"],
    summary="Inference latency and throughput",
    description=(
        "Rolling inference statistics over the last 1,000 classifications.\n\n"
        "Latency percentiles (p50/p95/p99) are computed from the in-memory rolling window "
        "and reset on service restart. `uptime_seconds` counts from process start."
    ),
    response_description="Inference count, average and percentile latencies, uptime.",
)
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


# --------------------------------------------------------------------------- #
# Built dashboard (issue #159)                                                 #
# --------------------------------------------------------------------------- #
# Registered at the end of the module, after every API route is defined, so the
# catch-all StaticFiles mount at "/" is genuinely last in the routing table and
# cannot shadow /classify, /healthz, /metrics, /dashboard or /approvals. Mounted
# only when frontend/dist exists -- a backend with no built GUI still serves its
# JSON, which is what --api-only and the dev-server path rely on.
_frontend_dist = _os.path.join(
    _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))),
    "frontend", "dist",
)
if _os.path.isdir(_frontend_dist):
    from fastapi.staticfiles import StaticFiles  # noqa: E402

    app.mount("/", StaticFiles(directory=_frontend_dist, html=True), name="dashboard")
