"""Request/response schemas for the model-serving inference API (issue 10).

Kept separate from ``src/models`` because these describe the *transport*
shape of the API (what a client POSTs/receives), not the domain objects
themselves (``Alert``, ``NetworkFlow``, ``ThreatClassification`` — those
still live in ``src/models`` and are reused here).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from src.models import ThreatClassification


class ClassifyRequest(BaseModel):
    """POST /classify request body.

    ``kind`` tells the service which model family should handle the
    payload and how to parse it:

    - ``"alert"``        -> payload parses as ``src.models.Alert``, routed
                             to the LSTM sequence detector.
    - ``"network_flow"``  -> payload parses as ``src.models.NetworkFlow``,
                             routed to the CNN flow classifier.
    """

    kind: Literal["alert", "network_flow"] = Field(
        ..., description="Which detector family should classify this payload"
    )
    payload: dict[str, Any] = Field(
        ..., description="Raw JSON body of an Alert or NetworkFlow, matching `kind`"
    )
    sequence_key: str | None = Field(
        default=None,
        description=(
            "Only used for kind='alert'. Groups alerts into the same LSTM "
            "sliding window (e.g. agent_id or source_ip). Defaults to the "
            "alert's own agent_id/source_ip, falling back to 'default'."
        ),
    )


class ClassifyResponse(BaseModel):
    """POST /classify response body.

    LSTM classification requires a full window of ``WINDOW_SIZE`` events
    for a given sequence key. Until enough alerts have arrived for that
    key, the service reports ``status="buffering"`` rather than blocking
    the request or fabricating a prediction from a partial window.
    CNN classification is single-shot and always returns ``"classified"``.
    """

    status: Literal["classified", "buffering"]
    classification: ThreatClassification | None = None
    buffer_count: int | None = Field(
        default=None, description="Events currently buffered for this sequence_key (LSTM only)"
    )
    buffer_required: int | None = Field(
        default=None, description="Events required before classification runs (LSTM only)"
    )
    latency_ms: float = Field(..., description="Server-side time spent handling this request")


class ModelStatus(BaseModel):
    loaded: bool
    error: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    models: dict[str, ModelStatus]


class MetricsResponse(BaseModel):
    inference_count: int
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    uptime_seconds: float
