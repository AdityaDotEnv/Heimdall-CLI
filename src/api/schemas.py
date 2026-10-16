"""Request/response schemas for the model-serving inference API (issue 10).

Kept separate from ``src/models`` because these describe the *transport*
shape of the API (what a client POSTs/receives), not the domain objects
themselves (``Alert``, ``NetworkFlow``, ``ThreatClassification`` — those
still live in ``src/models`` and are reused here).

All fields carry ``Field(description=...)`` so they appear fully documented
in the auto-generated ``/docs`` (Swagger UI) and ``/redoc`` pages without
any hand-written OpenAPI spec.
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
    - ``"network_flow"`` -> payload parses as ``src.models.NetworkFlow``,
                            routed to the CNN flow classifier.
    """

    model_config = {"json_schema_extra": {
        "examples": [
            {
                "summary": "Alert (LSTM)",
                "value": {
                    "kind": "alert",
                    "sequence_key": "agent-1",
                    "payload": {
                        "id": "a42",
                        "ts": "2026-10-01T06:12:01Z",
                        "severity": "high",
                        "source_ip": "10.0.1.5",
                        "agent_id": "agent-1",
                        "decoder": "sshd",
                    },
                },
            },
            {
                "summary": "Network flow (CNN)",
                "value": {
                    "kind": "network_flow",
                    "payload": {
                        "src_ip": "10.0.1.5",
                        "dst_ip": "8.8.8.8",
                        "protocol": "tcp",
                        "duration": 0.5,
                        "total_bytes": 4096,
                    },
                },
            },
        ]
    }}

    kind: Literal["alert", "network_flow"] = Field(
        ...,
        description=(
            "Which detector family should classify this payload. "
            "`'alert'` routes to the LSTM sequence detector; "
            "`'network_flow'` routes to the CNN flow classifier."
        ),
    )
    payload: dict[str, Any] = Field(
        ...,
        description=(
            "Raw JSON body of an `Alert` or `NetworkFlow` object, "
            "matching the schema implied by `kind`. Extra fields are ignored."
        ),
    )
    sequence_key: str | None = Field(
        default=None,
        description=(
            "Only used for `kind='alert'`. Groups alerts into the same LSTM "
            "sliding window. Typically the agent hostname or source IP. "
            "Defaults to the alert's own `agent_id` or `source_ip`, "
            "falling back to `'default'`."
        ),
    )


class ClassifyResponse(BaseModel):
    """POST /classify response body.

    LSTM classification requires a full window of ``WINDOW_SIZE`` events
    for a given sequence key. Until enough alerts have arrived for that
    key, the service reports ``status="buffering"`` rather than blocking
    the request or fabricating a prediction from a partial window.
    CNN classification is single-shot.

    When the payload cannot be mapped onto the model's feature schema (an
    ordinary SIEM alert for the LSTM, or a flow below the coverage minimum
    for the CNN), the service returns ``status="insufficient_data"`` with the
    mapping report instead of a prediction -- see docs/input_schemas.md.
    """

    status: Literal["classified", "buffering", "insufficient_data"] = Field(
        ...,
        description=(
            "`'classified'` — a `ThreatClassification` is present. "
            "`'buffering'` — more alert events are needed before the LSTM "
            "window is full; `classification` will be null. "
            "`'insufficient_data'` — the payload could not be mapped onto the "
            "model's feature schema; `mapping` explains why and no prediction was made."
        ),
    )
    mapping: dict | None = Field(
        default=None,
        description=(
            "Feature-mapping summary for the payload: source, adapter_version, "
            "mapping_status (mapped/partial/unsupported), coverage, missing and "
            "defaulted features, reason."
        ),
    )
    classification: ThreatClassification | None = Field(
        default=None,
        description=(
            "Full classification result including verdict, confidence, "
            "class probabilities, and SHAP/LIME feature attributions. "
            "Null when `status='buffering'`."
        ),
    )
    buffer_count: int | None = Field(
        default=None,
        description="Events currently buffered for this `sequence_key` (LSTM only).",
    )
    buffer_required: int | None = Field(
        default=None,
        description="Total events required before classification runs (LSTM only).",
    )
    latency_ms: float = Field(
        ...,
        description="Server-side wall-clock time spent handling this request, in milliseconds.",
    )


class ModelStatus(BaseModel):
    """Per-model load status reported by /healthz."""

    loaded: bool = Field(..., description="Whether the model loaded and warmed up successfully.")
    error: str | None = Field(
        default=None,
        description="Load failure reason if `loaded=false`; null otherwise.",
    )


class HealthResponse(BaseModel):
    """GET /healthz response body."""

    status: Literal["ok", "degraded"] = Field(
        ...,
        description=(
            "`'ok'` — both models loaded. "
            "`'degraded'` — at least one model failed to load; "
            "the service still serves the model that did load."
        ),
    )
    models: dict[str, ModelStatus] = Field(
        ...,
        description="Per-model load status keyed by model name (`'cnn'` and `'lstm'`).",
    )


class MetricsResponse(BaseModel):
    """GET /metrics response body — rolling inference statistics."""

    inference_count: int = Field(
        ...,
        description="Total classifications served since last restart.",
    )
    avg_latency_ms: float = Field(
        ...,
        description="Mean server-side latency over the rolling 1,000-request window (ms).",
    )
    p50_latency_ms: float = Field(
        ...,
        description="50th-percentile (median) latency over the rolling window (ms).",
    )
    p95_latency_ms: float = Field(
        ...,
        description="95th-percentile latency over the rolling window (ms).",
    )
    p99_latency_ms: float = Field(
        ...,
        description="99th-percentile latency over the rolling window (ms).",
    )
    uptime_seconds: float = Field(
        ...,
        description="Seconds since the inference service process started.",
    )
