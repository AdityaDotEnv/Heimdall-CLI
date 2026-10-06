"""Unified detection service — buffered LSTM + stateless CNN.

``DetectionService`` is the single entry point for all ML inference in
the investigation pipeline.  It replaces the pattern where the detect
node manually assembled a sequence from ``AlertStore.find_related()``
and called ``LSTMDetector.predict_from_alerts()`` directly.

Design
------
- **CNN** runs immediately on every alert (stateless, flow-level).
- **LSTM** accumulates events in a per-key ``SlidingWindowBuffer`` and
  runs only when the buffer reaches ``WINDOW_SIZE`` (default 20).
- When the LSTM buffer has fewer than ``WINDOW_SIZE`` events, the
  service returns ``status="warming_up"`` instead of raising.
- CNN and LSTM operate independently: either, both, or neither may be
  configured.

Buffer key
~~~~~~~~~~
Events are grouped by a *sequence key* — typically ``source_ip``, but
configurable via ``sequence_key_fn``.  Different keys maintain separate
buffers so that traffic from host A never pollutes the LSTM window for
host B.

Thread safety
~~~~~~~~~~~~~
A ``threading.Lock`` protects the buffer dict.  The agent's poll loop
is single-threaded today, but the lock costs nothing and prevents a
subtle bug if concurrency is added later.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from src.models.alert import Alert

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class DetectionResult:
    """What the detection layer produced for a single alert.

    Attributes
    ----------
    lstm : ThreatClassification or None
        Populated when the LSTM buffer for this key has reached
        ``WINDOW_SIZE`` events.  ``None`` while warming up.
    cnn : ThreatClassification or None
        Populated when a CNN detector is available.  ``None`` when no
        CNN model is configured or the alert lacks flow-level data.
    status : str
        ``"ready"`` when at least one model produced a result.
        ``"warming_up"`` when the LSTM buffer is still filling and CNN
        is unavailable.
    buffer_depth : int
        Number of events in the LSTM buffer for this key *after*
        ingesting the current alert.
    sequence_key : str
        The key under which this alert's buffer is tracked.
    """

    lstm: Any | None = None
    cnn: Any | None = None
    status: str = "warming_up"
    buffer_depth: int = 0
    sequence_key: str = ""

    def has_result(self) -> bool:
        """True if at least one model produced a classification."""
        return self.lstm is not None or self.cnn is not None

    def primary(self) -> Any | None:
        """Return whichever result exists, preferring LSTM (sequence-aware)."""
        return self.lstm or self.cnn

    def to_dict(self) -> dict[str, Any]:
        """Checkpoint-safe plain-dict representation."""
        def _dump(obj: Any) -> Any:
            if obj is None:
                return None
            if hasattr(obj, "model_dump"):
                return obj.model_dump(mode="json")
            return obj

        return {
            "lstm": _dump(self.lstm),
            "cnn": _dump(self.cnn),
            "status": self.status,
            "buffer_depth": self.buffer_depth,
            "sequence_key": self.sequence_key,
        }


# ---------------------------------------------------------------------------
# Default key function
# ---------------------------------------------------------------------------

def default_sequence_key(alert: Alert) -> str:
    """Derive a buffer key from an alert.

    Priority: source_ip > agent_name > agent_id > "__global__".
    """
    return (
        alert.source_ip
        or alert.agent_name
        or alert.agent_id
        or "__global__"
    )


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

class DetectionService:
    """Buffered, dual-model detection service.

    Parameters
    ----------
    lstm_detector : LSTMDetector or None
        Trained LSTM model.  ``None`` disables LSTM inference.
    cnn_detector : CNNDetector or None
        Trained CNN model.  ``None`` disables CNN inference.
    lstm_explainer : LSTMExplainer or None
        LIME explainer wired to the LSTM detector.
    sequence_key_fn : callable
        ``Alert -> str`` function that determines the buffer key.
        Defaults to :func:`default_sequence_key`.
    alert_store : AlertStore or None
        When provided, the service pre-seeds new buffers from
        historical alerts so the LSTM can warm up faster.
    """

    def __init__(
        self,
        *,
        lstm_detector: Any | None = None,
        cnn_detector: Any | None = None,
        lstm_explainer: Any | None = None,
        sequence_key_fn: Callable[[Alert], str] | None = None,
        alert_store: Any | None = None,
    ) -> None:
        self.lstm_detector = lstm_detector
        self.cnn_detector = cnn_detector
        self.lstm_explainer = lstm_explainer
        self._key_fn = sequence_key_fn or default_sequence_key
        self._alert_store = alert_store

        # Per-key LSTM state: {key: {"buffer": SlidingWindowBuffer, "alerts": list[Alert]}}
        self._buffers: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # -- public properties ---------------------------------------------------

    @property
    def available(self) -> bool:
        """True when at least one detector is configured."""
        return self.lstm_detector is not None or self.cnn_detector is not None

    @property
    def lstm_available(self) -> bool:
        return self.lstm_detector is not None

    @property
    def cnn_available(self) -> bool:
        return self.cnn_detector is not None

    # -- public API ----------------------------------------------------------

    def ingest_alert(
        self,
        alert: Alert,
        *,
        explain: bool = False,
    ) -> DetectionResult:
        """Process one alert through all available detectors.

        Returns a :class:`DetectionResult` that is always safe to
        inspect — never raises on insufficient history.
        """
        key = self._key_fn(alert)
        result = DetectionResult(sequence_key=key)

        # --- CNN (stateless, runs every time) ---
        if self.cnn_detector is not None:
            result.cnn = self._run_cnn(alert, explain=explain)

        # --- LSTM (buffered) ---
        if self.lstm_detector is not None:
            result.lstm, result.buffer_depth = self._run_lstm(alert, key, explain=explain)
        else:
            result.buffer_depth = 0

        # Determine status
        if result.has_result():
            result.status = "ready"
        else:
            result.status = "warming_up"

        logger.info(
            "detection: key=%s status=%s buffer=%d lstm=%s cnn=%s",
            key,
            result.status,
            result.buffer_depth,
            "yes" if result.lstm else "no",
            "yes" if result.cnn else "no",
        )
        return result

    def buffer_depth(self, key: str) -> int:
        """Current event count for a sequence key."""
        with self._lock:
            state = self._buffers.get(key)
            if state is None:
                return 0
            return state["buffer"].count

    def reset(self, key: str | None = None) -> None:
        """Clear buffer(s). If key is None, clear all."""
        with self._lock:
            if key is None:
                self._buffers.clear()
            else:
                self._buffers.pop(key, None)

    # -- internal: CNN -------------------------------------------------------

    def _run_cnn(self, alert: Alert, *, explain: bool = False) -> Any | None:
        """Run CNN on a single alert's flow-level features.

        Returns None if the alert lacks the data CNN needs, rather than
        crashing the investigation.
        """
        try:
            # CNNDetector.predict_features wants a CICIDS2017 feature dict.
            # If the alert has NetworkFlow data, use it; otherwise try
            # best-effort extraction.
            flow = getattr(alert, "network_flow", None)
            if flow is not None and hasattr(flow, "to_cicids2017_features"):
                return self.cnn_detector.predict_flow(flow, explain=explain)

            # Fall back to best-effort feature dict (most fields zero).
            from src.detection.feature_extraction import alert_to_features
            features = alert_to_features(alert)
            return self.cnn_detector.predict_features(
                features,
                flow_id=str(alert.id),
                explain=explain,
            )
        except Exception as exc:
            logger.warning("CNN inference failed for alert %s: %s", alert.id, exc)
            return None

    # -- internal: LSTM ------------------------------------------------------

    def _run_lstm(
        self,
        alert: Alert,
        key: str,
        *,
        explain: bool = False,
    ) -> tuple[Any | None, int]:
        """Buffer the alert and run LSTM if the window is full.

        Returns ``(classification_or_none, buffer_depth)``.
        """
        from src.detection.feature_extraction import alert_to_features
        from src.detection.preprocessing import preprocess_event
        from src.detection.sequence import WINDOW_SIZE, SlidingWindowBuffer

        with self._lock:
            if key not in self._buffers:
                self._buffers[key] = self._create_buffer(key)

            state = self._buffers[key]
            buf: SlidingWindowBuffer = state["buffer"]

        # Pre-seed from historical alerts if buffer is fresh and store available
        if buf.count == 0 and self._alert_store is not None:
            self._preseed_buffer(alert, key, state)

        # Add current alert
        self.lstm_detector._ensure_loaded()
        feat_dict = alert_to_features(alert)
        vec = preprocess_event(
            feat_dict,
            self.lstm_detector._encoders,
            self.lstm_detector._scaler,
        )

        with self._lock:
            window = buf.add_event(vec)
            depth = buf.count

        if window is None:
            logger.debug(
                "LSTM warming up: key=%s depth=%d/%d",
                key, depth, WINDOW_SIZE,
            )
            return None, depth

        # Buffer full → run LSTM
        try:
            classification = self.lstm_detector.predict_sequence(
                window,
                alert_id=str(alert.id),
                explain=explain,
            )
            return classification, depth
        except Exception as exc:
            logger.warning("LSTM inference failed for alert %s: %s", alert.id, exc)
            return None, depth

    def _create_buffer(self, key: str) -> dict[str, Any]:
        """Create a fresh buffer state for a sequence key."""
        from src.detection.sequence import SlidingWindowBuffer

        ws = 20  # default
        n_feat = 41  # NSL-KDD default
        if self.lstm_detector is not None:
            try:
                self.lstm_detector._ensure_loaded()
                ws = self.lstm_detector._feature_config.get("window_size", 20)
                n_feat = self.lstm_detector._feature_config.get("n_features", 41)
            except Exception:
                pass

        return {
            "buffer": SlidingWindowBuffer(window_size=ws, n_features=n_feat),
            "alert_ids": [],
        }

    def _preseed_buffer(
        self, alert: Alert, key: str, state: dict[str, Any]
    ) -> None:
        """Pre-seed the buffer from AlertStore historical data.

        This lets the LSTM warm up faster: if we already have 15
        related alerts in the store, we only need 5 more before inference.
        """
        from src.detection.feature_extraction import alert_to_features
        from src.detection.preprocessing import preprocess_event
        from src.detection.sequence import WINDOW_SIZE

        try:
            historical = self._alert_store.find_related(
                source_ip=alert.source_ip,
                user=alert.user,
                host=alert.agent_name or alert.agent_id,
                exclude_alert_id=alert.id,
                before=alert.ts,
                limit=WINDOW_SIZE - 1,  # leave room for current alert
            )
        except Exception as exc:
            logger.debug("Failed to pre-seed buffer for key=%s: %s", key, exc)
            return

        if not historical:
            return

        # historical is newest-first from store; reverse for chronological order
        self.lstm_detector._ensure_loaded()
        buf = state["buffer"]

        for hist_alert in reversed(historical):
            try:
                feat_dict = alert_to_features(hist_alert)
                vec = preprocess_event(
                    feat_dict,
                    self.lstm_detector._encoders,
                    self.lstm_detector._scaler,
                )
                with self._lock:
                    buf.add_event(vec)
            except Exception:
                continue

        logger.info(
            "Pre-seeded LSTM buffer: key=%s depth=%d from %d historical alerts",
            key, buf.count, len(historical),
        )
