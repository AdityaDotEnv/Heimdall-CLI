"""Unified detection service — buffered LSTM + stateless CNN.

``DetectionService`` is the single entry point for all ML inference in
the investigation pipeline.  It replaces the pattern where the detect
node manually assembled a sequence from ``AlertStore.find_related()``
and called ``LSTMDetector.predict_from_alerts()`` directly.

Design
------
- Every input is first mapped onto each detector's feature schema by
  :mod:`src.detection.mapping`.  Only inputs the active
  :class:`~src.detection.mapping.MappingPolicy` permits reach a model; an
  ordinary SIEM alert maps to neither schema and yields
  ``status="insufficient_data"`` rather than a zero-filled prediction.
- **CNN** runs immediately on every permitted input (stateless, flow-level).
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
from dataclasses import dataclass
from typing import Any, Callable

from src.models.alert import Alert

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

DetectionStatus = str  # "ready" | "warming_up" | "insufficient_data"


@dataclass
class DetectionResult:
    """What the detection layer produced for a single alert or flow.

    Attributes
    ----------
    lstm : ThreatClassification or None
        Populated when the LSTM buffer for this key has reached
        ``WINDOW_SIZE`` permitted records.  ``None`` while warming up or when
        the input could not be mapped.
    cnn : ThreatClassification or None
        Populated when a CNN detector is available *and* the input mapped onto
        the CICIDS2017 schema under the active policy.
    status : str
        ``"ready"`` when at least one model produced a result.
        ``"warming_up"`` when the LSTM buffer is still filling with valid
        records and no other model produced a result.
        ``"insufficient_data"`` when no model could run because the input
        could not be mapped onto any detector schema -- an explicit state,
        never to be read as "benign".
    buffer_depth : int
        Number of records in the LSTM buffer for this key *after* ingesting
        the current input.
    sequence_key : str
        The key under which this input's buffer is tracked.
    lstm_mapping, cnn_mapping : dict or None
        :meth:`MappingReport.summary` of the input for each model: source,
        adapter version, mapping status, coverage, defaulted features and the
        reason a mapping is incomplete.  ``None`` when that model is not
        configured.
    """

    lstm: Any | None = None
    cnn: Any | None = None
    status: DetectionStatus = "warming_up"
    buffer_depth: int = 0
    sequence_key: str = ""
    lstm_mapping: dict[str, Any] | None = None
    cnn_mapping: dict[str, Any] | None = None

    def has_result(self) -> bool:
        """True if at least one model produced a classification."""
        return self.lstm is not None or self.cnn is not None

    @property
    def authoritative(self) -> bool:
        """True when at least one result rests on a fully mapped input."""
        return any(_is_authoritative(r) for r in (self.lstm, self.cnn) if r is not None)

    def primary(self) -> Any | None:
        """The result downstream layers should treat as *the* ML opinion.

        Prefers an authoritative result (LSTM first, as it is sequence-aware),
        then any result.  Callers must still check ``is_authoritative`` on it:
        a partial-mapping result is advisory only.
        """
        for candidate in (self.lstm, self.cnn):
            if candidate is not None and _is_authoritative(candidate):
                return candidate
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
            "authoritative": self.authoritative,
            "lstm_mapping": self.lstm_mapping,
            "cnn_mapping": self.cnn_mapping,
        }


def _is_authoritative(result: Any) -> bool:
    flag = getattr(result, "is_authoritative", None)
    if isinstance(flag, bool):
        return flag
    status = result.get("mapping_status") if isinstance(result, dict) else getattr(result, "mapping_status", None)
    return status in (None, "mapped")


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
    """Buffered, dual-model detection service with schema-safe input mapping.

    Every input is mapped onto each configured detector's schema with
    :mod:`src.detection.mapping`.  A model runs only on inputs the
    :class:`~src.detection.mapping.MappingPolicy` permits; anything else is
    recorded in ``lstm_mapping`` / ``cnn_mapping`` and, when no model could
    run at all, produces ``status="insufficient_data"``.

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
    mapping_policy : MappingPolicy or None
        Minimum coverage and partial-inference switch; strict by default.
    """

    def __init__(
        self,
        *,
        lstm_detector: Any | None = None,
        cnn_detector: Any | None = None,
        lstm_explainer: Any | None = None,
        sequence_key_fn: Callable[[Alert], str] | None = None,
        alert_store: Any | None = None,
        mapping_policy: Any | None = None,
    ) -> None:
        from src.detection.mapping import MappingPolicy

        self.lstm_detector = lstm_detector
        self.cnn_detector = cnn_detector
        self.lstm_explainer = lstm_explainer
        self._key_fn = sequence_key_fn or default_sequence_key
        self._alert_store = alert_store
        self.mapping_policy = mapping_policy or MappingPolicy()

        # Per-key LSTM state: {key: {"buffer": SlidingWindowBuffer, "reports": deque[MappingReport]}}
        self._buffers: dict[str, dict[str, Any]] = {}
        # Per-sensor flow history for NSL-KDD window features.
        self._flow_histories: dict[str, Any] = {}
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
        inspect -- never raises on insufficient history or unmappable input.
        """
        from src.detection.mapping import map_alert_to_cicids, map_alert_to_nslkdd

        key = self._key_fn(alert)
        result = DetectionResult(sequence_key=key)
        flow = getattr(alert, "network_flow", None)
        history = self._history(getattr(flow, "interface", None) or "__alerts__") if flow is not None else None

        if self.cnn_detector is not None:
            report = map_alert_to_cicids(alert, policy=self.mapping_policy)
            result.cnn, result.cnn_mapping = self._run_cnn(report, str(alert.id), explain=explain)

        if self.lstm_detector is not None:
            report = self._safe_map(lambda: map_alert_to_nslkdd(alert, history=history, policy=self.mapping_policy))
            result.lstm, result.buffer_depth, result.lstm_mapping = self._run_lstm(
                report, key, str(alert.id), explain=explain, seed_alert=alert
            )

        if history is not None and flow is not None:
            history.add(flow)

        result.status = self._status(result)
        self._log(result)
        return result

    def ingest_flow(
        self,
        flow: Any,
        *,
        sequence_key: str | None = None,
        explain: bool = False,
    ) -> DetectionResult:
        """Process one tshark/FlowAssembler ``NetworkFlow``.

        The CNN sees the flow mapped onto CICIDS2017; the LSTM sees it mapped
        onto NSL-KDD using the sensor's flow history for the window features.
        Under the default policy both mappings are *partial* (see
        docs/input_schemas.md), so no model runs and the result is
        ``insufficient_data`` unless partial inference is enabled.
        """
        from src.detection.mapping import map_flow_to_cicids, map_flow_to_nslkdd

        key = sequence_key or str(getattr(flow, "src_ip", "") or "__flows__")
        flow_id = str(getattr(flow, "id", "unknown"))
        result = DetectionResult(sequence_key=key)
        history = self._history(getattr(flow, "interface", None) or "__flows__")

        if self.cnn_detector is not None:
            report = map_flow_to_cicids(flow, policy=self.mapping_policy)
            result.cnn, result.cnn_mapping = self._run_cnn(report, flow_id, explain=explain)

        if self.lstm_detector is not None:
            report = self._safe_map(lambda: map_flow_to_nslkdd(flow, history, policy=self.mapping_policy))
            result.lstm, result.buffer_depth, result.lstm_mapping = self._run_lstm(
                report, key, flow_id, explain=explain
            )

        history.add(flow)
        result.status = self._status(result)
        self._log(result)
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
                self._flow_histories.clear()
            else:
                self._buffers.pop(key, None)

    # -- internal helpers ----------------------------------------------------

    def _history(self, sensor: str) -> Any:
        from src.detection.mapping import FlowHistory

        with self._lock:
            if sensor not in self._flow_histories:
                self._flow_histories[sensor] = FlowHistory()
            return self._flow_histories[sensor]

    @staticmethod
    def _safe_map(fn: Callable[[], Any]) -> Any | None:
        try:
            return fn()
        except Exception as exc:  # an adapter bug must not crash the investigation
            logger.warning("feature mapping failed: %s", exc)
            return None

    @staticmethod
    def _status(result: DetectionResult) -> DetectionStatus:
        if result.has_result():
            return "ready"
        if result.lstm_mapping is not None and result.lstm_mapping.get("permitted"):
            return "warming_up"  # valid records are accumulating
        mappings = [m for m in (result.lstm_mapping, result.cnn_mapping) if m is not None]
        if any(not m.get("permitted") for m in mappings):
            return "insufficient_data"
        return "warming_up"

    @staticmethod
    def _log(result: DetectionResult) -> None:
        logger.info(
            "detection: key=%s status=%s buffer=%d lstm=%s cnn=%s lstm_map=%s cnn_map=%s",
            result.sequence_key,
            result.status,
            result.buffer_depth,
            "yes" if result.lstm else "no",
            "yes" if result.cnn else "no",
            (result.lstm_mapping or {}).get("mapping_status"),
            (result.cnn_mapping or {}).get("mapping_status"),
        )

    def _summary(self, report: Any, permitted: bool) -> dict[str, Any]:
        summary = report.summary()
        summary["permitted"] = permitted
        return summary

    # -- internal: CNN -------------------------------------------------------

    def _run_cnn(self, report: Any, flow_id: str, *, explain: bool = False) -> tuple[Any | None, dict[str, Any]]:
        """Run the CNN on a mapped CICIDS2017 record, if the policy permits."""
        if report is None:
            return None, {"mapping_status": "unsupported", "reason": "mapping failed", "permitted": False}
        permitted = self.mapping_policy.permits(report)
        if not permitted:
            logger.info("CNN skipped for %s: %s mapping (%s)", flow_id, report.status.value, report.reason)
            return None, self._summary(report, False)
        try:
            classification = self.cnn_detector.predict_mapping(
                report, flow_id=flow_id, explain=explain, policy=self.mapping_policy
            )
            return classification, self._summary(report, True)
        except Exception as exc:
            logger.warning("CNN inference failed for %s: %s", flow_id, exc)
            return None, self._summary(report, True)

    # -- internal: LSTM ------------------------------------------------------

    def _run_lstm(
        self,
        report: Any,
        key: str,
        record_id: str,
        *,
        explain: bool = False,
        seed_alert: Alert | None = None,
    ) -> tuple[Any | None, int, dict[str, Any]]:
        """Buffer a permitted NSL-KDD record and run the LSTM when the window is full.

        Records the policy does not permit are *not* buffered: a zero-filled
        stand-in would put a fabricated connection into the sequence.

        Returns ``(classification_or_none, buffer_depth, mapping_summary)``.
        """
        from src.detection.preprocessing import preprocess_mapping
        from src.detection.sequence import WINDOW_SIZE

        with self._lock:
            if key not in self._buffers:
                self._buffers[key] = self._create_buffer(key)
            state = self._buffers[key]
            buf = state["buffer"]

        if report is None:
            return None, buf.count, {"mapping_status": "unsupported", "reason": "mapping failed", "permitted": False}

        if not self.mapping_policy.permits(report):
            logger.info("LSTM skipped for %s: %s mapping (%s)", record_id, report.status.value, report.reason)
            return None, buf.count, self._summary(report, False)

        # Pre-seed from historical alerts if buffer is fresh and store available
        if buf.count == 0 and self._alert_store is not None and seed_alert is not None:
            self._preseed_buffer(seed_alert, key, state)

        self.lstm_detector._ensure_loaded()
        vec = preprocess_mapping(
            report,
            self.lstm_detector._encoders,
            self.lstm_detector._scaler,
            policy=self.mapping_policy,
        )

        with self._lock:
            window = buf.add_event(vec)
            state["reports"].append(report)
            depth = buf.count
            window_reports = list(state["reports"])

        summary = self._summary(report, True)
        if window is None:
            logger.debug("LSTM warming up: key=%s depth=%d/%d", key, depth, WINDOW_SIZE)
            return None, depth, summary

        try:
            classification = self.lstm_detector.predict_sequence(
                window,
                alert_id=record_id,
                explain=explain,
            )
        except Exception as exc:
            logger.warning("LSTM inference failed for %s: %s", record_id, exc)
            return None, depth, summary

        _annotate(classification, window_reports)
        return classification, depth, summary

    def _create_buffer(self, key: str) -> dict[str, Any]:
        """Create a fresh buffer state for a sequence key."""
        from collections import deque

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
            "reports": deque(maxlen=ws),
        }

    def _preseed_buffer(
        self, alert: Alert, key: str, state: dict[str, Any]
    ) -> None:
        """Pre-seed the buffer from AlertStore historical data.

        Only historical alerts that map onto NSL-KDD under the active policy
        are used; the rest are skipped, never zero-filled.
        """
        from src.detection.mapping import map_alert_to_nslkdd
        from src.detection.preprocessing import preprocess_mapping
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
        used = 0

        for hist_alert in reversed(historical):
            try:
                report = map_alert_to_nslkdd(hist_alert, policy=self.mapping_policy)
                if not self.mapping_policy.permits(report):
                    continue
                vec = preprocess_mapping(
                    report,
                    self.lstm_detector._encoders,
                    self.lstm_detector._scaler,
                    policy=self.mapping_policy,
                )
                with self._lock:
                    buf.add_event(vec)
                    state["reports"].append(report)
                used += 1
            except Exception:
                continue

        logger.info(
            "Pre-seeded LSTM buffer: key=%s depth=%d from %d/%d mappable historical alerts",
            key, buf.count, used, len(historical),
        )


def _annotate(classification: Any, reports: list[Any]) -> None:
    """Copy window provenance onto a classification (pydantic or duck-typed)."""
    from src.detection.mapping import aggregate_reports

    if classification is None or not reports:
        return
    for name, value in aggregate_reports(reports).items():
        try:
            setattr(classification, name, value)
        except Exception:  # frozen/foreign objects: provenance stays in lstm_mapping
            logger.debug("could not annotate classification with %s", name)
