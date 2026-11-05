"""A common interface for every telemetry source (issue #155, QoL#4).

Ingestion arrived in two incompatible shapes. The Wazuh path is a synchronous
``read_new_alerts()`` returning ``Alert`` objects with a persisted file offset.
The log collectors are async generators yielding ``LogEvent``, with no shared
notion of health, and nothing in either reported when it had last succeeded.

So a :class:`TelemetrySource` is poll-based and normalises to ``Alert``, which
is what the store holds. Poll-based because the supervisor is threaded and the
REPL is synchronous; the async collectors are bridged by
:class:`CollectorSource`, which runs the generator on its own loop and buffers
into a queue that ``poll()`` drains.

Three properties the issue asks for and that are easy to get wrong:

**A missing external tool is "unavailable", not a crash.** ``tshark`` or
``journalctl`` not being installed is a normal state of a deployment. A source
reports it with a reason and is never started, so one absent binary cannot take
the pipeline down.

**Last successful ingestion is recorded, not inferred.** "Running" and
"delivering" are different states, and a source that has polled four hundred
times and read nothing since Tuesday looks healthy by any other measure.

**Closing releases what was opened.** Subprocesses and file handles are owned
by the source that created them, so shutdown has one place to look.
"""

from __future__ import annotations

import logging
import queue
import shutil
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

from src.models.alert import Alert, Severity

logger = logging.getLogger(__name__)

#: Consecutive failures after which a source is marked failed rather than
#: merely erroring. It keeps being polled -- a transient outage should recover
#: on its own -- but `health` stops calling it healthy.
FAILURE_THRESHOLD = 3


class SourceState(str, Enum):
    STOPPED = "stopped"
    RUNNING = "running"
    #: A prerequisite is absent: no binary, no file, no configuration. Not an
    #: error, and not something retrying will fix.
    UNAVAILABLE = "unavailable"
    #: Running but failing repeatedly. Still polled, in case it recovers.
    FAILED = "failed"


@dataclass
class SourceHealth:
    """What a source has actually done. Reported by `sources` and `watch`."""

    name: str
    state: SourceState
    detail: str = ""
    polls: int = 0
    events_read: int = 0
    alerts_new: int = 0
    duplicates: int = 0
    errors: int = 0
    last_error: str = ""
    #: When this source last returned at least one event. The number that
    #: distinguishes "running" from "delivering".
    last_success_at: Optional[datetime] = None
    last_poll_at: Optional[datetime] = None
    consecutive_errors: int = 0

    @property
    def healthy(self) -> bool:
        return self.state is SourceState.RUNNING and self.consecutive_errors < FAILURE_THRESHOLD

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state.value,
            "detail": self.detail,
            "healthy": self.healthy,
            "polls": self.polls,
            "events_read": self.events_read,
            "alerts_new": self.alerts_new,
            "duplicates": self.duplicates,
            "errors": self.errors,
            "last_error": self.last_error,
            "last_success_at": self.last_success_at.isoformat() if self.last_success_at else None,
            "last_poll_at": self.last_poll_at.isoformat() if self.last_poll_at else None,
            "consecutive_errors": self.consecutive_errors,
        }


class TelemetrySource(ABC):
    """One place telemetry comes from.

    Subclasses implement :meth:`check_available`, :meth:`read` and optionally
    :meth:`close`. The bookkeeping -- counters, timestamps, error isolation --
    lives here so every source reports health the same way and no subclass has
    to remember to.
    """

    #: Value written to ``Alert.source``, and the name used in commands.
    name: str = "unnamed"

    def __init__(self) -> None:
        self._health = SourceHealth(name=self.name, state=SourceState.STOPPED)
        self._lock = threading.Lock()
        self._started = False

    # -- subclass contract ----------------------------------------------

    @abstractmethod
    def check_available(self) -> tuple[bool, str]:
        """Whether this source can run, and why not when it cannot.

        Called before starting. The reason is shown to the operator, so it
        should name the missing thing: a binary, a path, a setting.
        """

    @abstractmethod
    def read(self) -> list[Alert]:
        """One cycle. Return the alerts read, already normalised.

        May return an empty list; that is the common case and not an error.
        Exceptions are caught by :meth:`poll` and recorded.
        """

    def open(self) -> None:
        """Acquire whatever the source needs. Default: nothing."""

    def close(self) -> None:
        """Release subprocesses and handles. Must be safe to call twice."""

    # -- lifecycle ------------------------------------------------------

    def start(self) -> SourceHealth:
        """Make the source ready, or mark it unavailable with the reason."""
        available, reason = self.check_available()
        with self._lock:
            if not available:
                self._health.state = SourceState.UNAVAILABLE
                self._health.detail = reason
                logger.info("telemetry source %s unavailable: %s", self.name, reason)
                return self._health
        try:
            self.open()
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._health.state = SourceState.UNAVAILABLE
                self._health.detail = f"{type(exc).__name__}: {exc}"
            logger.warning("telemetry source %s failed to open: %s", self.name, exc)
            return self._health

        with self._lock:
            self._started = True
            self._health.state = SourceState.RUNNING
            self._health.detail = reason or "ready"
        return self._health

    def stop(self) -> None:
        """Close the source and mark it stopped. Idempotent."""
        try:
            self.close()
        except Exception as exc:  # noqa: BLE001
            logger.warning("telemetry source %s failed to close cleanly: %s", self.name, exc)
        with self._lock:
            self._started = False
            if self._health.state is not SourceState.UNAVAILABLE:
                self._health.state = SourceState.STOPPED

    @property
    def started(self) -> bool:
        return self._started

    # -- polling --------------------------------------------------------

    def poll(self) -> list[Alert]:
        """One cycle with the bookkeeping. Never raises.

        A source that raises must not take down the supervisor thread or any
        other source, so the exception becomes a counter and a message. The
        next cycle tries again, because the usual cause is a rotated file or a
        momentarily unreachable manager.
        """
        now = datetime.now(timezone.utc)
        with self._lock:
            self._health.polls += 1
            self._health.last_poll_at = now
            if self._health.state is SourceState.UNAVAILABLE:
                return []

        try:
            alerts = list(self.read())
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._health.errors += 1
                self._health.consecutive_errors += 1
                self._health.last_error = f"{type(exc).__name__}: {exc}"
                if self._health.consecutive_errors >= FAILURE_THRESHOLD:
                    self._health.state = SourceState.FAILED
                    self._health.detail = (
                        f"{self._health.consecutive_errors} consecutive failures; "
                        f"still being polled"
                    )
            logger.warning("telemetry source %s read failed: %s", self.name, exc)
            return []

        with self._lock:
            self._health.consecutive_errors = 0
            if self._health.state is SourceState.FAILED:
                self._health.state = SourceState.RUNNING
                self._health.detail = "recovered"
            self._health.events_read += len(alerts)
            if alerts:
                self._health.last_success_at = now
        return alerts

    # -- reporting ------------------------------------------------------

    def health(self) -> SourceHealth:
        with self._lock:
            return SourceHealth(**{**self._health.__dict__})

    def record_persistence(self, *, inserted: int, duplicates: int) -> None:
        """Told by the supervisor what the store actually accepted.

        The source cannot know this: the store's uniqueness constraint is the
        only authority on what is a duplicate.
        """
        with self._lock:
            self._health.alerts_new += inserted
            self._health.duplicates += duplicates


# ── Wazuh alerts file ───────────────────────────────────────────────────────


class WazuhFileSource(TelemetrySource):
    """The Wazuh manager's ``alerts.json``, tailed through ``AlertFileReader``.

    The reader already survives rotation and persists its own offset, so this
    is a thin wrapper that adds health reporting. Deliberately thin: the
    rotation handling is subtle and was debugged once already.
    """

    name = "wazuh"

    def __init__(self, path: str, *, reader: Any = None, state_path: Optional[str] = None) -> None:
        super().__init__()
        self.path = path
        self._reader = reader
        self._state_path = state_path

    def check_available(self) -> tuple[bool, str]:
        from pathlib import Path

        if self._reader is not None:
            return True, "reader supplied"
        if not self.path:
            return False, "no alerts file configured (WAZUH_ALERTS_JSON_PATH)"
        target = Path(self.path)
        if not target.exists():
            return False, f"{self.path} does not exist"
        if not target.is_file():
            return False, f"{self.path} is not a file"
        try:
            with target.open("rb"):
                pass
        except OSError as exc:
            return False, f"{self.path} is not readable: {exc}"
        return True, str(self.path)

    def open(self) -> None:
        if self._reader is None:
            from src.wazuh.client import AlertFileReader

            kwargs = {"state_path": self._state_path} if self._state_path else {}
            self._reader = AlertFileReader(self.path, **kwargs)

    def read(self) -> list[Alert]:
        if self._reader is None:
            return []
        return list(self._reader.read_new_alerts())


# ── Async log collectors ────────────────────────────────────────────────────


class CollectorSource(TelemetrySource):
    """Bridges an async ``LogCollector`` into the poll-based interface.

    The collector's generator runs on its own event loop in a dedicated
    thread, pushing into a bounded queue that :meth:`read` drains. Bounded on
    purpose: an unbounded buffer in front of a slow consumer turns a telemetry
    spike into memory exhaustion, and dropping with a visible counter is the
    better failure.

    Normalisation to ``Alert`` happens here rather than in the collector, so a
    collector stays a collector and the mapping is in one reviewable place.
    """

    def __init__(
        self,
        collector: Any,
        *,
        name: Optional[str] = None,
        requires_binary: Optional[str] = None,
        queue_maxsize: int = 2000,
        normalise: Optional[Callable[[Any], Optional[Alert]]] = None,
    ) -> None:
        self.name = name or getattr(collector, "name", "collector")
        super().__init__()
        self.collector = collector
        self.requires_binary = requires_binary
        self._queue: queue.Queue = queue.Queue(maxsize=queue_maxsize)
        self._normalise = normalise or log_event_to_alert
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._loop: Any = None
        self.dropped = 0

    def check_available(self) -> tuple[bool, str]:
        if self.requires_binary and shutil.which(self.requires_binary) is None:
            return False, f"{self.requires_binary} is not installed or not on PATH"
        if not hasattr(self.collector, "stream"):
            return False, f"{type(self.collector).__name__} has no stream() method"
        return True, f"{self.requires_binary or 'collector'} available"

    def open(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name=f"collector-{self.name}", daemon=True
        )
        self._thread.start()

    def _run_loop(self) -> None:
        import asyncio

        async def drain() -> None:
            async for event in self.collector.stream():
                if self._stop.is_set():
                    break
                try:
                    self._queue.put_nowait(event)
                except queue.Full:
                    # Visible loss beats invisible memory growth.
                    self.dropped += 1

        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(drain())
        except Exception as exc:  # noqa: BLE001
            logger.warning("collector %s stream ended with an error: %s", self.name, exc)
        finally:
            try:
                loop.close()
            finally:
                self._loop = None

    def read(self) -> list[Alert]:
        alerts: list[Alert] = []
        while True:
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            alert = self._normalise(event)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def close(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread.is_alive():
            # The generator is blocked on its own I/O, so the loop will not
            # notice the flag until it yields. Joining briefly and leaving the
            # daemon thread to die with the process is the honest trade; the
            # alternative is cancelling a subprocess read mid-line.
            thread.join(timeout=2.0)
        closer = getattr(self.collector, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception as exc:  # noqa: BLE001
                logger.debug("collector %s close() raised: %s", self.name, exc)


#: journalctl priority to our severity bucket. Only the ones that map cleanly;
#: anything else becomes INFO rather than being guessed upward.
_PRIORITY_SEVERITY: dict[str, Severity] = {
    "0": Severity.CRITICAL, "1": Severity.CRITICAL, "2": Severity.CRITICAL,
    "3": Severity.HIGH, "4": Severity.MEDIUM, "5": Severity.LOW,
    "6": Severity.INFO, "7": Severity.INFO,
    "emerg": Severity.CRITICAL, "alert": Severity.CRITICAL, "crit": Severity.CRITICAL,
    "err": Severity.HIGH, "warning": Severity.MEDIUM, "notice": Severity.LOW,
    "info": Severity.INFO, "debug": Severity.INFO,
}


def log_event_to_alert(event: Any) -> Optional[Alert]:
    """Normalise a ``LogEvent`` into an ``Alert``.

    A log line is not an alert, and this does not pretend otherwise: the
    severity comes from the source's own priority, never from reading the
    message, and nothing here decides anything is malicious. Detection and
    triage do that downstream, on the normalised record.
    """
    if event is None:
        return None
    if isinstance(event, Alert):
        return event

    message = getattr(event, "message", None)
    timestamp = getattr(event, "timestamp", None)
    if message is None or timestamp is None:
        return None

    raw = getattr(event, "raw", None) or {}
    severity_hint = getattr(event, "severity", None)
    priority = str(
        severity_hint if severity_hint is not None else raw.get("PRIORITY", "6")
    ).strip().lower()
    source = getattr(event, "source", None)

    return Alert(
        id=str(getattr(event, "id", "")) or None,  # type: ignore[arg-type]
        ts=timestamp,
        severity=_PRIORITY_SEVERITY.get(priority, Severity.INFO),
        rule_description=str(message)[:500],
        agent_name=getattr(event, "host", None),
        decoder=getattr(event, "event_type", None),
        raw_log=str(message),
        full_log=dict(raw) if isinstance(raw, dict) else None,
        source=str(getattr(source, "value", source) or "collector"),
    )


# ── Replay ──────────────────────────────────────────────────────────────────


class ReplaySource(TelemetrySource):
    """Replays alerts from a JSONL file, once.

    For a rehearsal or a regression run against captured telemetry. Marked as
    a distinct source name so a replayed alert is never mistaken for live
    telemetry in the store.
    """

    name = "replay"

    def __init__(self, path: str, *, source_label: str = "replay", batch_size: int = 100) -> None:
        super().__init__()
        self.path = path
        self.source_label = source_label
        self.batch_size = batch_size
        self._handle: Any = None
        self._exhausted = False

    def check_available(self) -> tuple[bool, str]:
        from pathlib import Path

        if not Path(self.path).is_file():
            return False, f"{self.path} does not exist"
        return True, str(self.path)

    def open(self) -> None:
        self._handle = open(self.path, encoding="utf-8")
        self._exhausted = False

    def read(self) -> list[Alert]:
        import json

        if self._handle is None or self._exhausted:
            return []
        from src.wazuh.client import WazuhClient

        alerts: list[Alert] = []
        for _ in range(self.batch_size):
            line = self._handle.readline()
            if not line:
                self._exhausted = True
                break
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                # One malformed line must not abandon the rest of the file.
                continue
            alert = WazuhClient._to_alert(raw)
            alerts.append(alert.model_copy(update={"source": self.source_label}))
        return alerts

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            handle.close()

    @property
    def exhausted(self) -> bool:
        return self._exhausted
