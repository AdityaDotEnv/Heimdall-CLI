"""Continuous Wazuh ingestion (issue #105).

    Wazuh -> AlertFileReader -> Deduplication -> Investigation Queue

A background thread polls the Wazuh alerts file, persists what it finds
(which is where duplicates are dropped) and queues the genuinely new alerts
for investigation. The REPL thread never blocks on any of it: polling,
deduplication and investigation all happen off the prompt.

Threat-intelligence enrichment is deliberately *not* done here. It belongs to
the investigation graph's `enrich` node, so an alert investigated by any route
-- queued, manual, or replayed from the store -- gets the same enrichment, and
a slow provider stalls one investigation instead of the whole intake.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from src.models.alert import Alert

logger = logging.getLogger(__name__)

DEFAULT_POLL_INTERVAL_SECONDS = 5.0
DEFAULT_QUEUE_MAXSIZE = 1000


@dataclass
class IngestionStats:
    """Counters for `status`. Plain data, copied before being handed out."""

    polls: int = 0
    alerts_read: int = 0
    alerts_new: int = 0
    duplicates: int = 0
    queued: int = 0
    dropped_queue_full: int = 0
    investigated: int = 0
    investigation_failures: int = 0
    poll_errors: int = 0
    last_poll_at: str | None = None
    last_alert_at: str | None = None
    last_error: str | None = None
    started_at: str | None = None

    def snapshot(self) -> dict[str, Any]:
        return dict(self.__dict__)


class IngestionPipeline:
    """Polls Wazuh for new alerts and queues them for investigation.

    `reader` only needs ``read_new_alerts()``; `store` only needs
    ``save_all(alerts) -> int`` returning the number actually inserted. That
    return value is what makes deduplication observable rather than silent --
    the store's uniqueness constraint is the single place a duplicate is
    decided, so the pipeline never needs its own idea of what it has seen.
    """

    def __init__(
        self,
        reader: Any,
        store: Any = None,
        *,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE,
        investigate: Callable[[Alert], Any] | None = None,
        auto_investigate: bool = True,
    ) -> None:
        if poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")
        self.reader = reader
        self.store = store
        self.poll_interval_seconds = poll_interval_seconds
        self.investigate = investigate
        self.auto_investigate = auto_investigate

        self.queue: queue.Queue[Alert] = queue.Queue(maxsize=queue_maxsize)
        self.stats = IngestionStats()

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------

    @property
    def running(self) -> bool:
        return self._poll_thread is not None and self._poll_thread.is_alive()

    def start(self) -> None:
        """Begin polling, and draining the queue when an investigator exists."""
        if self.running:
            logger.debug("ingestion pipeline already running")
            return
        self._stop.clear()
        with self._lock:
            self.stats.started_at = _now()

        self._poll_thread = threading.Thread(
            target=self._poll_loop, name="wazuh-ingest", daemon=True
        )
        self._poll_thread.start()

        if self.auto_investigate and self.investigate is not None:
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name="investigation-worker", daemon=True
            )
            self._worker_thread.start()
        logger.info(
            "continuous ingestion started (interval=%.1fs, auto_investigate=%s)",
            self.poll_interval_seconds,
            bool(self.auto_investigate and self.investigate is not None),
        )

    def stop(self, timeout: float = 5.0) -> None:
        """Signal both threads and wait briefly for them to finish."""
        self._stop.set()
        for thread in (self._poll_thread, self._worker_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=timeout)
        logger.info("continuous ingestion stopped")

    # -- polling --------------------------------------------------------

    def poll_once(self) -> list[Alert]:
        """One read/dedup/queue cycle. Returns the alerts newly queued.

        Public and synchronous so tests and the REPL can drive a single cycle
        deterministically instead of racing the background thread.
        """
        with self._lock:
            self.stats.polls += 1
            self.stats.last_poll_at = _now()

        try:
            alerts = list(self.reader.read_new_alerts())
        except Exception as exc:
            # A malformed line or a rotated file must not kill the thread; the
            # next poll re-reads from the reader's persisted offset.
            with self._lock:
                self.stats.poll_errors += 1
                self.stats.last_error = f"{type(exc).__name__}: {exc}"
            logger.warning("alert read failed: %s: %s", type(exc).__name__, exc)
            return []

        if not alerts:
            return []

        with self._lock:
            self.stats.alerts_read += len(alerts)
            self.stats.last_alert_at = _now()

        new_alerts = self._deduplicate(alerts)
        for alert in new_alerts:
            self._enqueue(alert)
        return new_alerts

    def _deduplicate(self, alerts: list[Alert]) -> list[Alert]:
        """Persist and return only the alerts the store had not seen.

        `save_all` reports *how many* rows it inserted, not which ones, and a
        duplicate can sit anywhere in the batch -- so the count alone cannot
        identify the new alerts. Membership is resolved against the store
        before writing, which also collapses repeats inside a single batch.

        Without a store there is nothing authoritative to dedup against, so
        every alert is treated as new rather than silently dropped.
        """
        if self.store is None:
            with self._lock:
                self.stats.alerts_new += len(alerts)
            return alerts

        try:
            fresh: list[Alert] = []
            seen_in_batch: set[str] = set()
            for alert in alerts:
                if alert.id in seen_in_batch:
                    continue
                seen_in_batch.add(alert.id)
                if self.store.get(alert.id) is None:
                    fresh.append(alert)
            inserted = int(self.store.save_all(fresh)) if fresh else 0
        except Exception as exc:
            with self._lock:
                self.stats.poll_errors += 1
                self.stats.last_error = f"store: {type(exc).__name__}: {exc}"
            logger.warning("alert store write failed: %s: %s", type(exc).__name__, exc)
            return []

        with self._lock:
            self.stats.alerts_new += inserted
            self.stats.duplicates += len(alerts) - len(fresh)

        # If the store rejected something between the check and the write
        # (a concurrent writer), trust the store's count over our own view.
        return fresh[:inserted] if inserted < len(fresh) else fresh

    def _enqueue(self, alert: Alert) -> None:
        try:
            self.queue.put_nowait(alert)
        except queue.Full:
            # Dropping the newest alert keeps the backlog ordered and bounded,
            # and the counter makes the loss visible in `status` instead of
            # silently losing telemetry.
            with self._lock:
                self.stats.dropped_queue_full += 1
            logger.warning("investigation queue full; dropped alert %s", alert.id)
            return
        with self._lock:
            self.stats.queued += 1

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:  # pragma: no cover - defensive
                logger.exception("ingestion poll cycle failed")
            # wait() rather than sleep() so stop() is responsive immediately.
            self._stop.wait(self.poll_interval_seconds)

    # -- investigation worker -------------------------------------------

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            try:
                alert = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.investigate(alert)
                with self._lock:
                    self.stats.investigated += 1
            except Exception as exc:
                with self._lock:
                    self.stats.investigation_failures += 1
                    self.stats.last_error = f"investigation: {type(exc).__name__}: {exc}"
                logger.warning("investigation failed for %s: %s", alert.id, exc)
            finally:
                self.queue.task_done()

    # -- reporting ------------------------------------------------------

    def status(self) -> dict[str, Any]:
        """Throughput and queue state, for the REPL's `status` command."""
        with self._lock:
            snapshot = self.stats.snapshot()
        snapshot["running"] = self.running
        snapshot["queue_depth"] = self.queue.qsize()
        snapshot["poll_interval_seconds"] = self.poll_interval_seconds
        snapshot["alerts_per_minute"] = self._throughput(snapshot)
        return snapshot

    @staticmethod
    def _throughput(snapshot: dict[str, Any]) -> float:
        started = snapshot.get("started_at")
        if not started or not snapshot.get("alerts_new"):
            return 0.0
        try:
            elapsed = (
                datetime.now(timezone.utc) - datetime.fromisoformat(started)
            ).total_seconds()
        except ValueError:
            return 0.0
        if elapsed <= 0:
            return 0.0
        return round(snapshot["alerts_new"] * 60.0 / elapsed, 2)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
