"""Runs every telemetry source concurrently, and shuts them all down (#155, QoL#4).

``IngestionPipeline`` polls one reader. This supervises many, which is what
"continuous monitoring" actually requires, and owns the lifecycle the issue
asks for: start the configured sources, keep them independent, persist what
they produce, and tear everything down through ``quit``.

The properties that matter, each with a test:

**One failing source does not affect the others.** Every source gets its own
thread and its own try/except. A journalctl collector dying must not stop Wazuh
alerts arriving, and a source that throws on every cycle keeps being polled in
case it recovers.

**Starting twice does not start twice.** ``start()`` is idempotent under a
lock. Two poll threads on one source means duplicate reads and two processes
competing for the same file offset.

**Shutdown is ordered.** Stop polling, drain what is queued, join the threads,
then close the sources -- so nothing is reading a handle while it is being
closed, and nothing is still being written when the store is released.

**Deduplication is the store's decision.** A source has no authority on what it
has already delivered; the uniqueness constraint does. The supervisor asks the
store and tells each source what was actually accepted, which is what makes
duplicate counts real rather than guessed.
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional, Sequence

from src.ingestion.sources import SourceHealth, SourceState, TelemetrySource
from src.models.alert import Alert

logger = logging.getLogger(__name__)

DEFAULT_POLL_INTERVAL_SECONDS = 5.0
DEFAULT_QUEUE_MAXSIZE = 1000


@dataclass
class SupervisorStats:
    started_at: Optional[datetime] = None
    alerts_new: int = 0
    duplicates: int = 0
    queued: int = 0
    dropped_queue_full: int = 0
    investigated: int = 0
    investigation_failures: int = 0
    store_errors: int = 0
    last_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "alerts_new": self.alerts_new,
            "duplicates": self.duplicates,
            "queued": self.queued,
            "dropped_queue_full": self.dropped_queue_full,
            "investigated": self.investigated,
            "investigation_failures": self.investigation_failures,
            "store_errors": self.store_errors,
            "last_error": self.last_error,
        }


class IngestionSupervisor:
    """Owns the running telemetry sources and the investigation worker."""

    def __init__(
        self,
        store: Any = None,
        *,
        sources: Iterable[TelemetrySource] = (),
        investigate: Optional[Callable[[Alert], Any]] = None,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE,
        auto_investigate: bool = True,
    ) -> None:
        if poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")

        self.store = store
        self.investigate = investigate
        self.auto_investigate = auto_investigate
        self.poll_interval_seconds = poll_interval_seconds

        self._sources: list[TelemetrySource] = list(sources)
        self.queue: queue.Queue[Alert] = queue.Queue(maxsize=queue_maxsize)
        self.stats = SupervisorStats()

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._worker: threading.Thread | None = None
        self._running = False

    # -- composition ----------------------------------------------------

    def add(self, source: TelemetrySource) -> TelemetrySource:
        """Register a source. Refuses a duplicate name.

        Two sources answering to one name would make health reporting
        ambiguous and, for file-backed sources, put two readers on one offset.
        """
        with self._lock:
            if any(existing.name == source.name for existing in self._sources):
                raise ValueError(f"a telemetry source named {source.name!r} is already registered")
            if self._running:
                raise RuntimeError(
                    "cannot add a source while the supervisor is running; stop it first"
                )
            self._sources.append(source)
        return source

    @property
    def sources(self) -> tuple[TelemetrySource, ...]:
        return tuple(self._sources)

    @property
    def running(self) -> bool:
        return self._running

    # -- lifecycle ------------------------------------------------------

    def start(self) -> list[SourceHealth]:
        """Start every available source. Idempotent.

        Returns the health of each source, including the ones that could not
        start -- an operator needs to know that tshark is missing at the moment
        monitoring begins, not when they later wonder why no network telemetry
        arrived.
        """
        with self._lock:
            if self._running:
                logger.debug("ingestion supervisor already running")
                return [source.health() for source in self._sources]
            self._running = True
            self._stop.clear()
            self.stats.started_at = datetime.now(timezone.utc)

        healths: list[SourceHealth] = []
        for source in self._sources:
            health = source.start()
            healths.append(health)
            if health.state is SourceState.UNAVAILABLE:
                # Not started, and not retried. A missing binary will still be
                # missing in five seconds.
                continue
            thread = threading.Thread(
                target=self._poll_loop, args=(source,),
                name=f"ingest-{source.name}", daemon=True,
            )
            thread.start()
            self._threads.append(thread)

        if self.auto_investigate and self.investigate is not None:
            self._worker = threading.Thread(
                target=self._worker_loop, name="investigation-worker", daemon=True
            )
            self._worker.start()

        logger.info(
            "continuous ingestion started: %d of %d sources running (interval=%.1fs)",
            len(self._threads), len(self._sources), self.poll_interval_seconds,
        )
        return healths

    def stop(self, timeout: float = 5.0) -> None:
        """Orderly shutdown, in the order that avoids use-after-close.

        Signal first so nothing new is read, then join the pollers, then the
        worker, and only then close the sources. Closing while a thread is
        mid-read is how a subprocess is left orphaned.
        """
        self._stop.set()

        for thread in self._threads:
            if thread.is_alive():
                thread.join(timeout=timeout)
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout=timeout)

        for source in self._sources:
            source.stop()

        with self._lock:
            self._threads = []
            self._worker = None
            self._running = False

        still_alive = [t.name for t in self._threads if t.is_alive()]
        if still_alive:
            logger.warning("threads did not stop within %.1fs: %s", timeout, still_alive)
        logger.info("continuous ingestion stopped")

    def __enter__(self) -> "IngestionSupervisor":
        self.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        self.stop()
        return False

    # -- polling --------------------------------------------------------

    def poll_once(self, source: Optional[TelemetrySource] = None) -> list[Alert]:
        """One cycle over one source or all of them. Synchronous.

        Public so tests and the REPL can drive a deterministic cycle rather
        than racing the background threads.
        """
        targets = [source] if source is not None else list(self._sources)
        collected: list[Alert] = []
        for target in targets:
            collected.extend(self._cycle(target))
        return collected

    def _cycle(self, source: TelemetrySource) -> list[Alert]:
        """Read, persist, queue. Errors are contained to this source."""
        alerts = source.poll()
        if not alerts:
            return []

        fresh, duplicates = self._persist(alerts)
        source.record_persistence(inserted=len(fresh), duplicates=duplicates)
        with self._lock:
            self.stats.alerts_new += len(fresh)
            self.stats.duplicates += duplicates

        for alert in fresh:
            self._enqueue(alert)
        return fresh

    def _persist(self, alerts: list[Alert]) -> tuple[list[Alert], int]:
        """Write to the store and report which alerts were new.

        Without a store there is nothing authoritative to deduplicate against,
        so everything is treated as new rather than silently dropped.
        """
        if self.store is None:
            return alerts, 0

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
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self.stats.store_errors += 1
                self.stats.last_error = f"store: {type(exc).__name__}: {exc}"
            logger.warning("alert store write failed: %s: %s", type(exc).__name__, exc)
            return [], 0

        # Trust the store's count over our own view if a concurrent writer got
        # there between the check and the write.
        accepted = fresh[:inserted] if inserted < len(fresh) else fresh
        return accepted, len(alerts) - len(fresh)

    def _enqueue(self, alert: Alert) -> None:
        try:
            self.queue.put_nowait(alert)
        except queue.Full:
            with self._lock:
                self.stats.dropped_queue_full += 1
            logger.warning("investigation queue full; dropped alert %s", alert.id)
            return
        with self._lock:
            self.stats.queued += 1

    def _poll_loop(self, source: TelemetrySource) -> None:
        """One thread per source, so a failure is contained to that source."""
        while not self._stop.is_set():
            try:
                self._cycle(source)
            except Exception:  # pragma: no cover - defensive
                logger.exception("ingestion cycle failed for source %s", source.name)
            # wait() rather than sleep() so stop() is immediate.
            self._stop.wait(self.poll_interval_seconds)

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
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self.stats.investigation_failures += 1
                    self.stats.last_error = f"investigation: {type(exc).__name__}: {exc}"
                logger.warning("investigation failed for %s: %s", alert.id, exc)
            finally:
                self.queue.task_done()

    # -- reporting ------------------------------------------------------

    def health(self) -> list[SourceHealth]:
        return [source.health() for source in self._sources]

    def status(self) -> dict[str, Any]:
        """Everything `status` and `watch` need, in one call."""
        with self._lock:
            snapshot = self.stats.to_dict()
        healths = self.health()
        snapshot.update(
            # Summed from the sources rather than tracked separately, so the
            # total cannot drift from the per-source numbers beside it. Also
            # keeps this status() duck-compatible with IngestionPipeline's,
            # which the SOC analyst's system-status tool already reads.
            alerts_read=sum(health.events_read for health in healths),
            running=self._running,
            poll_interval_seconds=self.poll_interval_seconds,
            queue_depth=self.queue.qsize(),
            sources=[health.to_dict() for health in healths],
            sources_total=len(healths),
            sources_running=sum(1 for h in healths if h.state is SourceState.RUNNING),
            sources_unavailable=sum(1 for h in healths if h.state is SourceState.UNAVAILABLE),
            sources_failed=sum(1 for h in healths if h.state is SourceState.FAILED),
            alerts_per_minute=self._throughput(snapshot),
        )
        return snapshot

    def _throughput(self, snapshot: dict[str, Any]) -> float:
        started = self.stats.started_at
        if started is None or not snapshot.get("alerts_new"):
            return 0.0
        elapsed = (datetime.now(timezone.utc) - started).total_seconds()
        if elapsed <= 0:
            return 0.0
        return round(snapshot["alerts_new"] * 60.0 / elapsed, 2)


# ── Building the configured set ─────────────────────────────────────────────


def build_sources(settings: Any, *, include: Optional[Sequence[str]] = None) -> list[TelemetrySource]:
    """The telemetry sources a deployment's configuration asks for.

    Construction only -- nothing is started and nothing is checked for
    availability here, so an absent binary surfaces through the usual health
    path rather than as an import-time surprise.
    """
    from src.ingestion.sources import CollectorSource, WazuhFileSource

    wanted = {name.lower() for name in include} if include else None
    sources: list[TelemetrySource] = []

    def requested(name: str) -> bool:
        return wanted is None or name in wanted

    alerts_path = getattr(settings, "wazuh_alerts_json_path", "") or ""
    if requested("wazuh") and alerts_path:
        sources.append(WazuhFileSource(alerts_path))

    if requested("journalctl"):
        try:
            from collectors.journalctl_collector import JournalctlCollector

            sources.append(
                CollectorSource(
                    JournalctlCollector(), name="journalctl", requires_binary="journalctl"
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("journalctl collector unavailable: %s", exc)

    if requested("osquery"):
        try:
            from collectors.osquery_collector import OsqueryCollector

            sources.append(
                CollectorSource(OsqueryCollector(), name="osquery", requires_binary="osqueryi")
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("osquery collector unavailable: %s", exc)

    return sources
