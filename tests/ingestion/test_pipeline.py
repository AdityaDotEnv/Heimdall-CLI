"""Continuous ingestion pipeline (issue #105).

    Wazuh -> AlertFileReader -> dedup -> investigation queue

Covers incremental reads, duplicate handling, queue behaviour under pressure,
and that nothing in the intake path can block the REPL or lose telemetry
silently.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import pytest

from src.ingestion.pipeline import IngestionPipeline
from src.models.alert import Alert, Severity

UTC = timezone.utc


def make_alert(alert_id: str) -> Alert:
    return Alert(
        id=alert_id,
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="SSH brute force",
        agent_name="web-01",
    )


class FakeReader:
    """Yields one batch per poll, mimicking an incremental tail."""

    def __init__(self, batches: list[list[Alert]] | None = None) -> None:
        self.batches = list(batches or [])
        self.calls = 0

    def read_new_alerts(self) -> list[Alert]:
        self.calls += 1
        return self.batches.pop(0) if self.batches else []


class ExplodingReader:
    def __init__(self, exc: Exception | None = None) -> None:
        self.calls = 0
        self.exc = exc or OSError("alerts.json vanished")

    def read_new_alerts(self):
        self.calls += 1
        raise self.exc


class FakeStore:
    """Stands in for AlertStore: first write of an id wins."""

    def __init__(self) -> None:
        self.rows: dict[str, Alert] = {}
        self.writes = 0

    def get(self, alert_id: str):
        return self.rows.get(alert_id)

    def save_all(self, alerts: list[Alert]) -> int:
        self.writes += 1
        inserted = 0
        for alert in alerts:
            if alert.id not in self.rows:
                self.rows[alert.id] = alert
                inserted += 1
        return inserted

    def count(self) -> int:
        return len(self.rows)


# --------------------------------------------------------------------------- #
# Incremental ingestion                                                        #
# --------------------------------------------------------------------------- #


def test_new_alerts_are_read_and_queued():
    reader = FakeReader([[make_alert("a1"), make_alert("a2")]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())

    queued = pipeline.poll_once()

    assert [a.id for a in queued] == ["a1", "a2"]
    assert pipeline.queue.qsize() == 2
    assert pipeline.stats.alerts_new == 2


def test_an_empty_poll_queues_nothing():
    pipeline = IngestionPipeline(reader=FakeReader([[]]), store=FakeStore())
    assert pipeline.poll_once() == []
    assert pipeline.queue.qsize() == 0


def test_alerts_are_not_reprocessed_across_polls():
    """Incremental, not repeated: the reader only ever yields what is new."""
    reader = FakeReader([[make_alert("a1")], [make_alert("a2")], []])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())

    assert [a.id for a in pipeline.poll_once()] == ["a1"]
    assert [a.id for a in pipeline.poll_once()] == ["a2"]
    assert pipeline.poll_once() == []
    assert pipeline.stats.alerts_new == 2
    assert pipeline.stats.duplicates == 0


# --------------------------------------------------------------------------- #
# Deduplication                                                                #
# --------------------------------------------------------------------------- #


def test_an_alert_seen_in_an_earlier_poll_is_not_queued_again():
    reader = FakeReader([[make_alert("a1")], [make_alert("a1")]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())

    pipeline.poll_once()
    second = pipeline.poll_once()

    assert second == []
    assert pipeline.queue.qsize() == 1
    assert pipeline.stats.duplicates == 1


def test_duplicates_inside_one_batch_are_collapsed():
    reader = FakeReader([[make_alert("a1"), make_alert("a1"), make_alert("a2")]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())

    queued = pipeline.poll_once()

    assert [a.id for a in queued] == ["a1", "a2"]
    assert pipeline.stats.duplicates == 1


def test_a_duplicate_in_the_middle_of_a_batch_does_not_misidentify_the_new_ones():
    """`save_all` returns a count, not which rows survived.

    Treating "N inserted" as "the last N alerts" silently queues the wrong
    alerts whenever a duplicate sits anywhere but the front of the batch.
    """
    store = FakeStore()
    store.save_all([make_alert("dup")])

    reader = FakeReader([[make_alert("first"), make_alert("dup"), make_alert("last")]])
    pipeline = IngestionPipeline(reader=reader, store=store)

    queued = pipeline.poll_once()

    assert [a.id for a in queued] == ["first", "last"]
    assert pipeline.stats.duplicates == 1


def test_without_a_store_every_alert_is_treated_as_new():
    """Nothing authoritative to dedup against -- better to re-investigate
    than to silently drop telemetry."""
    reader = FakeReader([[make_alert("a1"), make_alert("a1")]])
    pipeline = IngestionPipeline(reader=reader, store=None)

    assert len(pipeline.poll_once()) == 2


# --------------------------------------------------------------------------- #
# Failure handling                                                             #
# --------------------------------------------------------------------------- #


def test_a_read_failure_is_recorded_and_polling_continues():
    reader = ExplodingReader()
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())

    assert pipeline.poll_once() == []
    assert pipeline.stats.poll_errors == 1
    assert "OSError" in pipeline.stats.last_error

    # The next cycle still runs; a bad read must not kill the thread.
    assert pipeline.poll_once() == []
    assert reader.calls == 2
    assert pipeline.stats.poll_errors == 2


def test_a_store_failure_does_not_queue_unpersisted_alerts():
    class BrokenStore(FakeStore):
        def save_all(self, alerts):
            raise RuntimeError("database is locked")

    pipeline = IngestionPipeline(reader=FakeReader([[make_alert("a1")]]), store=BrokenStore())

    assert pipeline.poll_once() == []
    assert pipeline.queue.qsize() == 0
    assert "database is locked" in pipeline.stats.last_error


def test_a_full_queue_drops_visibly_rather_than_blocking():
    """Back-pressure must never block the poll thread or hide the loss."""
    reader = FakeReader([[make_alert(f"a{i}") for i in range(5)]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore(), queue_maxsize=2)

    pipeline.poll_once()

    assert pipeline.queue.qsize() == 2
    assert pipeline.stats.dropped_queue_full == 3
    assert pipeline.status()["dropped_queue_full"] == 3


# --------------------------------------------------------------------------- #
# Threading and lifecycle                                                      #
# --------------------------------------------------------------------------- #


def test_polling_runs_in_the_background_and_stops_cleanly():
    reader = FakeReader([[make_alert("a1")]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore(), poll_interval_seconds=0.05)

    pipeline.start()
    try:
        deadline = time.time() + 3.0
        while pipeline.stats.alerts_new < 1 and time.time() < deadline:
            time.sleep(0.02)
        assert pipeline.running is True
        assert pipeline.stats.alerts_new == 1
    finally:
        pipeline.stop(timeout=3.0)

    assert pipeline.running is False


def test_queued_alerts_are_investigated_without_blocking_the_caller():
    """The REPL thread must stay responsive while investigations run."""
    investigated: list[str] = []
    done = threading.Event()

    def investigate(alert: Alert) -> None:
        time.sleep(0.05)  # a real investigation is slow
        investigated.append(alert.id)
        done.set()

    pipeline = IngestionPipeline(
        reader=FakeReader([[make_alert("a1")]]),
        store=FakeStore(),
        poll_interval_seconds=0.05,
        investigate=investigate,
    )
    pipeline.start()
    try:
        # start() returns immediately -- it does not wait for the investigation.
        assert done.wait(timeout=5.0), "queued alert was never investigated"
    finally:
        pipeline.stop(timeout=3.0)

    assert investigated == ["a1"]
    assert pipeline.stats.investigated == 1


def test_a_failing_investigation_is_counted_and_the_worker_survives():
    calls: list[str] = []

    def investigate(alert: Alert) -> None:
        calls.append(alert.id)
        raise RuntimeError("graph exploded")

    pipeline = IngestionPipeline(
        reader=FakeReader([[make_alert("a1"), make_alert("a2")]]),
        store=FakeStore(),
        poll_interval_seconds=0.05,
        investigate=investigate,
    )
    pipeline.start()
    try:
        deadline = time.time() + 5.0
        while len(calls) < 2 and time.time() < deadline:
            time.sleep(0.02)
    finally:
        pipeline.stop(timeout=3.0)

    assert calls == ["a1", "a2"], "worker died on the first failure"
    assert pipeline.stats.investigation_failures == 2
    assert pipeline.stats.investigated == 0


def test_start_is_idempotent():
    pipeline = IngestionPipeline(reader=FakeReader(), store=FakeStore(), poll_interval_seconds=0.05)
    pipeline.start()
    first = pipeline._poll_thread
    try:
        pipeline.start()
        assert pipeline._poll_thread is first, "a second thread was started"
    finally:
        pipeline.stop(timeout=3.0)


def test_a_non_positive_interval_is_rejected():
    with pytest.raises(ValueError, match="must be positive"):
        IngestionPipeline(reader=FakeReader(), poll_interval_seconds=0)


# --------------------------------------------------------------------------- #
# status                                                                       #
# --------------------------------------------------------------------------- #


def test_status_reports_throughput_and_queue_state():
    reader = FakeReader([[make_alert("a1"), make_alert("a2")]])
    pipeline = IngestionPipeline(reader=reader, store=FakeStore())
    pipeline.poll_once()

    status = pipeline.status()

    for key in (
        "running",
        "polls",
        "alerts_read",
        "alerts_new",
        "duplicates",
        "queue_depth",
        "investigated",
        "alerts_per_minute",
        "poll_interval_seconds",
    ):
        assert key in status, f"status is missing {key}"

    assert status["polls"] == 1
    assert status["alerts_read"] == 2
    assert status["queue_depth"] == 2
    assert status["running"] is False


def test_throughput_is_zero_before_anything_is_ingested():
    pipeline = IngestionPipeline(reader=FakeReader(), store=FakeStore())
    assert pipeline.status()["alerts_per_minute"] == 0.0
