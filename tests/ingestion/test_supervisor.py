"""The ingestion supervisor (issue #155, QoL#4).

The acceptance criteria are mostly about isolation and shutdown: multiple
sources running concurrently, a failed source not terminating unrelated ones,
`quit` shutting everything down, and no orphaned threads. Those are the tests
here.

Deterministic where possible: `poll_once()` drives a cycle synchronously so a
test asserts behaviour rather than racing a background thread. The genuinely
concurrent properties use the real threads and bounded waits.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import pytest

from src.ingestion.sources import SourceState, TelemetrySource
from src.ingestion.supervisor import IngestionSupervisor, build_sources
from src.models.alert import Alert, Severity
from src.wazuh.storage import AlertStore

WHEN = datetime(2026, 3, 1, 10, 0, tzinfo=timezone.utc)


def make_alert(index: int, source: str = "test") -> Alert:
    return Alert(
        id=f"{source}-{index:04d}", ts=WHEN, severity=Severity.LOW,
        rule_description=f"event {index}", source=source,
    )


class Scripted(TelemetrySource):
    """Returns a fixed batch each poll, or raises."""

    def __init__(self, name: str, *, batch=None, raises=None, available=True):
        self.name = name
        super().__init__()
        self._batch = batch if batch is not None else []
        self._raises = raises
        self._available = available
        self.polls = 0
        self.closed = 0

    def check_available(self):
        return self._available, "ok" if self._available else "prerequisite missing"

    def close(self):
        self.closed += 1

    def read(self):
        self.polls += 1
        if self._raises is not None:
            raise self._raises
        return list(self._batch)


class Counting(TelemetrySource):
    """Emits a new unique alert every poll."""

    def __init__(self, name: str):
        self.name = name
        super().__init__()
        self.emitted = 0

    def check_available(self):
        return True, "ok"

    def read(self):
        self.emitted += 1
        return [make_alert(self.emitted, self.name)]


@pytest.fixture
def store(tmp_path) -> AlertStore:
    return AlertStore(dsn=f"sqlite:///{tmp_path / 'alerts.db'}")


# ── Composition ─────────────────────────────────────────────────────────────


def test_sources_can_be_added(store):
    supervisor = IngestionSupervisor(store, auto_investigate=False)
    supervisor.add(Scripted("a"))
    supervisor.add(Scripted("b"))
    assert [s.name for s in supervisor.sources] == ["a", "b"]


def test_a_duplicate_source_name_is_refused(store):
    """Two readers on one name would compete for the same file offset."""
    supervisor = IngestionSupervisor(store, auto_investigate=False)
    supervisor.add(Scripted("wazuh"))
    with pytest.raises(ValueError, match="already registered"):
        supervisor.add(Scripted("wazuh"))


def test_a_source_cannot_be_added_while_running(store):
    supervisor = IngestionSupervisor(
        store, sources=[Scripted("a")], poll_interval_seconds=0.05, auto_investigate=False
    )
    supervisor.start()
    try:
        with pytest.raises(RuntimeError, match="while the supervisor is running"):
            supervisor.add(Scripted("b"))
    finally:
        supervisor.stop(timeout=2)


def test_a_non_positive_interval_is_refused(store):
    with pytest.raises(ValueError, match="must be positive"):
        IngestionSupervisor(store, poll_interval_seconds=0)


# ── Persistence and deduplication ───────────────────────────────────────────


def test_polling_persists_new_alerts(store):
    supervisor = IngestionSupervisor(
        store, sources=[Scripted("a", batch=[make_alert(1), make_alert(2)])],
        auto_investigate=False,
    )
    new = supervisor.poll_once()
    assert len(new) == 2
    assert store.count() == 2


def test_the_same_alert_twice_is_a_duplicate_not_a_second_row(store):
    """The store's uniqueness constraint is the only authority on this."""
    source = Scripted("a", batch=[make_alert(1)])
    supervisor = IngestionSupervisor(store, sources=[source], auto_investigate=False)
    assert len(supervisor.poll_once()) == 1
    assert len(supervisor.poll_once()) == 0
    assert store.count() == 1
    assert supervisor.status()["duplicates"] == 1


def test_duplicates_within_one_batch_are_collapsed(store):
    repeated = [make_alert(1), make_alert(1), make_alert(2)]
    supervisor = IngestionSupervisor(
        store, sources=[Scripted("a", batch=repeated)], auto_investigate=False
    )
    assert len(supervisor.poll_once()) == 2
    assert store.count() == 2


def test_the_source_is_told_what_the_store_accepted(store):
    source = Scripted("a", batch=[make_alert(1)])
    supervisor = IngestionSupervisor(store, sources=[source], auto_investigate=False)
    supervisor.poll_once()
    supervisor.poll_once()
    health = source.health()
    assert health.alerts_new == 1
    assert health.duplicates == 1


def test_without_a_store_everything_is_treated_as_new():
    """Nothing authoritative to deduplicate against, so nothing is dropped."""
    supervisor = IngestionSupervisor(
        None, sources=[Scripted("a", batch=[make_alert(1)])], auto_investigate=False
    )
    assert len(supervisor.poll_once()) == 1
    assert len(supervisor.poll_once()) == 1


def test_a_store_failure_is_recorded_and_does_not_raise(store):
    class Broken:
        def get(self, _id):
            raise RuntimeError("connection refused")

        def save_all(self, alerts):
            raise RuntimeError("connection refused")

    supervisor = IngestionSupervisor(
        Broken(), sources=[Scripted("a", batch=[make_alert(1)])], auto_investigate=False
    )
    assert supervisor.poll_once() == []
    status = supervisor.status()
    assert status["store_errors"] == 1
    assert "connection refused" in status["last_error"]


# ── Isolation: the acceptance criterion that matters ────────────────────────


def test_a_failing_source_does_not_stop_the_others(store):
    """Acceptance criterion: a failed source does not terminate unrelated sources."""
    good = Counting("good")
    bad = Scripted("bad", raises=RuntimeError("exploded"))
    supervisor = IngestionSupervisor(
        store, sources=[good, bad], poll_interval_seconds=0.05, auto_investigate=False
    )
    supervisor.start()
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and store.count() < 3:
            time.sleep(0.05)
        # Captured before stopping: stop() legitimately moves every source to
        # STOPPED, which would mask what the states were while running.
        good_health = good.health()
        bad_health = bad.health()
    finally:
        supervisor.stop(timeout=2)

    assert store.count() >= 3, "the healthy source must have kept delivering"
    assert good_health.state is SourceState.RUNNING
    assert good_health.errors == 0
    assert bad_health.errors > 0
    assert bad_health.state is SourceState.FAILED


def test_an_unavailable_source_is_never_polled_and_is_reported(store):
    """Acceptance criterion: missing external tools are reported as unavailable."""
    absent = Scripted("tshark", available=False)
    supervisor = IngestionSupervisor(
        store, sources=[Counting("good"), absent],
        poll_interval_seconds=0.05, auto_investigate=False,
    )
    healths = supervisor.start()
    try:
        time.sleep(0.3)
    finally:
        supervisor.stop(timeout=2)

    states = {h.name: h.state for h in healths}
    assert states["tshark"] is SourceState.UNAVAILABLE
    assert absent.polls == 0
    assert "prerequisite missing" in absent.health().detail


def test_multiple_sources_run_concurrently(store):
    """Acceptance criterion: multiple telemetry sources can run concurrently."""
    sources = [Counting(f"s{i}") for i in range(3)]
    supervisor = IngestionSupervisor(
        store, sources=sources, poll_interval_seconds=0.05, auto_investigate=False
    )
    supervisor.start()
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not all(s.emitted >= 2 for s in sources):
            time.sleep(0.05)
    finally:
        supervisor.stop(timeout=2)

    assert all(s.emitted >= 2 for s in sources), "every source must have polled"
    assert {a.source for a in store.page(limit=50).alerts} == {"s0", "s1", "s2"}


def test_each_source_gets_its_own_thread(store):
    sources = [Counting(f"s{i}") for i in range(3)]
    supervisor = IngestionSupervisor(
        store, sources=sources, poll_interval_seconds=0.5, auto_investigate=False
    )
    supervisor.start()
    try:
        names = {t.name for t in threading.enumerate()}
        for source in sources:
            assert f"ingest-{source.name}" in names
    finally:
        supervisor.stop(timeout=2)


# ── Lifecycle ───────────────────────────────────────────────────────────────


def test_starting_twice_does_not_start_twice(store):
    """Two poll threads on one source means duplicate reads."""
    supervisor = IngestionSupervisor(
        store, sources=[Counting("a")], poll_interval_seconds=0.5, auto_investigate=False
    )
    supervisor.start()
    try:
        before = len([t for t in threading.enumerate() if t.name.startswith("ingest-")])
        supervisor.start()
        after = len([t for t in threading.enumerate() if t.name.startswith("ingest-")])
        assert after == before
    finally:
        supervisor.stop(timeout=2)


def test_stop_closes_every_source_and_leaves_no_threads(store):
    """Acceptance criterion: quit shuts down, and no orphaned processes remain."""
    sources = [Scripted(f"s{i}") for i in range(3)]
    supervisor = IngestionSupervisor(
        store, sources=sources, poll_interval_seconds=0.05, auto_investigate=False
    )
    supervisor.start()
    time.sleep(0.2)
    supervisor.stop(timeout=3)

    assert supervisor.running is False
    assert all(source.closed >= 1 for source in sources), "every source must be closed"
    lingering = [t.name for t in threading.enumerate() if t.name.startswith("ingest-")]
    assert lingering == [], f"threads left running: {lingering}"


def test_stop_is_safe_when_never_started(store):
    IngestionSupervisor(store, sources=[Scripted("a")], auto_investigate=False).stop()


def test_it_works_as_a_context_manager(store):
    sources = [Counting("a")]
    with IngestionSupervisor(
        store, sources=sources, poll_interval_seconds=0.05, auto_investigate=False
    ) as supervisor:
        assert supervisor.running is True
        time.sleep(0.2)
    assert supervisor.running is False
    assert sources[0].health().state is SourceState.STOPPED


def test_sources_are_closed_after_the_threads_stop(store):
    """Closing a handle a thread is still reading is how one gets orphaned."""
    order: list[str] = []

    class Ordered(Counting):
        def read(self):
            order.append("read")
            return super().read()

        def close(self):
            order.append("close")

    supervisor = IngestionSupervisor(
        store, sources=[Ordered("a")], poll_interval_seconds=0.05, auto_investigate=False
    )
    supervisor.start()
    time.sleep(0.2)
    supervisor.stop(timeout=2)

    assert order.count("close") == 1
    assert order[-1] == "close", "close must come after the last read"


# ── Investigation worker ────────────────────────────────────────────────────


def test_new_alerts_reach_the_investigator_automatically(store):
    """Acceptance criterion: new events appear without a manual query."""
    seen: list[str] = []
    supervisor = IngestionSupervisor(
        store, sources=[Counting("a")], poll_interval_seconds=0.05,
        investigate=lambda alert: seen.append(alert.id),
    )
    supervisor.start()
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and len(seen) < 2:
            time.sleep(0.05)
    finally:
        supervisor.stop(timeout=2)
    assert len(seen) >= 2


def test_an_investigation_failure_does_not_stop_ingestion(store):
    def explode(alert):
        raise RuntimeError("investigation broke")

    supervisor = IngestionSupervisor(
        store, sources=[Counting("a")], poll_interval_seconds=0.05, investigate=explode
    )
    supervisor.start()
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and store.count() < 3:
            time.sleep(0.05)
    finally:
        supervisor.stop(timeout=2)

    status = supervisor.status()
    assert store.count() >= 3, "ingestion must continue"
    assert status["investigation_failures"] > 0


def test_a_full_queue_drops_visibly_rather_than_blocking(store):
    supervisor = IngestionSupervisor(
        store, sources=[Scripted("a", batch=[make_alert(i) for i in range(10)])],
        queue_maxsize=3, auto_investigate=False,
    )
    supervisor.poll_once()
    status = supervisor.status()
    assert status["dropped_queue_full"] == 7
    assert status["queued"] == 3


# ── Reporting ───────────────────────────────────────────────────────────────


def test_status_reports_per_source_health(store):
    supervisor = IngestionSupervisor(
        store, sources=[Counting("a"), Scripted("b", available=False)],
        auto_investigate=False,
    )
    supervisor.start()
    try:
        status = supervisor.status()
    finally:
        supervisor.stop(timeout=2)

    assert status["sources_total"] == 2
    assert status["sources_unavailable"] == 1
    assert {s["name"] for s in status["sources"]} == {"a", "b"}


def test_status_is_duck_compatible_with_the_old_pipeline(store):
    """The SOC analyst's system-status tool already reads these keys."""
    supervisor = IngestionSupervisor(store, sources=[Counting("a")], auto_investigate=False)
    supervisor.poll_once()
    status = supervisor.status()
    for key in (
        "running", "alerts_read", "alerts_new", "duplicates",
        "queue_depth", "investigated", "alerts_per_minute",
    ):
        assert key in status, f"missing {key}"


def test_alerts_read_matches_the_sum_of_the_sources(store):
    supervisor = IngestionSupervisor(
        store, sources=[Counting("a"), Counting("b")], auto_investigate=False
    )
    supervisor.poll_once()
    status = supervisor.status()
    assert status["alerts_read"] == sum(s["events_read"] for s in status["sources"])


def test_status_serialises(store):
    import json

    supervisor = IngestionSupervisor(store, sources=[Counting("a")], auto_investigate=False)
    supervisor.poll_once()
    json.loads(json.dumps(supervisor.status(), default=str))


def test_poll_once_can_target_a_single_source(store):
    a, b = Counting("a"), Counting("b")
    supervisor = IngestionSupervisor(store, sources=[a, b], auto_investigate=False)
    supervisor.poll_once(a)
    assert a.emitted == 1
    assert b.emitted == 0


# ── Building from configuration ─────────────────────────────────────────────


def test_build_sources_includes_wazuh_when_a_path_is_configured(tmp_path):
    alerts = tmp_path / "alerts.json"
    alerts.write_text("", encoding="utf-8")

    class Settings:
        wazuh_alerts_json_path = str(alerts)

    names = [s.name for s in build_sources(Settings())]
    assert "wazuh" in names


def test_build_sources_omits_wazuh_without_a_path():
    class Settings:
        wazuh_alerts_json_path = ""

    assert "wazuh" not in [s.name for s in build_sources(Settings())]


def test_build_sources_can_be_restricted(tmp_path):
    alerts = tmp_path / "alerts.json"
    alerts.write_text("", encoding="utf-8")

    class Settings:
        wazuh_alerts_json_path = str(alerts)

    names = [s.name for s in build_sources(Settings(), include=["wazuh"])]
    assert names == ["wazuh"]


def test_build_sources_does_not_start_or_check_anything(tmp_path):
    """Construction only: an absent binary surfaces through health, later."""
    class Settings:
        wazuh_alerts_json_path = str(tmp_path / "does-not-exist.json")

    for source in build_sources(Settings()):
        assert source.started is False
        assert source.health().state is SourceState.STOPPED
