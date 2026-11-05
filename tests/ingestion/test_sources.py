"""Telemetry source adapters (issue #155, QoL#4).

What the issue requires of every adapter: start, stop, health, normalisation,
error reporting, duplicate handling, and a last-successful-ingestion timestamp.

The cases that matter most are the unglamorous ones -- a missing binary, a
source that throws on every cycle, a handle that must be released -- because
those are the states a real deployment spends its time in.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.ingestion.sources import (
    FAILURE_THRESHOLD,
    CollectorSource,
    ReplaySource,
    SourceState,
    TelemetrySource,
    WazuhFileSource,
    log_event_to_alert,
)
from src.models.alert import Alert, Severity

WHEN = datetime(2026, 3, 1, 10, 0, tzinfo=timezone.utc)


def make_alert(index: int, source: str = "test") -> Alert:
    return Alert(
        id=f"{source}-{index:04d}", ts=WHEN, severity=Severity.LOW,
        rule_description=f"event {index}", source=source,
    )


class Fake(TelemetrySource):
    """A source whose behaviour each test dictates."""

    name = "fake"

    def __init__(self, *, available=True, reason="ok", batches=None, raises=None):
        super().__init__()
        self._available = available
        self._reason = reason
        self._batches = list(batches or [])
        self._raises = raises
        self.opened = 0
        self.closed = 0

    def check_available(self):
        return self._available, self._reason

    def open(self):
        self.opened += 1

    def close(self):
        self.closed += 1

    def read(self):
        if self._raises is not None:
            raise self._raises
        return self._batches.pop(0) if self._batches else []


# ── Lifecycle ───────────────────────────────────────────────────────────────


def test_a_source_starts_and_reports_running():
    source = Fake()
    health = source.start()
    assert health.state is SourceState.RUNNING
    assert source.started is True
    assert source.opened == 1


def test_an_unavailable_source_is_not_opened():
    """A missing binary must not be a crash, and must not be started."""
    source = Fake(available=False, reason="tshark is not installed")
    health = source.start()
    assert health.state is SourceState.UNAVAILABLE
    assert "tshark is not installed" in health.detail
    assert source.opened == 0
    assert source.started is False


def test_an_unavailable_source_polls_to_nothing():
    source = Fake(available=False, reason="no")
    source.start()
    assert source.poll() == []


def test_a_source_that_fails_to_open_is_unavailable_with_the_reason():
    class WontOpen(Fake):
        def open(self):
            raise OSError("permission denied")

    health = WontOpen().start()
    assert health.state is SourceState.UNAVAILABLE
    assert "permission denied" in health.detail


def test_stopping_closes_the_source():
    source = Fake()
    source.start()
    source.stop()
    assert source.closed == 1
    assert source.health().state is SourceState.STOPPED


def test_stopping_twice_is_safe():
    source = Fake()
    source.start()
    source.stop()
    source.stop()
    assert source.closed == 2, "close must be callable repeatedly"


def test_a_close_that_raises_does_not_propagate():
    class BadClose(Fake):
        def close(self):
            raise OSError("handle already gone")

    source = BadClose()
    source.start()
    source.stop()  # must not raise
    assert source.health().state is SourceState.STOPPED


def test_stopping_an_unavailable_source_keeps_it_unavailable():
    source = Fake(available=False, reason="absent")
    source.start()
    source.stop()
    assert source.health().state is SourceState.UNAVAILABLE


# ── Health ──────────────────────────────────────────────────────────────────


def test_polling_counts_events_and_records_success():
    source = Fake(batches=[[make_alert(1), make_alert(2)]])
    source.start()
    assert len(source.poll()) == 2
    health = source.health()
    assert health.polls == 1
    assert health.events_read == 2
    assert health.last_success_at is not None


def test_an_empty_poll_is_not_a_success_and_not_an_error():
    """"Running" and "delivering" are different states."""
    source = Fake()
    source.start()
    assert source.poll() == []
    health = source.health()
    assert health.polls == 1
    assert health.errors == 0
    assert health.last_success_at is None, "nothing was delivered"
    assert health.last_poll_at is not None


def test_an_error_is_recorded_and_never_raised():
    source = Fake(raises=RuntimeError("source exploded"))
    source.start()
    assert source.poll() == []
    health = source.health()
    assert health.errors == 1
    assert "source exploded" in health.last_error


def test_repeated_errors_mark_the_source_failed_but_keep_polling_it():
    source = Fake(raises=RuntimeError("down"))
    source.start()
    for _ in range(FAILURE_THRESHOLD):
        source.poll()
    health = source.health()
    assert health.state is SourceState.FAILED
    assert health.healthy is False
    source.poll()
    assert source.health().polls == FAILURE_THRESHOLD + 1, "a failed source keeps being polled"


def test_a_source_recovers_from_failed():
    """A transient outage should resolve itself."""
    source = Fake(raises=RuntimeError("down"))
    source.start()
    for _ in range(FAILURE_THRESHOLD):
        source.poll()
    assert source.health().state is SourceState.FAILED

    source._raises = None
    source._batches = [[make_alert(1)]]
    source.poll()
    health = source.health()
    assert health.state is SourceState.RUNNING
    assert health.consecutive_errors == 0


def test_persistence_counts_come_from_the_store_not_the_source():
    source = Fake()
    source.record_persistence(inserted=3, duplicates=2)
    health = source.health()
    assert health.alerts_new == 3
    assert health.duplicates == 2


def test_health_is_a_snapshot_not_a_live_reference():
    source = Fake(batches=[[make_alert(1)]])
    source.start()
    before = source.health()
    source.poll()
    assert before.polls == 0, "a captured snapshot must not change underneath the caller"


def test_health_serialises():
    source = Fake()
    source.start()
    payload = source.health().to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["state"] == "running"


# ── Wazuh file source ───────────────────────────────────────────────────────


def test_wazuh_source_reports_a_missing_file(tmp_path):
    source = WazuhFileSource(str(tmp_path / "nope.json"))
    available, reason = source.check_available()
    assert available is False
    assert "does not exist" in reason


def test_wazuh_source_reports_an_unconfigured_path():
    available, reason = WazuhFileSource("").check_available()
    assert available is False
    assert "no alerts file configured" in reason


def test_wazuh_source_rejects_a_directory(tmp_path):
    available, reason = WazuhFileSource(str(tmp_path)).check_available()
    assert available is False
    assert "not a file" in reason


def test_wazuh_source_reads_through_the_supplied_reader():
    class Reader:
        def __init__(self):
            self.calls = 0

        def read_new_alerts(self):
            self.calls += 1
            return [make_alert(self.calls, "wazuh")]

    reader = Reader()
    source = WazuhFileSource("ignored", reader=reader)
    assert source.start().state is SourceState.RUNNING
    assert len(source.poll()) == 1
    assert reader.calls == 1


def test_wazuh_source_names_itself_wazuh():
    assert WazuhFileSource("x").name == "wazuh"


# ── Replay source ───────────────────────────────────────────────────────────


@pytest.fixture
def replay_file(tmp_path):
    path = tmp_path / "replay.jsonl"
    lines = []
    for index in range(5):
        lines.append(json.dumps({
            "id": f"replay-{index}",
            "timestamp": WHEN.isoformat(),
            "rule": {"id": "5503", "level": 10, "description": f"replayed {index}"},
            "agent": {"id": "001", "name": "host-a"},
            "data": {"srcip": "198.51.100.5"},
        }))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_replay_reads_the_whole_file(replay_file):
    source = ReplaySource(str(replay_file))
    source.start()
    alerts = source.poll()
    assert len(alerts) == 5
    assert source.exhausted is True
    source.stop()


def test_replayed_alerts_are_labelled_as_replay(replay_file):
    """A replayed alert must never be mistaken for live telemetry."""
    source = ReplaySource(str(replay_file))
    source.start()
    alerts = source.poll()
    assert {a.source for a in alerts} == {"replay"}
    source.stop()


def test_replay_can_carry_a_custom_label(replay_file):
    source = ReplaySource(str(replay_file), source_label="replay-apt-2026")
    source.start()
    assert {a.source for a in source.poll()} == {"replay-apt-2026"}
    source.stop()


def test_replay_stops_delivering_once_exhausted(replay_file):
    source = ReplaySource(str(replay_file))
    source.start()
    source.poll()
    assert source.poll() == []
    source.stop()


def test_replay_skips_a_malformed_line_without_abandoning_the_file(tmp_path):
    path = tmp_path / "mixed.jsonl"
    good = json.dumps({
        "id": "ok-1", "timestamp": WHEN.isoformat(),
        "rule": {"id": "1", "level": 5, "description": "fine"},
        "agent": {"id": "001", "name": "h"},
    })
    path.write_text(f"{{not json\n{good}\n", encoding="utf-8")

    source = ReplaySource(str(path))
    source.start()
    alerts = source.poll()
    assert len(alerts) == 1
    source.stop()


def test_replay_reports_a_missing_file(tmp_path):
    available, reason = ReplaySource(str(tmp_path / "gone.jsonl")).check_available()
    assert available is False
    assert "does not exist" in reason


def test_replay_releases_the_handle(replay_file):
    source = ReplaySource(str(replay_file))
    source.start()
    source.poll()
    source.stop()
    assert source._handle is None


# ── Collector bridge and normalisation ──────────────────────────────────────


def test_collector_source_reports_a_missing_binary():
    class Collector:
        name = "journalctl"

        async def stream(self):
            yield None

    source = CollectorSource(Collector(), requires_binary="definitely-not-installed-xyz")
    available, reason = source.check_available()
    assert available is False
    assert "not installed or not on PATH" in reason


def test_collector_source_rejects_an_object_without_stream():
    class NotACollector:
        name = "broken"

    available, reason = CollectorSource(NotACollector()).check_available()
    assert available is False
    assert "no stream() method" in reason


def test_collector_source_drains_the_stream_into_alerts():
    from collectors.models import LogEvent, LogSource

    events = [
        LogEvent(
            source=LogSource.JOURNALCTL, host="host-a", timestamp=WHEN,
            event_type="syslog", message=f"line {i}", severity="err",
        )
        for i in range(3)
    ]

    class Collector:
        name = "journalctl"

        async def stream(self):
            for event in events:
                yield event

    source = CollectorSource(Collector(), name="journalctl")
    source.start()
    import time

    deadline = time.monotonic() + 3
    collected: list = []
    while time.monotonic() < deadline and len(collected) < 3:
        collected.extend(source.poll())
        time.sleep(0.05)
    source.stop()

    assert len(collected) == 3
    assert all(isinstance(a, Alert) for a in collected)
    assert {a.severity for a in collected} == {Severity.HIGH}, "err maps to high"


@pytest.mark.parametrize("priority,expected", [
    ("0", Severity.CRITICAL), ("2", Severity.CRITICAL), ("3", Severity.HIGH),
    ("4", Severity.MEDIUM), ("5", Severity.LOW), ("6", Severity.INFO),
    ("crit", Severity.CRITICAL), ("err", Severity.HIGH),
    ("warning", Severity.MEDIUM), ("info", Severity.INFO),
])
def test_journal_priority_maps_to_severity(priority, expected):
    from collectors.models import LogEvent, LogSource

    event = LogEvent(
        source=LogSource.JOURNALCTL, host="h", timestamp=WHEN,
        event_type="syslog", message="m", severity=priority,
    )
    assert log_event_to_alert(event).severity is expected


def test_an_unknown_priority_does_not_get_guessed_upward():
    """Guessing a log line is critical because the priority is unparseable
    would manufacture incidents out of noise."""
    from collectors.models import LogEvent, LogSource

    event = LogEvent(
        source=LogSource.JOURNALCTL, host="h", timestamp=WHEN,
        event_type="syslog", message="m", severity="nonsense",
    )
    assert log_event_to_alert(event).severity is Severity.INFO


def test_normalisation_does_not_read_the_message_for_severity():
    """Severity comes from the source's priority, never from the text."""
    from collectors.models import LogEvent, LogSource

    event = LogEvent(
        source=LogSource.JOURNALCTL, host="h", timestamp=WHEN, event_type="syslog",
        message="CRITICAL BREACH ATTACKER ROOT EXPLOIT", severity="info",
    )
    assert log_event_to_alert(event).severity is Severity.INFO


def test_normalisation_keeps_the_raw_line_and_host():
    from collectors.models import LogEvent, LogSource

    event = LogEvent(
        source=LogSource.JOURNALCTL, host="host-a", timestamp=WHEN,
        event_type="syslog", message="sshd: failed password", severity="err",
        raw={"PRIORITY": "3", "_PID": "2411"},
    )
    alert = log_event_to_alert(event)
    assert alert.agent_name == "host-a"
    assert alert.raw_log == "sshd: failed password"
    assert alert.full_log == {"PRIORITY": "3", "_PID": "2411"}
    assert alert.source == "journalctl"


def test_normalising_an_alert_passes_it_through():
    alert = make_alert(1)
    assert log_event_to_alert(alert) is alert


@pytest.mark.parametrize("value", [None, object()])
def test_normalising_something_unusable_returns_none(value):
    assert log_event_to_alert(value) is None


def test_a_very_long_message_is_truncated_in_the_description():
    from collectors.models import LogEvent, LogSource

    event = LogEvent(
        source=LogSource.JOURNALCTL, host="h", timestamp=WHEN,
        event_type="syslog", message="x" * 4000, severity="info",
    )
    alert = log_event_to_alert(event)
    assert len(alert.rule_description) <= 500
    assert alert.raw_log == "x" * 4000, "the full line is kept"
