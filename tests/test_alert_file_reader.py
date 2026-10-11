"""
Tests for AlertFileReader (src/wazuh/client.py).

Covers the (inode, offset) state-tracking logic that lets the reader:
  - pick up only new lines on each poll (incremental read)
  - survive Wazuh's periodic log rotation (inode change -> start over)
  - survive truncation/replacement (file shrinks -> start over)
  - skip a malformed/mid-write JSON line and pick it up cleanly next poll
  - persist state across separate reader instances (simulating separate
    process invocations, e.g. cron-style polling)

These tests use real files on disk (via tmp_path) rather than mocking
Path.stat()/open(), since the inode-rotation behavior is easiest to get
right — and easiest to accidentally break — when exercised against an
actual filesystem.
"""

from __future__ import annotations

import json
import os

import pytest

from src.wazuh.client import AlertFileReader


def _raw_alert(alert_id: str, level: int = 10, **overrides) -> dict:
    """Build a minimal-but-realistic raw Wazuh alerts.json line."""
    base = {
        "id": alert_id,
        "timestamp": "2026-07-17T10:15:00.123+0000",
        "rule": {
            "id": "5501",
            "level": level,
            "description": "Test rule description",
            "mitre": {"tactic": ["Initial Access"], "id": ["T1078"]},
        },
        "agent": {"id": "001", "name": "test-agent"},
        "data": {"srcip": "10.0.0.5", "dstip": "10.0.0.1"},
        "decoder": {"name": "json"},
        "location": "/var/log/test.log",
        "full_log": "raw log line",
    }
    base.update(overrides)
    return base


def _write_lines(path, lines: list[str]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")


def _append_lines(path, lines: list[str]) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")


@pytest.fixture
def alerts_path(tmp_path):
    return tmp_path / "alerts.json"


@pytest.fixture
def state_path(tmp_path):
    return tmp_path / ".wazuh_alert_offset"


class TestMissingFile:
    def test_missing_file_returns_empty(self, alerts_path, state_path):
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        assert reader.read_new_alerts() == []


class TestFreshRead:
    def test_reads_all_lines_on_first_poll(self, alerts_path, state_path):
        _write_lines(
            alerts_path,
            [json.dumps(_raw_alert("a1")), json.dumps(_raw_alert("a2", level=3))],
        )
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))

        alerts = reader.read_new_alerts()

        assert len(alerts) == 2
        assert alerts[0].id == "a1"
        assert alerts[1].id == "a2"
        assert alerts[0].agent_name == "test-agent"
        assert alerts[0].source_ip == "10.0.0.5"

    def test_severity_mapping_from_level(self, alerts_path, state_path):
        _write_lines(
            alerts_path,
            [json.dumps(_raw_alert("crit", level=12)), json.dumps(_raw_alert("info", level=1))],
        )
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))

        alerts = reader.read_new_alerts()

        assert alerts[0].severity_raw == 12
        assert alerts[1].severity_raw == 1
        # Exact Severity enum values live in src/models.py; here we just
        # confirm the two ends of the level range map to different buckets.
        assert alerts[0].severity != alerts[1].severity

    def test_state_file_written_after_read(self, alerts_path, state_path):
        _write_lines(alerts_path, [json.dumps(_raw_alert("a1"))])
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))

        reader.read_new_alerts()

        assert state_path.exists()
        state = json.loads(state_path.read_text())
        assert "inode" in state and "offset" in state
        assert state["offset"] == alerts_path.stat().st_size


class TestIncrementalRead:
    def test_second_poll_only_returns_new_lines(self, alerts_path, state_path):
        _write_lines(alerts_path, [json.dumps(_raw_alert("a1"))])
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        first = reader.read_new_alerts()
        assert [a.id for a in first] == ["a1"]

        _append_lines(alerts_path, [json.dumps(_raw_alert("a2"))])
        second = reader.read_new_alerts()

        assert [a.id for a in second] == ["a2"]

    def test_no_new_lines_returns_empty(self, alerts_path, state_path):
        _write_lines(alerts_path, [json.dumps(_raw_alert("a1"))])
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        reader.read_new_alerts()

        assert reader.read_new_alerts() == []

    def test_state_persists_across_separate_reader_instances(self, alerts_path, state_path):
        """Simulates two separate process invocations (e.g. cron-style
        polling) sharing the same state file on disk."""
        _write_lines(alerts_path, [json.dumps(_raw_alert("a1"))])
        reader1 = AlertFileReader(str(alerts_path), state_path=str(state_path))
        reader1.read_new_alerts()

        _append_lines(alerts_path, [json.dumps(_raw_alert("a2"))])
        reader2 = AlertFileReader(str(alerts_path), state_path=str(state_path))
        second = reader2.read_new_alerts()

        assert [a.id for a in second] == ["a2"]


class TestRotation:
    def test_new_inode_starts_from_beginning(self, alerts_path, state_path):
        _write_lines(alerts_path, [json.dumps(_raw_alert("old1"))])
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        reader.read_new_alerts()

        # Simulate logrotate: old file removed, new file created at the
        # same path -> new inode, even though content differs.
        os.remove(alerts_path)
        _write_lines(alerts_path, [json.dumps(_raw_alert("new1")), json.dumps(_raw_alert("new2"))])

        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["new1", "new2"]

    def test_rotation_detected_even_if_new_file_is_smaller(self, alerts_path, state_path):
        _write_lines(
            alerts_path,
            [json.dumps(_raw_alert(f"old{i}")) for i in range(10)],
        )
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        reader.read_new_alerts()

        os.remove(alerts_path)
        _write_lines(alerts_path, [json.dumps(_raw_alert("new1"))])

        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["new1"]


class TestTruncation:
    def test_shrunk_file_same_inode_starts_over(self, alerts_path, state_path):
        """Covers in-place truncation (no inode change) — e.g. an editor
        or process that truncates and rewrites the same file handle."""
        _write_lines(
            alerts_path,
            [json.dumps(_raw_alert(f"old{i}")) for i in range(5)],
        )
        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        reader.read_new_alerts()

        with open(alerts_path, "r+", encoding="utf-8") as fh:
            fh.truncate(0)
            fh.write(json.dumps(_raw_alert("replacement")) + "\n")

        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["replacement"]


class TestMalformedLines:
    def test_malformed_line_skipped_and_not_advanced_past(self, alerts_path, state_path):
        """A line still being written by Wazuh when we poll may be
        incomplete JSON. We should skip it without error, and pick it up
        cleanly once it's a complete line on the next poll."""
        good = json.dumps(_raw_alert("a1"))
        with open(alerts_path, "w", encoding="utf-8") as fh:
            fh.write(good + "\n")
            fh.write('{"id": "a2", "rule": {"level": 5}, incomplete')  # no trailing newline

        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["a1"]

    def test_completed_line_picked_up_next_poll(self, alerts_path, state_path):
        good = json.dumps(_raw_alert("a1"))
        good_bytes = (good + "\n").encode("utf-8")
        with open(alerts_path, "wb") as fh:
            fh.write(good_bytes)
            fh.write(b'{"id": "a2", "rule": {"level": 5}, incomplete')

        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        first = reader.read_new_alerts()
        assert [a.id for a in first] == ["a1"]

        # "Wazuh" finishes writing the line on the next log flush.
        # Use binary mode so the byte-level seek is platform-independent
        # (text-mode tell()/seek() returns CRLF-adjusted values on Windows
        # that differ from the raw byte offset the reader expects).
        complete_line = (json.dumps(_raw_alert("a2", level=5)) + "\n").encode("utf-8")
        with open(alerts_path, "r+b") as fh:
            fh.seek(len(good_bytes))  # position right after the completed first line
            fh.truncate()
            fh.write(complete_line)

        second = reader.read_new_alerts()

        assert [a.id for a in second] == ["a2"]

    def test_malformed_line_does_not_raise(self, alerts_path, state_path):
        with open(alerts_path, "w", encoding="utf-8") as fh:
            fh.write("not json at all\n")
            fh.write(json.dumps(_raw_alert("a1")) + "\n")

        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["a1"]


class TestOldStateFormat:
    def test_old_integer_only_state_format_is_ignored(self, alerts_path, state_path):
        """Guards the `if not isinstance(data, dict)` fallback for a
        previous version's plain-integer state file — should be treated
        as no prior state rather than raising."""
        state_path.write_text("42")
        _write_lines(alerts_path, [json.dumps(_raw_alert("a1"))])

        reader = AlertFileReader(str(alerts_path), state_path=str(state_path))
        alerts = reader.read_new_alerts()

        assert [a.id for a in alerts] == ["a1"]