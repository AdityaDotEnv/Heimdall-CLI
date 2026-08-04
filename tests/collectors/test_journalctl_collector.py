import asyncio
import json

import pytest

from collectors.journalctl_collector import JournalctlCollector
from collectors.models import LogSource


def make_collector(tmp_path):
    return JournalctlCollector(host="test-host", cursor_file=tmp_path / "cursor")


def test_parse_line_basic_fields(tmp_path):
    collector = make_collector(tmp_path)
    line = json.dumps(
        {
            "__CURSOR": "abc123",
            "__REALTIME_TIMESTAMP": "1700000000000000",
            "MESSAGE": "sshd started",
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": "6",
        }
    )
    event = collector._parse_line(line)
    assert event is not None
    assert event.source == LogSource.JOURNALCTL
    assert event.host == "test-host"
    assert event.event_type == "sshd"
    assert event.message == "sshd started"
    assert event.severity == "info"
    assert event.raw["__CURSOR"] == "abc123"


def test_parse_line_persists_cursor(tmp_path):
    collector = make_collector(tmp_path)
    line = json.dumps({"__CURSOR": "cursor-xyz", "MESSAGE": "hello"})
    collector._parse_line(line)
    assert collector.cursor_file.read_text() == "cursor-xyz"
    # a fresh collector pointed at the same file should pick it up
    other = JournalctlCollector(host="test-host", cursor_file=collector.cursor_file)
    assert other._load_cursor() == "cursor-xyz"


def test_parse_line_handles_malformed_json(tmp_path):
    collector = make_collector(tmp_path)
    assert collector._parse_line("not json") is None
    assert collector._parse_line("") is None


def test_parse_line_handles_byte_array_message(tmp_path):
    collector = make_collector(tmp_path)
    line = json.dumps({"MESSAGE": [104, 105]})  # "hi"
    event = collector._parse_line(line)
    assert event.message == "hi"


def test_severity_mapping(tmp_path):
    collector = make_collector(tmp_path)
    assert collector._severity_from_priority("3") == "error"
    assert collector._severity_from_priority(None) is None
    assert collector._severity_from_priority("99") is None


def test_build_command_uses_saved_cursor(tmp_path):
    collector = make_collector(tmp_path)
    collector._save_cursor("saved-cursor")
    cmd = collector._build_command()
    assert "--after-cursor" in cmd
    assert "saved-cursor" in cmd


def test_build_command_no_history_on_first_run(tmp_path):
    collector = make_collector(tmp_path)
    cmd = collector._build_command()
    assert "-n" in cmd
    assert "0" in cmd


@pytest.mark.asyncio
async def test_stream_yields_events_from_fake_process(tmp_path, monkeypatch):
    collector = make_collector(tmp_path)

    lines = [
        json.dumps({"__CURSOR": "c1", "MESSAGE": "line one"}).encode() + b"\n",
        json.dumps({"__CURSOR": "c2", "MESSAGE": "line two"}).encode() + b"\n",
        b"",  # EOF
    ]

    class FakeStdout:
        def __init__(self, lines):
            self._lines = list(lines)

        async def readline(self):
            return self._lines.pop(0)

    class FakeProcess:
        def __init__(self):
            self.stdout = FakeStdout(lines)
            self.returncode = 0

        def terminate(self):
            pass

        async def wait(self):
            pass

    async def fake_create_subprocess_exec(*args, **kwargs):
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    events = [event async for event in collector.stream()]
    assert [e.message for e in events] == ["line one", "line two"]
