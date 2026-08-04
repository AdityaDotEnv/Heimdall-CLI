import asyncio

import pytest

from collectors.osquery_collector import OsqueryCollector
from collectors.models import LogSource


def make_collector(**kwargs):
    return OsqueryCollector(host="test-host", **kwargs)


def test_row_to_event_process():
    collector = make_collector()
    row = {"pid": 123, "name": "sshd", "cmdline": "/usr/sbin/sshd"}
    event = collector._row_to_event("process", row)
    assert event.source == LogSource.OSQUERY
    assert event.event_type == "process"
    assert "pid=123" in event.message
    assert event.raw == row


def test_row_to_event_network():
    collector = make_collector()
    row = {
        "local_address": "10.0.0.5",
        "local_port": 443,
        "remote_address": "1.2.3.4",
        "remote_port": 51000,
        "protocol": 6,
    }
    event = collector._row_to_event("network", row)
    assert event.event_type == "network"
    assert "10.0.0.5:443" in event.message
    assert "1.2.3.4:51000" in event.message


@pytest.mark.asyncio
async def test_run_query_parses_json(monkeypatch):
    collector = make_collector()

    class FakeProcess:
        returncode = 0

        async def communicate(self):
            return b'[{"pid": 1, "name": "init"}]', b""

    async def fake_create_subprocess_exec(*args, **kwargs):
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    rows = await collector._run_query("SELECT pid, name FROM processes;")
    assert rows == [{"pid": 1, "name": "init"}]


@pytest.mark.asyncio
async def test_run_query_returns_empty_on_failure(monkeypatch):
    collector = make_collector()

    class FakeProcess:
        returncode = 1

        async def communicate(self):
            return b"", b"osquery error"

    async def fake_create_subprocess_exec(*args, **kwargs):
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    rows = await collector._run_query("SELECT * FROM processes;")
    assert rows == []


@pytest.mark.asyncio
async def test_stream_emits_events_for_each_configured_query(monkeypatch):
    collector = make_collector(
        interval_seconds=0,
        queries={"process": "SELECT 1;"},
    )

    async def fake_run_query(sql):
        return [{"pid": 1, "name": "init"}]

    monkeypatch.setattr(collector, "_run_query", fake_run_query)

    events = []
    async for event in collector.stream():
        events.append(event)
        if len(events) == 2:
            break

    assert len(events) == 2
    assert all(e.event_type == "process" for e in events)
