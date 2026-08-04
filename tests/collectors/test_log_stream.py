import asyncio

import pytest

from collectors.base import LogCollector
from collectors.log_stream import LogStream
from collectors.models import LogEvent, LogSource


class FakeCollector(LogCollector):
    def __init__(self, name, messages):
        self.name = name
        self.messages = messages

    async def stream(self):
        for message in self.messages:
            yield LogEvent(
                source=LogSource.REPLAY,
                host="test-host",
                timestamp="2026-01-01T00:00:00Z",
                event_type="test",
                message=message,
            )
            await asyncio.sleep(0)


class CrashingCollector(LogCollector):
    name = "crashing"

    async def stream(self):
        if False:
            yield  # pragma: no cover
        raise RuntimeError("boom")


@pytest.mark.asyncio
async def test_log_stream_merges_multiple_collectors():
    a = FakeCollector("a", ["a1", "a2"])
    b = FakeCollector("b", ["b1", "b2"])
    stream = LogStream([a, b])

    received = []
    async for event in stream.events():
        received.append(event.message)
        if len(received) == 4:
            break

    assert set(received) == {"a1", "a2", "b1", "b2"}


@pytest.mark.asyncio
async def test_log_stream_rejects_empty_collector_list():
    with pytest.raises(ValueError):
        LogStream([])


@pytest.mark.asyncio
async def test_log_stream_survives_a_crashing_collector():
    good = FakeCollector("good", ["ok1", "ok2"])
    stream = LogStream([good, CrashingCollector()])

    received = []
    async for event in stream.events():
        received.append(event.message)
        if len(received) == 2:
            break

    assert received == ["ok1", "ok2"]


@pytest.mark.asyncio
async def test_log_stream_stop_cancels_tasks():
    a = FakeCollector("a", ["a1"])
    stream = LogStream([a])

    events_iter = stream.events()
    await events_iter.__anext__()
    await stream.stop()

    assert all(task.cancelled() or task.done() for task in stream._tasks)
