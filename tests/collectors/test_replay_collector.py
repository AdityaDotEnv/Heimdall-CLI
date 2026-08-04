import json

import pytest

from collectors.replay_collector import ReplayCollector
from collectors.models import LogEvent, LogSource


def write_fixture(tmp_path, events):
    path = tmp_path / "replay.jsonl"
    with path.open("w") as fh:
        for event in events:
            fh.write(event.model_dump_json() + "\n")
    return path


def sample_event(message: str, timestamp: str) -> LogEvent:
    return LogEvent(
        source=LogSource.REPLAY,
        host="test-host",
        timestamp=timestamp,
        event_type="syslog",
        message=message,
    )


@pytest.mark.asyncio
async def test_replay_emits_events_in_order(tmp_path):
    events = [
        sample_event("first", "2026-01-01T00:00:00Z"),
        sample_event("second", "2026-01-01T00:00:01Z"),
        sample_event("third", "2026-01-01T00:00:02Z"),
    ]
    path = write_fixture(tmp_path, events)

    collector = ReplayCollector(path, speed=0)
    replayed = [event async for event in collector.stream()]

    assert [e.message for e in replayed] == ["first", "second", "third"]


@pytest.mark.asyncio
async def test_replay_skips_malformed_lines(tmp_path):
    path = tmp_path / "replay.jsonl"
    good = sample_event("ok", "2026-01-01T00:00:00Z")
    path.write_text(good.model_dump_json() + "\n" + "not json\n" + "\n")

    collector = ReplayCollector(path, speed=0)
    replayed = [event async for event in collector.stream()]

    assert len(replayed) == 1
    assert replayed[0].message == "ok"


@pytest.mark.asyncio
async def test_replay_raises_on_missing_file(tmp_path):
    collector = ReplayCollector(tmp_path / "does_not_exist.jsonl")
    with pytest.raises(FileNotFoundError):
        async for _ in collector.stream():
            pass


@pytest.mark.asyncio
async def test_replay_paces_playback_when_speed_set(tmp_path, monkeypatch):
    events = [
        sample_event("first", "2026-01-01T00:00:00Z"),
        sample_event("second", "2026-01-01T00:00:01Z"),
    ]
    path = write_fixture(tmp_path, events)

    sleep_calls = []

    async def fake_sleep(seconds):
        sleep_calls.append(seconds)

    monkeypatch.setattr("asyncio.sleep", fake_sleep)

    collector = ReplayCollector(path, speed=1)
    _ = [event async for event in collector.stream()]

    assert sleep_calls == [1.0]
