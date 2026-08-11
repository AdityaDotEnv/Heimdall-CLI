import asyncio

import pytest

from src.network.tshark_capture import TSharkCapture


def _csv_line(ts, src, dst, sport=51000, dport=443, length=100, proto=6):
    return f"{ts},{src},{dst},{proto},{sport},{dport},,,{length},0,1,0,0,0,0\n".encode()


class FakeStdout:
    def __init__(self, lines):
        self._lines = list(lines)

    async def readline(self):
        return self._lines.pop(0)


class FakeStderr:
    async def read(self):
        return b""


class FakeProcess:
    def __init__(self, lines):
        self.stdout = FakeStdout(lines)
        self.stderr = FakeStderr()
        self.returncode = 0

    def terminate(self):
        self.returncode = -15

    async def wait(self):
        pass


def _patch_subprocess(monkeypatch, lines):
    async def fake_create_subprocess_exec(*args, **kwargs):
        return FakeProcess(lines)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)


@pytest.mark.asyncio
async def test_capture_pcap_yields_flows(monkeypatch):
    lines = [
        _csv_line("0.0", "10.0.0.1", "10.0.0.2", sport=51000, dport=443),
        _csv_line("0.5", "10.0.0.2", "10.0.0.1", sport=443, dport=51000),
        b"",  # EOF
    ]
    _patch_subprocess(monkeypatch, lines)

    capture = TSharkCapture(idle_timeout_seconds=60.0)
    flows = [f async for f in capture.capture_pcap("fixture.pcap")]

    assert len(flows) == 1
    assert flows[0].fwd_packet_count == 1
    assert flows[0].bwd_packet_count == 1
    assert flows[0].source_pcap == "fixture.pcap"


@pytest.mark.asyncio
async def test_capture_pcap_two_distinct_flows(monkeypatch):
    lines = [
        _csv_line("0.0", "10.0.0.1", "10.0.0.2", dport=443),
        _csv_line("0.0", "10.0.0.1", "10.0.0.2", dport=8080),
        b"",
    ]
    _patch_subprocess(monkeypatch, lines)

    capture = TSharkCapture()
    flows = [f async for f in capture.capture_pcap("fixture.pcap")]

    assert len(flows) == 2


@pytest.mark.asyncio
async def test_capture_pcap_skips_unparseable_lines(monkeypatch):
    lines = [
        b"not,a,valid,tshark,line\n",
        _csv_line("0.0", "10.0.0.1", "10.0.0.2", sport=51000, dport=443),
        b"",
    ]
    _patch_subprocess(monkeypatch, lines)

    capture = TSharkCapture()
    flows = [f async for f in capture.capture_pcap("fixture.pcap")]

    assert len(flows) == 1
    assert flows[0].fwd_packet_count == 1


@pytest.mark.asyncio
async def test_capture_live_stops_at_duration_deadline(monkeypatch):
    # Packet timestamps span well past a 1-second wall-clock deadline; the
    # generator should stop consuming once time.monotonic() crosses it
    # rather than draining every line unconditionally.
    lines = [_csv_line(str(i), "10.0.0.1", "10.0.0.2") for i in range(5)] + [b""]
    _patch_subprocess(monkeypatch, lines)

    times = iter([0.0, 0.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0])

    def fake_monotonic():
        return next(times, 2.0)

    monkeypatch.setattr("src.network.tshark_capture.time.monotonic", fake_monotonic)

    capture = TSharkCapture()
    flows = [f async for f in capture.capture_live("lo", duration=1.0)]

    # deadline already passed by the first post-packet check, so capture
    # should stop after the first packet and close whatever flow exists.
    assert len(flows) == 1


@pytest.mark.asyncio
async def test_capture_live_builds_command_with_duration_flag(monkeypatch):
    captured_cmd = {}

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured_cmd["cmd"] = args
        return FakeProcess([b""])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    capture = TSharkCapture(tshark_bin="tshark")
    _ = [f async for f in capture.capture_live("eth0", duration=60)]

    cmd = captured_cmd["cmd"]
    assert cmd[0] == "tshark"
    assert "-i" in cmd and "eth0" in cmd
    assert "-a" in cmd and "duration:60" in cmd


@pytest.mark.asyncio
async def test_capture_pcap_builds_command_with_dash_r(monkeypatch):
    captured_cmd = {}

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured_cmd["cmd"] = args
        return FakeProcess([b""])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    capture = TSharkCapture()
    _ = [f async for f in capture.capture_pcap("sample.pcap")]

    cmd = captured_cmd["cmd"]
    assert "-r" in cmd and "sample.pcap" in cmd


@pytest.mark.asyncio
async def test_capture_raises_clear_error_when_tshark_missing(monkeypatch):
    async def fake_create_subprocess_exec(*args, **kwargs):
        raise FileNotFoundError("no such file")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    capture = TSharkCapture(tshark_bin="tshark-not-installed")
    with pytest.raises(FileNotFoundError):
        _ = [f async for f in capture.capture_pcap("sample.pcap")]
