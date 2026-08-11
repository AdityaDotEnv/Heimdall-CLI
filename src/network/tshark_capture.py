"""Wraps tshark for live capture and pcap file replay, streaming NetworkFlow
records assembled from the raw packets it emits.

Mirrors the async-subprocess pattern used by collectors/journalctl_collector.py:
tshark is run with a fixed set of `-T fields` extractors, its stdout is read
line-by-line, and each line is parsed into a PacketRecord and fed to a
FlowAssembler.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import AsyncIterator, Optional

from src.models.network_flow import NetworkFlow
from src.network.flow_assembler import FlowAssembler
from src.network.packet import TSHARK_FIELDS, parse_tshark_line

logger = logging.getLogger(__name__)


def _fields_args() -> list[str]:
    args: list[str] = []
    for field in TSHARK_FIELDS:
        args += ["-e", field]
    return args


class TSharkCapture:
    """Live capture and pcap replay, both yielding NetworkFlow records.

    Requires the `tshark` binary on PATH (part of the Wireshark package:
    `sudo apt install tshark`). Live capture additionally needs packet
    capture permissions — either run as root, or grant the binary
    CAP_NET_RAW/CAP_NET_ADMIN (`sudo setcap cap_net_raw,cap_net_admin+eip
    $(which dumpcap)`), which is how Wireshark's installer sets things up
    for non-root capture on Debian/Ubuntu-based distros.
    """

    name = "tshark"

    def __init__(self, tshark_bin: str = "tshark", idle_timeout_seconds: float = 120.0) -> None:
        self.tshark_bin = tshark_bin
        self.idle_timeout_seconds = idle_timeout_seconds

    def _build_live_command(self, interface: str, duration: Optional[float]) -> list[str]:
        cmd = [self.tshark_bin, "-i", interface, "-l", "-n"]
        if duration is not None:
            cmd += ["-a", f"duration:{int(duration)}"]
        cmd += ["-T", "fields", "-E", "separator=,", "-E", "quote=d"] + _fields_args()
        return cmd

    def _build_replay_command(self, pcap_path: str) -> list[str]:
        cmd = [self.tshark_bin, "-r", pcap_path, "-n"]
        cmd += ["-T", "fields", "-E", "separator=,", "-E", "quote=d"] + _fields_args()
        return cmd

    async def _stream_packets(self, cmd: list[str]):
        logger.info("tshark: starting %s", " ".join(cmd))
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
        except FileNotFoundError:
            logger.error(
                "tshark: '%s' not found on PATH — is Wireshark/tshark installed? "
                "(sudo apt install tshark)",
                self.tshark_bin,
            )
            raise
        assert process.stdout is not None
        try:
            while True:
                raw_line = await process.stdout.readline()
                if not raw_line:
                    break
                pkt = parse_tshark_line(raw_line.decode("utf-8", errors="replace"))
                if pkt is not None:
                    yield pkt
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()
            stderr = await process.stderr.read() if process.stderr else b""
            if process.returncode not in (0, None, -15) and stderr:
                logger.warning("tshark exited %s: %s", process.returncode, stderr.decode(errors="replace").strip())

    async def capture_live(self, interface: str, duration: Optional[float] = None) -> AsyncIterator[NetworkFlow]:
        """Capture live traffic on `interface`. If `duration` (seconds) is
        given, tshark is asked to stop itself after that long (`-a
        duration:N`), and any flows still open at that point are flushed as
        the generator winds down. Without a duration this runs until the
        caller stops iterating (e.g. `break`) or cancels the task.
        """
        assembler = FlowAssembler(self.idle_timeout_seconds, interface=interface)
        cmd = self._build_live_command(interface, duration)
        deadline = (time.monotonic() + duration) if duration is not None else None

        async for pkt in self._stream_packets(cmd):
            closed = assembler.add_packet(pkt)
            if closed is not None:
                yield closed
            for flow in assembler.flush_idle(pkt.timestamp):
                yield flow
            if deadline is not None and time.monotonic() >= deadline:
                break

        for flow in assembler.close_all():
            yield flow

    async def capture_pcap(self, pcap_path: str) -> AsyncIterator[NetworkFlow]:
        """Replay a pcap file, yielding NetworkFlow records. All flows are
        closed (via close_all) once the file is exhausted, since a finite
        pcap has no "still idle, might see more packets later" ambiguity.
        """
        assembler = FlowAssembler(self.idle_timeout_seconds, source_pcap=pcap_path)
        cmd = self._build_replay_command(pcap_path)

        async for pkt in self._stream_packets(cmd):
            closed = assembler.add_packet(pkt)
            if closed is not None:
                yield closed

        for flow in assembler.close_all():
            yield flow
