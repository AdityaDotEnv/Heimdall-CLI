"""Real-tshark smoke test: capture actual loopback traffic and confirm we
get back at least one sane NetworkFlow.

This is deliberately NOT run by default — like test_live_wazuh.py at the
repo root, it needs real infrastructure (tshark installed, packet capture
permissions) that CI and most dev boxes won't have configured. Opt in with:

    RUN_NETWORK_SMOKE=1 pytest tests/network/test_smoke_loopback.py -v -s

On native Linux Mint, capturing on `lo` as a non-root user needs either:
  - running as root, or
  - dumpcap granted capture caps:
      sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))

Duration defaults to 60s per the issue's acceptance criteria; override with
HEIMDALL_SMOKE_DURATION for faster local iteration (e.g. HEIMDALL_SMOKE_DURATION=5).
"""

from __future__ import annotations

import asyncio
import os
import shutil

import pytest

from src.network.tshark_capture import TSharkCapture

RUN_SMOKE = os.environ.get("RUN_NETWORK_SMOKE") == "1"
SMOKE_DURATION = float(os.environ.get("HEIMDALL_SMOKE_DURATION", "60"))
TSHARK_AVAILABLE = shutil.which("tshark") is not None

pytestmark = pytest.mark.network_smoke


async def _generate_loopback_traffic(stop_event: asyncio.Event, port: int = 0) -> None:
    """Runs a tiny echo server + client pair on 127.0.0.1, exchanging a
    packet roughly every 200ms until stop_event is set, so the capture has
    guaranteed traffic to see."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while not stop_event.is_set():
                data = await reader.read(64)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", port)
    bound_port = server.sockets[0].getsockname()[1]

    async def client_loop() -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", bound_port)
        try:
            while not stop_event.is_set():
                writer.write(b"heimdall-smoke")
                await writer.drain()
                await reader.read(64)
                await asyncio.sleep(0.2)
        finally:
            writer.close()

    async with server:
        client_task = asyncio.create_task(client_loop())
        await stop_event.wait()
        client_task.cancel()
        try:
            await client_task
        except asyncio.CancelledError:
            pass


@pytest.mark.skipif(not RUN_SMOKE, reason="opt-in only: set RUN_NETWORK_SMOKE=1 to run real tshark capture")
@pytest.mark.skipif(not TSHARK_AVAILABLE, reason="tshark not found on PATH (sudo apt install tshark)")
@pytest.mark.asyncio
async def test_loopback_capture_produces_a_flow():
    stop_event = asyncio.Event()
    traffic_task = asyncio.create_task(_generate_loopback_traffic(stop_event))

    capture = TSharkCapture(idle_timeout_seconds=5.0)
    flows = []
    try:
        async for flow in capture.capture_live("lo", duration=SMOKE_DURATION):
            flows.append(flow)
    except FileNotFoundError:
        pytest.fail("tshark reported missing mid-run — was it uninstalled after the PATH check?")
    except PermissionError:
        pytest.skip(
            "no permission to capture on 'lo' — run as root, or grant dumpcap capture "
            "caps: sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))"
        )
    finally:
        stop_event.set()
        await traffic_task

    assert flows, (
        "tshark ran but produced zero flows — check capture permissions "
        "(this often means tshark silently captured 0 packets rather than erroring)"
    )
    loopback_flows = [f for f in flows if f.src_ip in ("127.0.0.1", "::1") and f.dst_ip in ("127.0.0.1", "::1")]
    assert loopback_flows, f"captured {len(flows)} flow(s) but none were loopback traffic: {[f.id for f in flows]}"

    flow = loopback_flows[0]
    assert flow.total_packets > 0
    assert flow.interface == "lo"
