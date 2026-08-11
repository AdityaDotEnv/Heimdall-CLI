"""Manual runner for the network capture layer.

Examples:
    # live capture on loopback for 30s (needs tshark + capture permissions)
    python scripts/run_network_capture.py --interface lo --duration 30

    # replay a pcap file
    python scripts/run_network_capture.py --pcap fixtures/sample.pcap

    # live capture until Ctrl+C, no duration limit
    python scripts/run_network_capture.py --interface eth0
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

# Running `python scripts/run_network_capture.py` puts scripts/ on sys.path,
# not the repo root — same shim used by run_log_collectors.py.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.network import TSharkCapture

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", type=str, default=None, help="live capture interface, e.g. lo, eth0")
    parser.add_argument("--pcap", type=str, default=None, help="path to a pcap file to replay")
    parser.add_argument("--duration", type=float, default=None, help="live capture duration in seconds (omit to run until Ctrl+C)")
    parser.add_argument("--idle-timeout", type=float, default=120.0, help="flow idle timeout in seconds")
    parser.add_argument("--tshark-bin", type=str, default="tshark")
    args = parser.parse_args()

    if not args.interface and not args.pcap:
        parser.error("pass one of --interface or --pcap")
    if args.interface and args.pcap:
        parser.error("pass only one of --interface or --pcap")

    capture = TSharkCapture(tshark_bin=args.tshark_bin, idle_timeout_seconds=args.idle_timeout)

    if args.pcap:
        stream = capture.capture_pcap(args.pcap)
    else:
        stream = capture.capture_live(args.interface, duration=args.duration)

    try:
        async for flow in stream:
            print(
                f"[{flow.protocol.value}] {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} "
                f"dur={flow.duration:.3f}s pkts={flow.total_packets} bytes={flow.total_bytes}"
            )
    except KeyboardInterrupt:
        pass
    except FileNotFoundError:
        print(f"tshark not found on PATH ('{args.tshark_bin}'). Install with: sudo apt install tshark", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(
            "permission denied capturing on this interface. Run as root, or grant "
            "dumpcap capture caps: sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
