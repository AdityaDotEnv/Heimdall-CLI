#!/usr/bin/env python3
"""Forensic demo — run VolatilityClient + DiskForensicsClient against a memory image.

Designed to run against publicly-available CTF memory images such as
MemLabs Lab1 (https://github.com/stuxnet999/MemLabs) or DFIR.training images.

Usage:
    # With a real memory image:
    FORENSICS_TEST_IMAGE_PATH=/path/to/MemoryDump_Lab1.raw \\
        PYTHONPATH=. python scripts/run_forensics_demo.py

    # Dry-run with mock output (for CI / no-image environments):
    PYTHONPATH=. python scripts/run_forensics_demo.py --dry-run

Output:
    results/forensics_demo.json  — raw plugin rows + timeline events + report
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
logger = logging.getLogger("forensics_demo")

OUTPUT_PATH = ROOT / "results" / "forensics_demo.json"


# ---------------------------------------------------------------------------
# Dry-run mock data — mirrors the schema real Volatility output has
# ---------------------------------------------------------------------------

_MOCK_PSLIST = [
    {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset(V)": "0xfa80026b09d0",
     "Threads": 82, "Handles": 547, "Wow64": False, "CreateTime": "2026-07-01 07:50:00.000000"},
    {"PID": 280, "PPID": 4, "ImageFileName": "smss.exe", "Offset(V)": "0xfa8002779060",
     "Threads": 2, "Handles": 29, "Wow64": False, "CreateTime": "2026-07-01 07:50:01.000000"},
    {"PID": 396, "PPID": 280, "ImageFileName": "csrss.exe", "Offset(V)": "0xfa80031e0060",
     "Threads": 9, "Handles": 516, "Wow64": False, "CreateTime": "2026-07-01 07:50:02.000000"},
    {"PID": 452, "PPID": 280, "ImageFileName": "wininit.exe", "Offset(V)": "0xfa8003268060",
     "Threads": 3, "Handles": 74, "Wow64": False, "CreateTime": "2026-07-01 07:50:03.000000"},
    {"PID": 1224, "PPID": 452, "ImageFileName": "svchost.exe", "Offset(V)": "0xfa8003b070d0",
     "Threads": 15, "Handles": 322, "Wow64": False, "CreateTime": "2026-07-01 07:51:00.000000"},
    {"PID": 2016, "PPID": 1224, "ImageFileName": "cmd.exe", "Offset(V)": "0xfa80045790d0",
     "Threads": 1, "Handles": 21, "Wow64": False, "CreateTime": "2026-07-01 08:00:01.000000"},
    {"PID": 2452, "PPID": 2016, "ImageFileName": "mspaint.exe", "Offset(V)": "0xfa8004b2a060",
     "Threads": 5, "Handles": 100, "Wow64": False, "CreateTime": "2026-07-01 08:00:05.000000"},
]

_MOCK_NETSCAN = [
    {"Offset": "0x7efa80037a90", "Proto": "TCPv4", "LocalAddr": "192.168.1.10", "LocalPort": 49200,
     "ForeignAddr": "10.0.0.5", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 1224,
     "Owner": "svchost.exe", "Created": "2026-07-01 07:55:00.000000"},
    {"Offset": "0x7efa8002fa90", "Proto": "TCPv4", "LocalAddr": "192.168.1.10", "LocalPort": 49201,
     "ForeignAddr": "185.220.101.5", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 2016,
     "Owner": "cmd.exe", "Created": "2026-07-01 08:00:10.000000"},
]

_MOCK_MALFIND = [
    {"PID": 2016, "Process": "cmd.exe", "Start VPN": "0x7ff65a000000", "End VPN": "0x7ff65a002000",
     "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 2, "PrivateMemory": 1,
     "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00"},
]

_MOCK_MODSCAN = [
    {"Offset(P)": "0x3ed6f010", "Name": "ntoskrnl.exe", "Base": "0xfffff80002a72000", "Size": "0x5e2000", "File": "\\SystemRoot\\system32\\ntoskrnl.exe"},
    {"Offset(P)": "0x3f5f28d0", "Name": "hal.dll", "Base": "0xfffff80002a4e000", "Size": "0x23000", "File": "\\SystemRoot\\system32\\hal.dll"},
]


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------

def run_with_real_image(image_path: Path) -> dict:
    from src.forensics.client import ForensicsClient, parse_malfind, detect_fileless_indicators

    logger.info("Running Volatility3 plugins on %s", image_path)
    client = ForensicsClient()
    plugin_results = client.run_standard_plugins(image_path)

    malfind_hits = parse_malfind(plugin_results["malfind"])
    fileless = detect_fileless_indicators(plugin_results["malfind"])
    return plugin_results, malfind_hits, fileless


def run_dry_run() -> tuple:
    logger.info("Dry-run mode — using synthetic MemLabs-style mock data")
    plugin_results = {
        "pslist": _MOCK_PSLIST,
        "netscan": _MOCK_NETSCAN,
        "malfind": _MOCK_MALFIND,
        "modscan": _MOCK_MODSCAN,
    }
    from src.forensics.client import parse_malfind, detect_fileless_indicators
    malfind_hits = parse_malfind(plugin_results["malfind"])
    fileless = detect_fileless_indicators(plugin_results["malfind"], plugin_results["modscan"])
    return plugin_results, malfind_hits, fileless


def build_timeline_from_results(plugin_results: dict) -> list:
    from src.forensics.timeline import from_volatility
    return from_volatility(plugin_results)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", type=Path, default=None, help="Path to memory image")
    parser.add_argument("--dry-run", action="store_true", help="Use mock data instead of a real image")
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH, help="Output JSON path")
    args = parser.parse_args()

    image_path = args.image or os.environ.get("FORENSICS_TEST_IMAGE_PATH")

    if args.dry_run or not image_path:
        if not args.dry_run and not image_path:
            logger.warning("No image path given; falling back to --dry-run mode.")
            logger.warning("Set FORENSICS_TEST_IMAGE_PATH or pass --image to use a real image.")
        plugin_results, malfind_hits, fileless = run_dry_run()
        image_label = "MOCK:MemLabs-Lab1-style"
    else:
        plugin_results, malfind_hits, fileless = run_with_real_image(Path(image_path))
        image_label = str(image_path)

    timeline = build_timeline_from_results(plugin_results)

    # Summary
    print("\n" + "=" * 60)
    print("FORENSIC DEMO RESULTS")
    print("=" * 60)
    print(f"Image:          {image_label}")
    print(f"pslist rows:    {len(plugin_results['pslist'])}")
    print(f"netscan rows:   {len(plugin_results['netscan'])}")
    print(f"malfind rows:   {len(plugin_results['malfind'])}")
    print(f"modscan rows:   {len(plugin_results['modscan'])}")
    print(f"malfind hits:   {len(malfind_hits)}")
    print(f"fileless flags: {len(fileless)}")
    print(f"timeline events:{len(timeline)}")

    if malfind_hits:
        print("\nMalfind hits:")
        for hit in malfind_hits:
            print(f"  PID={hit['pid']} {hit['process_name']} @ {hit['base_address']} ({hit['protection']})")

    if fileless:
        print("\nFileless indicators:")
        for f in fileless:
            print(f"  {f}")

    print(f"\nTimeline events: {len(timeline)}")
    for event in timeline[:5]:
        print(f"  [{event.phase}] {event.description}")
    if len(timeline) > 5:
        print(f"  ... and {len(timeline) - 5} more")

    # Serialize and save
    def _serial(obj):
        if hasattr(obj, "model_dump"):
            return obj.model_dump(mode="json")
        if hasattr(obj, "isoformat"):
            return obj.isoformat()
        if isinstance(obj, set):
            return list(obj)
        return str(obj)

    output_data = {
        "_meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "image": image_label,
            "mode": "dry_run" if (args.dry_run or not os.environ.get("FORENSICS_TEST_IMAGE_PATH")) else "real",
        },
        "plugin_results": {k: v[:50] for k, v in plugin_results.items()},  # cap rows for readability
        "malfind_hits": malfind_hits,
        "fileless_indicators": fileless,
        "timeline_events": [
            event.model_dump() if hasattr(event, "model_dump") else vars(event)
            for event in timeline
        ],
        "summary": {
            "pslist_count": len(plugin_results["pslist"]),
            "netscan_count": len(plugin_results["netscan"]),
            "malfind_count": len(plugin_results["malfind"]),
            "modscan_count": len(plugin_results["modscan"]),
            "malfind_hits": len(malfind_hits),
            "fileless_indicators": len(fileless),
            "timeline_events": len(timeline),
        },
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(output_data, f, indent=2, default=_serial)
    logger.info("Saved forensic demo results to %s", args.output)


if __name__ == "__main__":
    main()
