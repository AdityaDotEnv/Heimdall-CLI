"""Manual runner for the log collector layer.

Examples:
    # replay a fixture (works anywhere, no journald/osquery needed)
    python scripts/run_log_collectors.py --replay fixtures/journalctl_sample.jsonl

    # live journalctl (needs systemd=true in /etc/wsl.conf, or native Linux)
    python scripts/run_log_collectors.py --journalctl

    # live osquery (needs the osqueryi binary installed and on PATH)
    python scripts/run_log_collectors.py --osquery --osquery-interval 15

    # all three merged through one LogStream
    python scripts/run_log_collectors.py --journalctl --osquery --replay fixtures/sample.jsonl
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

# Running `python scripts/run_log_collectors.py` puts scripts/ on sys.path,
# not the repo root, so the top-level `collectors` package won't be found
# without this. Prefer `pip install -e .` if the repo has a pyproject.toml
# — this shim is a fallback for running the script directly either way.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collectors import (
    JournalctlCollector,
    LogStream,
    OsqueryCollector,
    ReplayCollector,
)

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--journalctl", action="store_true")
    parser.add_argument("--osquery", action="store_true")
    parser.add_argument("--replay", type=str, default=None, help="path to a JSONL fixture")
    parser.add_argument("--osquery-interval", type=float, default=15.0)
    parser.add_argument("--host", type=str, default="localhost")
    args = parser.parse_args()

    collectors = []
    if args.journalctl:
        collectors.append(JournalctlCollector(host=args.host))
    if args.osquery:
        collectors.append(
            OsqueryCollector(host=args.host, interval_seconds=args.osquery_interval)
        )
    if args.replay:
        collectors.append(ReplayCollector(args.replay, speed=1))

    if not collectors:
        parser.error("pass at least one of --journalctl / --osquery / --replay")

    stream = LogStream(collectors)
    try:
        async for event in stream.events():
            print(f"[{event.source.value}] {event.event_type} :: {event.message}")
    except KeyboardInterrupt:
        pass
    finally:
        await stream.stop()


if __name__ == "__main__":
    asyncio.run(main())
