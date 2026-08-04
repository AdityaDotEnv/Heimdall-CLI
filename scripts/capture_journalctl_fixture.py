"""Capture recent journalctl entries into a replay fixture for testing.

Run this on a machine where journald actually works (native Linux, or WSL2
with systemd=true set in /etc/wsl.conf) and commit/share the output so
teammates without journald can still test against realistic data.

Usage:
    python scripts/capture_journalctl_fixture.py -n 200 -o fixtures/journalctl_sample.jsonl
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collectors.journalctl_collector import JournalctlCollector


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", "--count", type=int, default=200)
    parser.add_argument("-o", "--output", type=str, default="fixtures/journalctl_sample.jsonl")
    parser.add_argument("--host", type=str, default="localhost")
    args = parser.parse_args()

    result = subprocess.run(
        ["journalctl", "-o", "json", "-n", str(args.count), "--no-pager"],
        capture_output=True,
        text=True,
        check=True,
    )

    # Reuse the collector's own parser so the fixture matches exactly what
    # live collection would produce.
    collector = JournalctlCollector(host=args.host, cursor_file="/tmp/.capture_cursor")
    written = 0
    with open(args.output, "w") as fh:
        for line in result.stdout.splitlines():
            event = collector._parse_line(line)
            if event is not None:
                fh.write(event.model_dump_json() + "\n")
                written += 1

    print(f"wrote {written} events to {args.output}")


if __name__ == "__main__":
    main()
