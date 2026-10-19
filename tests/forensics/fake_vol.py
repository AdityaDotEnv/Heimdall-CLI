#!/usr/bin/env python3
"""Fake Volatility3 ``vol`` executable for integration testing.

This script is placed on the test PATH and records every invocation's
command-line arguments to a log file, then returns controlled output based on
the requested plugin.

Environment variables:
    FAKE_VOL_LOG       — path to the invocation log file (JSONL)
    FAKE_VOL_FIXTURES  — directory containing <plugin_alias>.json fixture files
    FAKE_VOL_EXIT_CODE — override exit code (default 0)
    FAKE_VOL_STDERR    — stderr text to emit (default empty)
    FAKE_VOL_TIMEOUT   — if set, sleep this many seconds (for timeout testing)

When a fixture file exists for the requested plugin, its contents are printed
to stdout as the JSON output.  When no fixture exists, an empty JSON array is
returned.
"""

import json
import os
import sys
import time

LOG_PATH = os.environ.get("FAKE_VOL_LOG", "")
FIXTURE_DIR = os.environ.get("FAKE_VOL_FIXTURES", "")
EXIT_CODE = int(os.environ.get("FAKE_VOL_EXIT_CODE", "0"))
STDERR_TEXT = os.environ.get("FAKE_VOL_STDERR", "")
TIMEOUT_SECONDS = os.environ.get("FAKE_VOL_TIMEOUT", "")


def main() -> None:
    args = sys.argv[1:]

    # Record the invocation
    if LOG_PATH:
        record = {"args": args, "env": {k: v for k, v in os.environ.items() if k.startswith("FAKE_VOL_")}}
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(record) + "\n")

    # Simulate timeout
    if TIMEOUT_SECONDS:
        time.sleep(float(TIMEOUT_SECONDS))

    # Emit stderr if requested
    if STDERR_TEXT:
        print(STDERR_TEXT, file=sys.stderr)

    # Exit with override code if nonzero
    if EXIT_CODE != 0:
        sys.exit(EXIT_CODE)

    # Determine which plugin was requested.
    # vol -q -f <image> -r json <plugin_name>
    # The plugin name is the last positional argument.
    plugin_fqn = args[-1] if args else ""

    # Map fully-qualified plugin names back to short aliases for fixture lookup
    ALIAS_MAP = {
        "windows.pslist.PsList": "pslist",
        "windows.netscan.NetScan": "netscan",
        "windows.malware.malfind.Malfind": "malfind",
        "windows.modscan.ModScan": "modscan",
    }
    plugin_alias = ALIAS_MAP.get(plugin_fqn, plugin_fqn)

    # Look up fixture
    output = "[]"
    if FIXTURE_DIR:
        fixture_path = os.path.join(FIXTURE_DIR, f"{plugin_alias}.json")
        if os.path.isfile(fixture_path):
            with open(fixture_path) as f:
                output = f.read()

    print(output)
    sys.exit(0)


if __name__ == "__main__":
    main()
