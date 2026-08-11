"""Manual runner for the threat intelligence enrichment layer.

Needs real API keys set in .env (ABUSEIPDB_API_KEY / URLSCAN_API_KEY /
OTX_API_KEY) — unlike the unit tests, this hits the real provider APIs.

Examples:
    python scripts/ti_lookup.py --ip 1.1.1.1
    python scripts/ti_lookup.py --url http://example.com
    python scripts/ti_lookup.py --hash 44d88612fea8a8f36de82e1278abb02f
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.threat_intel.client import TIClient


def main() -> None:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ip", type=str)
    group.add_argument("--url", type=str)
    group.add_argument("--hash", type=str)
    args = parser.parse_args()

    client = TIClient()
    try:
        if args.ip:
            result = client.enrich_ip(args.ip)
        elif args.url:
            result = client.enrich_url(args.url)
        else:
            result = client.enrich_hash(args.hash)

        print(result.model_dump_json(indent=2))
    finally:
        client.close()


if __name__ == "__main__":
    main()
