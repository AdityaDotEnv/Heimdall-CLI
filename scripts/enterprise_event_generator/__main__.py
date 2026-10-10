#!/usr/bin/env python3
"""Enterprise Network Event Generator for Heimdall-CLI.

Generates realistic synthetic security telemetry for a simulated enterprise
network, writes it in Wazuh-compatible format for end-to-end demonstration
of the Heimdall detection pipeline.

Usage examples:

  # Continuous mode — 50 EPS, 5% malicious, 100 hosts, 10-minute run
  python -m scripts.enterprise_event_generator \
      --mode continuous --eps 50 --malicious-ratio 0.05 \
      --hosts 100 --duration 600 --output-type file \
      --output-path /var/ossec/logs/alerts/alerts.json

  # Burst mode — dump 1000 events at max speed
  python -m scripts.enterprise_event_generator \
      --mode burst --burst-size 1000 --output-type stdout

  # Scenario mode — run specific attack scenarios
  python -m scripts.enterprise_event_generator \
      --mode scenario --scenarios apt-intrusion ransomware \
      --output-type file --output-path /tmp/sim_alerts.json

  # Replay mode — replay a previously saved run
  python -m scripts.enterprise_event_generator \
      --mode replay --replay-file /tmp/sim_alerts.json --eps 100

  # Syslog to Wazuh — forward to Wazuh's syslog listener
  python -m scripts.enterprise_event_generator \
      --mode continuous --eps 20 --output-type syslog \
      --syslog-host 127.0.0.1 --syslog-port 1514

  # Reproducible run with seed
  python -m scripts.enterprise_event_generator \
      --mode continuous --eps 10 --seed 42 --duration 60
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import signal
import sys
import time
from pathlib import Path

# Add project root to path so we can be invoked as `python -m scripts.enterprise_event_generator`.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.enterprise_event_generator.engine import EventEngine
from scripts.enterprise_event_generator.network import EnterpriseNetwork
from scripts.enterprise_event_generator.scenarios import SCENARIOS
from scripts.enterprise_event_generator.writers import build_writer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
)
logger = logging.getLogger("enterprise-event-generator")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # ── Mode ────────────────────────────────────────────────────────────
    p.add_argument(
        "--mode", required=True,
        choices=["continuous", "burst", "scenario", "replay"],
        help="Generation mode",
    )

    # ── Network topology ────────────────────────────────────────────────
    p.add_argument("--hosts", type=int, default=50, help="Number of simulated hosts (default: 50)")
    p.add_argument("--users", type=int, default=None, help="Number of simulated users (default: 80%% of hosts)")

    # ── Throughput ──────────────────────────────────────────────────────
    p.add_argument("--eps", type=float, default=10.0, help="Target events per second (default: 10)")
    p.add_argument("--duration", type=float, default=0, help="Duration in seconds; 0=infinite (default: 0)")

    # ── Event distribution ──────────────────────────────────────────────
    p.add_argument("--malicious-ratio", type=float, default=0.05,
                   help="Fraction of events that are malicious (default: 0.05)")
    p.add_argument("--scenario-interval", type=float, default=300,
                   help="Seconds between injected attack scenarios in continuous mode (default: 300)")

    # ── Burst mode ──────────────────────────────────────────────────────
    p.add_argument("--burst-size", type=int, default=500, help="Number of events in burst mode (default: 500)")

    # ── Scenario mode ───────────────────────────────────────────────────
    p.add_argument("--scenarios", nargs="*", default=None,
                   help=f"Scenario names to execute. Available: {', '.join(SCENARIOS.keys())}")

    # ── Replay mode ─────────────────────────────────────────────────────
    p.add_argument("--replay-file", type=str, default="", help="JSONL file to replay")

    # ── Output ──────────────────────────────────────────────────────────
    p.add_argument("--output-type", default="file",
                   choices=["file", "syslog", "stdout", "both"],
                   help="Output destination (default: file)")
    p.add_argument("--output-path", type=str, default="",
                   help="File path for file output (default: from WAZUH_ALERTS_JSON_PATH or /tmp/sim_alerts.json)")
    p.add_argument("--syslog-host", type=str, default="127.0.0.1", help="Syslog host (default: 127.0.0.1)")
    p.add_argument("--syslog-port", type=int, default=1514, help="Syslog port (default: 1514)")
    p.add_argument("--syslog-protocol", default="udp", choices=["udp", "tcp"], help="Syslog protocol")

    # ── Reproducibility ─────────────────────────────────────────────────
    p.add_argument("--seed", type=int, default=None, help="Random seed for reproducible runs")

    # ── Stats ───────────────────────────────────────────────────────────
    p.add_argument("--stats-interval", type=float, default=30.0,
                   help="Seconds between stats log lines in continuous mode (default: 30)")

    # ── Save for replay ─────────────────────────────────────────────────
    p.add_argument("--save-replay", type=str, default="",
                   help="Save generated events to this JSONL file for later replay")

    return p


def _resolve_output_path(args: argparse.Namespace) -> str:
    if args.output_path:
        return args.output_path
    env_path = os.environ.get("WAZUH_ALERTS_JSON_PATH", "")
    if env_path:
        return env_path
    return "/tmp/sim_alerts.json"


def _print_config(args: argparse.Namespace, net: EnterpriseNetwork, output_path: str) -> None:
    summary = net.summary()
    config = {
        "mode": args.mode,
        "hosts": summary["total_hosts"],
        "users": summary["total_users"],
        "events_per_second": args.eps,
        "duration_seconds": args.duration if args.duration else "infinite",
        "malicious_ratio": args.malicious_ratio,
        "scenario_interval": args.scenario_interval,
        "output_type": args.output_type,
        "output_path": output_path if args.output_type in ("file", "both") else "n/a",
        "seed": args.seed,
        "role_distribution": summary["role_distribution"],
    }
    print("\n" + "=" * 65)
    print("  ENTERPRISE EVENT GENERATOR — Configuration")
    print("=" * 65)
    for k, v in config.items():
        if isinstance(v, dict):
            print(f"  {k}:")
            for rk, rv in v.items():
                print(f"    {rk}: {rv}")
        else:
            print(f"  {k}: {v}")
    print("=" * 65 + "\n")


def _stats_reporter(engine: EventEngine, interval: float) -> None:
    """Background thread: periodically log stats."""
    while not engine.stopped:
        time.sleep(interval)
        if engine.stopped:
            break
        snap = engine.stats.snapshot()
        logger.info(
            "STATS | generated=%d written=%d failed=%d eps=%.1f malicious=%d benign=%d scenarios=%d elapsed=%.0fs",
            snap["events_generated"], snap["events_written"], snap["events_failed"],
            snap["events_per_second"], snap["malicious_count"], snap["benign_count"],
            snap["scenarios_executed"], snap["elapsed_seconds"],
        )


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    # Seed.
    rng = random.Random(args.seed)
    if args.seed is not None:
        logger.info("Using seed: %d", args.seed)

    # Build network.
    net = EnterpriseNetwork(num_hosts=args.hosts, num_users=args.users, rng=rng)

    # Resolve output.
    output_path = _resolve_output_path(args)

    # Build writer.
    writer = build_writer(
        output_type=args.output_type,
        output_path=output_path,
        syslog_host=args.syslog_host,
        syslog_port=args.syslog_port,
        syslog_protocol=args.syslog_protocol,
    )

    _print_config(args, net, output_path)

    # Build engine.
    engine = EventEngine(
        net=net,
        writer=writer,
        rng=rng,
        events_per_second=args.eps,
        malicious_ratio=args.malicious_ratio,
        scenario_interval_seconds=args.scenario_interval,
        duration_seconds=args.duration,
    )

    # Signal handler for clean shutdown.
    def _sighandler(sig, frame):
        logger.info("Signal %d received, stopping...", sig)
        engine.stop()

    signal.signal(signal.SIGINT, _sighandler)
    signal.signal(signal.SIGTERM, _sighandler)

    # Stats reporter thread (continuous/replay only).
    stats_thread = None
    if args.mode in ("continuous", "replay"):
        import threading
        stats_thread = threading.Thread(
            target=_stats_reporter, args=(engine, args.stats_interval), daemon=True
        )
        stats_thread.start()

    # ── Run the selected mode ───────────────────────────────────────────
    try:
        if args.mode == "continuous":
            engine.run_continuous()

        elif args.mode == "burst":
            engine.run_burst(burst_size=args.burst_size)

        elif args.mode == "scenario":
            engine.run_scenario(scenario_names=args.scenarios)

        elif args.mode == "replay":
            if not args.replay_file:
                parser.error("--replay-file required for replay mode")
            engine.run_replay(replay_path=args.replay_file, replay_rate=args.eps)

    except Exception:
        logger.exception("Unhandled error in generator")
    finally:
        engine.stop()
        writer.flush()
        writer.close()

    # Final stats.
    snap = engine.stats.snapshot()
    print("\n" + "=" * 65)
    print("  FINAL STATISTICS")
    print("=" * 65)
    for k, v in snap.items():
        print(f"  {k}: {v}")
    print("=" * 65)

    # Save for replay if requested.
    if args.save_replay:
        logger.info("save-replay requires capture during generation (not yet buffered). "
                     "Use --output-type file and replay from the output file.")


if __name__ == "__main__":
    main()
