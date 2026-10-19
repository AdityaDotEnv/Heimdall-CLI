#!/usr/bin/env python3
"""Run the E2E scenario-based evaluation suite.

Loads scenario definitions from configs/e2e_scenarios.yaml, executes each
through the production investigation pipeline, and writes structured JSON
result artifacts under results/e2e/<scenario>_<seed>.json.

Usage:
    PYTHONPATH=. python scripts/run_e2e_eval.py

    # Run a single scenario:
    PYTHONPATH=. python scripts/run_e2e_eval.py --scenario benign_only

    # Use real Ollama for LLM triage:
    OLLAMA_HOST=http://localhost:11434 PYTHONPATH=. python scripts/run_e2e_eval.py --real-ollama

    # Custom seed override:
    PYTHONPATH=. python scripts/run_e2e_eval.py --seed 12345

    # Custom output directory:
    PYTHONPATH=. python scripts/run_e2e_eval.py --output-dir results/e2e_custom
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
)
logger = logging.getLogger("e2e_eval")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config", type=Path,
        default=ROOT / "configs" / "e2e_scenarios.yaml",
        help="Path to scenario config YAML",
    )
    parser.add_argument(
        "--scenario", type=str, default=None,
        help="Run a single named scenario (default: all)",
    )
    parser.add_argument(
        "--seed", type=int, default=None,
        help="Override the seed for all scenarios",
    )
    parser.add_argument(
        "--real-ollama", action="store_true",
        help="Use a real Ollama instance for LLM triage",
    )
    parser.add_argument(
        "--output-dir", type=Path,
        default=ROOT / "results" / "e2e",
        help="Directory for result artifacts",
    )
    args = parser.parse_args()

    from src.evaluation.e2e_runner import (
        load_scenario_config,
        run_scenario,
        SYNTHETIC_LIMITATION,
    )

    config = load_scenario_config(args.config)
    scenarios = config.get("scenarios", {})

    if args.scenario:
        if args.scenario not in scenarios:
            logger.error("Unknown scenario: %s (available: %s)", args.scenario, list(scenarios.keys()))
            sys.exit(1)
        scenarios = {args.scenario: scenarios[args.scenario]}

    logger.info("=" * 70)
    logger.info("HEIMDALL-CLI E2E SCENARIO EVALUATION")
    logger.info("=" * 70)
    logger.info("Config version: %s", config.get("version", "unknown"))
    logger.info("Scenarios to run: %d", len(scenarios))
    logger.info("Real Ollama: %s", args.real_ollama)
    logger.info("Output directory: %s", args.output_dir)
    logger.info("")
    logger.info(SYNTHETIC_LIMITATION)
    logger.info("")

    suite_start = time.monotonic()
    results = []
    passed = 0
    failed = 0
    skipped = 0

    for name, definition in scenarios.items():
        logger.info("-" * 60)
        logger.info("Scenario: %s — %s", name, definition.get("name", ""))
        logger.info("-" * 60)

        try:
            result = run_scenario(
                name,
                definition,
                seed=args.seed,
                use_real_ollama=args.real_ollama,
                output_dir=args.output_dir,
            )
            results.append(result)

            if result.errors:
                # Errors during the run are expected for some scenarios (e.g. llm_timeout)
                inject = definition.get("inject_failure")
                expected_errors = inject is not None or name in ("malformed_alert",)
                if expected_errors:
                    logger.info("✓ %s: completed with expected errors (%d errors)", name, len(result.errors))
                    passed += 1
                else:
                    logger.warning("⚠ %s: completed with unexpected errors: %s", name, result.errors[:3])
                    failed += 1
            else:
                logger.info("✓ %s: completed successfully (%.2fs)", name, result.wall_time_seconds)
                passed += 1

        except Exception as exc:
            logger.error("✗ %s: FAILED — %s", name, exc)
            failed += 1

    suite_elapsed = time.monotonic() - suite_start

    # Print summary
    print("\n" + "=" * 70)
    print("E2E EVALUATION SUMMARY")
    print("=" * 70)
    print(f"Total scenarios:   {len(scenarios)}")
    print(f"Passed:            {passed}")
    print(f"Failed:            {failed}")
    print(f"Suite time:        {suite_elapsed:.2f}s")
    print()

    # Per-scenario summary
    print(f"{'Scenario':<30} {'Status':<12} {'Time':>8}  {'Modes'}")
    print("-" * 90)
    for result in results:
        status = "PASS" if not result.errors or result.scenario_def.get("inject_failure") or result.scenario_name == "malformed_alert" else "FAIL"
        modes_line = ""
        if result.component_modes:
            real_count = sum(
                1 for f in ("ingestion", "detection", "explainability", "reasoning", "validation", "forensics", "reporting")
                if getattr(result.component_modes, f).value == "real"
            )
            modes_line = f"{real_count}/7 real"
        print(f"{result.scenario_name:<30} {status:<12} {result.wall_time_seconds:>7.2f}s  {modes_line}")
    print()

    # Generate evaluation summary artifact
    summary = {
        "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
        "config_version": config.get("version", "unknown"),
        "synthetic_evaluation_notice": SYNTHETIC_LIMITATION,
        "total_scenarios": len(scenarios),
        "passed": passed,
        "failed": failed,
        "suite_time_seconds": round(suite_elapsed, 3),
        "scenarios": [
            {
                "name": r.scenario_name,
                "seed": r.seed,
                "event_stream_hash": r.event_stream_hash,
                "wall_time_seconds": r.wall_time_seconds,
                "component_modes": r.component_modes.to_dict() if r.component_modes else {},
                "error_count": len(r.errors),
                "routing_decisions": r.routing_decisions,
            }
            for r in results
        ],
    }

    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = args.output_dir / "evaluation_summary.json"
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=str)
    logger.info("Evaluation summary saved to %s", summary_path)

    sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    main()
