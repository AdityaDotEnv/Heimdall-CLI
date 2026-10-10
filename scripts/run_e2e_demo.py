#!/usr/bin/env python3
"""End-to-end demo — run the full investigation graph on a single alert.

Loads one alert from the evaluation fixture, runs the LangGraph
investigation pipeline (ingest → detect → explain → reason → forensics →
report), and saves the final state to results/e2e_demo_state.json.

Gracefully degrades when optional components are unavailable:
  - No trained CNN/LSTM checkpoint  → detect/explain nodes skip
  - No Ollama running               → reason node skips
  - No memory/disk image supplied    → forensics node skips
  - No report generator              → report node skips

Usage:
    PYTHONPATH=. python scripts/run_e2e_demo.py

    # With Ollama for reasoning:
    OLLAMA_HOST=http://localhost:11434 PYTHONPATH=. python scripts/run_e2e_demo.py

    # With a memory image for forensics:
    PYTHONPATH=. python scripts/run_e2e_demo.py --memory-image /path/to/memdump.raw
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
)
logger = logging.getLogger("e2e_demo")

FIXTURE_PATH = ROOT / "fixtures" / "datasets" / "triage_eval_100.json"
OUTPUT_PATH = ROOT / "results" / "e2e_demo_state.json"


# ---------------------------------------------------------------------------
# Collaborator wiring — each is optional
# ---------------------------------------------------------------------------


def _try_build_detector():
    """Try to load the LSTM detector (predict_from_alerts interface). Returns None if checkpoint missing."""
    try:
        from src.detection.lstm_detector import LSTMDetector

        detector = LSTMDetector()
        detector._ensure_loaded()
        logger.info("LSTM detector loaded")
        return detector
    except Exception as exc:
        logger.warning("LSTM detector unavailable: %s", exc)
        return None


def _try_build_explainer(detector):
    """Try to build a LIME explainer for the LSTM detector. Returns None if detector absent."""
    if detector is None:
        return None
    try:
        from src.xai.lime_explainer import LSTMExplainer

        explainer = LSTMExplainer(detector=detector)
        logger.info("LIME explainer ready")
        return explainer
    except Exception as exc:
        logger.warning("LIME explainer unavailable: %s", exc)
        return None


def _try_build_triager():
    """Try to build the LLM triager. Returns None if Ollama unreachable."""
    try:
        from src.reasoning.llm_client import LLMClient
        from src.reasoning.triage import AlertTriager

        host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        model = os.environ.get("LLM_PRIMARY_MODEL", "phi4-mini")
        # Quick connectivity check
        import urllib.request
        urllib.request.urlopen(f"{host}/api/tags", timeout=3)
        # The previous 10s ceiling was far below what a real triage call costs,
        # so the demo could only ever time out and reported a failed `reason`
        # node on every run. Measured calls against phi4-mini on this path
        # ranged from ~107s to ~135s, while the 100-alert run recorded in
        # results/triage_eval_baseline.json averaged 8.7s per alert -- the same
        # model and prompt shape vary by more than an order of magnitude with
        # host load, so the ceiling is set for the slow end rather than the
        # average. Retries are off so a stalled model cannot multiply the
        # demo's wall time, and a failure now degrades to a skipped node.
        # Override with LLM_TIMEOUT_SECONDS.
        timeout = float(os.environ.get("LLM_TIMEOUT_SECONDS", "180"))
        client = LLMClient(host=host, timeout=timeout, max_retries=0)
        triager = AlertTriager(llm_client=client, model=model)
        logger.info("LLM triager ready (model=%s)", model)
        return triager
    except Exception as exc:
        logger.warning("LLM triager unavailable: %s", exc)
        return None


def _try_build_report_generator():
    """Try to build the report generator."""
    try:
        from src.forensics.report import ReportGenerator

        gen = ReportGenerator()
        logger.info("Report generator ready")
        return gen
    except Exception as exc:
        logger.warning("Report generator unavailable: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixture", type=Path, default=FIXTURE_PATH, help="Alert fixture JSON")
    parser.add_argument("--alert-index", type=int, default=0, help="Index of alert in fixture to use")
    parser.add_argument("--memory-image", type=str, default=None, help="Path to memory image for forensics")
    parser.add_argument("--disk-image", type=str, default=None, help="Path to disk image for forensics")
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH, help="Output state JSON path")
    args = parser.parse_args()

    # 1. Load alert from fixture
    logger.info("Loading alert from %s [index=%d]", args.fixture, args.alert_index)
    with open(args.fixture, encoding="utf-8") as f:
        dataset = json.load(f)
    entries = dataset["alerts"]
    if args.alert_index >= len(entries):
        logger.error("Alert index %d out of range (fixture has %d)", args.alert_index, len(entries))
        sys.exit(1)

    alert_data = entries[args.alert_index]["alert"]
    from src.models.alert import Alert, Severity

    # Normalise severity string → enum
    alert_data = dict(alert_data)
    alert_data["severity"] = Severity(alert_data["severity"].lower())
    if "ts" in alert_data and isinstance(alert_data["ts"], str):
        from datetime import datetime
        alert_data["ts"] = datetime.fromisoformat(alert_data["ts"].replace("Z", "+00:00"))
    alert = Alert.model_validate(alert_data)
    logger.info("Alert: id=%s rule=%s severity=%s", alert.id, alert.rule_description, alert.severity.value)

    # 2. Wire collaborators (each gracefully absent)
    detector = _try_build_detector()
    explainer_obj = _try_build_explainer(detector)
    triager = _try_build_triager()
    report_gen = _try_build_report_generator()

    # Build a minimal context_window shim that returns an empty CorrelationContext.
    # Without this, AnalysisAgent.run() passes context=None to triager.triage(),
    # which then crashes on context.truncated.
    context_window_shim = None
    if triager is not None:
        try:
            from src.reasoning.context_window import CorrelationContext

            class _EmptyContextWindow:
                def build(self, alert_obj):
                    return CorrelationContext(
                        alert_id=alert_obj.id,
                        related_alerts=[],
                        summary_text="(no related alerts — demo mode)",
                        token_estimate=0,
                        truncated=False,
                    )

            context_window_shim = _EmptyContextWindow()
        except Exception as exc:
            logger.warning("Could not build context window shim: %s", exc)

    from src.orchestration.nodes import InvestigationNodes
    from src.orchestration.graph import build_graph, InvestigationRunner

    nodes = InvestigationNodes(
        detector=detector,
        explainer=explainer_obj,
        triager=triager,
        context_window=context_window_shim,
        report_generator=report_gen,
    )

    # 3. Build and run the graph
    app = build_graph(nodes)
    runner = InvestigationRunner(app)

    logger.info("=" * 60)
    logger.info("Starting E2E investigation")
    logger.info("=" * 60)

    wall_start = time.time()
    final_state = runner.run(
        alert,
        memory_image_path=args.memory_image,
        disk_image_path=args.disk_image,
    )
    wall_elapsed = time.time() - wall_start

    # 4. Print timing summary
    from src.orchestration.state import timing_summary, total_duration_ms

    print("\n" + "=" * 60)
    print("E2E INVESTIGATION COMPLETE")
    print("=" * 60)
    print(f"Investigation ID: {final_state.get('investigation_id')}")
    print(f"Wall clock:       {wall_elapsed:.2f}s")
    print(f"Node time:        {total_duration_ms(final_state):.2f}ms")
    print()
    print(f"{'Node':<12} {'Status':<10} {'Duration':>10}   Detail")
    print("-" * 60)
    for line in timing_summary(final_state):
        print(line)
    print()

    # 5. Print what each node produced
    for key in ("classification", "explanation", "triage", "conflict", "forensics", "report"):
        val = final_state.get(key)
        if val is None:
            print(f"{key:<16} — (absent)")
        elif isinstance(val, dict) and val.get("__skipped__"):
            print(f"{key:<16} — SKIPPED: {val.get('__detail__', '')}")
        else:
            snippet = json.dumps(val, indent=2, default=str)
            if len(snippet) > 200:
                snippet = snippet[:200] + "..."
            print(f"{key:<16} — {snippet}")

    if final_state.get("skipped"):
        print(f"\nSkipped nodes: {final_state['skipped']}")
    if final_state.get("errors"):
        print(f"\nErrors: {final_state['errors']}")

    # 6. Save state
    args.output.parent.mkdir(parents=True, exist_ok=True)

    # Make state JSON-serialisable
    def _serialise(obj):
        if hasattr(obj, "model_dump"):
            return obj.model_dump(mode="json")
        if hasattr(obj, "isoformat"):
            return obj.isoformat()
        if isinstance(obj, set):
            return list(obj)
        return str(obj)

    with open(args.output, "w") as f:
        json.dump(dict(final_state), f, indent=2, default=_serialise)
    logger.info("Saved final state to %s", args.output)


if __name__ == "__main__":
    main()
