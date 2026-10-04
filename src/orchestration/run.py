"""Run one alert through the full investigation pipeline, end to end.

This is the operator-facing entry point the architecture always described but
never had: ``ingest -> detect -> explain -> reason -> [forensics] -> report``
executed over real components, with the LLM reasoning over the detector's
output and the hallucination guard cross-checking the verdict.

Usage::

    python -m src.orchestration.run --alert fixtures/datasets/sample_alert.json
    python -m src.orchestration.run --alert alert.json --memory-image mem.raw
    python -m src.orchestration.run --alert alert.json --no-llm   # detector only

The alert file is JSON matching the :class:`~src.models.alert.Alert` schema.
``--json`` prints the final state as JSON for scripting or for recording an
end-to-end evaluation artifact.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from src.models.alert import Alert
from src.orchestration.factory import build_investigation_runner
from src.orchestration.state import InvestigationState, timing_summary, total_duration_ms

logger = logging.getLogger(__name__)


def load_alert(path: str | Path) -> Alert:
    """Load an Alert from a JSON file matching the Alert schema."""
    data = json.loads(Path(path).read_text())
    return Alert.model_validate(data)


def investigate_alert(
    alert: Alert,
    *,
    memory_image_path: str | None = None,
    disk_image_path: str | None = None,
    enable_llm: bool = True,
    enable_guard: bool = True,
    enable_explainer: bool = False,
    settings: Any = None,
) -> tuple[InvestigationState, Any]:
    """Build the pipeline and run one alert through it.

    Returns ``(final_state, components)`` so the caller can report both the
    investigation result and which layers were actually live.
    """
    runner, components = build_investigation_runner(
        settings=settings,
        enable_llm=enable_llm,
        enable_guard=enable_guard,
        enable_explainer=enable_explainer,
    )
    state = runner.run(
        alert,
        memory_image_path=memory_image_path,
        disk_image_path=disk_image_path,
    )
    return state, components


def summarise(state: InvestigationState, components: Any) -> str:
    """A human-readable account of what the investigation found."""
    lines: list[str] = []
    lines.append(components.summary())
    lines.append("")

    inv_id = state.get("investigation_id", "?")
    lines.append(f"investigation {inv_id}")

    classification = state.get("classification")
    if isinstance(classification, dict):
        lines.append(
            f"  detection : {classification.get('predicted_class')} "
            f"(confidence {classification.get('confidence')})"
        )
    else:
        lines.append("  detection : (not run)")

    triage = state.get("triage")
    if isinstance(triage, dict):
        lines.append(f"  triage    : {triage.get('verdict')} (confidence {triage.get('confidence')})")
        steps = triage.get("reasoning_steps") or []
        for step in steps[:5]:
            lines.append(f"              - {step}")
    else:
        lines.append("  triage    : (not run)")

    conflict = state.get("conflict")
    if isinstance(conflict, dict):
        lines.append(
            f"  guard     : {conflict.get('status')} "
            f"(llm_malicious={conflict.get('llm_says_malicious')}, "
            f"ml_malicious={conflict.get('ml_says_malicious')}, "
            f"hallucinated_iocs={len(conflict.get('hallucinated_iocs') or [])})"
        )
    else:
        lines.append("  guard     : (not run)")

    report = state.get("report")
    if isinstance(report, dict):
        lines.append(
            f"  report    : {report.get('report_id')} "
            f"(iocs={len(report.get('iocs') or [])}, "
            f"events={len(report.get('timeline') or [])}, "
            f"confidence={report.get('confidence_score')})"
        )
    else:
        lines.append("  report    : (not run)")

    skipped = state.get("skipped") or []
    errors = state.get("errors") or []
    if skipped:
        lines.append(f"  skipped   : {', '.join(skipped)}")
    if errors:
        lines.append(f"  errors    : {', '.join(errors)}")

    lines.append("")
    lines.append(f"  total node time: {total_duration_ms(state)} ms")
    for line in timing_summary(state):
        lines.append("    " + line)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one alert through the Heimdall investigation pipeline")
    parser.add_argument("--alert", required=True, help="path to an alert JSON file (Alert schema)")
    parser.add_argument("--memory-image", default=None, help="optional memory image for forensics")
    parser.add_argument("--disk-image", default=None, help="optional disk image (E01/raw) for forensics")
    parser.add_argument("--no-llm", action="store_true", help="detector only; skip LLM reasoning")
    parser.add_argument("--no-guard", action="store_true", help="skip the hallucination guard cross-check")
    parser.add_argument("--explain", action="store_true",
                        help="compute SHAP/LIME feature attributions and feed them to the LLM (slow on CPU)")
    parser.add_argument("--json", action="store_true", help="print the final state as JSON")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    alert = load_alert(args.alert)
    state, components = investigate_alert(
        alert,
        memory_image_path=args.memory_image,
        disk_image_path=args.disk_image,
        enable_llm=not args.no_llm,
        enable_guard=not args.no_guard,
        enable_explainer=args.explain,
    )

    if args.json:
        print(json.dumps(state, indent=2, default=str))
    else:
        print(summarise(state, components))
    return 0


if __name__ == "__main__":
    sys.exit(main())
